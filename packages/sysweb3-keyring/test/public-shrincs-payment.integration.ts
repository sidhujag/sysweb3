import { INetworkType } from '@sidhujag/sysweb3-network';
import { paymentP2MRRootFromCommitment } from '@sidhujag/sysweb3-sentry/p2mr';
import { SHRINCS_WORKER_BASE64 } from '@sidhujag/sysweb3-sentry/shrincs-worker-bytes';
import { Psbt, Transaction } from 'bitcoinjs-lib';
import * as syscoinjs from 'syscoinjs-lib';

import {
  derivePaymentSuccessor,
  derivePaymentWindow,
  paymentP2MRNetwork,
  signPaymentWindowPsbt,
  verifySavedShrincsWindow,
} from '../src/payment-p2mr';
import { Slip27PaymentAccount } from '../src/payment-slip27';
import { readPaymentSuccessor } from '../src/payment-successor';
import { buildPaymentSuccessorQuote } from '../src/payment-successor-quote';
import { SyscoinTransactionsCore } from '../src/transactions/syscoin-core';
import { KeyringAccountType } from '../src/types';
import { PsbtUtils } from '../src/utils/psbt';

type Wasm = {
  memory: WebAssembly.Memory;
  seed_address(): number;
  digest_address(): number;
  signature_address(): number;
  public_address(): number;
  run_payment(sign: number, domain: number): number;
  verify_payment(domain: number): number;
};

const shrincsModule = WebAssembly.compile(
  Buffer.from(SHRINCS_WORKER_BASE64, 'base64')
);
const load = async () =>
  (await WebAssembly.instantiate(await shrincsModule))
    .exports as unknown as Wasm;
const fixtureMnemonic =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const current = () => undefined;

test.each([
  [57, 57, 'main', 'sys'],
  [5700, 1, 'test', 'tsys'],
] as const)(
  'derives and signs a phrase-backed public stateless payment on %i',
  async (chainId, slip44, chain, currency) => {
    const source = Slip27PaymentAccount.fromMnemonic(
      fixtureMnemonic,
      slip44,
      0
    );
    const network = {
      kind: INetworkType.Syscoin,
      chainId,
      slip44,
      currency,
      label: 'fixture',
      url: 'https://fixture.invalid',
    };
    const { genesisHash } = paymentP2MRNetwork(network);
    const ready = {
      chain,
      blocks: 700,
      p2mr: {
        genesisHash,
        nextBlockHeight: 701,
        preparationActive: true,
        shrincsPaymentActive: true,
        paymentSignatureSuite: 'shrincs-sha256-v1',
      },
    };
    const begin = async (key: string, digest?: string) => {
      const wasm = await load();
      try {
        const memory = new Uint8Array(wasm.memory.buffer);
        memory.set(Buffer.from(key, 'hex'), wasm.seed_address());
        if (digest !== undefined)
          memory.set(Buffer.from(digest, 'hex'), wasm.digest_address());
        expect(wasm.run_payment(digest === undefined ? 0 : 1, 0)).toBe(1);
        const output = Buffer.from(wasm.memory.buffer);
        const offset =
          digest === undefined
            ? wasm.public_address()
            : wasm.signature_address();
        return output
          .subarray(offset, offset + (digest === undefined ? 48 : 5777))
          .toString('hex');
      } finally {
        new Uint8Array(wasm.memory.buffer).fill(0);
      }
    };
    const sign = jest.fn((key: string, digest: string) => begin(key, digest));
    const requestCompact = jest.fn(async () => {
      throw Error('Unexpected compact signing');
    });
    const verify = jest.fn(
      async (key: string, digest: string, signature: string) => {
        const wasm = await load();
        const memory = new Uint8Array(wasm.memory.buffer);
        memory.set(Buffer.from(key, 'hex'), wasm.public_address());
        memory.set(Buffer.from(digest, 'hex'), wasm.digest_address());
        memory.set(Buffer.from(signature, 'hex'), wasm.signature_address());
        return wasm.verify_payment(0) === 1;
      }
    );
    const ports = {
      readPublicShrincsPaymentStatus: async () => ready,
      deriveRegtestShrincsPaymentPublicKey: (key: string) => begin(key),
      signRegtestShrincsPayment: sign,
      verifyRegtestShrincsPayment: verify,
      signFreshRegtestShrincsPayment: requestCompact,
    };
    try {
      const range = { receiveStart: 0, changeStart: 13, count: 5 };
      const individualPage = await derivePaymentWindow(
        source,
        network,
        range,
        ports,
        current
      );
      const grouped = jest.fn(async (seeds: string) => {
        const keys: string[] = [];
        for (const key of seeds.match(/.{96}/g)!) keys.push(await begin(key));
        return keys.join('');
      });
      const groupPorts = { ...ports, deriveFourShrincsPaymentKeys: grouped };
      expect(
        await derivePaymentWindow(source, network, range, groupPorts, current)
      ).toEqual(individualPage);
      expect(grouped).toHaveBeenCalledTimes(2);
      grouped.mockResolvedValueOnce('00'.repeat(48));
      await expect(
        derivePaymentWindow(source, network, range, groupPorts, current)
      ).rejects.toThrow(/key group/);
      let active = true;
      grouped.mockImplementationOnce(async () => {
        active = false;
        return '00'.repeat(192);
      });
      await expect(
        derivePaymentWindow(source, network, range, groupPorts, () => {
          if (!active) throw Error('stale window');
        })
      ).rejects.toThrow('stale window');
      expect(grouped).toHaveBeenCalledTimes(4);
      const page = await derivePaymentWindow(
        source,
        network,
        { receiveStart: 0, changeStart: 0, count: 1 },
        ports,
        current
      );
      expect(
        paymentP2MRRootFromCommitment(genesisHash, page.paymentCommitment!)
      ).toBe(page.receive[0]!.root);
      expect(
        (
          await derivePaymentWindow(
            source,
            network,
            { receiveStart: 1, changeStart: 1, count: 1 },
            ports,
            current
          )
        ).paymentCommitment
      ).toBeUndefined();
      const offline = {
        deriveRegtestShrincsPaymentPublicKey:
          ports.deriveRegtestShrincsPaymentPublicKey,
      };
      expect(
        await verifySavedShrincsWindow(
          source,
          network,
          page.descriptor,
          offline,
          current
        )
      ).toBe(true);
      expect(
        await verifySavedShrincsWindow(
          source,
          network,
          page.descriptor.replace(page.change[0]!.root, 'ab'.repeat(32)),
          offline,
          current
        )
      ).toBe(false);
      expect(
        await verifySavedShrincsWindow(
          source,
          network,
          page.descriptor.replace(page.receive[0]!.root, 'cd'.repeat(32)),
          offline,
          current
        )
      ).toBe(false);
      expect(
        await verifySavedShrincsWindow(
          source,
          network,
          'invalid',
          offline,
          current
        )
      ).toBe(false);
      await expect(
        verifySavedShrincsWindow(
          source,
          { ...network, chainId: 31337 },
          page.descriptor,
          offline,
          current
        )
      ).rejects.toThrow('supported Syscoin');
      expect(page.receive[0]!.address).toMatch(
        new RegExp('^' + currency + '1z')
      );
      const parent = new Transaction();
      parent.addInput(Buffer.alloc(32, 7), 0);
      parent.addOutput(
        Buffer.from('5220' + page.receive[0]!.root, 'hex'),
        100000n
      );
      const psbt = new Psbt();
      psbt.setVersion(2);
      psbt.addInput({
        hash: parent.getHash(),
        index: 0,
        nonWitnessUtxo: parent.toBuffer(),
      });
      psbt.addOutput({
        script: Buffer.from('5220' + page.change[0]!.root, 'hex'),
        value: 90000n,
      });
      const sysNetwork =
        chainId === 57
          ? syscoinjs.utils.syscoinNetworks.mainnet
          : syscoinjs.utils.syscoinNetworks.testnet;
      const hd = KeyringAccountType.HDAccount;
      let activeAccountType: KeyringAccountType = hd;
      const imported = {
        address: page.receive[0]!.address,
        xpub: page.receive[0]!.address,
        paymentCommitment: page.paymentCommitment,
      };
      let feeStatus: unknown = ready;
      let quotePortEnabled = false;
      const retainPreview = jest.fn();
      const transactions = new SyscoinTransactionsCore(
        () => {
          throw Error('Fee review used the signer');
        },
        () => ({
          main,
          getOwnedAddress: async () => page.change[0]!.address,
          getPaymentWindows: async () => [page],
          getPublicPaymentFeeStatus: async () => feeStatus,
          ...(quotePortEnabled && {
            paymentSuccessorQuote: {
              minimumChangeSatoshis: 1000n,
              freshNonce: () => '98'.repeat(16),
              derive: (
                seed: Parameters<
                  Parameters<typeof buildPaymentSuccessorQuote>[1]['derive']
                >[0]
              ) =>
                derivePaymentSuccessor(source, network, seed, ports, current),
              retainPreview,
            },
          }),
        }),
        () => ({
          accounts: {
            HDAccount: {
              0: {
                id: 0,
                address: page.receive[0]!.address,
                xpub: page.descriptor,
                paymentProfile: 'p2mr-hd-v1',
              },
            },
            Imported: { 0: imported },
            Ledger: {},
            Trezor: {},
          } as any,
          activeAccountId: 0,
          activeAccountType,
          activeNetwork: network,
        }),
        {},
        () => current,
        'session',
        current
      );
      const transport = {
        signal: new AbortController().signal,
        assertCurrent: current,
        fetch: jest.fn(async (args: RequestInfo | URL) => {
          const path = new URL(String(args)).pathname;
          if (
            path.startsWith('/api/v2/utxo/') &&
            [page.descriptor, imported.address].includes(
              decodeURIComponent(path.slice(13))
            )
          )
            return Response.json([
              {
                txid: parent.getId(),
                vout: 0,
                value: '100000',
                address: page.receive[0]!.address,
                confirmations: 1,
              },
            ]);
          if (path === '/api/v2/tx/' + parent.getId())
            return Response.json({ hex: parent.toHex() });
          throw Error('Unexpected fixture request: ' + path);
        }),
      };
      const main = new syscoinjs.SyscoinJSLib(
        null,
        network.url,
        sysNetwork,
        transport
      );
      const estimate = jest.spyOn(main, 'createTransaction');
      const request = {
        amount: '0.0009',
        receivingAddress: page.change[0]!.address,
        feeRate: 0.00000001,
        txOptions: {
          shrincsPayment: { status: null, addresses: ['caller-supplied'] },
        },
      };
      feeStatus = undefined;
      await expect(
        transactions.getEstimateSysTransactionFee(request, transport)
      ).rejects.toMatchObject({
        message: expect.stringMatching(/matched payment profile/),
      });
      expect(transport.fetch).not.toHaveBeenCalled();
      feeStatus = ready;
      const quote = await transactions.getEstimateSysTransactionFee(
        request,
        transport
      );
      expect(quote.fee).toBeGreaterThan(0);
      expect(transport.fetch).toHaveBeenCalledWith(
        network.url + '/api/v2/utxo/' + encodeURIComponent(page.descriptor),
        expect.objectContaining({ signal: transport.signal })
      );
      expect(transport.fetch).toHaveBeenCalledWith(
        network.url + '/api/v2/tx/' + parent.getId(),
        expect.objectContaining({ signal: transport.signal })
      );
      expect(estimate.mock.calls[0][0].shrincsPayment).toEqual({
        status: ready,
        addresses: [page.receive[0]!.address],
      });
      activeAccountType = KeyringAccountType.Imported;
      const single = await transactions.getEstimateSysTransactionFee(
        request,
        transport
      );
      expect(single.fee).toBe(quote.fee);
      expect(estimate.mock.calls[1][0].shrincsPayment).toEqual({
        status: ready,
        addresses: [imported.address],
      });
      expect(
        Buffer.from(
          PsbtUtils.fromPali(single.psbt, network).data.inputs[0]!
            .nonWitnessUtxo!
        ).toString('hex')
      ).toBe(parent.toHex());
      // A typed balance can be stale. Only the explicit sweep re-resolves it.
      quotePortEnabled = true;
      const boundedRecipient = syscoinjs.utils.bitcoinjs.address.toBech32(
        Buffer.alloc(20, 42),
        0,
        currency
      );
      for (const type of [KeyringAccountType.Imported, hd]) {
        activeAccountType = type;
        const bounded = {
          ...request,
          receivingAddress: boundedRecipient,
          isMax: true,
        };
        const typed = await transactions.getEstimateSysTransactionFee(
          bounded,
          transport
        );
        const outputs = PsbtUtils.fromPali(typed.psbt, network).txOutputs;
        expect(outputs.map((o) => o.address)).toEqual([
          boundedRecipient,
          type === hd ? page.change[0]!.address : imported.address,
        ]);
        expect(outputs[1]!.value).toBe(10000n);
        expect(outputs[0]!.value + BigInt(Math.round(typed.fee * 1e8))).toBe(
          90000n
        );
        const max = await transactions.getEstimateSysTransactionFee(
          { ...bounded, nativeSweep: true, token: null },
          transport
        );
        const sweep = PsbtUtils.fromPali(max.psbt, network).txOutputs;
        expect(sweep).toHaveLength(1);
        expect(sweep[0]!.value + BigInt(Math.round(max.fee * 1e8))).toBe(
          100000n
        );
        expect(max.grossAmount).toBe('0.001');
      }
      expect(retainPreview).not.toHaveBeenCalled();
      quotePortEnabled = false;
      activeAccountType = KeyringAccountType.Imported;
      imported.paymentCommitment = '55'.repeat(32);
      await expect(
        transactions.getEstimateSysTransactionFee(request, transport)
      ).rejects.toMatchObject({
        message: expect.stringMatching(/matched payment profile/),
      });
      activeAccountType = hd;
      estimate.mockRestore();

      // Exercise the actual ordinary SDK Send quote. Host-only enrollment
      // material is not threaded through transaction options or the UI quote.
      const withChange = {
        ...request,
        amount: '0.0007',
        receivingAddress: page.receive[0]!.address,
      };
      const base = await transactions.getEstimateSysTransactionFee(
        withChange,
        transport
      );
      quotePortEnabled = true;
      const rotated = await transactions.getEstimateSysTransactionFee(
        withChange,
        transport
      );
      expect(Math.round((rotated.fee - base.fee) * 1e8)).toBe(35);
      expect(rotated).not.toHaveProperty('successor');
      expect(retainPreview).toHaveBeenCalledTimes(1);
      const authenticated = PsbtUtils.fromPali(rotated.psbt, network);
      const rotatedTx = Transaction.fromBuffer(
        authenticated.data.globalMap.unsignedTx.toBuffer()
      );
      expect(
        readPaymentSuccessor(
          rotatedTx,
          retainPreview.mock.calls[0]![0],
          genesisHash
        )?.nonce
      ).toBe('98'.repeat(16));
      expect(sign).not.toHaveBeenCalled();

      const untouched = psbt.toHex();
      const stopped = {
        ...ports,
        readPublicShrincsPaymentStatus: async () => ({
          ...ready,
          p2mr: { ...ready.p2mr, nextBlockHeight: 702 },
        }),
      };
      await expect(
        signPaymentWindowPsbt(
          psbt,
          source,
          page.descriptor,
          network,
          stopped,
          current
        )
      ).rejects.toThrow(/release capability/);
      expect(psbt.toHex()).toBe(untouched);
      expect(sign).not.toHaveBeenCalled();

      const signed = await signPaymentWindowPsbt(
        psbt,
        source,
        page.descriptor,
        network,
        ports,
        current,
        undefined,
        0
      );
      const witness = signed.extractTransaction().ins[0]!.witness;
      expect(witness[0]).toHaveLength(5777);
      expect(witness[0]![0]).toBe(0xff);
      expect(witness[1]).toHaveLength(48);
      expect(witness[3]![0]).toBe(0xc5);
      expect(verify).toHaveBeenCalledTimes(1);
      expect(requestCompact).not.toHaveBeenCalled();

      const original = retainPreview.mock.calls[0]![0].vout;
      const receive = rotatedTx.outs.findIndex(({ script }) =>
        Buffer.from(script).equals(Buffer.from(parent.outs[0]!.script))
      );
      const deposit = new Transaction();
      deposit.addInput(Buffer.alloc(32, 9), 0);
      deposit.addOutput(rotatedTx.outs[original]!.script, 100000n);
      const reserve = jest.fn(async () => undefined);
      const complete = (partial: Psbt) =>
        signPaymentWindowPsbt(
          partial,
          source,
          page.descriptor,
          network,
          ports,
          current,
          undefined,
          undefined,
          [],
          { reserve, signReserved: requestCompact }
        );

      // A finalized successor is irrelevant to the ordinary receive output,
      // but its parent is the only recovery marker for the later deposit.
      for (const [other, index] of [
        [rotatedTx, receive],
        [deposit, 0],
      ] as const) {
        const mixed = new Psbt();
        mixed.addInput({
          hash: rotatedTx.getHash(),
          index: original,
          nonWitnessUtxo: rotatedTx.toBuffer(),
        });
        mixed.addInput({
          hash: other.getHash(),
          index,
          nonWitnessUtxo: other.toBuffer(),
        });
        mixed.addOutput({ script: psbt.txOutputs[0]!.script, value: 90000n });
        const reference = await complete(mixed.clone());
        const finalized = reference.data.inputs[0]!.finalScriptWitness!;
        mixed.updateInput(0, { finalScriptWitness: finalized });
        sign.mockClear();
        reserve.mockClear();
        await complete(mixed);
        expect(sign).toHaveBeenCalledTimes(1);
        expect(reserve).not.toHaveBeenCalled();
        expect(mixed.data.inputs[0]!.finalScriptWitness).toEqual(finalized);
        const signature = mixed.extractTransaction().ins[1]!.witness[0]!;
        expect(signature).toHaveLength(5777);
        expect(signature[0]).toBe(0xff);
      }

      // A v142 parent assigns 0.1 SYSX to output zero. The v141 burn uses
      // output one, with native change returned to the same funding script.
      const recipient = '11'.repeat(20);
      const makeBurn = (
        asset = '86c340010008',
        script = parent.outs[0]!.script,
        value = 100000n,
        withChange = false
      ) => {
        const funding = parent.clone();
        funding.version = 142;
        funding.outs[0]!.value = value;
        funding.addOutput(Buffer.from('6a0701' + asset, 'hex'), 0n);
        const burn = new Psbt();
        burn.setVersion(141);
        burn.addInput({
          hash: funding.getHash(),
          index: 0,
          nonWitnessUtxo: funding.toBuffer(),
        });
        burn.addOutput({ script, value: 90000n });
        burn.addOutput({
          script: Buffer.from(
            (withChange ? '6a1e0186c340020008010814' : '6a1c0186c34001010814') +
              recipient,
            'hex'
          ),
          value: 0n,
        });
        return burn;
      };
      const review = (burn: Psbt) => ({
        version: 141 as const,
        chainId,
        recipient: '0x' + recipient,
        amount: '10000000',
        feeSatoshis: '10000',
        unsignedHash: Buffer.from(
          syscoinjs.utils.bitcoinjs.crypto.hash256(
            burn.data.globalMap.unsignedTx.toBuffer()
          )
        ).toString('hex'),
      });
      const signBurn = (burn: Psbt, grant?: ReturnType<typeof review>) =>
        signPaymentWindowPsbt(
          burn,
          source,
          page.descriptor,
          network,
          ports,
          current,
          undefined,
          undefined,
          [],
          undefined,
          undefined,
          grant
        );
      const walletBurn = makeBurn();
      const grant = review(walletBurn);
      sign.mockClear();
      for (const updated of [
        undefined,
        { ...grant, chainId: chainId === 57 ? 5700 : 57 },
        { ...grant, recipient: '0x' + '22'.repeat(20) },
        { ...grant, amount: '1' },
        { ...grant, feeSatoshis: '0' },
        { ...grant, unsignedHash: '00'.repeat(32) },
      ] as const)
        await expect(signBurn(walletBurn, updated)).rejects.toThrow();
      for (const unapproved of [
        makeBurn('86c341010008'),
        makeBurn('86c340010012'),
        makeBurn('86c340010008', undefined, undefined, true),
        makeBurn(undefined, psbt.txOutputs[0]!.script),
        makeBurn(undefined, undefined, 99000n),
      ])
        await expect(
          signBurn(unapproved, review(unapproved))
        ).rejects.toThrow();
      expect(sign).not.toHaveBeenCalled();
      expect(walletBurn.data.inputs[0]!.finalScriptWitness).toBeUndefined();
      await signBurn(walletBurn, grant);
      expect(walletBurn.extractTransaction().ins[0]!.witness[0]).toHaveLength(
        5777
      );
      expect(sign).toHaveBeenCalledTimes(1);
      const sysxChange = makeBurn('86c340010012', undefined, undefined, true);
      await signBurn(sysxChange, review(sysxChange));
      expect(sign).toHaveBeenCalledTimes(2);
    } finally {
      source.destroy();
    }
  },
  15000
);
