import { INetworkType } from '@sidhujag/sysweb3-network';
import { SHRINCS_WORKER_BASE64 } from '@sidhujag/sysweb3-sentry/shrincs-worker-bytes';
import { Psbt, Transaction } from 'bitcoinjs-lib';

import {
  derivePaymentWindow,
  paymentP2MRNetwork,
  signPaymentWindowPsbt,
} from '../src/payment-p2mr';
import { Slip27PaymentAccount } from '../src/payment-slip27';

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
  (await WebAssembly.instantiate(await shrincsModule)).exports as unknown as Wasm;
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
      const page = await derivePaymentWindow(
        source,
        network,
        { receiveStart: 0, changeStart: 0, count: 1 },
        ports,
        current
      );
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
    } finally {
      source.destroy();
    }
  },
  15000
);
