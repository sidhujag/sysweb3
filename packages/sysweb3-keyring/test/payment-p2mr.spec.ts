import { INetworkType } from '@sidhujag/sysweb3-network';
import {
  generateP2MRPaymentBackup,
  encodeRegtestShrincsBackup,
  paymentP2MRLeafHash,
  paymentP2MRRoot,
} from '@sidhujag/sysweb3-sentry/p2mr';
import { SHRINCS_WORKER_BASE64 } from '@sidhujag/sysweb3-sentry/shrincs-worker-bytes';
import { Psbt, Transaction, script as bscript } from 'bitcoinjs-lib';
import * as varuint from 'varuint-bitcoin';

import {
  paymentP2MRNetwork,
  previewP2MRPaymentBackup,
  regtestShrincsDescriptor,
  signRegtestShrincsPsbt,
  signP2MRPaymentPsbt,
} from '../src/payment-p2mr';
import { PsbtUtils } from '../src/utils/psbt';

const network = {
  kind: INetworkType.Syscoin,
  currency: 'sys',
  chainId: 57,
  slip44: 57,
  label: 'Syscoin Mainnet',
  url: 'https://example.invalid',
};

async function loadWorker() {
  const module = await WebAssembly.compile(Buffer.from(SHRINCS_WORKER_BASE64, 'base64'));
  return (await WebAssembly.instantiate(module)).exports as unknown as {
    memory: WebAssembly.Memory;
    public_address(): number;
    seed_address(): number;
    digest_address(): number;
    signature_address(): number;
    verify_payment(domain: number): number;
    run_payment(op: number, domain: number): number;
    verify_owner(size: number): number;
  };
}

function witnessStack(serialized: Uint8Array): Buffer[] {
  let offset = 0;
  const count = varuint.decode(serialized);
  offset += count.bytes;
  const result: Buffer[] = [];
  for (let index = 0; index < Number(count.bigintValue); index++) {
    const length = varuint.decode(serialized, offset);
    offset += length.bytes;
    result.push(
      Buffer.from(
        serialized.subarray(offset, offset + Number(length.bigintValue))
      )
    );
    offset += Number(length.bigintValue);
  }
  expect(offset).toBe(serialized.length);
  return result;
}

test('signs a P2MR payment against every authenticated parent', async () => {
  const generated = await generateP2MRPaymentBackup(paymentP2MRNetwork(network).genesisHash);
  const { genesisHash } = paymentP2MRNetwork(network);
  const address = await previewP2MRPaymentBackup(generated.backup, network);
  const script = Buffer.from(
    `5220${paymentP2MRRoot(genesisHash, generated.publicKey)}`,
    'hex'
  );
  const previous = new Transaction();
  previous.addInput(Buffer.alloc(32, 7), 0xffffffff);
  previous.addOutput(script, 100000n);
  const psbt = new Psbt();
  psbt.addInput({
    hash: previous.getHash(),
    index: 0,
    nonWitnessUtxo: previous.toBuffer(),
    witnessUtxo: { script, value: 100000n },
  });
  psbt.addOutput({
    script: Buffer.from('0014' + '11'.repeat(20), 'hex'),
    value: 90000n,
  });

  const signed = await signP2MRPaymentPsbt(
    psbt,
    generated.backup,
    network,
    address.address
  );
  const witness = witnessStack(signed.data.inputs[0]!.finalScriptWitness!);
  expect(witness.map((item) => item.length)).toEqual([5777, 48, 68, 33]);
  const digest = Transaction.fromBuffer(
    Buffer.from(signed.data.globalMap.unsignedTx.toBuffer())
  ).hashForWitnessV1(
    0,
    [script],
    [100000n],
    Transaction.SIGHASH_DEFAULT,
    Buffer.from(paymentP2MRLeafHash(genesisHash, generated.publicKey), 'hex')
  );
  const wasm = await loadWorker();
  const memory = new Uint8Array(wasm.memory.buffer);
  memory.set(witness[1]!, wasm.public_address());
  memory.set(digest, wasm.digest_address());
  memory.set(witness[0]!, wasm.signature_address());
  expect(wasm.verify_payment(0)).toBe(1);
  expect(wasm.verify_payment(3)).toBe(0);
  expect(signed.extractTransaction().ins[0]!.witness).toHaveLength(4);
});

test('a restored Core payment key requires the same complete SYSX review', async () => {
  const { genesisHash } = paymentP2MRNetwork(network);
  const { backup, publicKey } = await generateP2MRPaymentBackup(genesisHash);
  const { address } = await previewP2MRPaymentBackup(backup, network);
  const script = Buffer.from('5220' + paymentP2MRRoot(genesisHash, publicKey), 'hex');
  const parent = new Transaction();
  parent.version = 142;
  parent.addInput(Buffer.alloc(32, 7), 0);
  parent.addOutput(script, 100000n);
  parent.addOutput(Buffer.from('6a070186c340010008', 'hex'), 0n);
  const burn = new Psbt();
  burn.setVersion(141);
  burn.addInput({ hash: parent.getHash(), index: 0, nonWitnessUtxo: parent.toBuffer() });
  burn.addOutput({ script, value: 90000n });
  burn.addOutput({ script: Buffer.from('6a1c0186c34001010814' + '11'.repeat(20), 'hex'), value: 0n });
  const tx = Transaction.fromBuffer(Buffer.from(burn.data.globalMap.unsignedTx.toBuffer()));
  const review = { version: 141, chainId: 57, recipient: '0x' + '11'.repeat(20), amount: '10000000',
    feeSatoshis: '10000', unsignedHash: Buffer.from(tx.getHash(false)).toString('hex') } as const;
  const sign = (grant?: Parameters<typeof signP2MRPaymentPsbt>[6]) =>
    signP2MRPaymentPsbt(burn, backup, network, address, undefined, undefined, grant);
  for (const wrong of [undefined, { ...review, chainId: 5700 }, { ...review, amount: '2' },
    { ...review, recipient: '0x' + '22'.repeat(20) }, { ...review, feeSatoshis: '9999' }] as const)
    await expect(sign(wrong)).rejects.toThrow();
  expect(burn.data.inputs[0]!.finalScriptWitness).toBeUndefined();
  await sign(review);
  expect(burn.extractTransaction().ins[0]!.witness.map(item => item.length)).toEqual([5777, 48, 68, 33]);
});

test('a SYSX mint and its native payout require separate, exact reviews', async () => {
  const { genesisHash } = paymentP2MRNetwork(network);
  const { backup, publicKey } = await generateP2MRPaymentBackup(genesisHash);
  const { address } = await previewP2MRPaymentBackup(backup, network);
  const script = Buffer.from('5220' + paymentP2MRRoot(genesisHash, publicKey), 'hex');
  let parent = new Transaction();
  parent.version = 2;
  parent.addInput(Buffer.alloc(32, 7), 0);
  parent.addOutput(script, 100000n);
  for (const version of [140, 138] as const) {
    const psbt = new Psbt();
    psbt.setVersion(version);
    psbt.addInput({ hash: parent.getHash(), index: 0, nonWitnessUtxo: parent.toBuffer() });
    // The wallet parses the mint envelope. Core authenticates its inclusion proof.
    const payload = version === 140
      ? '0186c340010008' + '01'.repeat(64) + '000001aa0180000001bb' + '02'.repeat(64)
      : '0186c34001010800';
    psbt.addOutput({ script, value: version === 140 ? 90000n : 10000000n });
    psbt.addOutput({ script: bscript.compile([0x6a, Buffer.from(payload, 'hex')]), value: 0n });
    if (version === 138) psbt.addOutput({ script, value: 80000n });
    const tx = Transaction.fromBuffer(Buffer.from(psbt.data.globalMap.unsignedTx.toBuffer()));
    const review = { version, chainId: 57, recipient: script.toString('hex'), amount: '10000000',
      feeSatoshis: '10000', unsignedHash: Buffer.from(tx.getHash(false)).toString('hex') };
    const sign = (grant?: Parameters<typeof signP2MRPaymentPsbt>[6]) =>
      signP2MRPaymentPsbt(psbt, backup, network, address, undefined, undefined, grant);
    for (const wrong of [undefined, { ...review, version: 141 }, { ...review, chainId: 5700 },
      { ...review, recipient: '5220' + 'ff'.repeat(32) }, { ...review, amount: '9999999' },
      { ...review, feeSatoshis: '1' }, { ...review, unsignedHash: '00'.repeat(32) }] as const)
      await expect(sign(wrong)).rejects.toThrow();
    expect(psbt.data.inputs[0]!.finalScriptWitness).toBeUndefined();
    await sign(review);
    parent = PsbtUtils.fromPali(PsbtUtils.toPali(psbt), network).extractTransaction();
    expect(parent.ins[0]!.witness.map(item => item.length)).toEqual([5777, 48, 68, 33]);
  }
});

test('refuses a missing or inconsistent parent and another network', async () => {
  const generated = await generateP2MRPaymentBackup(paymentP2MRNetwork(network).genesisHash);
  const address = await previewP2MRPaymentBackup(generated.backup, network);
  const { genesisHash } = paymentP2MRNetwork(network);
  const script = Buffer.from(
    `5220${paymentP2MRRoot(genesisHash, generated.publicKey)}`,
    'hex'
  );
  const previous = new Transaction();
  previous.addInput(Buffer.alloc(32, 8), 0xffffffff);
  previous.addOutput(script, 100000n);
  const makePsbt = (parent?: Buffer, value = 100000n) => {
    const psbt = new Psbt();
    psbt.addInput({
      hash: previous.getHash(),
      index: 0,
      ...(parent ? { nonWitnessUtxo: parent } : {}),
      witnessUtxo: { script, value },
    });
    psbt.addOutput({
      script: Buffer.from('0014' + '22'.repeat(20), 'hex'),
      value: 90000n,
    });
    return psbt;
  };
  await expect(
    signP2MRPaymentPsbt(makePsbt(), generated.backup, network, address.address)
  ).rejects.toThrow(/complete previous transaction/);
  await expect(
    signP2MRPaymentPsbt(
      makePsbt(previous.toBuffer(), 99000n),
      generated.backup,
      network,
      address.address
    )
  ).rejects.toThrow(/conflicts with its parent/);
  await expect(
    signP2MRPaymentPsbt(
      makePsbt(previous.toBuffer()),
      generated.backup,
      { ...network, chainId: 5700, slip44: 1 },
      address.address
    )
  ).rejects.toThrow(/network/);
});

test('worker results require the exact payment transcript and a current signing session', async () => {
  const generated = await generateP2MRPaymentBackup(paymentP2MRNetwork(network).genesisHash);
  const address = await previewP2MRPaymentBackup(generated.backup, network);
  const { genesisHash } = paymentP2MRNetwork(network);
  const script = Buffer.from(`5220${paymentP2MRRoot(genesisHash, generated.publicKey)}`, 'hex');
  const parent = new Transaction();
  parent.addInput(Buffer.alloc(32, 1), 0);
  parent.addOutput(script, 100000n);
  const psbt = new Psbt();
  psbt.addInput({ hash: parent.getHash(), index: 0, nonWitnessUtxo: parent.toBuffer() });
  psbt.addOutput({ script: Buffer.from('0014' + '03'.repeat(20), 'hex'), value: 90000n });
  const badSigner = jest.fn(async () => '00'.repeat(5777));
  await expect(signP2MRPaymentPsbt(psbt, generated.backup, network, address.address, badSigner))
    .rejects.toThrow(/Invalid P2MR payment signature/);
  expect(badSigner).toHaveBeenCalledTimes(1);
  expect(psbt.data.inputs[0]!.finalScriptWitness).toBeUndefined();
  let active = true;
  const guard = () => { if (!active) throw new Error('locked'); };
  const cancelled = async (_secret: string, _digest: string, current: () => void) => {
    active = false;
    current();
    return '';
  };
  await expect(signP2MRPaymentPsbt(psbt, generated.backup, network, address.address, cancelled, guard))
    .rejects.toThrow('locked');
  expect(psbt.data.inputs[0]!.finalScriptWitness).toBeUndefined();
});

test('registration rejects a cold collateral address derived from the funding key before the signer runs', async () => {
  const { sentryP2MRRoot } = await import('@sidhujag/sysweb3-sentry/p2mr');
  const key = await generateP2MRPaymentBackup(paymentP2MRNetwork(network).genesisHash);
  const { genesisHash } = paymentP2MRNetwork(network);
  const address = await previewP2MRPaymentBackup(key.backup, network);
  const tx = new Transaction();
  tx.addInput(Buffer.alloc(32), 0xffffffff);
  tx.addOutput(
    Buffer.from('5220' + paymentP2MRRoot(genesisHash, key.publicKey), 'hex'),
    100000n
  );
  const psbt = new Psbt();
  psbt.setVersion(80);
  psbt.addInput({
    hash: tx.getHash(),
    index: 0,
    nonWitnessUtxo: tx.toBuffer(),
  });
  psbt.addOutput({
    script: Buffer.from(
      '5220' + sentryP2MRRoot(genesisHash, 'collateral', key.publicKey),
      'hex'
    ),
    value: 90000n,
  });
  const signer = jest.fn(async () => {
    throw new Error('Signer reached');
  });
  await expect(
    signP2MRPaymentPsbt(psbt, key.backup, network, address.address, signer)
  ).rejects.toThrow('cannot reuse');
  expect(signer).not.toHaveBeenCalled();
});

test('external registration compares the fee signer with the committed cold key before revealing it', async () => {
  const {
    bindSentryOwnerDraft,
    readShrincsOwnerReleaseProfile,
    boundCollateralP2MRRoot,
    buildSentryRegistration,
    deriveSentryOwnerKey,
    sentryColdKeyCommitment,
    sentryP2MRRoot,
    signSentryManagementOperation,
  } = await import('@sidhujag/sysweb3-sentry');
  const feeKey = await generateP2MRPaymentBackup(paymentP2MRNetwork(network).genesisHash);
  const { genesisHash } = paymentP2MRNetwork(network);
  const chain = { genesisHash, era: 'pq-v4' as const };
  const feeAccount = await previewP2MRPaymentBackup(feeKey.backup, network);
  const owner = await deriveSentryOwnerKey(
    '23'.repeat(32) + Buffer.from(genesisHash, 'hex').reverse().toString('hex')
  );
  const bootstrapOwnerRoot = sentryP2MRRoot(genesisHash, 'owner', owner.publicKey);
  const feeParent = new Transaction();
  feeParent.addInput(Buffer.alloc(32, 1), 0);
  const paymentScript = '5220' + paymentP2MRRoot(genesisHash, feeKey.publicKey);
  feeParent.addOutput(Buffer.from(paymentScript, 'hex'), 100_000n);
  const payoutScript = '0014' + 'c7'.repeat(20);

  const makeRegistration = async (coldPublicKey: string) => {
    const coldKeyCommitment = sentryColdKeyCommitment(genesisHash, coldPublicKey);
    const collateral = new Transaction();
    collateral.addInput(Buffer.alloc(32, 2), 0);
    collateral.addOutput(Buffer.from('5220' + boundCollateralP2MRRoot(
      genesisHash, coldKeyCommitment, bootstrapOwnerRoot
    ), 'hex'), 1_000_000n);
    const draft = buildSentryRegistration({
      chain,
      inputs: [{ txid: feeParent.getId(), vout: 0 }],
      outputs: [{ scriptHex: paymentScript, valueSatoshis: '99000' }],
      collateralOutpoint: { txid: collateral.getId(), vout: 0 },
      boundCollateral: { coldKeyCommitment, bootstrapOwnerRoot },
      service: '0',
      payoutScript,
      operatorRewardBasisPoints: 0,
      pqVotingCommitment: '55'.repeat(32),
    });
    const context = {
      chain,
      network: { bech32Hrp: 'sys', pubKeyHash: 63, scriptHash: 5 },
      previousTransactions: [feeParent.toHex()],
      maxFeeSatoshis: '1000',
      allowOwnerPreparation: true,
      shrincsOwnerReleaseProfile: readShrincsOwnerReleaseProfile(57, {
        chain: 'main', blocks: 10, p2mr: { genesisHash, preparationActive: true, nextBlockHeight: 11,
          shrincsPaymentActive: true, shrincsOwnerActive: true, paymentSignatureSuite: 'shrincs-sha256-v1' },
      }),
      registration: {
        collateralTransactionHex: collateral.toHex(),
        collateralVout: 0,
        requiredCollateralSatoshis: '1000000',
      },
    };
    const bound = bindSentryOwnerDraft(draft, context, {
      pqOwnerOpening: owner.publicKey,
      pqOwnerCommitment: '44'.repeat(32),
      pqOwnerDerivationNonce: '33'.repeat(32),
    });
    const { transactionHex } = await signSentryManagementOperation(bound, context, owner, 'owner', {
      async derivePublicKey(seed) {
        expect(Buffer.from(seed).toString('hex')).toBe(owner.secretKey);
        return Uint8Array.from(Buffer.from(owner.publicKey, 'hex'));
      },
      async sign(seed, digest, domain) {
        expect(domain).toBe('SYS_SENTRY_SHRINCS_OWNER_V1');
        const wasm = await loadWorker();
        try {
          const memory = new Uint8Array(wasm.memory.buffer);
          memory.set(seed, wasm.seed_address());
          memory.set(digest, wasm.digest_address());
          expect(wasm.run_payment(1, 2)).toBe(1);
          return new Uint8Array(wasm.memory.buffer).slice(wasm.signature_address(), wasm.signature_address() + 5777);
        } finally {
          new Uint8Array(wasm.memory.buffer).fill(0);
        }
      },
      async verify(publicKey, digest, domain, signature) {
        expect(domain).toBe('SYS_SENTRY_SHRINCS_OWNER_V1');
        const wasm = await loadWorker();
        const memory = new Uint8Array(wasm.memory.buffer);
        memory.set(publicKey, wasm.public_address());
        memory.set(digest, wasm.digest_address());
        memory.set(signature, wasm.signature_address());
        return wasm.verify_owner(signature.length) === 1;
      },
    });
    const registration = Transaction.fromHex(transactionHex);
    const psbt = new Psbt();
    psbt.setVersion(registration.version);
    psbt.addInput({
      hash: feeParent.getHash(),
      index: 0,
      sequence: registration.ins[0]!.sequence,
      nonWitnessUtxo: feeParent.toBuffer(),
    });
    registration.outs.forEach(output => psbt.addOutput(output));
    return psbt;
  };

  const reused = await makeRegistration(feeKey.publicKey);
  const signer = jest.fn(async () => { throw new Error('Signer reached'); });
  await expect(signP2MRPaymentPsbt(reused, feeKey.backup, network, feeAccount.address, signer))
    .rejects.toThrow('cannot reuse its funding payment key');
  expect(signer).not.toHaveBeenCalled();
  expect(reused.data.inputs[0]!.finalScriptWitness).toBeUndefined();

  const separate = await makeRegistration((await generateP2MRPaymentBackup(paymentP2MRNetwork(network).genesisHash)).publicKey);
  await signP2MRPaymentPsbt(separate, feeKey.backup, network, feeAccount.address);
  expect(separate.extractTransaction().ins[0]!.witness).toHaveLength(4);
}, 120_000);

test('the PAYMENT signer authenticates mode-2 output and keeps its own cold key separate', async () => {
  const { buildSentryRegistration, sentryColdKeyCommitment, sentryP2MRRoot } =
    await import('@sidhujag/sysweb3-sentry');
  const { genesisHash } = paymentP2MRNetwork(network);
  const payer = await generateP2MRPaymentBackup(paymentP2MRNetwork(network).genesisHash);
  const separate = await generateP2MRPaymentBackup(paymentP2MRNetwork(network).genesisHash);
  const { address } = await previewP2MRPaymentBackup(payer.backup, network);
  const parent = new Transaction();
  parent.addInput(Buffer.alloc(32, 0x42), 0);
  parent.addOutput(
    Buffer.from('5220' + paymentP2MRRoot(genesisHash, payer.publicKey), 'hex'),
    120000n
  );
  const prepare = (cold: string) => {
    const scriptHex = '5220' + sentryP2MRRoot(genesisHash, 'collateral', cold);
    const request = buildSentryRegistration({
      chain: { genesisHash, era: 'pq-v4' },
      inputs: [{ txid: parent.getId(), vout: 0 }],
      outputs: [{ scriptHex, valueSatoshis: '100000' }],
      service: '0',
      operatorRewardBasisPoints: 0,
      collateralOutpoint: { txid: '00'.repeat(32), vout: 0 },
      pqOwnerCommitment: '12'.repeat(32),
      pqVotingCommitment: '35'.repeat(32),
      payoutScript: '0014' + '21'.repeat(20),
      fundingCollateralKeyCommitment: sentryColdKeyCommitment(
        genesisHash,
        cold
      ),
    });
    const raw = Transaction.fromHex(request.transactionHex);
    const psbt = new Psbt();
    psbt.setVersion(raw.version);
    psbt.addInput({
      hash: parent.getHash(),
      index: 0,
      sequence: raw.ins[0]!.sequence,
      nonWitnessUtxo: parent.toBuffer(),
    });
    raw.outs.forEach((out) => psbt.addOutput(out));
    return psbt;
  };
  const reused = prepare(payer.publicKey);
  const sign = jest.fn(async () => {
    throw new Error('Unexpected signer');
  });
  await expect(
    signP2MRPaymentPsbt(reused, payer.backup, network, address, sign)
  ).rejects.toThrow('cannot reuse its funding payment key');
  expect(sign).not.toHaveBeenCalled();
  const valid = prepare(separate.publicKey);
  await signP2MRPaymentPsbt(valid, payer.backup, network, address);
  expect(valid.extractTransaction().ins[0]!.witness).toHaveLength(4);
}, 120_000);

test('regtest recovery works offline and signing requires active enforcement and authenticated parents', async () => {
  const registration = { ...network, chainId: 31337, slip44: 1 };
  const backup = encodeRegtestShrincsBackup(new Uint8Array(48).fill(2));
  const publicKey = '31'.repeat(48);
  const ports = {
    deriveRegtestShrincsPaymentPublicKey: async () => publicKey,
    signRegtestShrincsPayment: jest.fn(async () => 'ff' + '01'.repeat(5776)),
    verifyRegtestShrincsPayment: jest.fn(async () => true),
  };
  const guard = () => undefined;
  const { address, opening } = await regtestShrincsDescriptor(backup, registration, ports, guard);
  const script = Buffer.from(opening.scriptPubKey, 'hex');
  const parent = new Transaction();
  parent.addInput(Buffer.alloc(32, 12), 0);
  parent.addOutput(script, 250000n);
  const make = (value = 250000n) => {
    const psbt = new Psbt();
    psbt.setVersion(2);
    psbt.addInput({ hash: parent.getHash(), index: 0, nonWitnessUtxo: parent.toBuffer(), witnessUtxo: { value, script } });
    psbt.addOutput({ value: 248000n, script });
    return psbt;
  };
  const active = { ...ports, requireRegtestShrincsPayment: async () => undefined };
  await expect(signRegtestShrincsPsbt(make(), backup, registration, address, ports, guard)).rejects.toThrow(/unavailable/);
  await expect(signRegtestShrincsPsbt(make(), backup, network, address, active, guard)).rejects.toThrow(/regtest network/);
  await expect(signRegtestShrincsPsbt(make(249999n), backup, registration, address, active, guard)).rejects.toThrow(/conflicts/);
  expect(ports.signRegtestShrincsPayment).not.toHaveBeenCalled();
  const wrongMode = make();
  await expect(signRegtestShrincsPsbt(wrongMode, backup, registration, address, {
    ...active, signRegtestShrincsPayment: async () => '01'.repeat(5777),
  }, guard)).rejects.toThrow(/stateless SHRINCS/);
  expect(ports.verifyRegtestShrincsPayment).not.toHaveBeenCalled();
  expect(wrongMode.data.inputs[0].finalScriptWitness).toBeUndefined();
  const rejected = make();
  await expect(signRegtestShrincsPsbt(rejected, backup, registration, address, {
    ...active, verifyRegtestShrincsPayment: async () => false,
  }, guard)).rejects.toThrow(/Invalid SHRINCS/);
  expect(rejected.data.inputs[0].finalScriptWitness).toBeUndefined();
  const signed = await signRegtestShrincsPsbt(make(), backup, registration, address, active, guard);
  const witness = witnessStack(signed.data.inputs[0]!.finalScriptWitness!);
  expect(witness.map((part) => part.length)).toEqual([5777, 48, 68, 33]);
  const digest = Transaction.fromBuffer(signed.data.globalMap.unsignedTx.toBuffer())
    .hashForWitnessV1(0, [script], [250000n], Transaction.SIGHASH_DEFAULT, Buffer.from(opening.leafHash, 'hex'));
  expect(ports.signRegtestShrincsPayment).toHaveBeenCalledWith('02'.repeat(48), Buffer.from(digest).toString('hex'), expect.any(Function));
});

test('a live enrollment signs each input once and falls back when its capability expires', async () => {
  const registration = { ...network, chainId: 31337, slip44: 1 };
  const backup = encodeRegtestShrincsBackup(new Uint8Array(48).fill(2));
  const publicKey = '42'.repeat(48);
  const portable = 'ff' + '00'.repeat(5776);
  const short = ['fe', 'fd', 'fc'].map((mode, i) => mode + '55'.repeat(547 + 16 * i));
  const fallback = jest.fn(async () => portable);
  const verify = jest.fn(async () => true);
  const ports = {
    requireRegtestShrincsPayment: async () => undefined,
    deriveRegtestShrincsPaymentPublicKey: async () => publicKey,
    signRegtestShrincsPayment: fallback,
    verifyRegtestShrincsPayment: verify,
  };
  const guard = () => undefined;
  const { address, opening } = await regtestShrincsDescriptor(backup, registration, ports, guard);
  const script = Buffer.from(opening.scriptPubKey, 'hex');
  const make = (count: number) => {
    const psbt = new Psbt();
    psbt.setVersion(2);
    for (let i = 0; i < count; i++) {
      const parent = new Transaction();
      parent.addInput(Buffer.alloc(32, i + 1), 0);
      parent.addOutput(script, 250000n);
      psbt.addInput({ hash: parent.getHash(), index: 0, nonWitnessUtxo: parent.toBuffer() });
    }
    psbt.addOutput({ script, value: 248000n * BigInt(count) });
    return psbt;
  };
  const reservations = [...short, portable, undefined];
  const fresh = jest.fn(async (account: { id: number }, digest: string, current: () => void) => {
    current();
    expect(account).toEqual({ id: 3, publicKey, address, genesisHash: '28a2c2d251f46fac05ade79085cbcb2ae4ec67ea24f1f1c7b40a348c00521194' });
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
    return reservations.shift();
  });
  const base = { ...ports, signFreshRegtestShrincsPayment: fresh };
  const signed = await signRegtestShrincsPsbt(make(5), backup, registration, address, base, guard, 3);
  expect(signed.data.inputs.map(i => witnessStack(i.finalScriptWitness!)[0]!.length)).toEqual([548, 564, 580, 5777, 5777]);
  expect(new Set(fresh.mock.calls.map(call => call[1])).size).toBe(5);
  expect(fallback).toHaveBeenCalledTimes(1);
  expect(verify).toHaveBeenCalledTimes(5);

  const clone = await signRegtestShrincsPsbt(make(1), backup, registration, address, base, guard);
  expect(witnessStack(clone.data.inputs[0]!.finalScriptWitness!)[0]!.length).toBe(5777);
  expect(fresh).toHaveBeenCalledTimes(5);
  const invalid = make(2);
  const before = invalid.toHex();
  const wrongDepth = jest.fn().mockResolvedValueOnce(short[0]).mockResolvedValueOnce('fc' + '55'.repeat(547));
  await expect(signRegtestShrincsPsbt(invalid, backup, registration, address, {
    ...base, signFreshRegtestShrincsPayment: wrongDepth,
  }, guard, 3)).rejects.toThrow(/Unexpected SHRINCS/);
  expect(invalid.toHex()).toBe(before);
  expect(fallback).toHaveBeenCalledTimes(2);
});

test('portable receive/0, receive and change paths recover and authorize their own authenticated parents', async () => {
  const { derivePaymentWindow, signPaymentWindowPsbt } = await import(
    '../src/payment-p2mr'
  );
  const { parsePaymentWindow, discoverPaymentWindows } = await import(
    '../src/payment-window'
  );
  const active = { ...network, chainId: 31337, slip44: 1 };
  const backup = encodeRegtestShrincsBackup(new Uint8Array(48).fill(82));
  const calls: string[] = [];
  const ports = {
    requireRegtestShrincsPayment: async () => undefined,
    deriveRegtestShrincsPaymentPublicKey: async (key: string) => key,
    signRegtestShrincsPayment: async (key: string) => {
      calls.push(key);
      return 'ff' + '42'.repeat(5776);
    },
    verifyRegtestShrincsPayment: async () => true,
  };
  const guard = () => undefined;
  const derive = (range: {
    receiveStart: number;
    changeStart: number;
    count: number;
  }) => derivePaymentWindow(backup, active, range, ports, guard);
  const page = await derive({ receiveStart: 0, changeStart: 0, count: 2 });
  const root0 = await regtestShrincsDescriptor(backup, active, ports, guard);
  expect(page.receive[0]!.address).toBe(root0.address);
  expect(
    new Set([...page.receive, ...page.change].map((c) => c.root)).size
  ).toBe(4);
  const suffix = await derive({ receiveStart: 6, changeStart: 9, count: 2 });
  const parent = new Transaction();
  parent.addInput(Buffer.alloc(32, 2), 0);
  const outputs = [page.receive[0]!, page.change[1]!, suffix.receive[0]!];
  for (const child of outputs)
    parent.addOutput(Buffer.from('5220' + child.root, 'hex'), 200000n);
  function make(path: string) {
    const psbt = new Psbt();
    psbt.setVersion(2);
    outputs.forEach((_, index) =>
      psbt.addInput({
        hash: parent.getHash(),
        index,
        nonWitnessUtxo: parent.toBuffer(),
      })
    );
    psbt.addUnknownKeyValToInput(2, {
      key: Buffer.from('path'),
      value: Buffer.from(path),
    });
    psbt.addOutput({
      script: Buffer.from('5220' + page.change[0]!.root, 'hex'),
      value: 500000n,
    });
    return psbt;
  }
  const allocation = parent.clone();
  allocation.version = 142;
  // Asset 1 assigns one unit to output 0. The indexer supplies no asset metadata.
  allocation.addOutput(Buffer.from('6a050101010001', 'hex'), 0n);
  const assetSpend = new Psbt();
  assetSpend.setVersion(2);
  assetSpend.addInput({
    hash: allocation.getHash(),
    index: 0,
    nonWitnessUtxo: allocation.toBuffer(),
  });
  assetSpend.addOutput({ script: allocation.outs[0]!.script, value: 100000n });
  await expect(
    signPaymentWindowPsbt(
      assetSpend,
      backup,
      page.descriptor,
      active,
      ports,
      guard
    )
  ).rejects.toThrow(/asset allocations/);
  expect(assetSpend.data.inputs[0]!.finalScriptWitness).toBeUndefined();
  const sign = (psbt: Psbt) =>
    signPaymentWindowPsbt(psbt, backup, page.descriptor, active, ports, guard);
  const wrong = make('p2mr/1/6');
  await expect(sign(wrong)).rejects.toThrow(/mismatch/);
  expect(wrong.data.inputs.every((input) => !input.finalScriptWitness)).toBe(
    true
  );
  calls.length = 0;
  const signed = await sign(make('p2mr/0/6'));
  expect(calls[0]).toBe('52'.repeat(48));
  expect(new Set(calls).size).toBe(3);
  expect(
    signed.extractTransaction().ins.every((input) => input.witness.length === 4)
  ).toBe(true);
  const partial = make('p2mr/0/6');
  partial.updateInput(0, {
    finalScriptWitness: signed.data.inputs[0]!.finalScriptWitness!,
  });
  const remaining = calls.slice(1);
  calls.length = 0;
  await sign(partial);
  expect(calls).toEqual(remaining);
  expect(partial.toHex()).toBe(signed.toHex());
  const genesis = page.descriptor.split(':')[1]!;
  expect(parsePaymentWindow(page.descriptor, genesis, 'bcrt')).toEqual(page);
  const duplicate = page.descriptor.split(':');
  duplicate[5] = duplicate[4]!;
  expect(() =>
    parsePaymentWindow(duplicate.join(':'), genesis, 'bcrt')
  ).toThrow(/Duplicate/);
  let pageCount = 0;
  const recovered = await discoverPaymentWindows(derive, async (descriptor) => {
    pageCount++;
    const w = parsePaymentWindow(descriptor, genesis, 'bcrt');
    return pageCount === 1
      ? [{ path: 'p2mr/1/19', name: w.change[19]!.address, transfers: 1 }]
      : [];
  });
  expect(pageCount).toBe(2);
  expect(recovered.nextChange).toBe(20);
});

test('ordinary mnemonic receive/0 only uses a stateless signature even when an enrollment port exists', async () => {
  const { Slip27PaymentAccount } = await import('../src/payment-slip27');
  const { derivePaymentWindow, signPaymentWindowPsbt } = await import(
    '../src/payment-p2mr'
  );
  const source = Slip27PaymentAccount.fromMnemonic(
    'abandon '.repeat(11) + 'about',
    1,
    0
  );
  const active = { ...network, chainId: 31337, slip44: 1 };
  const short = jest.fn(async () => {
    throw new Error('Unexpected short signer');
  });
  const stateless = jest.fn(async () => 'ff' + '42'.repeat(5776));
  const ports = {
    requireRegtestShrincsPayment: async () => undefined,
    deriveRegtestShrincsPaymentPublicKey: async (seed: string) => seed,
    signRegtestShrincsPayment: stateless,
    signFreshRegtestShrincsPayment: short,
    verifyRegtestShrincsPayment: async () => true,
  };
  const guard = () => undefined;
  try {
    const page = await derivePaymentWindow(
      source,
      active,
      { receiveStart: 0, changeStart: 0, count: 1 },
      ports,
      guard
    );
    const parent = new Transaction();
    parent.addInput(Buffer.alloc(32, 17), 0);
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
      script: Buffer.from('0014' + '11'.repeat(20), 'hex'),
      value: 90000n,
    });
    await signPaymentWindowPsbt(
      psbt,
      source,
      page.descriptor,
      active,
      ports,
      guard,
      undefined,
      0
    );
    expect(short).not.toHaveBeenCalled();
    expect(stateless).toHaveBeenCalledTimes(1);
    expect(psbt.extractTransaction().ins[0]!.witness[0]).toHaveLength(5777);
  } finally {
    source.destroy();
  }
});

test('a SYS conversion binds the newly issued amount separately from carried SYSX', async () => {
  const { genesisHash } = paymentP2MRNetwork(network);
  const { backup, publicKey } = await generateP2MRPaymentBackup(genesisHash);
  const { address } = await previewP2MRPaymentBackup(backup, network);
  const script = Buffer.from('5220' + paymentP2MRRoot(genesisHash, publicKey), 'hex');
  const parent = new Transaction();
  parent.version = 142;
  parent.addInput(Buffer.alloc(32, 8), 0);
  parent.addOutput(script, 10100000n);
  parent.addOutput(Buffer.from('6a070186c340010008', 'hex'), 0n);
  const psbt = new Psbt();
  psbt.setVersion(139);
  psbt.addInput({ hash: parent.getHash(), index: 0, nonWitnessUtxo: parent.toBuffer() });
  // 0.1 SYS consumed plus 0.1 SYSX already owned gives 0.2 SYSX on output one.
  psbt.addOutput({ script: Buffer.from('6a070186c340010112', 'hex'), value: 10000000n });
  psbt.addOutput({ script, value: 90000n });
  const tx = Transaction.fromBuffer(Buffer.from(psbt.data.globalMap.unsignedTx.toBuffer()));
  const review = { version: 139, chainId: 57, recipient: script.toString('hex'), amount: '10000000',
    feeSatoshis: '10000', unsignedHash: Buffer.from(tx.getHash(false)).toString('hex') } as const;
  const sign = (grant?: Parameters<typeof signP2MRPaymentPsbt>[6]) =>
    signP2MRPaymentPsbt(psbt, backup, network, address, undefined, undefined, grant);
  for (const wrong of [undefined, { ...review, amount: '20000000' }, { ...review, feeSatoshis: '10010000' }])
    await expect(sign(wrong)).rejects.toThrow();
  expect(psbt.data.inputs[0]!.finalScriptWitness).toBeUndefined();
  await sign(review);
  expect(psbt.extractTransaction().ins[0]!.witness.map(item => item.length)).toEqual([5777, 48, 68, 33]);
});
