import { INetworkType } from '@sidhujag/sysweb3-network';
import {
  generateP2MRPaymentBackup,
  paymentP2MRLeafHash,
  paymentP2MRRoot,
  verifyP2MRLeafSignature,
} from '@sidhujag/sysweb3-sentry/p2mr';
import { Psbt, Transaction } from 'bitcoinjs-lib';
import * as varuint from 'varuint-bitcoin';

import {
  paymentP2MRNetwork,
  previewP2MRPaymentBackup,
  signP2MRPaymentPsbt,
} from '../src/payment-p2mr';

const network = {
  kind: INetworkType.Syscoin,
  currency: 'sys',
  chainId: 57,
  slip44: 57,
  label: 'Syscoin Mainnet',
  url: 'https://example.invalid',
};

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
  const generated = await generateP2MRPaymentBackup();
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
  expect(witness.map((item) => item.length)).toEqual([7856, 32, 68, 33]);
  const digest = Transaction.fromBuffer(
    Buffer.from(signed.data.globalMap.unsignedTx.toBuffer())
  ).hashForWitnessV1(
    0,
    [script],
    [100000n],
    Transaction.SIGHASH_DEFAULT,
    Buffer.from(paymentP2MRLeafHash(genesisHash, generated.publicKey), 'hex')
  );
  await expect(
    verifyP2MRLeafSignature(
      0xc2,
      witness[1]!,
      digest,
      witness[0]!,
      new TextEncoder().encode('SYS_P2MR_SLH128S_SPEND_V1')
    )
  ).resolves.toBe(true);
  expect(signed.extractTransaction().ins[0]!.witness).toHaveLength(4);
});

test('refuses a missing or inconsistent parent and another network', async () => {
  const generated = await generateP2MRPaymentBackup();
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
  ).rejects.toThrow(/selected network/);
});

test('worker results require the exact payment transcript and a current signing session', async () => {
  const generated = await generateP2MRPaymentBackup();
  const address = await previewP2MRPaymentBackup(generated.backup, network);
  const { genesisHash } = paymentP2MRNetwork(network);
  const script = Buffer.from(`5220${paymentP2MRRoot(genesisHash, generated.publicKey)}`, 'hex');
  const parent = new Transaction();
  parent.addInput(Buffer.alloc(32, 1), 0);
  parent.addOutput(script, 100000n);
  const psbt = new Psbt();
  psbt.addInput({ hash: parent.getHash(), index: 0, nonWitnessUtxo: parent.toBuffer() });
  psbt.addOutput({ script: Buffer.from('0014' + '03'.repeat(20), 'hex'), value: 90000n });
  const badSigner = jest.fn(async () => '00'.repeat(7856));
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
  const key = await generateP2MRPaymentBackup();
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
    boundCollateralP2MRRoot,
    buildSentryRegistration,
    deriveSentryOwnerKey,
    sentryColdKeyCommitment,
    sentryP2MRRoot,
    signSentryManagementOperation,
  } = await import('@sidhujag/sysweb3-sentry');
  const feeKey = await generateP2MRPaymentBackup();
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
    const { transactionHex } = await signSentryManagementOperation(bound, context, owner, 'owner');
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

  const separate = await makeRegistration((await generateP2MRPaymentBackup()).publicKey);
  await signP2MRPaymentPsbt(separate, feeKey.backup, network, feeAccount.address);
  expect(separate.extractTransaction().ins[0]!.witness).toHaveLength(4);
}, 120_000);

test('the PAYMENT signer authenticates mode-2 output and keeps its own cold key separate', async () => {
  const { buildSentryRegistration, sentryColdKeyCommitment, sentryP2MRRoot } =
    await import('@sidhujag/sysweb3-sentry');
  const { genesisHash } = paymentP2MRNetwork(network);
  const payer = await generateP2MRPaymentBackup();
  const separate = await generateP2MRPaymentBackup();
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
