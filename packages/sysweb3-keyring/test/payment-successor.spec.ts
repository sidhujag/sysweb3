import { Transaction } from 'bitcoinjs-lib';

import {
  discoverPaymentSuccessors,
  type ShrincsRegistration,
} from '../src/payment-p2mr';
import { Slip27PaymentAccount } from '../src/payment-slip27';
import {
  paymentSuccessorScript,
  readPaymentSuccessor,
} from '../src/payment-successor';

const genesis = '12'.repeat(32);
const nonce = '34'.repeat(16);
const phrase =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

function parent() {
  const tx = new Transaction();
  tx.version = 2;
  tx.addInput(Buffer.alloc(32, 0x56), 7);
  tx.addOutput(Buffer.from('5220' + '78'.repeat(32), 'hex'), 90_000n);
  tx.addOutput(Buffer.from('5220' + '9a'.repeat(32), 'hex'), 9_000n);
  tx.addOutput(paymentSuccessorScript(1, nonce), 0n);
  return tx;
}

test('a cancellation recovers its sole wallet output from a zero-index marker', () => {
  const tx = parent();
  tx.outs.splice(0, 1);
  tx.outs[1]!.script = paymentSuccessorScript(0, nonce);
  const read = () =>
    readPaymentSuccessor(tx, { txid: tx.getId(), vout: 0 }, genesis);
  expect(read()).toMatchObject({ changeVout: 0, nonce });
  tx.outs.splice(1, 0, tx.outs[0]!);
  expect(read()).toBeUndefined();
});

test('only the exact outpoint recovers its committed successor marker', () => {
  const tx = parent();
  const outpoint = { txid: tx.getId(), vout: 1 };
  const expected = {
    genesis,
    anchorTxid: '56'.repeat(32),
    anchorVout: 7,
    changeVout: 1,
    nonce,
  };
  expect(readPaymentSuccessor(tx, outpoint, genesis)).toEqual(expected);
  expect(
    readPaymentSuccessor(tx, { ...outpoint, vout: 0 }, genesis)
  ).toBeUndefined();
  expect(
    readPaymentSuccessor(tx, { ...outpoint, txid: '11'.repeat(32) }, genesis)
  ).toBeUndefined();
  const duplicate = parent();
  duplicate.outs.splice(0, 0, duplicate.outs[2]!);
  expect(
    readPaymentSuccessor(
      duplicate,
      { txid: duplicate.getId(), vout: 2 },
      genesis
    )
  ).toBeUndefined();
  tx.outs[2]!.script = Buffer.concat([
    Buffer.from([0x6a, 0x4c, 24]),
    paymentSuccessorScript(1, nonce).subarray(2),
  ]);
  expect(
    readPaymentSuccessor(tx, { txid: tx.getId(), vout: 1 }, genesis)
  ).toBeUndefined();
});

test('successor recovery is reproducible without reusing the normal change subtree', () => {
  const a = Slip27PaymentAccount.fromMnemonic(phrase, 57, 0);
  const b = Slip27PaymentAccount.fromMnemonic(phrase, 57, 0);
  const tx = parent();
  const seed = readPaymentSuccessor(
    tx,
    { txid: tx.getId(), vout: 1 },
    genesis
  )!;
  try {
    expect(a.successorBackup(seed)).toBe(b.successorBackup(seed));
    expect(a.successorBackup(seed)).not.toBe(a.childBackup(1, 0));
    for (const different of [
      { ...seed, genesis: 'cd'.repeat(32) },
      { ...seed, nonce: 'ef'.repeat(16) },
      { ...seed, anchorVout: 8 },
      { ...seed, changeVout: 2 },
    ])
      expect(a.successorBackup(different)).not.toBe(a.successorBackup(seed));
  } finally {
    a.destroy();
    b.destroy();
  }
});

test('discovery rederives canonical outputs lazily without trusting host ownership claims', async () => {
  const tx = parent();
  const profile = { genesisHash: genesis } as ShrincsRegistration;
  const row = { txid: tx.getId(), vout: 1, hex: tx.toHex(), confirmations: 2 };
  const key = {
    publicKey: 'ab'.repeat(48),
    address: 'derived',
    script: Buffer.from(tx.outs[1]!.script).toString('hex'),
  };
  const deriveKey = jest.fn(async () => key);
  const guard = () => {};
  expect(
    await discoverPaymentSuccessors(profile, async () => [], guard, deriveKey)
  ).toEqual([]);
  expect(deriveKey).not.toHaveBeenCalled();
  const owned = await discoverPaymentSuccessors(
    profile,
    async (derive) => {
      expect(await derive(row.hex, 0)).toBeUndefined();
      expect(await derive(row.hex, 1)).toMatchObject({
        publicKey: key.publicKey,
      });
      return [row];
    },
    guard,
    deriveKey
  );
  expect(deriveKey).toHaveBeenCalledTimes(1);
  expect(owned).toEqual([
    {
      ...key,
      genesisHash: genesis,
      txid: row.txid,
      vout: 1,
      value: '9000',
      confirmations: 2,
    },
  ]);
  await expect(
    discoverPaymentSuccessors(
      profile,
      async () => [{ ...row, txid: '00'.repeat(32) }],
      guard,
      deriveKey
    )
  ).rejects.toThrow();
  await expect(
    discoverPaymentSuccessors(
      profile,
      async () => [row],
      guard,
      async () => ({ ...key, script: '5220' + 'ff'.repeat(32) })
    )
  ).rejects.toThrow();
});

test('refund discovery verifies the origin and reads the value from the actual funding parent', async () => {
  const marker = parent();
  const script = Buffer.from(marker.outs[1]!.script);
  const key = {
    address: 'derived',
    publicKey: '11'.repeat(48),
    script: script.toString('hex'),
  };
  const registration = {
    genesisHash: genesis,
    hrp: 'sys',
  } as ShrincsRegistration;
  const refund = new Transaction();
  refund.version = 2;
  refund.addInput(Buffer.alloc(32, 1), 0);
  refund.addOutput(script, 87654n);
  const origin = { hex: marker.toHex(), vout: 1 };
  const row = {
    txid: refund.getId(),
    vout: 0,
    hex: refund.toHex(),
    confirmations: 3,
    origin,
  };
  const read = (candidate: typeof row) =>
    discoverPaymentSuccessors(
      registration,
      async () => [candidate],
      () => {},
      async () => key
    );
  expect(await read(row)).toEqual([
    {
      ...key,
      genesisHash: genesis,
      txid: refund.getId(),
      vout: 0,
      confirmations: 3,
      value: '87654',
      origin: { txid: marker.getId(), vout: 1 },
    },
  ]);
  await expect(read({ ...row, txid: marker.getId() })).rejects.toThrow();
  await expect(read({ ...row, vout: 1 })).rejects.toThrow();
  await expect(
    read({ ...row, origin: { ...origin, vout: 0 } })
  ).rejects.toThrow();
  refund.outs[0]!.script = Buffer.from('5220' + 'cd'.repeat(32), 'hex');
  await expect(
    read({ ...row, txid: refund.getId(), hex: refund.toHex() })
  ).rejects.toThrow();
});
