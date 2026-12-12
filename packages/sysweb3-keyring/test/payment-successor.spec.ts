import { Transaction } from 'bitcoinjs-lib';

import { Slip27PaymentAccount } from '../src/payment-slip27';
import { paymentSuccessorScript, readPaymentSuccessor } from '../src/payment-successor';

const genesis = '12'.repeat(32);
const nonce = '34'.repeat(16);
const phrase = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

function parent() {
  const tx = new Transaction();
  tx.version = 2;
  tx.addInput(Buffer.alloc(32, 0x56), 7);
  tx.addOutput(Buffer.from('5220' + '78'.repeat(32), 'hex'), 90_000n);
  tx.addOutput(Buffer.from('5220' + '9a'.repeat(32), 'hex'), 9_000n);
  tx.addOutput(paymentSuccessorScript(1, nonce), 0n);
  return tx;
}

test('only the exact outpoint recovers its committed successor marker', () => {
  const tx = parent();
  const outpoint = { txid: tx.getId(), vout: 1 };
  const expected = { genesis, anchorTxid: '56'.repeat(32), anchorVout: 7, changeVout: 1, nonce };
  expect(readPaymentSuccessor(tx, outpoint, genesis)).toEqual(expected);
  expect(readPaymentSuccessor(tx, { ...outpoint, vout: 0 }, genesis)).toBeUndefined();
  expect(readPaymentSuccessor(tx, { ...outpoint, txid: '11'.repeat(32) }, genesis)).toBeUndefined();
  const duplicate = parent();
  duplicate.outs.splice(0, 0, duplicate.outs[2]!);
  expect(readPaymentSuccessor(duplicate, { txid: duplicate.getId(), vout: 2 }, genesis)).toBeUndefined();
  tx.outs[2]!.script = Buffer.concat([Buffer.from([0x6a, 0x4c, 24]), paymentSuccessorScript(1, nonce).subarray(2)]);
  expect(readPaymentSuccessor(tx, { txid: tx.getId(), vout: 1 }, genesis)).toBeUndefined();
});

test('successor recovery is reproducible without reusing the normal change subtree', () => {
  const a = Slip27PaymentAccount.fromMnemonic(phrase, 57, 0);
  const b = Slip27PaymentAccount.fromMnemonic(phrase, 57, 0);
  const tx = parent();
  const seed = readPaymentSuccessor(tx, { txid: tx.getId(), vout: 1 }, genesis)!;
  try {
    expect(a.successorBackup(seed)).toBe(b.successorBackup(seed));
    expect(a.successorBackup(seed)).not.toBe(a.childBackup(1, 0));
    for (const different of [
      { ...seed, genesis: 'cd'.repeat(32) },
      { ...seed, nonce: 'ef'.repeat(16) },
      { ...seed, anchorVout: 8 },
      { ...seed, changeVout: 2 },
    ]) expect(a.successorBackup(different)).not.toBe(a.successorBackup(seed));
  } finally {
    a.destroy();
    b.destroy();
  }
});
