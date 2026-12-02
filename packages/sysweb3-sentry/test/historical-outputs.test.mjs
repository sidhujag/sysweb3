import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import {
  decodeSentryTransaction,
  readSentryCollateralOutput,
  stripSentryCollateralWitness,
} from '../dist/index.js';
import { encodeTransaction } from '../dist/codec.js';
import { hex } from '../dist/bytes.js';
import { previousTransaction, PAYOUT } from './fixture.mjs';

function txid(raw) {
  const digest = (bytes) => createHash('sha256').update(bytes).digest();
  return digest(digest(Buffer.from(raw, 'hex')))
    .reverse()
    .toString('hex');
}

test('historical collateral selects the exact output from large input/output batches', () => {
  const small = decodeSentryTransaction(previousTransaction());
  const selected = {
    valueSatoshis: '10000000000000',
    scriptHex: '5220' + 'ab'.repeat(32),
  };
  const raw = hex(
    encodeTransaction({
      version: 2,
      lockTime: 0,
      inputs: Array.from({ length: 257 }, (_, vout) => ({
        ...small.inputs[0],
        txid: '21'.repeat(32),
        vout,
      })),
      outputs: [
        ...Array(256).fill({ valueSatoshis: '1', scriptHex: PAYOUT }),
        selected,
      ],
    })
  );
  const outpoint = { txid: txid(raw), vout: 256 };
  assert.deepEqual(
    readSentryCollateralOutput(raw.toUpperCase(), outpoint),
    selected
  );
  assert.throws(() => decodeSentryTransaction(raw), { code: 'LIMIT' });
  assert.equal(stripSentryCollateralWitness(raw.toUpperCase(), outpoint), raw);
  assert.throws(
    () => readSentryCollateralOutput(raw, { ...outpoint, vout: 257 }),
    { code: 'COLLATERAL_MISMATCH' }
  );
  assert.throws(
    () =>
      readSentryCollateralOutput(raw, { ...outpoint, txid: '22'.repeat(32) }),
    { code: 'COLLATERAL_MISMATCH' }
  );
});

test('historical output reader skips a long witness and hashes the original non-witness bytes', () => {
  const stripped = previousTransaction();
  const outpoint = { txid: txid(stripped), vout: 0 };
  const locktime = stripped.slice(-8);
  const body = stripped.slice(8, -8);
  const first = stripped.slice(0, 8) + '0001' + body;
  // 102 witness items. The last is an opaque 120,000-byte item.
  const witness = '66' + '00'.repeat(101) + 'fec0d40100' + '12'.repeat(120000);
  const raw = first + witness + locktime;
  assert.equal(stripSentryCollateralWitness(raw, outpoint), stripped);
  assert.throws(
    () => stripSentryCollateralWitness(raw, { ...outpoint, vout: 1 }),
    { code: 'COLLATERAL_MISMATCH' }
  );
  assert.throws(
    () => stripSentryCollateralWitness(raw, { txid: txid(raw), vout: 0 }),
    { code: 'COLLATERAL_MISMATCH' }
  );
  assert.deepEqual(readSentryCollateralOutput(raw, outpoint), {
    valueSatoshis: '1000000',
    scriptHex: PAYOUT,
  });
  assert.throws(
    () => readSentryCollateralOutput(raw, { txid: txid(raw), vout: 0 }),
    { code: 'COLLATERAL_MISMATCH' }
  );
  assert.throws(
    () => readSentryCollateralOutput(first + '00' + locktime, outpoint),
    { code: 'NON_CANONICAL' }
  );
  assert.throws(
    () => readSentryCollateralOutput(first + '01fd010000' + locktime, outpoint),
    { code: 'NON_CANONICAL' }
  );
  assert.throws(() => readSentryCollateralOutput(raw.slice(0, -2), outpoint), {
    code: 'TRUNCATED',
  });
  assert.throws(() => readSentryCollateralOutput(raw + '00', outpoint), {
    code: 'TRAILING_DATA',
  });
  assert.throws(
    () => readSentryCollateralOutput('00'.repeat(4_000_001), outpoint),
    { code: 'LIMIT' }
  );
  const overweight = stripped.replace(
    '16' + PAYOUT,
    'fe40420f00' + '00'.repeat(1_000_000)
  );
  assert.throws(() => stripSentryCollateralWitness(overweight, outpoint), {
    code: 'LIMIT',
  });
});
