import assert from 'node:assert/strict';
import test from 'node:test';
import { regtestShrincsPaymentOpening, encodeRegtestShrincsBackup, decodeRegtestShrincsBackup } from '../dist/p2mr.js';

test('regtest payment opening matches the Core C4 spend fixture', () => {
  const genesis = '00'.repeat(31) + '01';
  const publicKey = '759a6b5e090187b5ec68cd47e03b7339b001fdf281e15e0cdf8f43c54ebc8a9608aaad9493ab2c607c3c3addfa746b6b';
  assert.deepEqual(regtestShrincsPaymentOpening(genesis, publicKey), {
    scriptPubKey: '52207f97b4e0f333ceb4112af1766d3868f17fa9f61639df7031826b042ad1121e4d',
    leafScript: '5320010000000000000000000000000000000000000000000000000000000000000020166328127e8f816b123f5add05e22fa169b48a61d94dde0b57732ef624025b0fac',
    leafHash: '0607986aaa0c89cd81ea2ac1c61752cd1e2c2361b87efc34224d85569ed3080d',
    controlBlock: 'c546c7eccffefd2d573ec014130e508f0c9963ccebd7830409f7b1b1301725e9fa',
  });
  assert.throws(() => regtestShrincsPaymentOpening(genesis, '00'.repeat(48)));
  assert.throws(() => regtestShrincsPaymentOpening(genesis, publicKey.slice(0, 64)));
});

test('the development backup round-trips and rejects another suite or changed seed', () => {
  const seed = Uint8Array.from({ length: 48 }, (_, index) => index + 1);
  const encoded = encodeRegtestShrincsBackup(seed);
  assert.deepEqual(decodeRegtestShrincsBackup(encoded), seed);
  assert.throws(() => decodeRegtestShrincsBackup(encoded.replace(':01', ':ff')));
  assert.throws(() => decodeRegtestShrincsBackup(encoded.replace('sysshrincsdev1', 'syspqkey1')));
});
