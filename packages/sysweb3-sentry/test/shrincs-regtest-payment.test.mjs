import assert from 'node:assert/strict';
import test from 'node:test';
import { regtestShrincsPaymentOpening, encodeRegtestShrincsBackup, decodeRegtestShrincsBackup } from '../dist/p2mr.js';

test('regtest payment opening binds the C4 payment to Core regtest', () => {
  const genesis = '28a2c2d251f46fac05ade79085cbcb2ae4ec67ea24f1f1c7b40a348c00521194';
  const publicKey = '759a6b5e090187b5ec68cd47e03b7339b001fdf281e15e0cdf8f43c54ebc8a9608aaad9493ab2c607c3c3addfa746b6b';
  assert.deepEqual(regtestShrincsPaymentOpening(genesis, publicKey), {
    scriptPubKey: '52201f43308ac0d022e5575d3828a929142fb5fd05d82401538a4bbde768404cfbb9',
    leafScript: '5320941152008c340ab4c7f1f124ea67ece42acbcb8590e7ad05ac6ff451d2c2a22820c369b8d8ebe0ee941fce6c707941e29f7a2bddb74a3f14cbe9256198f42ca7d6ac',
    leafHash: 'bb28cdecd3527965b48edc2c9fecd71707c21d03945c6630d04e989b3e31e85d',
    controlBlock: 'c546c7eccffefd2d573ec014130e508f0c9963ccebd7830409f7b1b1301725e9fa',
  });
  assert.throws(() => regtestShrincsPaymentOpening('00'.repeat(32), publicKey));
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
