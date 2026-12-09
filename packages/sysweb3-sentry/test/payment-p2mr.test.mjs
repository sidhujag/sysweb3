import assert from 'node:assert/strict';
import { test } from 'node:test';

import { sha256 } from '@noble/hashes/sha2.js';
import { slh_dsa_shake_128s } from '@noble/post-quantum/slh-dsa.js';

import {
  decodeP2MRPaymentBackup,
  generateP2MRPaymentBackup,
  paymentP2MRLeafHash,
  paymentP2MRKeyCommitment,
  paymentP2MRRootFromCommitment,
  paymentP2MRRoot,
  signP2MRPaymentDigest,
  sentryP2MRAddress,
  verifyP2MRLeafSignature,
  SENTRY_SLH_P2MR_LEAF_VERSION,
} from '../dist/p2mr.js';

const hex = (bytes) => Buffer.from(bytes).toString('hex');
const checksum = (bytes) => sha256(sha256(bytes)).subarray(0, 4);

test('generated payment backup round-trips through the Core record parser', async () => {
  const generated = await generateP2MRPaymentBackup();
  assert.match(generated.backup, /^syspqkey1:[0-9a-f]{214}$/);
  const parsed = await decodeP2MRPaymentBackup(generated.backup);
  assert.equal(parsed.publicKey, generated.publicKey);
  assert.equal(parsed.secretKey.length, 128);
});

test('Core regtest payment address and backup vector match', async () => {
  const genesis = '28a2c2d251f46fac05ade79085cbcb2ae4ec67ea24f1f1c7b40a348c00521194';
  const publicKey = '202122232425262728292a2b2c2d2e2f89fd81fdbb5b94129b14761bdc6bf682';
  const backup = 'syspqkey1:5350514b010108202122232425262728292a2b2c2d2e2f89fd81fdbb5b94129b14761bdc6bf682000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f89fd81fdbb5b94129b14761bdc6bf6822f10f017';
  const root = 'a358212096c54a6baf91bb980d8fb4407c030355a205fd552c42b831a7d16296';
  const parsed = await decodeP2MRPaymentBackup(backup);
  assert.equal(parsed.publicKey, publicKey);
  const commitment = paymentP2MRKeyCommitment(genesis, publicKey);
  assert.match(commitment, /^[0-9a-f]{64}$/);
  assert.notEqual(commitment, publicKey);
  assert.equal(paymentP2MRRootFromCommitment(genesis, commitment), root);
  assert.equal(paymentP2MRRoot(genesis, publicKey), root);
  assert.equal(
    sentryP2MRAddress(root, 'bcrt'),
    'bcrt1z5dvzzgykc49xhtu3hwvqmra5gp7qxq645gzl64fvg2urrf73v2tqn9pwue'
  );
});

test('Core payment backup signs only the payment P2MR leaf', async () => {
  const key = slh_dsa_shake_128s.keygen(Uint8Array.from({ length: 48 }, (_, i) => i + 1));
  const payload = Buffer.concat([
    Buffer.from('5350514b010108', 'hex'),
    Buffer.from(key.publicKey),
    Buffer.from(key.secretKey),
  ]);
  const backup = 'syspqkey1:' + hex(Buffer.concat([payload, checksum(payload)]));
  const genesis = '01'.repeat(32);
  const digest = '42'.repeat(32);
  const parsed = await decodeP2MRPaymentBackup(backup);
  assert.equal(parsed.publicKey, hex(key.publicKey));
  assert.equal(parsed.secretKey, hex(key.secretKey));

  const result = await signP2MRPaymentDigest(backup, genesis, digest, 'sys');
  assert.equal(result.publicKey, parsed.publicKey);
  assert.equal(result.witness.length, 4);
  assert.equal(result.witness[0].length, 7856 * 2);
  assert.equal(result.witness[1], parsed.publicKey);
  assert.match(result.witness[2], /^5320[0-9a-f]{64}20[0-9a-f]{64}ac$/);
  assert.match(result.witness[3], /^c3[0-9a-f]{64}$/);
  assert.equal(result.leafHash, paymentP2MRLeafHash(genesis, parsed.publicKey));
  assert.ok(paymentP2MRRoot(genesis, parsed.publicKey));
  assert.equal(
    slh_dsa_shake_128s.verify(
      Buffer.from(result.witness[0], 'hex'),
      Buffer.from(digest, 'hex'),
      key.publicKey,
      { context: new TextEncoder().encode('SYS_P2MR_SLH128S_SPEND_V1') }
    ),
    true
  );

  const changed = Buffer.from(payload);
  changed[6] = 2;
  await assert.rejects(
    decodeP2MRPaymentBackup('syspqkey1:' + hex(Buffer.concat([changed, checksum(changed)]))),
    /payment backup/
  );
  await assert.rejects(
    decodeP2MRPaymentBackup(backup.slice(0, -2) + '00'),
    /payment backup/
  );
  const mismatchedKey = Buffer.from(payload);
  mismatchedKey[38] ^= 1;
  await assert.rejects(
    decodeP2MRPaymentBackup('syspqkey1:' + hex(Buffer.concat([mismatchedKey, checksum(mismatchedKey)]))),
    /does not match/
  );
  key.secretKey.fill(0);
});

test('SLH verifier rejects malformed lengths before Noble verification', async () => {
  const leaf = SENTRY_SLH_P2MR_LEAF_VERSION;
  const key = new Uint8Array(32);
  const digest = new Uint8Array(32);
  const context = new TextEncoder().encode('SYS_P2MR_SLH128S_SPEND_V1');
  for (const length of [0, 7855, 7857]) {
    const signature = new Uint8Array(length);
    assert.throws(() => slh_dsa_shake_128s.verify(signature, digest, key, { context }));
    assert.equal(await verifyP2MRLeafSignature(leaf, key, digest, signature, context), false);
  }
  const signature = new Uint8Array(7856);
  assert.equal(await verifyP2MRLeafSignature(leaf, key.subarray(1), digest, signature, context), false);
  assert.equal(await verifyP2MRLeafSignature(leaf, key, digest, signature, context), false);
  assert.equal(await verifyP2MRLeafSignature(0xff, key, digest, signature, context), false);
});
