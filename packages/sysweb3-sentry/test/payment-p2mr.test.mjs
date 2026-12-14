import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  decodeP2MRPaymentBackup, deriveP2MRPaymentChildBackup,
  generateP2MRPaymentBackup, paymentP2MRKeyCommitment, paymentP2MRRoot,
  paymentP2MRRootFromCommitment, p2mrPaymentBackupFromSeed,
  sentryP2MRAddress, signP2MRPaymentDigest,
} from '../dist/p2mr.js';
import { verifyShrincs } from '../dist/shrincs-verifier.js';

const genesis = '28a2c2d251f46fac05ade79085cbcb2ae4ec67ea24f1f1c7b40a348c00521194';
const pub = 'c4ad0efb83fc556a191ceb15c5dd816014af7adef512acf90eb30d7b8ae4072514a655445d3b889ab15d9253db1ad5c0';
const commitment = 'da39f041063a0390f5346f958350043a6a31bb9e84936f51402d5f9ba5ce93a4';
const program = '875bc2c4e0cdc22ebac158b6d5ce733d9ab0c82c1b124ebb9db95664a43ce4b8';
// Core wallet/pqkey_tests.cpp, purpose 8 synthetic master.
const backup = 'syspqkey2:5350514b020208c4ad0efb83fc556a191ceb15c5dd816014af7adef512acf90eb30d7b8ae4072514a655445d3b889ab15d9253db1ad5c0000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f941152008c340ab4c7f1f124ea67ece42acbcb8590e7ad05ac6ff451d2c2a228651197e8';
const master = Uint8Array.from({ length: 32 }, (_, n) => n);
const from = value => Buffer.from(value, 'hex');

test('Core payment-only record, commitment, address and stateless witness', async () => {
  assert.deepEqual(await p2mrPaymentBackupFromSeed(master, genesis), { backup, publicKey: pub });
  assert.deepEqual(await decodeP2MRPaymentBackup(backup, genesis), { publicKey: pub });
  assert.equal(paymentP2MRKeyCommitment(genesis, pub), commitment);
  assert.equal(paymentP2MRRoot(genesis, pub), program);
  assert.equal(paymentP2MRRootFromCommitment(genesis, commitment), program);
  assert.equal(sentryP2MRAddress(program, 'bcrt'), 'bcrt1zsadu938qehpzawkptzmdtnnn8kdtpjpvrvfyawuah9txffpuujuqnlz4a4');
  const digest = '42'.repeat(32);
  const signed = await signP2MRPaymentDigest(backup, genesis, digest, 'bcrt');
  assert.equal(signed.address, sentryP2MRAddress(program, 'bcrt'));
  assert.deepEqual(signed.witness.map(item => item.length / 2), [5777, 48, 68, 33]);
  assert.equal(signed.witness[3].slice(0, 2), 'c5');
  const signature = from(signed.witness[0]);
  assert.equal(await verifyShrincs('payment', from(pub), from(digest), signature), true);
  assert.equal(await verifyShrincs('voting', from(pub), from(digest), signature), false);
  await assert.rejects(signP2MRPaymentDigest(backup, genesis, '99'.repeat(32), 'bcrt',
    async () => signed.witness[0]), /signature/);
});

test('a valid checksum alone cannot authorize another purpose, network, key or master', async () => {
  const original = from(backup.slice(10));
  for (const index of [6, 7, 55, 87, 119]) {
    const copy = Buffer.from(original);
    copy[index] ^= 1;
    if (index !== 119) copy.set(sha256(sha256(copy.subarray(0,119))).subarray(0,4),119);
    await assert.rejects(decodeP2MRPaymentBackup('syspqkey2:' + copy.toString('hex'), genesis));
  }
  await assert.rejects(decodeP2MRPaymentBackup(backup, '01'.repeat(32)));
  await assert.rejects(decodeP2MRPaymentBackup(backup.toUpperCase(), genesis));
  await assert.rejects(decodeP2MRPaymentBackup(backup.replace('syspqkey2:', 'syspqkey1:'), genesis));
  assert.throws(() => paymentP2MRKeyCommitment(genesis, '00'.repeat(48)));
  assert.throws(() => paymentP2MRKeyCommitment(genesis, '42'.repeat(32)));
  assert.throws(() => paymentP2MRRootFromCommitment(genesis, '00'.repeat(32)));
});

test('generated payment-only backups remain bound to their chain and receive branch', async () => {
  const { backup, publicKey } = await generateP2MRPaymentBackup(genesis);
  assert.deepEqual(await decodeP2MRPaymentBackup(backup, genesis), { publicKey });
  assert.equal(await deriveP2MRPaymentChildBackup(backup, genesis, 0, 0), backup);
  const next = await deriveP2MRPaymentChildBackup(backup, genesis, 1, 0);
  assert.notEqual((await decodeP2MRPaymentBackup(next, genesis)).publicKey, publicKey);
  await assert.rejects(deriveP2MRPaymentChildBackup(backup, '11'.repeat(32), 1, 0));
});
