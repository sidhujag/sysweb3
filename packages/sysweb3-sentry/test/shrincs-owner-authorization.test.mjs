import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { deriveSentryOwnerKey, sentryP2MRRoot, SENTRY_SHRINCS_OWNER_SUITE, SYSCOIN_REGTEST_GENESIS } from '../dist/index.js';
import { verifyShrincsOwner } from '../dist/shrincs-verifier.js';

const v = JSON.parse(readFileSync(new URL('./fixtures/shrincs-owner.json', import.meta.url)));
const bytes = (s) => Uint8Array.from(Buffer.from(s, 'hex'));

test('owner derivation, opening and payment role separation match the SHA-256 reference', async () => {
  const pair = await deriveSentryOwnerKey(v.master + v.genesis_raw, undefined, {
    scheme: 'shrincs-sha256',
    crypto: { async derivePublicKey(seed) {
      assert.deepEqual(seed, bytes(v.seed));
      return bytes(v.opening);
    } },
  });
  assert.equal(pair.scheme, 'shrincs-sha256');
  assert.equal(sentryP2MRRoot(SYSCOIN_REGTEST_GENESIS, 'owner', pair.publicKey, SENTRY_SHRINCS_OWNER_SUITE), v.root);
  assert.throws(() => sentryP2MRRoot(SYSCOIN_REGTEST_GENESIS, 'payment', pair.publicKey, SENTRY_SHRINCS_OWNER_SUITE));
  assert.throws(() => sentryP2MRRoot('42'.repeat(32), 'owner', pair.publicKey, SENTRY_SHRINCS_OWNER_SUITE));
});

test('public verifier accepts the independently generated short and stateless owner signatures', async () => {
  const key = bytes(v.opening), digest = bytes(v.digest);
  for (const encoded of [v.short, v.stateless]) {
    const sig = bytes(encoded);
    assert(await verifyShrincsOwner(key, digest, sig));
    assert.equal(await verifyShrincsOwner(key, digest, sig.subarray(1)), false);
    const changed = digest.slice();
    changed[0] ^= 1;
    assert.equal(await verifyShrincsOwner(key, changed, sig), false);
    const other = key.slice();
    other[other.length - 1] ^= 1;
    assert.equal(await verifyShrincsOwner(other, digest, sig), false);
  }
});
