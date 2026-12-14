import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHmac } from 'node:crypto';
import { boundCollateralP2MRRoot, deriveSentryOwnerKey, sentryP2MRRoot, SENTRY_SHRINCS_OWNER_SUITE, SYSCOIN_REGTEST_GENESIS } from '../dist/index.js';
import { decodeSentryTransaction } from '../dist/codec.js';
import { managementPayload } from '../dist/management-codec.js';
import { verifyShrincsOwner } from '../dist/shrincs-verifier.js';

const v = JSON.parse(readFileSync(new URL('./fixtures/shrincs-owner.json', import.meta.url)));
const bytes = (s) => Uint8Array.from(Buffer.from(s, 'hex'));

test('regtest owner roots match Core collateral while owner signing still needs a supported release network', async () => {
  const testnet = '0000066e1a6b9cfeac8295dce0cc8d9170690a74bc4878cf8a0b412554f5c222';
  assert.throws(() => sentryP2MRRoot(testnet, 'payment', v.opening, SENTRY_SHRINCS_OWNER_SUITE));
  assert.throws(() => sentryP2MRRoot('42'.repeat(32), 'owner', v.opening, SENTRY_SHRINCS_OWNER_SUITE), { code: 'INVALID_NETWORK' });
  const fixture = JSON.parse(readFileSync(new URL('./fixtures/bound-registration-core.json', import.meta.url)));
  const { boundCollateral, ownerLeafVersion } = managementPayload(fixture.signedHex, 'register').payload;
  assert.equal(fixture.genesisHash, SYSCOIN_REGTEST_GENESIS);
  const bootstrap = sentryP2MRRoot(fixture.genesisHash, 'owner', Buffer.from(boundCollateral.opening).toString('hex'), ownerLeafVersion);
  const cold = Buffer.from(boundCollateral.coldKeyCommitment).reverse().toString('hex');
  const collateral = decodeSentryTransaction(fixture.collateralParentHex).outputs[fixture.collateralVout];
  assert.equal(collateral.scriptHex, '5220' + boundCollateralP2MRRoot(fixture.genesisHash, cold, bootstrap));
  for (const genesis of [SYSCOIN_REGTEST_GENESIS, '42'.repeat(32)]) {
    const master = v.master + Buffer.from(genesis, 'hex').reverse().toString('hex');
    await assert.rejects(deriveSentryOwnerKey(master, undefined, { scheme: 'shrincs-sha256', crypto: {} }), { code: 'INVALID_NETWORK' });
  }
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

test('initial, bootstrap and successor owner keys use the Core master network and derivation path', async () => {
  const anchor = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
  const nonce = Buffer.from(Array.from({ length: 32 }, (_, i) => i + 64));
  for (const genesis of [
    '0000022642db0346b6e01c2a397471f4f12e65d4f4251ec96c1f85367a61a7ab',
    '0000066e1a6b9cfeac8295dce0cc8d9170690a74bc4878cf8a0b412554f5c222',
  ]) {
    const rawGenesis = Buffer.from(genesis, 'hex').reverse();
    for (const [version, role] of [[0, 'INITIAL'], [1, 'BOOTSTRAP'], [2, 'SUCCESSOR']]) {
      const path = version ? { proTxHash: anchor.toString('hex'), keyVersion: version, nonce: nonce.toString('hex') } : undefined;
      const mac = createHmac('sha512', Buffer.from(v.master, 'hex'))
        .update('SYS_OWNER_WALLET_' + role + '_SHRINCS_V1').update(rawGenesis);
      if (version) mac.update(Buffer.from(anchor).reverse()).update(Buffer.of(version, 0, 0, 0)).update(Buffer.from(nonce).reverse());
      const seed = mac.digest().subarray(0, 48);
      const crypto = { async derivePublicKey(actual) {
        assert.deepEqual(Buffer.from(actual), seed);
        return bytes(v.opening);
      } };
      const key = await deriveSentryOwnerKey(v.master + rawGenesis.toString('hex'), path, { scheme: 'shrincs-sha256', crypto });
      assert.equal(key.secretKey, seed.toString('hex'));
      await assert.rejects(deriveSentryOwnerKey(v.master + genesis, path, { scheme: 'shrincs-sha256', crypto }), { code: 'INVALID_NETWORK' });
    }
  }
});
