import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';

import { checkShrincsBoundCollateralWitnessEncoding } from '@sidhujag/sysweb3-sentry/p2mr';

const fixture = JSON.parse(await readFile(new URL('./fixtures/shrincs-cold-core-644.json', import.meta.url)));
const { genesisHash, bootstrapOwnerRoot, prevoutScriptPubKey, witness } = fixture;
const [signature, publicKey, leaf, control] = witness;
const check = (stack) => checkShrincsBoundCollateralWitnessEncoding(
  genesisHash, prevoutScriptPubKey, bootstrapOwnerRoot, stack
);

test('matches the exact Core #644 signed cold witness encoding but does not claim signature verification', () => {
  assert.equal(check(witness), true);
  const wrongSignature = signature.slice(0, -2) + (signature.endsWith('00') ? '01' : '00');
  assert.equal(check([wrongSignature, publicKey, leaf, control]), true);
});

test('rejects compact and SLH signatures, 0xc2, annex/extra, wrong role and malformed items', () => {
  for (const stack of [
    [signature.slice(0, 11552), publicKey, leaf, control],
    ['00' + signature.slice(2), publicKey, leaf, control],
    ['ff' + '00'.repeat(580), publicKey, leaf, control],
    ['ff' + '00'.repeat(7855), publicKey.slice(0, 64), leaf, 'c3' + control.slice(2)],
    [signature, publicKey, leaf, 'c3' + control.slice(2)],
    [signature, publicKey, '52' + leaf.slice(2), control],
    [signature, publicKey, leaf, control, '50'],
    witness.slice(0, 3), [null, publicKey, leaf, control], null,
  ]) assert.equal(check(stack), false);
});

test('does not trust chain, prevout, or bootstrap owner values embedded in a witness', () => {
  for (const [genesis, output, owner] of [
    ['02'.padStart(64, '0'), prevoutScriptPubKey, bootstrapOwnerRoot],
    [genesisHash, '5220' + '99'.repeat(32), bootstrapOwnerRoot],
    [genesisHash, prevoutScriptPubKey, '56'.repeat(32)],
  ]) assert.equal(checkShrincsBoundCollateralWitnessEncoding(genesis, output, owner, witness), false);
});
