import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  checkShrincsBoundCollateralOpening,
  checkShrincsVotingOpening,
  sentryP2MRAddress,
  sentryP2MRRootFromAddress,
  shrincsBoundCollateralOpening,
  shrincsBoundCollateralRootFromCommitment,
  shrincsColdCollateralKeyCommitment,
  shrincsVotingOpening,
} from '@sidhujag/sysweb3-sentry/p2mr';

// Exact raw byte vectors from Core #640 p2mr_shrincs_sentry_role_openings;
// the SDK boundary takes the RPC-display genesis (reverse of serialized bytes).
const rawGenesis = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
const genesis = Buffer.from(rawGenesis, 'hex').reverse().toString('hex');
const cold = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f';
const owner = '303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f';
const voter = '606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f';
const ownerRoot = '652d3800eb8d2d0deac588d661578868b7ba258427931f6279f245bc15d7f908';
const votingRoot = '6a755ce4f09a0e1b4dff8e97f75af9c3064943fb274cd71923e6d2cb5ef242be';
const coldRoot = '09b930326b03c3069f8dc218e10eb11c372bb707b83ad6e16bc10079a3850c1b';
const coldCommitment = 'df923ebf43de6c080734dca42922520ff49b7fa52bc71a8a3edb85fb03a43db4';
const control = 'c546c7eccffefd2d573ec014130e508f0c9963ccebd7830409f7b1b1301725e9fa';
const votingLeaf = '5220' + rawGenesis + '209021182aeceee96065638c8a21a947d0ce2affb8a9329bb636c0b3b18dd41bcbac';
const coldLeaf = '5420' + rawGenesis + '20' + coldCommitment + '20' + ownerRoot + 'ac';
const output = '5220' + coldRoot;

test('candidate voting and bound-collateral openings match exact Core #640 wire vectors', () => {
  assert.deepEqual(shrincsVotingOpening(genesis, voter), {
    root: votingRoot, leafScript: votingLeaf, controlBlock: control,
  });
  assert.deepEqual(shrincsBoundCollateralOpening(genesis, ownerRoot, cold), {
    root: coldRoot, leafScript: coldLeaf, controlBlock: control,
  });
  assert.equal(shrincsColdCollateralKeyCommitment(genesis, cold), coldCommitment);
  assert.equal(shrincsBoundCollateralRootFromCommitment(genesis, coldCommitment, ownerRoot), coldRoot);
  for (const root of [votingRoot, coldRoot]) {
    assert.equal(sentryP2MRRootFromAddress(sentryP2MRAddress(root, 'sys'), 'sys'), root);
    assert.throws(() => sentryP2MRRootFromAddress(sentryP2MRAddress(root, 'sys'), 'tsys'));
  }
});

test('candidate openings require the trusted chain, role, root, key, control and exact previous output', () => {
  assert.equal(checkShrincsVotingOpening(genesis, votingRoot, votingLeaf, control, voter), true);
  assert.equal(checkShrincsBoundCollateralOpening(genesis, output, ownerRoot, coldLeaf, control, cold), true);

  for (const wrongGenesis of [rawGenesis, '01'.repeat(32), '00'.repeat(32)]) {
    assert.equal(checkShrincsVotingOpening(wrongGenesis, votingRoot, votingLeaf, control, voter), false);
    assert.equal(checkShrincsBoundCollateralOpening(wrongGenesis, output, ownerRoot, coldLeaf, control, cold), false);
  }
  assert.equal(checkShrincsVotingOpening(genesis, coldRoot, votingLeaf, control, voter), false);
  assert.equal(checkShrincsVotingOpening(genesis, votingRoot, coldLeaf, control, cold), false);
  assert.equal(checkShrincsVotingOpening(genesis, votingRoot, '51' + votingLeaf.slice(2), control, voter), false);
  assert.equal(checkShrincsVotingOpening(genesis, votingRoot, votingLeaf, control, owner), false);
  assert.equal(checkShrincsBoundCollateralOpening(genesis, output, votingRoot, coldLeaf, control, cold), false);
  assert.equal(checkShrincsBoundCollateralOpening(genesis, '5220' + votingRoot, ownerRoot, coldLeaf, control, cold), false);
  assert.equal(checkShrincsBoundCollateralOpening(genesis, '5120' + coldRoot, ownerRoot, coldLeaf, control, cold), false);
  assert.equal(checkShrincsBoundCollateralOpening(genesis, output, ownerRoot, '53' + coldLeaf.slice(2), control, cold), false);
  assert.equal(checkShrincsBoundCollateralOpening(genesis, output, ownerRoot, coldLeaf, control, owner), false);
  for (const wrongControl of [
    'c3' + control.slice(2), 'c4' + control.slice(2), 'c5',
    control + '00'.repeat(32), control.slice(0, -2) + '00',
  ]) {
    assert.equal(checkShrincsVotingOpening(genesis, votingRoot, votingLeaf, wrongControl, voter), false);
    assert.equal(checkShrincsBoundCollateralOpening(genesis, output, ownerRoot, coldLeaf, wrongControl, cold), false);
  }
});

test('candidate constructors reject malformed inputs and cold/owner key reuse', () => {
  for (const invalidKey of ['00'.repeat(48), cold.slice(0, 64), cold + '00', null]) {
    assert.throws(() => shrincsVotingOpening(genesis, invalidKey));
    assert.throws(() => shrincsBoundCollateralOpening(genesis, ownerRoot, invalidKey));
  }
  assert.throws(() => shrincsBoundCollateralOpening(genesis, ownerRoot, owner), /cannot share/);
  assert.throws(() => shrincsBoundCollateralOpening(genesis, '00'.repeat(32), cold));
  assert.throws(() => shrincsBoundCollateralRootFromCommitment(genesis, '00'.repeat(32), ownerRoot));
  assert.throws(() => shrincsColdCollateralKeyCommitment('00'.repeat(32), cold));
});
