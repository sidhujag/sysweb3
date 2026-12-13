import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  bindSentryOwnerDraft,
  inspectSentryOwnerDraft,
  sentryP2MRRoot,
  readShrincsOwnerReleaseProfile,
  reviewSentryOwnerDraft,
  shrincsReleasePaymentOpening,
  boundCollateralP2MRRoot,
  buildSentryRegistration,
  decodeSentryTransaction,
  sentryColdKeyCommitment,
  buildSentryRegistrarUpdate,
  buildSentryOperatorUpdate,
  sentryCollateralRootFromCommitment,
} from '../dist/index.js';
import { getSentryBootstrapOwnerOpening } from '../dist/registration.js';
import {
  managementPayload,
  managementPayloadBytes,
} from '../dist/management-codec.js';
import { encodeTransaction, opReturn } from '../dist/codec.js';
import { hex } from '../dist/bytes.js';
import { PAYOUT, PRO_TX, PQ_OWNER, previousTransaction } from './fixture.mjs';

const genesisHash =
  '0000066e1a6b9cfeac8295dce0cc8d9170690a74bc4878cf8a0b412554f5c222';
const base = {
  chain: { genesisHash, era: 'pq-v4' },
  inputs: [{ txid: '33'.repeat(32), vout: 1 }],
  outputs: [{ scriptHex: PAYOUT, valueSatoshis: '100000' }],
};
const registration = {
  ...base,
  collateralOutpoint: { txid: '44'.repeat(32), vout: 0 },
  service: '0',
  operatorRewardBasisPoints: 0,
  payoutScript: PAYOUT,
  pqVotingCommitment: '55'.repeat(32),
  ownerLeafVersion: 0xc6,
};
const node = {
  proTxHash: PRO_TX,
  pqOwnerRecord: { ...PQ_OWNER, leafVersion: 0xc6 },
  votingKeyId: '11'.repeat(20),
  payoutScript: PAYOUT,
  pqVotingCommitment: '55'.repeat(32),
};
const fixture = JSON.parse(
  readFileSync(new URL('./fixtures/core-vectors.json', import.meta.url))
).pq;
const candidate = {
  profile: 1,
  version: 1,
  keyVersion: 1,
  publicKey: fixture.publicKey,
  childKeyCommitmentHex: fixture.childKeyCommitmentHex,
  activatedHeight: 0,
};
const external = {
  coldKeyCommitment: 'aa'.repeat(32),
  bootstrapOwnerRoot: '99'.repeat(32),
};

function reframe(decoded, payload) {
  const { tx, outputIndex } = decoded;
  const outputs = tx.outputs.map((o, i) =>
    i === outputIndex
      ? { ...o, scriptHex: hex(opReturn(managementPayloadBytes(payload))) }
      : o
  );
  return hex(encodeTransaction({ ...tx, outputs }));
}

test('bound SHRINCS mode 3 and internally funded mode 4 encode different owner authorizations', () => {
  const draft = buildSentryRegistration({
    ...registration,
    boundCollateral: external,
  });
  const decoded = managementPayload(draft.transactionHex, 'register', true);
  const { payload } = decoded;
  assert.equal(
    hex(managementPayloadBytes(payload)).slice(0, 12),
    '030000000300'
  );
  assert.equal(payload.boundCollateral.opening.length, 48);
  assert.equal(payload.primarySignature.length, 0);
  const boundCollateral = {
    ...payload.boundCollateral,
    opening: new Uint8Array(48).fill(1),
    nonce: new Uint8Array(32).fill(2),
  };
  for (const [length, first] of [
    [548, 254],
    [565, 253],
    [5777, 255],
  ]) {
    const primarySignature = new Uint8Array(length).fill(1);
    primarySignature[0] = first;
    const signed = {
      ...payload,
      boundCollateral,
      pqOwnerCommitment: new Uint8Array(32).fill(3),
      primarySignature,
    };
    if (length === 565) {
      assert.throws(
        () => managementPayload(reframe(decoded, signed)),
        /Invalid registration/
      );
      continue;
    }
    const raw = reframe(decoded, signed);
    assert.deepEqual(
      managementPayload(raw).payload.primarySignature,
      primarySignature
    );
    assert.deepEqual(getSentryBootstrapOwnerOpening(raw), {
      leafVersion: 0xc6,
      publicKey: boundCollateral.opening,
    });
    assert.equal(
      hex(managementPayloadBytes(signed, true)),
      hex(
        managementPayloadBytes(
          { ...signed, primarySignature: new Uint8Array() },
          true
        )
      )
    );
  }
  const root = sentryCollateralRootFromCommitment(
    genesisHash,
    external.coldKeyCommitment
  );
  const funded = buildSentryRegistration({
    ...registration,
    collateralOutpoint: { txid: '00'.repeat(32), vout: 0 },
    outputs: [{ scriptHex: '5220' + root, valueSatoshis: '100000' }],
    fundingCollateralKeyCommitment: external.coldKeyCommitment,
    pqOwnerCommitment: '99'.repeat(32),
  });
  assert.equal(
    getSentryBootstrapOwnerOpening(funded.transactionHex),
    undefined
  );
  const p = managementPayload(funded.transactionHex).payload;
  assert.equal(hex(managementPayloadBytes(p)).slice(0, 12), '030000000400');
  assert.equal(p.primarySignature.length, 0);
  assert.throws(
    () =>
      buildSentryRegistration({
        ...registration,
        chain: { ...base.chain, genesisHash: '28a2c2d251f46fac05ade79085cbcb2ae4ec67ea24f1f1c7b40a348c00521194' },
        boundCollateral: external,
      }),
    { code: 'INVALID_NETWORK' }
  );
});

test('incumbent widths, successor selection and operator authorization round-trip independently', () => {
  for (const incumbent of [0xc2, 0xc6])
    for (const successor of [0xc2, 0xc6]) {
      const input = {
        ...base,
        node: {
          ...node,
          pqOwnerRecord: { ...node.pqOwnerRecord, leafVersion: incumbent },
        },
        nextOwnerLeafVersion: successor,
      };
      for (const builder of [
        () => buildSentryRegistrarUpdate(input),
        () =>
          buildSentryOperatorUpdate({ ...input, mode: 'initial', candidate }),
        () =>
          buildSentryOperatorUpdate({
            ...input,
            mode: 'rotate',
            candidate: { ...candidate, keyVersion: 2 },
          }),
      ]) {
        const result = builder();
        assert.equal(inspectSentryOwnerDraft(result).requiresShrincsOwner, incumbent === 0xc6 || successor === 0xc6);
        const decoded = managementPayload(
          result.transactionHex,
          undefined,
          true
        );
        const p = decoded.payload;
        assert.equal(p.nextOwnerLeafVersion, successor);
        assert.equal(p.pqOwnerOpening.length, incumbent === 0xc6 ? 48 : 32);
        const global = p.kind !== 'updateRegistrar';
        if (global) {
          assert.equal(
            p.version,
            incumbent === 0xc6 || successor === 0xc6 ? 2 : 1
          );
          assert.equal(p.primarySignature.length, 7856);
        }
        const field = global ? 'ownerProof' : 'primarySignature';
        assert.equal(p[field].length, incumbent === 0xc6 ? 0 : 7856);
        const signature = new Uint8Array(incumbent === 0xc6 ? 548 : 7856).fill(
          1
        );
        signature[0] = 254;
        const signed = {
          ...p,
          pqOwnerOpening: new Uint8Array(p.pqOwnerOpening.length).fill(4),
          pqOwnerCommitment: new Uint8Array(32).fill(5),
          pqOwnerDerivationNonce: new Uint8Array(32).fill(6),
          [field]: signature,
        };
        assert.deepEqual(
          managementPayload(reframe(decoded, signed)).payload[field],
          signature
        );
      }
    }
});


test('binding a SHA-256 owner successor requires the wallet to select its suite', () => {
  const owner = JSON.parse(readFileSync(new URL('./fixtures/shrincs-owner.json', import.meta.url)));
  const ownerRoot = sentryP2MRRoot(genesisHash, 'owner', owner.opening, 0xc6);
  const cold = sentryColdKeyCommitment(genesisHash, 'a8'.repeat(32));
  const collateral = previousTransaction('5220' + boundCollateralP2MRRoot(genesisHash, cold, ownerRoot));
  const funds = previousTransaction();
  const draft = buildSentryRegistration({
    ...registration,
    inputs: [{ txid: decodeSentryTransaction(funds).txid, vout: 0 }],
    outputs: [{ scriptHex: PAYOUT, valueSatoshis: '998000' }],
    collateralOutpoint: { txid: decodeSentryTransaction(collateral).txid, vout: 0 },
    boundCollateral: { coldKeyCommitment: cold, bootstrapOwnerRoot: ownerRoot },
  });
  const ctx = {
    chain: base.chain,
    network: { bech32Hrp: 'tsys', pubKeyHash: 111, scriptHash: 196 },
    previousTransactions: [funds],
    allowOwnerPreparation: true,
    shrincsOwnerReleaseProfile: readShrincsOwnerReleaseProfile(5700, {
      chain: 'test', blocks: 10, p2mr: { genesisHash, preparationActive: true, nextBlockHeight: 11,
        shrincsPaymentActive: true, shrincsOwnerActive: true, paymentSignatureSuite: 'shrincs-sha256-v1' },
    }),
    maxFeeSatoshis: '10000',
    registration: { collateralVout: 0, collateralTransactionHex: collateral, requiredCollateralSatoshis: '1000000' },
  };
  const opening = {
    pqOwnerOpening: owner.opening,
    pqOwnerCommitment: 'a9'.repeat(32),
    pqOwnerDerivationNonce: '12'.repeat(32),
  };
  assert.throws(() => bindSentryOwnerDraft(draft, ctx, opening), { code: 'OWNER_INTENT' });
  assert.throws(() => bindSentryOwnerDraft(draft, ctx, { ...opening, nextOwnerLeafVersion: 0xc2 }), { code: 'OWNER_INTENT' });
  assert.ok(bindSentryOwnerDraft(draft, ctx, { ...opening, nextOwnerLeafVersion: 0xc6 }));
});

const publicNetworks = [
  [57, 'main', 'sys', '0000022642db0346b6e01c2a397471f4f12e65d4f4251ec96c1f85367a61a7ab'],
  [5700, 'test', 'tsys', '0000066e1a6b9cfeac8295dce0cc8d9170690a74bc4878cf8a0b412554f5c222'],
];
for (const [id, chain, hrp, genesis] of publicNetworks) {
  test(`SHRINCS owner enrollment binds the active ${chain} profile and separates the payout key`, () => {
    const status = { chain, blocks: 10, p2mr: { genesisHash: genesis, preparationActive: true,
      nextBlockHeight: 11, shrincsPaymentActive: true, shrincsOwnerActive: true, paymentSignatureSuite: 'shrincs-sha256-v1' } };
    const profile = readShrincsOwnerReleaseProfile(id, status);
    assert.equal(profile.genesisHash, genesis);
    for (const change of [{ shrincsOwnerActive: false }, { shrincsOwnerActive: undefined },
      { nextBlockHeight: 10 }, { paymentSignatureSuite: 'development' }, { shrincsPaymentActive: false }]) {
      assert.equal(readShrincsOwnerReleaseProfile(id, { ...status, p2mr: { ...status.p2mr, ...change } }), undefined);
    }
    assert.equal(readShrincsOwnerReleaseProfile(id === 57 ? 5700 : 57, status), undefined);
    const owner = JSON.parse(readFileSync(new URL('./fixtures/shrincs-owner.json', import.meta.url)));
    const root = sentryP2MRRoot(genesis, 'owner', owner.opening, 0xc6);
    const cold = sentryColdKeyCommitment(genesis, 'a8'.repeat(32));
    const funds = previousTransaction();
    const collateral = previousTransaction('5220' + boundCollateralP2MRRoot(genesis, cold, root));
    const input = { ...registration, chain: { genesisHash: genesis, era: 'pq-v4' },
      inputs: [{ txid: decodeSentryTransaction(funds).txid, vout: 0 }],
      outputs: [{ scriptHex: PAYOUT, valueSatoshis: '998000' }],
      collateralOutpoint: { txid: decodeSentryTransaction(collateral).txid, vout: 0 },
      boundCollateral: { coldKeyCommitment: cold, bootstrapOwnerRoot: root } };
    const draft = buildSentryRegistration(input);
    assert.equal(inspectSentryOwnerDraft(draft).requiresShrincsOwner, true);
    const context = { chain: input.chain, network: { bech32Hrp: hrp, pubKeyHash: id === 57 ? 63 : 65, scriptHash: id === 57 ? 5 : 196 },
      previousTransactions: [funds], allowOwnerPreparation: true, maxFeeSatoshis: '10000',
      registration: { collateralVout: 0, collateralTransactionHex: collateral, requiredCollateralSatoshis: '1000000' } };
    for (const extra of [{}, { allowShrincsOwner: true }, { shrincsOwnerReleaseProfile: { ...profile, genesisHash: publicNetworks.find(([other]) => other !== id)[3] } },
      { shrincsOwnerReleaseProfile: profile, network: { ...context.network, bech32Hrp: 'other' } }]) {
      assert.throws(() => reviewSentryOwnerDraft(draft, { ...context, ...extra }), { code: 'UNSUPPORTED_ERA' });
    }
    const active = { ...context, shrincsOwnerReleaseProfile: profile };
    const opening = { pqOwnerOpening: owner.opening, pqOwnerCommitment: 'a9'.repeat(32),
      pqOwnerDerivationNonce: '12'.repeat(32), nextOwnerLeafVersion: 0xc6 };
    assert.ok(bindSentryOwnerDraft(draft, active, opening));
    const payoutScript = shrincsReleasePaymentOpening(id, status, owner.opening).scriptPubKey;
    const reused = buildSentryRegistration({ ...input, payoutScript });
    assert.throws(() => bindSentryOwnerDraft(reused, active, opening), { code: 'KEY_REUSE' });
  });
}
