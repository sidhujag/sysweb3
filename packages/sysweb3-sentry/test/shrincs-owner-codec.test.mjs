import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  buildSentryRegistration,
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
import { PAYOUT, PRO_TX, PQ_OWNER } from './fixture.mjs';

const genesisHash =
  '28a2c2d251f46fac05ade79085cbcb2ae4ec67ea24f1f1c7b40a348c00521194';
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
        chain: { ...base.chain, genesisHash: '11'.repeat(32) },
        boundCollateral: external,
      }),
    /regtest/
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
