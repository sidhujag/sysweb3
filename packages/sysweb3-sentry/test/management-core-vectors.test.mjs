import { test } from 'node:test';
import { signWithOwner as signSentryManagementOperation, shrincsOwnerReleaseProfile } from './owner-crypto.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import {
  buildSentryRegistration,
  buildSentryRegistrarUpdate,
  buildSentryRevocation,
  buildSentryOperatorUpdate,
  decodeSentryTransaction,
  importSentryAuthorityKey,
  sentryKeyId,
  sentryCollateralRootFromCommitment,
  sentryP2MRRoot,
  sentryP2MRAddress,
  sentryP2MRRootFromAddress,
  deriveSentryOwnerKey,
  bindSentryOwnerDraft,
  inspectSentryManagementOperation,
  inspectSentryOwnerDraft,
  reviewSentryManagementOperation,
  verifySentryManagementOperation,
  matchesSentryManagementIntent,
} from '../dist/index.js';
import {
  managementPayload,
  managementPayloadBytes,
  registrationMessage,
  registrationMessageDigest,
} from '../dist/management-codec.js';
import { PQ_OWNER, previousTransaction } from './fixture.mjs';
import { ownerDigest } from '../dist/management.js';
import { fromHex, hash256, hex } from '../dist/bytes.js';

const vectors = JSON.parse(
  readFileSync(
    new URL('./fixtures/management-core-vectors.json', import.meta.url),
    'utf8'
  )
);
const pq = JSON.parse(
  readFileSync(new URL('./fixtures/core-vectors.json', import.meta.url), 'utf8')
).pq;
const chain = { genesisHash: pq.genesisHash, era: 'legacy-v3' };
const network = { bech32Hrp: 'tsys', pubKeyHash: 65, scriptHash: 196 };
const funding = [
  { txid: decodeSentryTransaction(vectors.fundingTransaction).txid, vout: 0 },
];
const payout = '0014' + '88'.repeat(20);
const outputs = [{ valueSatoshis: '998000', scriptHex: payout }];
const collateral = previousTransaction(
  '5220' + sentryP2MRRoot(chain.genesisHash, 'collateral', 'db'.repeat(48))
);
const collateralOutpoint = {
  txid: decodeSentryTransaction(collateral).txid,
  vout: 0,
};

test('Core registration preimage, Bech32 signing message and libsecp compact signature match', async () => {
  const operator = await importSentryAuthorityKey(
    'operator',
    'bls-basic',
    '00'.repeat(31) + '01'
  );
  const req = buildSentryRegistration({
    chain,
    inputs: funding,
    outputs,
    collateralOutpoint: { txid: '33'.repeat(32), vout: 2 },
    service: '127.0.0.1:18367',
    ownerKeyId: '66'.repeat(20),
    votingKeyId: '77'.repeat(20),
    operatorPublicKey: operator.publicKey,
    operatorRewardBasisPoints: 250,
    payoutScript: payout,
  });
  const { payload } = managementPayload(req.transactionHex);
  assert.equal(
    hex(managementPayloadBytes(payload, true)),
    vectors.legacyRegistration.preimage
  );
  assert.equal(
    hex(hash256(managementPayloadBytes(payload, true))),
    vectors.legacyRegistration.payloadHash
  );
  assert.equal(
    registrationMessage(payload, network),
    vectors.legacyRegistration.message
  );
  const digest = registrationMessageDigest(payload, network);
  assert.equal(hex(digest), vectors.legacyRegistration.digest);
  const signature = secp256k1.sign(digest, fromHex('00'.repeat(31) + '03'), {
    prehash: false,
    format: 'recovered',
    lowS: true,
  });
  signature[0] += 31;
  assert.equal(hex(signature), vectors.legacyRegistration.signature);
});

test('Core registrar ECDSA and revocation BLS exact bytes verify through complete SDK flow', async () => {
  const owner = await importSentryAuthorityKey(
    'owner',
    'secp256k1',
    '00'.repeat(31) + '03'
  );
  const operator = await importSentryAuthorityKey(
    'operator',
    'bls-basic',
    '00'.repeat(31) + '01'
  );
  const node = {
    proTxHash: '11'.repeat(32),
    operatorPublicKey: operator.publicKey,
    ownerKeyId: sentryKeyId(owner.publicKey),
    votingKeyId: '77'.repeat(20),
    service: '127.0.0.1:18367',
    operatorPayoutScript: payout,
    payoutScript: payout,
    nevmAddress: '',
  };
  const context = {
    chain,
    network,
    shrincsOwnerReleaseProfile,
    node,
    previousTransactions: [vectors.fundingTransaction],
    maxFeeSatoshis: '10000',
  };
  for (const [request, key, expected] of [
    [
      buildSentryRegistrarUpdate({ chain, node, inputs: funding, outputs }),
      owner,
      vectors.legacyRegistrar,
    ],
    [
      buildSentryRevocation({
        chain,
        node,
        inputs: funding,
        outputs,
        reason: 2,
      }),
      operator,
      vectors.legacyRevoke,
    ],
  ]) {
    const { payload } = managementPayload(request.transactionHex);
    assert.equal(hex(managementPayloadBytes(payload, true)), expected.preimage);
    assert.equal(
      reviewSentryManagementOperation(request, context).authorizations[0]
        .digest,
      expected.digest
    );
    const signed = await signSentryManagementOperation(request, context, key);
    assert.equal(signed.complete, true);
    assert.equal(
      hex(managementPayload(signed.transactionHex).payload.primarySignature),
      expected.signature
    );
  }
});

test(
  'Core PQ revocation and initial operator owner/PoP signatures match exactly',
  { timeout: 120_000 },
  async () => {
    const owner = await importSentryAuthorityKey(
      'owner',
      'secp256k1',
      '00'.repeat(31) + '03'
    );
    const operator = await importSentryAuthorityKey(
      'operator',
      'shrincs-sha256',
      pq.seed, undefined, pq.genesisHash
    );
    const activeChain = { ...chain, era: 'pq-v4' };
    const record = {
      version: 2,
      profile: 1,
      keyVersion: 1,
      publicKey: operator.publicKey,
      childKeyCommitmentHex: pq.childKeyCommitmentHex,
      activatedHeight: 1440,
    };
    const node = {
      proTxHash: '11'.repeat(32),
      operatorPublicKey: operator.publicKey,
      globalKeyVersion: 1,
      pqRecord: record,
      pqOwnerRecord: PQ_OWNER,
      collateralOutpoint,
      ownerKeyId: sentryKeyId(owner.publicKey),
      votingKeyId: '77'.repeat(20),
      service: '127.0.0.1:18367',
      operatorPayoutScript: payout,
      payoutScript: payout,
      nevmAddress: '',
    };
    const context = {
      chain: activeChain,
      network,
      shrincsOwnerReleaseProfile,
      node,
      registeredCollateralTransactionHex: collateral,
      previousTransactions: [vectors.fundingTransaction],
      maxFeeSatoshis: '10000',
    };
    const revoke = buildSentryRevocation({
      chain: activeChain,
      node,
      inputs: funding,
      outputs,
      reason: 2,
    });
    assert.equal(
      reviewSentryManagementOperation(revoke, context).authorizations[0].digest,
      vectors.pqRevoke.digest
    );
    const signedRevoke = await signSentryManagementOperation(
      revoke,
      context,
      operator
    );
    assert.equal(
      hex(hash256(
        managementPayload(signedRevoke.transactionHex).payload.primarySignature
      )),
      vectors.pqRevoke.signatureHash
    );
    const initialNode = {
      ...node,
      pqOwnerRecord: undefined,
      pqRecord: undefined,
      globalKeyVersion: undefined,
    };
    const initial = buildSentryOperatorUpdate({
      chain,
      node: initialNode,
      inputs: funding,
      outputs,
      mode: 'initial',
      candidate: { ...record, activatedHeight: 0 },
    });
    const initialContext = {
      ...context,
      chain,
      node: initialNode,
      allowOperatorPreparation: true,
    };
    assert.throws(
      () =>
        reviewSentryManagementOperation(
          { ...initial, chain: activeChain },
          {
            ...initialContext,
            chain: activeChain,
          }
        ),
      /Enroll a PQ owner/
    );
    assert.throws(
      () =>
        reviewSentryManagementOperation(revoke, {
          ...context,
          node: { ...node, pqOwnerRecord: undefined },
        }),
      /Enroll a PQ owner/
    );
    const review = reviewSentryManagementOperation(initial, initialContext);
    assert.equal(
      review.authorizations[0].digest,
      vectors.globalInitial.ownerDigest
    );
    assert.equal(
      review.authorizations[1].digest,
      vectors.globalInitial.operatorDigest
    );
    const signedOwner = await signSentryManagementOperation(
      initial,
      initialContext,
      owner
    );
    assert.equal(
      hex(managementPayload(signedOwner.transactionHex).payload.ownerProof),
      vectors.globalInitial.ownerSignature
    );
    const signedOperator = await signSentryManagementOperation(
      { ...initial, transactionHex: signedOwner.transactionHex },
      initialContext,
      operator
    );
    assert.equal(signedOperator.complete, true);
    assert.equal(
      hex(hash256(
        managementPayload(signedOperator.transactionHex).payload
          .primarySignature
      )),
      vectors.globalInitial.operatorSignatureHash
    );
  }
);

test(
  'Core owner branch, registrar and global-key authorizations match P2MR wire and signatures',
  { timeout: 120000 },
  async () => {
    const registration = vectors.pqOwnerRegistration;
    const registrar = vectors.pqRegistrar;
    const owner = await deriveSentryOwnerKey(registration.master);
    const operator = await importSentryAuthorityKey(
      'operator',
      'shrincs-sha256',
      pq.seed, undefined, pq.genesisHash
    );
    const activeChain = { ...chain, era: 'pq-v4' };
    const proTxHash = '11'.repeat(32);
    const successor = await deriveSentryOwnerKey(registration.master, {
      proTxHash,
      keyVersion: 2,
      nonce: registrar.nonce,
    });
    assert.equal(owner.publicKey, registration.opening);
    assert.equal(successor.publicKey, registrar.successorKey);
    assert.equal(
      sentryP2MRRoot(chain.genesisHash, 'owner', owner.publicKey),
      registration.ownerRoot
    );
    assert.equal(
      sentryP2MRRoot(chain.genesisHash, 'voting', '99'.repeat(48)),
      registration.votingRoot
    );
    assert.equal(
      sentryP2MRRoot(chain.genesisHash, 'owner', successor.publicKey),
      registrar.successorRoot
    );
    const address = sentryP2MRAddress(
      registration.ownerRoot,
      network.bech32Hrp
    );
    assert.equal(
      sentryP2MRRootFromAddress(address, network.bech32Hrp),
      registration.ownerRoot
    );
    assert.throws(() => sentryP2MRRootFromAddress(address, 'sys'), /network/);

    const record = {
      version: 2,
      profile: 1,
      keyVersion: 1,
      publicKey: operator.publicKey,
      childKeyCommitmentHex: pq.childKeyCommitmentHex,
      activatedHeight: 1440,
    };
    const node = {
      proTxHash,
      operatorPublicKey: operator.publicKey,
      globalKeyVersion: 1,
      pqRecord: record,
      ownerKeyId: '66'.repeat(20),
      collateralOutpoint,
      votingKeyId: '77'.repeat(20),
      service: '127.0.0.1:18367',
      operatorPayoutScript: payout,
      payoutScript: payout,
      nevmAddress: '',
      pqVotingCommitment: registration.votingRoot,
      pqOwnerRecord: {
        commitment: registration.ownerRoot,
        keyVersion: 1,
        activatedHeight: 100,
      },
    };
    const options = { chain: activeChain, node, inputs: funding, outputs };
    const context = {
      chain: activeChain,
      network,
      shrincsOwnerReleaseProfile,
      node,
      registeredCollateralTransactionHex: collateral,
      previousTransactions: [vectors.fundingTransaction],
      maxFeeSatoshis: '10000',
    };
    const ownerUpdate = {
      pqOwnerOpening: owner.publicKey,
      pqOwnerCommitment: registrar.successorRoot,
      pqOwnerDerivationNonce: registrar.nonce,
    };
    const reg = buildSentryRegistration({
      ...options,
      collateralOutpoint: { txid: '33'.repeat(32), vout: 2 },
      service: node.service,
      ownerKeyId: node.ownerKeyId,
      votingKeyId: node.votingKeyId,
      pqOwnerCommitment: registration.ownerRoot,
      pqVotingCommitment: registration.votingRoot,
      operatorRewardBasisPoints: 250,
      payoutScript: payout,
    });
    assert.equal(
      hex(
        managementPayloadBytes(
          managementPayload(reg.transactionHex).payload,
          true
        )
      ),
      registration.preimage
    );

    const update = buildSentryRegistrarUpdate({ ...options, ...ownerUpdate });
    assert.equal(
      hex(
        managementPayloadBytes(
          managementPayload(update.transactionHex).payload,
          true
        )
      ),
      registrar.preimage
    );
    assert.equal(
      reviewSentryManagementOperation(update, context).authorizations[0].digest,
      registrar.digest
    );
    const exposedPayout = (publicKey) =>
      '5220' + sentryP2MRRoot(chain.genesisHash, 'payment', publicKey);
    for (const publicKey of [owner.publicKey, operator.publicKey]) {
      const exposed = buildSentryRegistrarUpdate({
        ...options,
        ...ownerUpdate,
        payoutScript: exposedPayout(publicKey),
      });
      assert.throws(
        () =>
          reviewSentryManagementOperation(exposed, {
            ...context,
            allowOwnerPreparation: true,
          }),
        /payment payout cannot use an exposed (?:authority|owner) key/
      );
    }
    assert.throws(
      () =>
        reviewSentryManagementOperation(update, {
          ...context,
          node: {
            ...node,
            operatorPayoutScript: exposedPayout(owner.publicKey),
          },
        }),
      /payment payout cannot use an exposed (?:authority|owner) key/
    );
    const signed = await signSentryManagementOperation(update, context, owner);
    assert.equal(signed.complete, true);
    assert.equal(
      hex(
        hash256(
          managementPayload(signed.transactionHex).payload.primarySignature
        )
      ),
      registrar.updateSignatureHash
    );

    for (const mode of ['initial', 'rotate']) {
      const current =
        mode === 'initial'
          ? { ...node, pqRecord: undefined, globalKeyVersion: undefined }
          : node;
      const candidate =
        mode === 'initial'
          ? { ...record, activatedHeight: 0 }
          : {
              ...record,
              activatedHeight: 0,
              keyVersion: 2,
              publicKey: vectors.globalRotation.candidatePublicKey,
            };
      const req = buildSentryOperatorUpdate({
        ...options,
        ...ownerUpdate,
        mode,
        node: current,
        candidate,
      });
      const ctx = { ...context, node: current };
      for (const field of ['payoutScript', 'operatorPayoutScript']) {
        for (const publicKey of [owner.publicKey, candidate.publicKey]) {
          assert.throws(
            () =>
              reviewSentryManagementOperation(req, {
                ...ctx,
                node: { ...current, [field]: exposedPayout(publicKey) },
              }),
            /payment payout cannot use an exposed (?:authority|owner) key/
          );
        }
      }
      if (mode === 'rotate')
        assert.throws(
          () =>
            reviewSentryManagementOperation(req, {
              ...ctx,
              node: { ...current, operatorRevoked: true },
            }),
          /active keys use rotation/
        );
      const auth = reviewSentryManagementOperation(req, ctx).authorizations;
      assert.equal(
        auth[0].digest,
        mode === 'initial'
          ? vectors.globalPQOwner.digest
          : vectors.globalRotation.ownerDigest
      );
      assert.equal(
        auth[1].digest,
        mode === 'initial'
          ? vectors.globalInitial.operatorDigest
          : vectors.globalRotation.digest
      );
      const first = await signSentryManagementOperation(req, ctx, owner);
      assert.equal(first.complete, false);
      assert.equal(
        hex(
          hash256(managementPayload(first.transactionHex).payload.ownerProof)
        ),
        mode === 'initial'
          ? vectors.globalPQOwner.signatureHash
          : vectors.globalRotation.ownerSignatureHash
      );
      let complete = await signSentryManagementOperation(
        { ...req, transactionHex: first.transactionHex },
        ctx,
        operator
      );
      if (mode === 'rotate') {
        assert.equal(complete.complete, false);
        const next = await importSentryAuthorityKey('operator', 'shrincs-sha256', '01'.repeat(48), undefined, pq.genesisHash);
        assert.equal(next.publicKey, candidate.publicKey);
        complete = await signSentryManagementOperation({ ...req, transactionHex: complete.transactionHex }, ctx, next, 'newOperator');
        assert.equal(hex(hash256(managementPayload(complete.transactionHex).payload.candidateProof)), vectors.globalRotation.candidateProofHash);
      }
      assert.equal(complete.complete, true);
      assert.equal(
        matchesSentryManagementIntent(req, {
          ...req,
          transactionHex: complete.transactionHex,
        }),
        true
      );
      if (mode === 'rotate')
        assert.equal(
          hex(
            hash256(
              managementPayload(complete.transactionHex).payload
                .primarySignature
            )
          ),
          vectors.globalRotation.signatureHash
        );
    }
  }
);

test('blinded TX82/TX86 owner drafts reveal only the authorized action and locally bind its exact successor', async (t) => {
  const {
    isSentryOwnerDraft,
    validateSentryManagementRequest,
    reviewSentryOwnerDraft,
  } = await import('../dist/index.js');
  const registration = vectors.pqOwnerRegistration,
    registrar = vectors.pqRegistrar;
  const active = { ...chain, era: 'pq-v4' };
  const node = {
    proTxHash: '11'.repeat(32),
    operatorPublicKey: pq.publicKey,
    collateralOutpoint,
    ownerKeyId: '66'.repeat(20),
    votingKeyId: '77'.repeat(20),
    service: '127.0.0.1:18367',
    operatorPayoutScript: payout,
    payoutScript: payout,
    nevmAddress: '',
    pqVotingCommitment: registration.votingRoot,
    pqOwnerRecord: {
      commitment: registration.ownerRoot,
      keyVersion: 1,
      activatedHeight: 100,
    },
  };
  const ctx = {
    chain: active,
    network,
    shrincsOwnerReleaseProfile,
    node,
    registeredCollateralTransactionHex: collateral,
    previousTransactions: [vectors.fundingTransaction],
    maxFeeSatoshis: '10000',
  };
  const options = { chain: active, node, inputs: funding, outputs };
  const local = {
    pqOwnerOpening: registration.opening,
    pqOwnerCommitment: registrar.successorRoot,
    pqOwnerDerivationNonce: registrar.nonce,
  };
  const candidate = {
    version: 2,
    profile: 1,
    keyVersion: 1,
    publicKey: pq.publicKey,
    childKeyCommitmentHex: pq.childKeyCommitmentHex,
    activatedHeight: 0,
  };
  for (const make of [
    (opts) => buildSentryRegistrarUpdate({ ...options, ...opts }),
    (opts) =>
      buildSentryOperatorUpdate({
        ...options,
        mode: 'initial',
        candidate,
        ...opts,
      }),
  ]) {
    const automatic = make({});
    assert.equal(isSentryOwnerDraft(automatic), true);
    assert.equal(
      inspectSentryOwnerDraft(automatic).requiresRegisteredCollateral,
      true
    );
    assert.equal(
      automatic.transactionHex.includes(registration.opening),
      false
    );
    assert.throws(() => validateSentryManagementRequest(automatic));
    assert.equal(await verifySentryManagementOperation(automatic, ctx), false);
    const draftWire = '01000000c6' + '00'.repeat(48);
    assert.ok(automatic.transactionHex.includes(draftWire));
    for (const version of ['00', 'c0', 'c2', 'c3']) {
      const invalid = {
        ...automatic,
        transactionHex: automatic.transactionHex.replace(
          draftWire,
          '01000000' + version + '00'.repeat(48)
        ),
      };
      assert.equal(isSentryOwnerDraft(invalid), false);
      assert.throws(() => reviewSentryOwnerDraft(invalid, ctx), /owner suite/);
    }
    const initialReview = reviewSentryOwnerDraft(automatic, ctx);
    assert.equal(initialReview.fields.ownerSuccessorMode, 'automatic');
    assert.equal(
      initialReview.authorizations[0].keyIdentity,
      registration.ownerRoot
    );
    assert.equal(initialReview.authorizations[0].digest, '');
    assert.throws(
      () =>
        bindSentryOwnerDraft(automatic, ctx, {
          ...local,
          pqOwnerOpening: pq.publicKey,
        }),
      /does not match/
    );
    assert.throws(
      () =>
        bindSentryOwnerDraft(automatic, ctx, {
          ...local,
          pqOwnerDerivationNonce: '00'.repeat(32),
        }),
      /Automatic/
    );
    const opened = bindSentryOwnerDraft(automatic, ctx, local);
    assert.equal(isSentryOwnerDraft(opened), false);
    assert.equal(
      inspectSentryManagementOperation(opened).requiresRegisteredCollateral,
      true
    );
    assert.deepEqual(opened, make(local));
    const openingWire = '01000000c6' + registration.opening;
    assert.ok(opened.transactionHex.includes(openingWire));
    if (opened.operation === 'registerOperator') {
      const header = '030101' + node.proTxHash;
      assert.ok(opened.transactionHex.includes(header));
      for (const invalidHeader of ['010101','020001', '030201', '030001']) {
        const changed = {
          ...opened,
          transactionHex: opened.transactionHex.replace(
            header,
            invalidHeader + node.proTxHash
          ),
        };
        assert.throws(() => reviewSentryManagementOperation(changed, ctx));
        assert.equal(matchesSentryManagementIntent(automatic, changed), false);
      }
    }
    const unknownLeaf = {
      ...opened,
      transactionHex: opened.transactionHex.replace(
        openingWire,
        '01000000c0' + registration.opening
      ),
    };
    assert.throws(
      () => reviewSentryManagementOperation(unknownLeaf, ctx),
      /owner suite/
    );
    assert.equal(matchesSentryManagementIntent(automatic, unknownLeaf), false);
    assert.equal(
      await verifySentryManagementOperation(unknownLeaf, ctx),
      false
    );
    assert.equal(matchesSentryManagementIntent(automatic, opened), true);
    const wrongTx = decodeSentryTransaction(opened.transactionHex);
    wrongTx.outputs[0].valueSatoshis = '997999';
    const { encodeTransaction } = await import('../dist/codec.js');
    assert.equal(
      matchesSentryManagementIntent(automatic, {
        ...opened,
        transactionHex: hex(encodeTransaction(wrongTx)),
      }),
      false
    );
    const transfer = make({ pqOwnerCommitment: registrar.successorRoot });
    assert.equal(
      reviewSentryOwnerDraft(transfer, ctx).fields.ownerSuccessorMode,
      'transfer'
    );
    assert.equal(matchesSentryManagementIntent(transfer, opened), false);
    assert.throws(
      () => bindSentryOwnerDraft(transfer, ctx, local),
      /Explicit owner transfer/
    );
    const choice = { ...local, pqOwnerDerivationNonce: '00'.repeat(32) };
    assert.throws(
      () =>
        bindSentryOwnerDraft(transfer, ctx, {
          ...choice,
          pqOwnerCommitment: 'cc'.repeat(32),
        }),
      /Explicit owner transfer/
    );
    assert.equal(
      matchesSentryManagementIntent(
        transfer,
        bindSentryOwnerDraft(transfer, ctx, choice)
      ),
      true
    );
  }

  const incumbent = { ...candidate, activatedHeight: 1440 };
  const nextTree = fromHex(incumbent.childKeyCommitmentHex);
  new DataView(nextTree.buffer, nextTree.byteOffset).setUint32(8, 2, true);
  nextTree.fill(0x91, 16, 48);
  nextTree.fill(0x92, 48);
  const next = {
    ...candidate,
    keyVersion: 2,
    publicKey: vectors.globalRotation.candidatePublicKey,
    childKeyCommitmentHex: hex(nextTree),
  };
  for (const [mode, scenario] of [
    ['rotate', 'active rotation'],
    ['initial', 'revoked-operator recovery'],
  ]) {
    await t.test(
      `TX86 ${scenario} checks the incumbent and candidate owner roots`,
      () => {
        const current = {
          ...node,
          pqRecord: incumbent,
          globalKeyVersion: incumbent.keyVersion,
          operatorRevoked: mode === 'initial',
        };
        const context = { ...ctx, node: current };
        const build = (ownerFields) =>
          buildSentryOperatorUpdate({
            ...options,
            node: current,
            mode,
            candidate: next,
            ...ownerFields,
          });
        for (const key of [incumbent.publicKey, next.publicKey]) {
          const pqOwnerCommitment = sentryP2MRRoot(
            chain.genesisHash,
            'owner',
            key
          );
          const draft = build({ pqOwnerCommitment });
          const localTransfer = {
            pqOwnerOpening: registration.opening,
            pqOwnerCommitment,
            pqOwnerDerivationNonce: '00'.repeat(32),
          };
          const keyReuse = { code: 'KEY_REUSE' };
          assert.throws(() => reviewSentryOwnerDraft(draft, context), keyReuse);
          assert.throws(
            () => bindSentryOwnerDraft(draft, context, localTransfer),
            keyReuse
          );
          assert.throws(
            () =>
              reviewSentryManagementOperation(build(localTransfer), context),
            keyReuse
          );
        }
        const transfer = { ...local, pqOwnerDerivationNonce: '00'.repeat(32) };
        const draft = build({ pqOwnerCommitment: transfer.pqOwnerCommitment });
        assert.equal(
          reviewSentryOwnerDraft(draft, context).fields.ownerSuccessorMode,
          'transfer'
        );
        const bound = bindSentryOwnerDraft(draft, context, transfer);
        assert.equal(
          reviewSentryManagementOperation(bound, context).fields
            .pqOwnerCommitment,
          transfer.pqOwnerCommitment
        );
      }
    );
  }
});

test('owner approval checks the registered collateral and the voter retained by the operation', async () => {
  const active = { ...chain, era: 'pq-v4' };
  const registration = vectors.pqOwnerRegistration;
  const owner = await deriveSentryOwnerKey(registration.master);
  const coldRoot = sentryP2MRRoot(
    chain.genesisHash,
    'collateral',
    owner.publicKey
  );
  const coldScript = '5220' + coldRoot;
  assert.notEqual(
    sentryP2MRAddress(coldRoot, network.bech32Hrp),
    sentryP2MRAddress(registration.ownerRoot, network.bech32Hrp)
  );
  const reusedCollateral = previousTransaction(coldScript);
  const reusedOutpoint = {
    txid: decodeSentryTransaction(reusedCollateral).txid,
    vout: 0,
  };
  const node = {
    proTxHash: '11'.repeat(32),
    operatorPublicKey: pq.publicKey,
    ownerKeyId: '66'.repeat(20),
    votingKeyId: '77'.repeat(20),
    service: '127.0.0.1:18367',
    operatorPayoutScript: payout,
    payoutScript: payout,
    nevmAddress: '',
    collateralOutpoint: reusedOutpoint,
    pqVotingCommitment: registration.votingRoot,
    pqOwnerRecord: {
      commitment: registration.ownerRoot,
      keyVersion: 1,
      activatedHeight: 100,
    },
  };
  const ctx = {
    chain: active,
    network,
    shrincsOwnerReleaseProfile,
    node,
    registeredCollateralTransactionHex: reusedCollateral,
    previousTransactions: [vectors.fundingTransaction],
    maxFeeSatoshis: '10000',
  };
  const options = { chain: active, node, inputs: funding, outputs };
  const local = {
    pqOwnerOpening: owner.publicKey,
    pqOwnerCommitment: vectors.pqRegistrar.successorRoot,
    pqOwnerDerivationNonce: vectors.pqRegistrar.nonce,
  };
  const candidate = {
    version: 2,
    profile: 1,
    keyVersion: 1,
    publicKey: pq.publicKey,
    childKeyCommitmentHex: pq.childKeyCommitmentHex,
    activatedHeight: 0,
  };
  const independent = {
    ...ctx,
    node: { ...node, collateralOutpoint },
    registeredCollateralTransactionHex: collateral,
  };
  for (const build of [
    (opening) =>
      buildSentryRegistrarUpdate({
        ...options,
        pqVotingCommitment: '80'.repeat(32),
        ...opening,
      }),
    (opening) =>
      buildSentryOperatorUpdate({
        ...options,
        mode: 'initial',
        candidate,
        ...opening,
      }),
  ]) {
    const draft = build({});
    const opened = build(local);
    assert.throws(() => bindSentryOwnerDraft(draft, ctx, local), /collateral/i);
    assert.throws(
      () => reviewSentryManagementOperation(opened, ctx),
      /collateral/i
    );
    await assert.rejects(
      signSentryManagementOperation(opened, ctx, owner),
      /collateral/i
    );
    for (const unavailable of [
      { ...ctx, registeredCollateralTransactionHex: undefined },
      { ...ctx, registeredCollateralTransactionHex: collateral },
      { ...ctx, node: { ...node, collateralOutpoint: undefined } },
      {
        ...ctx,
        node: { ...node, collateralOutpoint: { ...reusedOutpoint, vout: 1 } },
      },
    ]) {
      assert.throws(
        () => bindSentryOwnerDraft(draft, unavailable, local),
        /collateral/i
      );
    }
    assert.deepEqual(bindSentryOwnerDraft(draft, independent, local), opened);
  }
  const reusedVoter = {
    ...independent,
    node: {
      ...independent.node,
      pqVotingCommitment: sentryP2MRRoot(
        chain.genesisHash,
        'voting',
        owner.publicKey
      ),
    },
  };
  const repairOptions = { ...options, node: reusedVoter.node };
  const keep = buildSentryRegistrarUpdate(repairOptions);
  assert.throws(() => bindSentryOwnerDraft(keep, reusedVoter, local), {
    code: 'KEY_REUSE',
  });
  const unchanged = buildSentryOperatorUpdate({
    ...repairOptions,
    mode: 'initial',
    candidate,
  });
  assert.throws(() => bindSentryOwnerDraft(unchanged, reusedVoter, local), {
    code: 'KEY_REUSE',
  });
  for (const pqVotingCommitment of [registration.votingRoot, '00'.repeat(32)]) {
    const repair = buildSentryRegistrarUpdate({
      ...repairOptions,
      pqVotingCommitment,
    });
    const bound = bindSentryOwnerDraft(repair, reusedVoter, local);
    const signed = await signSentryManagementOperation(
      bound,
      reusedVoter,
      owner
    );
    assert.equal(signed.complete, true);
    assert.equal(
      await verifySentryManagementOperation(
        { ...bound, transactionHex: signed.transactionHex },
        reusedVoter
      ),
      true
    );
  }
  const operatorCollateral = previousTransaction(
    '5220' +
      sentryP2MRRoot(chain.genesisHash, 'collateral', candidate.publicKey)
  );
  const operatorContext = {
    ...ctx,
    registeredCollateralTransactionHex: operatorCollateral,
    node: {
      ...node,
      collateralOutpoint: {
        txid: decodeSentryTransaction(operatorCollateral).txid,
        vout: 0,
      },
    },
  };
  const operatorDraft = buildSentryOperatorUpdate({
    ...options,
    mode: 'initial',
    candidate,
  });
  assert.throws(
    () => bindSentryOwnerDraft(operatorDraft, operatorContext, local),
    /collateral/i
  );
  const replacementCommitment = '75'.repeat(32);
  const replacement =
    '5220' +
    sentryCollateralRootFromCommitment(
      chain.genesisHash,
      replacementCommitment
    );
  const rolloverDraft = buildSentryRegistrarUpdate({
    ...options,
    inputs: [...funding, reusedOutpoint],
    outputs: [...outputs, { valueSatoshis: '1000000', scriptHex: replacement }],
    collateralRollover: {
      outputIndex: 1,
      keyCommitment: replacementCommitment,
    },
  });
  const rolloverContext = {
    ...ctx,
    allowOwnerPreparation: true,
    approvedCollateralScript: replacement,
    previousTransactions: [vectors.fundingTransaction, reusedCollateral],
  };
  assert.throws(
    () => bindSentryOwnerDraft(rolloverDraft, rolloverContext, local),
    /collateral/i
  );
});
