import { test } from 'node:test';
import { signWithOwner, shrincsOwnerReleaseProfile } from './owner-crypto.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  buildSentryRegistration,
  buildSentryRegistrarUpdate,
  buildSentryRevocation,
  buildSentryOperatorUpdate,
  decodeSentryTransaction,
  importSentryAuthorityKey,
  reviewSentryManagementOperation,
  signSentryManagementOperation,
  validateSentryManagementRequest,
  verifySentryManagementOperation,
  sentryKeyId,
  sentryP2MRRoot,
  sentryColdKeyCommitment,
  sentryCollateralRootFromCommitment,
  matchesSentryManagementIntent,
} from '../dist/index.js';
import { encodeTransaction } from '../dist/codec.js';
import {
  managementPayload,
  managementPayloadBytes,
} from '../dist/management-codec.js';
import { displayHash, hash256, hex } from '../dist/bytes.js';
import {
  GENESIS,
  PRO_TX,
  OLD_NEVM,
  PAYOUT,
  previousTransaction,
} from './fixture.mjs';

const privateKey = (n) => n.toString(16).padStart(64, '0');
const network = { bech32Hrp: 'tsys', pubKeyHash: 65, scriptHash: 196 };
const funding = previousTransaction();
const inputs = [{ txid: decodeSentryTransaction(funding).txid, vout: 0 }];
const outputs = [{ valueSatoshis: '998000', scriptHex: PAYOUT }];

async function fixture() {
  const collateralKey = await importSentryAuthorityKey(
    'collateral',
    'secp256k1',
    privateKey(2)
  );
  const ownerKey = await importSentryAuthorityKey(
    'owner',
    'secp256k1',
    privateKey(3)
  );
  const votingKey = await importSentryAuthorityKey(
    'voting',
    'secp256k1',
    privateKey(4)
  );
  const operatorKey = await importSentryAuthorityKey(
    'operator',
    'bls-basic',
    privateKey(1)
  );
  const collateral = hex(
    encodeTransaction({
      version: 2,
      lockTime: 0,
      inputs: [
        {
          txid: '00'.repeat(32),
          vout: 0xffffffff,
          sequence: 0xffffffff,
          scriptHex: '0102',
          witness: [],
        },
      ],
      outputs: [
        {
          valueSatoshis: '10000000000000',
          scriptHex: '0014' + sentryKeyId(collateralKey.publicKey),
        },
      ],
    })
  );
  const chain = { genesisHash: GENESIS, era: 'legacy-v3' };
  const node = {
    proTxHash: PRO_TX,
    operatorPublicKey: operatorKey.publicKey,
    service: '127.0.0.1:18367',
    operatorPayoutScript: PAYOUT,
    nevmAddress: OLD_NEVM,
    ownerKeyId: sentryKeyId(ownerKey.publicKey),
    votingKeyId: sentryKeyId(votingKey.publicKey),
    payoutScript: PAYOUT,
    collateralOutpoint: {
      txid: decodeSentryTransaction(collateral).txid,
      vout: 0,
    },
  };
  const context = {
    chain,
    network,
    shrincsOwnerReleaseProfile,
    node,
    previousTransactions: [funding],
    registeredCollateralTransactionHex: collateral,
    maxFeeSatoshis: '10000',
    registration: {
      collateralTransactionHex: collateral,
      collateralVout: 0,
      requiredCollateralSatoshis: '10000000000000',
    },
  };
  return {
    collateralKey,
    ownerKey,
    votingKey,
    operatorKey,
    collateral,
    chain,
    node,
    context,
  };
}

test('legacy existing-collateral registration binds message to actual payload and never spends collateral', async () => {
  const f = await fixture();
  const req = buildSentryRegistration({
    chain: f.chain,
    inputs,
    outputs,
    collateralOutpoint: f.node.collateralOutpoint,
    service: f.node.service,
    ownerKeyId: f.node.ownerKeyId,
    votingKeyId: f.node.votingKeyId,
    operatorPublicKey: f.operatorKey.publicKey,
    payoutScript: PAYOUT,
    operatorRewardBasisPoints: 250,
  });
  const feeSigned = decodeSentryTransaction(req.transactionHex);
  feeSigned.inputs[0].witness = Array(14).fill('00'.repeat(7856));
  const transactionHex = hex(encodeTransaction(feeSigned));
  assert.equal(validateSentryManagementRequest({ ...req, transactionHex }).transactionHex, transactionHex);
  const review = reviewSentryManagementOperation(req, f.context);
  assert.equal(review.authorizations[0].role, 'collateral');
  assert.equal(review.fields.collateralSatoshis, '10000000000000');
  assert.match(
    review.fields.collateralSigningMessage,
    /^tsys1.+\|250\|tsys1.+\|tsys1.+\|[0-9a-f]{64}$/
  );
  await assert.rejects(
    signSentryManagementOperation(req, f.context, f.ownerKey),
    /exact required/
  );
  const signed = await signSentryManagementOperation(
    req,
    f.context,
    f.collateralKey
  );
  assert.equal(signed.complete, true);
  const candidate = { ...req, transactionHex: signed.transactionHex };
  assert.equal(
    await verifySentryManagementOperation(candidate, f.context),
    true
  );
  assert.equal(matchesSentryManagementIntent(req, candidate), true);
  const historical = decodeSentryTransaction(f.collateral);
  const raw = encodeTransaction({
    ...historical,
    outputs: [
      ...Array(256).fill({ valueSatoshis: '1', scriptHex: PAYOUT }),
      historical.outputs[0],
    ],
  });
  const batchOutpoint = { txid: displayHash(hash256(raw)), vout: 256 };
  const batchRegistration = buildSentryRegistration({
    chain: f.chain,
    inputs,
    outputs,
    collateralOutpoint: batchOutpoint,
    service: f.node.service,
    ownerKeyId: f.node.ownerKeyId,
    votingKeyId: f.node.votingKeyId,
    operatorPublicKey: f.operatorKey.publicKey,
    payoutScript: PAYOUT,
    operatorRewardBasisPoints: 250,
  });
  const batchContext = {
    ...f.context,
    registration: {
      ...f.context.registration,
      collateralVout: 256,
      collateralTransactionHex: hex(raw),
    },
  };
  assert.equal(
    (
      await signSentryManagementOperation(
        batchRegistration,
        batchContext,
        f.collateralKey
      )
    ).complete,
    true
  );
  assert.throws(
    () =>
      reviewSentryManagementOperation(req, {
        ...f.context,
        registration: {
          ...f.context.registration,
          requiredCollateralSatoshis: '1',
        },
      }),
    /collateral amount/
  );
});

test('legacy registrar owner authorizes operator/voting/payout changes; operator cannot', async () => {
  const f = await fixture();
  const req = buildSentryRegistrarUpdate({
    chain: f.chain,
    node: f.node,
    inputs,
    outputs,
    operatorPublicKey: (
      await importSentryAuthorityKey('operator', 'bls-basic', privateKey(5))
    ).publicKey,
    votingKeyId: '56'.repeat(20),
    payoutScript: '0014' + '67'.repeat(20),
  });
  const review = reviewSentryManagementOperation(req, f.context);
  assert.equal(review.authorizations[0].role, 'owner');
  assert.equal(review.fields.votingKeyId, '56'.repeat(20));
  await assert.rejects(
    signSentryManagementOperation(req, f.context, f.operatorKey),
    /exact required/
  );
  const signed = await signSentryManagementOperation(
    req,
    f.context,
    f.ownerKey
  );
  assert.equal(signed.complete, true);
  const candidate = { ...req, transactionHex: signed.transactionHex };
  assert.equal(
    await verifySentryManagementOperation(candidate, f.context),
    true
  );
  const tx = decodeSentryTransaction(candidate.transactionHex);
  tx.outputs[0].scriptHex = '0014' + 'ab'.repeat(20);
  assert.equal(
    matchesSentryManagementIntent(req, {
      ...candidate,
      transactionHex: hex(encodeTransaction(tx)),
    }),
    false
  );
});

test('registration and registrar payouts require an active P2MR preparation phase', async () => {
  const f = await fixture();
  const p2mrPayout = '5220' + '91'.repeat(32);
  for (const [build, key] of [
    [
      (payoutScript) =>
        buildSentryRegistration({
          chain: f.chain,
          inputs,
          outputs,
          collateralOutpoint: f.node.collateralOutpoint,
          service: f.node.service,
          ownerKeyId: f.node.ownerKeyId,
          votingKeyId: f.node.votingKeyId,
          operatorPublicKey: f.operatorKey.publicKey,
          operatorRewardBasisPoints: 0,
          payoutScript,
        }),
      f.collateralKey,
    ],
    [
      (payoutScript) =>
        buildSentryRegistrarUpdate({
          chain: f.chain,
          node: f.node,
          inputs,
          outputs,
          payoutScript,
        }),
      f.ownerKey,
    ],
  ]) {
    const request = build(p2mrPayout);
    const withRegisteredPayout = {
      ...f.context,
      node: { ...f.context.node, payoutScript: p2mrPayout },
      allowOwnerPreparation: false,
    };
    if (request.operation === 'updateRegistrar') {
      assert.equal(
        reviewSentryManagementOperation(request, withRegisteredPayout)
          .authorizations.length,
        1
      );
    } else {
      assert.throws(
        () => reviewSentryManagementOperation(request, withRegisteredPayout),
        { code: 'P2MR_PAYOUT_INACTIVE' }
      );
    }
    assert.throws(() => reviewSentryManagementOperation(request, f.context), {
      code: 'P2MR_PAYOUT_INACTIVE',
    });
    await assert.rejects(
      signSentryManagementOperation(
        request,
        { ...f.context, allowOwnerPreparation: false },
        key
      ),
      { code: 'P2MR_PAYOUT_INACTIVE' }
    );
    assert.equal(
      reviewSentryManagementOperation(build(PAYOUT), f.context).authorizations
        .length,
      1
    );
    assert.equal(
      (
        await signSentryManagementOperation(
          request,
          { ...f.context, allowOwnerPreparation: true },
          key
        )
      ).complete,
      true
    );
  }
});

test('legacy revocation requires operator authority and constrains revocation reason', async () => {
  const f = await fixture();
  const req = buildSentryRevocation({
    chain: f.chain,
    node: f.node,
    inputs,
    outputs,
    reason: 2,
  });
  assert.equal(
    reviewSentryManagementOperation(req, f.context).fields.reason,
    '2'
  );
  await assert.rejects(
    signSentryManagementOperation(req, f.context, f.ownerKey),
    /exact required/
  );
  const signed = await signSentryManagementOperation(
    req,
    f.context,
    f.operatorKey
  );
  assert.equal(signed.complete, true);
  assert.equal(
    await verifySentryManagementOperation(
      { ...req, transactionHex: signed.transactionHex },
      f.context
    ),
    true
  );
  assert.throws(
    () =>
      buildSentryRevocation({
        chain: f.chain,
        node: f.node,
        inputs,
        outputs,
        reason: 4,
      }),
    /reason/
  );
});

test(
  'PQ registrar verifies the active owner and signs a successor root; PQ revocation uses registered operator record',
  { timeout: 120_000 },
  async () => {
    const f = await fixture();
    const vector = JSON.parse(
      readFileSync(
        new URL('./fixtures/core-vectors.json', import.meta.url),
        'utf8'
      )
    ).pq;
    const owner = await importSentryAuthorityKey(
      'owner',
      'shrincs-sha256',
      vector.seed, undefined, GENESIS
    );
    const op = await importSentryAuthorityKey('operator', 'shrincs-sha256', vector.seed, undefined, GENESIS);
    const chain = { ...f.chain, era: 'pq-v4' };
    const pqRecord = {
      version: 2,
      profile: 1,
      keyVersion: 1,
      publicKey: op.publicKey,
      childKeyCommitmentHex: vector.childKeyCommitmentHex,
      activatedHeight: 1440,
    };
    const node = {
      ...f.node,
      operatorPublicKey: op.publicKey,
      globalKeyVersion: 1,
      pqRecord,
      pqOwnerRecord: {
        commitment: sentryP2MRRoot(chain.genesisHash, 'owner', owner.publicKey),
        keyVersion: 1,
        activatedHeight: 100,
      },
      pqVotingCommitment: '67'.repeat(32),
    };
    const context = { ...f.context, chain, node, shrincsOwnerReleaseProfile };
    const req = buildSentryRegistrarUpdate({
      chain,
      node,
      inputs,
      outputs,
      pqOwnerOpening: owner.publicKey,
      pqOwnerCommitment: 'aa'.repeat(32),
      pqVotingCommitment: '78'.repeat(32),
    });
    const review = reviewSentryManagementOperation(req, context);
    assert.deepEqual(
      review.authorizations.map((a) => a.id),
      ['owner']
    );
    const last = await signWithOwner(req, context, owner);
    assert.throws(
      () =>
        reviewSentryManagementOperation(req, {
          ...context,
          node: {
            ...node,
            pqOwnerRecord: {
              ...node.pqOwnerRecord,
              commitment: sentryP2MRRoot(
                chain.genesisHash,
                'voting',
                owner.publicKey
              ),
            },
          },
        }),
      /does not match/
    );
    assert.equal(last.complete, true);
    assert.equal(
      await verifySentryManagementOperation(
        { ...req, transactionHex: last.transactionHex },
        context
      ),
      true
    );
    const wrongVersion = {
      ...context,
      node: {
        ...node,
        pqOwnerRecord: { ...node.pqOwnerRecord, keyVersion: 2 },
      },
    };
    assert.throws(
      () => reviewSentryManagementOperation(req, wrongVersion),
      /currently enrolled owner/
    );
    const revoke = buildSentryRevocation({
      chain,
      node,
      inputs,
      outputs,
      reason: 1,
    });
    const revoked = await signSentryManagementOperation(revoke, context, op);
    assert.equal(revoked.complete, true);
    const p = managementPayload(revoked.transactionHex).payload;
    p.reason = 0;
    const tx = decodeSentryTransaction(revoked.transactionHex);
    const { opReturn } = await import('../dist/codec.js');
    tx.outputs[1].scriptHex = hex(opReturn(managementPayloadBytes(p)));
    assert.equal(
      await verifySentryManagementOperation(
        { ...revoke, transactionHex: hex(encodeTransaction(tx)) },
        context
      ),
      false
    );
  }
);

test('key roles and algorithm imports are not interchangeable', async () => {
  await assert.rejects(
    importSentryAuthorityKey('owner', 'bls-basic', privateKey(1)),
    /role/
  );
  await assert.rejects(
    importSentryAuthorityKey(
      'collateral',
      'shrincs-sha256',
      '00'.repeat(63)
    ),
    /48 bytes|role/
  );
  await assert.rejects(
    importSentryAuthorityKey('operator', 'secp256k1', privateKey(1)),
    /role/
  );
});

test(
  'PQ operator enrollment is owner plus new-key proof and validates child commitment',
  { timeout: 120_000 },
  async () => {
    const f = await fixture();
    const vector = JSON.parse(
      readFileSync(
        new URL('./fixtures/core-vectors.json', import.meta.url),
        'utf8'
      )
    ).pq;
    const operator = await importSentryAuthorityKey(
      'operator',
      'shrincs-sha256',
      vector.seed, undefined, GENESIS
    );
    const chain = f.chain;
    const candidate = {
      version: 2,
      profile: 1,
      keyVersion: 1,
      publicKey: operator.publicKey,
      childKeyCommitmentHex: vector.childKeyCommitmentHex,
      activatedHeight: 0,
    };
    const context = { ...f.context, chain, allowOperatorPreparation: true };
    const req = buildSentryOperatorUpdate({
      chain,
      node: f.node,
      inputs,
      outputs,
      mode: 'initial',
      candidate,
    });
    assert.deepEqual(
      reviewSentryManagementOperation(req, context).authorizations.map(
        (a) => a.id
      ),
      ['owner', 'newOperator']
    );
    const ownerSigned = await signSentryManagementOperation(
      req,
      context,
      f.ownerKey
    );
    assert.equal(ownerSigned.complete, false);
    const opSigned = await signSentryManagementOperation(
      { ...req, transactionHex: ownerSigned.transactionHex },
      context,
      operator
    );
    assert.equal(opSigned.complete, true);
    assert.equal(
      await verifySentryManagementOperation(
        { ...req, transactionHex: opSigned.transactionHex },
        context
      ),
      true
    );
    assert.equal(
      matchesSentryManagementIntent(req, {
        ...req,
        transactionHex: opSigned.transactionHex,
      }),
      true
    );
    const premature = { ...req, chain: f.chain };
    assert.throws(
      () => reviewSentryManagementOperation(premature, f.context),
      /preparation/
    );
    assert.equal(
      reviewSentryManagementOperation(premature, {
        ...f.context,
        allowOperatorPreparation: true,
      }).authorizations.length,
      2
    );
    const bad = buildSentryOperatorUpdate({
      chain,
      node: f.node,
      inputs,
      outputs,
      mode: 'initial',
      candidate: { ...candidate, keyVersion: 2 },
    });
    assert.throws(
      () => reviewSentryManagementOperation(bad, context),
      /version and generation one/
    );
    const activeNode = {
      ...f.node,
      operatorPublicKey: operator.publicKey,
      globalKeyVersion: 1,
      pqRecord: { ...candidate, activatedHeight: 1440 },
    };
    const nextCandidate = {
      ...candidate,
      keyVersion: 2,
      publicKey: '89'.repeat(48),
    };
    const active = { ...chain, era: 'pq-v4' };
    for (const mode of ['initial', 'rotate']) {
      assert.throws(
        () =>
          buildSentryOperatorUpdate({
            chain: active,
            node: activeNode,
            inputs,
            outputs,
            mode,
            candidate: nextCandidate,
          }),
        /Enroll a PQ owner/
      );
      const prepared = buildSentryOperatorUpdate({
        chain,
        node: activeNode,
        inputs,
        outputs,
        mode,
        candidate: nextCandidate,
      });
      assert.throws(
        () =>
          reviewSentryManagementOperation(
            { ...prepared, chain: active },
            {
              ...context,
              chain: active,
              node: activeNode,
            }
          ),
        /Enroll a PQ owner/
      );
    }
    assert.throws(
      () =>
        buildSentryRevocation({
          chain: active,
          node: activeNode,
          inputs,
          outputs,
          reason: 2,
        }),
      /Enroll a PQ owner/
    );
  }
);

test('owner enrollment preparation cannot change payout, voting or operator before activation', async () => {
  const f = await fixture();
  const ownerPublicKey = 'aa'.repeat(32);
  const request = buildSentryRegistrarUpdate({
    chain: f.chain,
    node: f.node,
    inputs,
    outputs,
    ownerPreparation: true,
    pqOwnerCommitment: ownerPublicKey,
  });
  assert.throws(
    () => reviewSentryManagementOperation(request, f.context),
    /preparation/
  );
  const context = { ...f.context, allowOwnerPreparation: true };
  assert.deepEqual(
    reviewSentryManagementOperation(request, context).authorizations.map(
      (a) => a.id
    ),
    ['owner']
  );
  assert.throws(
    () =>
      buildSentryRegistrarUpdate({
        chain: f.chain,
        node: f.node,
        inputs,
        outputs,
        ownerPreparation: true,
        pqOwnerCommitment: ownerPublicKey,
        payoutScript: '0014' + 'af'.repeat(20),
      }),
    /preserve the payout/
  );
});

test('preparation and first post-fork enrollment preserve existing funding authority, including revocation', async () => {
  const f = await fixture();
  for (const era of ['legacy-v3', 'pq-v4']) {
    const chain = { ...f.chain, era };
    const ownerPreparation = era === 'legacy-v3';
    for (const current of [undefined, '00'.repeat(32), 'bb'.repeat(32)]) {
      const node = { ...f.node, pqVotingCommitment: current };
      const context = {
        ...f.context,
        chain,
        node,
        allowOwnerPreparation: ownerPreparation,
      };
      const options = {
        chain,
        node,
        inputs,
        outputs,
        ownerPreparation,
        pqOwnerCommitment: 'aa'.repeat(32),
      };
      const request = buildSentryRegistrarUpdate(options);
      const review = reviewSentryManagementOperation(request, context);
      assert.equal(
        review.fields.pqVotingCommitment,
        current ?? '00'.repeat(32)
      );
      assert.equal(review.authorizations[0].scheme, 'secp256k1');
      if (era === 'pq-v4' && current === undefined) {
        const signed = await signSentryManagementOperation(
          request,
          context,
          f.ownerKey
        );
        assert.equal(
          await verifySentryManagementOperation(
            { ...request, transactionHex: signed.transactionHex },
            context
          ),
          true
        );
      }
      assert.throws(
        () =>
          buildSentryRegistrarUpdate({
            ...options,
            pqOwnerCommitment: undefined,
          }),
        /install a PQ owner/
      );
      assert.throws(
        () =>
          reviewSentryManagementOperation(request, {
            ...context,
            node: { ...node, payoutScript: '0014' + 'fc'.repeat(20) },
          }),
        /preserve the payout/
      );
      assert.throws(
        () =>
          reviewSentryManagementOperation(request, {
            ...context,
            node: { ...node, votingKeyId: 'fe'.repeat(20) },
          }),
        /existing voter/
      );
      const delegate = 'cc'.repeat(32);
      const firstVotingKey = buildSentryRegistrarUpdate({
        ...options,
        node: { ...node, pqVotingCommitment: undefined },
        pqVotingCommitment: delegate,
      });
      if (current !== undefined) {
        assert.throws(
          () =>
            buildSentryRegistrarUpdate({
              ...options,
              pqVotingCommitment: delegate,
            }),
          /existing voter/
        );
        assert.throws(
          () => reviewSentryManagementOperation(firstVotingKey, context),
          /existing voter/
        );
      } else {
        assert.equal(
          reviewSentryManagementOperation(firstVotingKey, context).fields
            .pqVotingCommitment,
          delegate
        );
      }
    }
  }
});

test('funded P2MR registration requires the wallet-selected collateral script and a separate payout', async () => {
  const f = await fixture();
  const chain = { ...f.chain, era: 'pq-v4' };
  const target =
    '5220' + sentryP2MRRoot(chain.genesisHash, 'collateral', 'a1'.repeat(48));
  const options = {
    chain,
    inputs,
    fundingCollateralKeyCommitment: sentryColdKeyCommitment(
      chain.genesisHash,
      'a1'.repeat(48)
    ),
    outputs: [{ valueSatoshis: '998000', scriptHex: target }],
    collateralOutpoint: { txid: '00'.repeat(32), vout: 0 },
    service: f.node.service,
    pqOwnerCommitment: '11'.repeat(32),
    pqVotingCommitment: '22'.repeat(32),
    operatorRewardBasisPoints: 0,
    payoutScript: PAYOUT,
  };
  const request = buildSentryRegistration(options);
  const ctx = {
    ...f.context,
    chain,
    allowOwnerPreparation: true,
    approvedCollateralScript: target,
    registration: { collateralVout: 0, requiredCollateralSatoshis: '998000' },
  };
  assert.equal(
    reviewSentryManagementOperation(request, ctx).authorizations.length,
    0
  );
  assert.equal(await verifySentryManagementOperation(request, ctx), true);
  assert.throws(
    () =>
      reviewSentryManagementOperation(request, {
        ...ctx,
        allowOwnerPreparation: false,
      }),
    { code: 'P2MR_FUNDING_INACTIVE' }
  );
  assert.throws(
    () =>
      reviewSentryManagementOperation(request, {
        ...ctx,
        approvedCollateralScript: undefined,
      }),
    /locally approved/
  );
  assert.throws(
    () =>
      reviewSentryManagementOperation(
        buildSentryRegistration({ ...options, payoutScript: target }),
        ctx
      ),
    /must be separate/
  );
});

test('rollover binds the registered outpoint, exact collateral amount and approved new P2MR address', async () => {
  const f = await fixture();
  const commitmentRPC = '00010203' + '77'.repeat(28);
  const commitmentRaw = Buffer.from(commitmentRPC, 'hex')
    .reverse()
    .toString('hex');
  const target =
    '5220' +
    sentryCollateralRootFromCommitment(f.chain.genesisHash, commitmentRaw);
  const amount = f.context.registration.requiredCollateralSatoshis;
  const options = {
    chain: f.chain,
    ownerPreparation: true,
    node: f.node,
    inputs: [...inputs, f.node.collateralOutpoint],
    outputs: [...outputs, { valueSatoshis: amount, scriptHex: target }],
    pqOwnerCommitment: '99'.repeat(32),
    collateralRollover: { outputIndex: 1, keyCommitment: commitmentRPC },
  };
  const req = buildSentryRegistrarUpdate(options);
  const ctx = {
    ...f.context,
    previousTransactions: [funding, f.collateral],
    allowOwnerPreparation: true,
    approvedCollateralScript: target,
  };
  assert.equal(
    reviewSentryManagementOperation(req, ctx).fields.collateralSatoshis,
    amount
  );
  assert.equal(
    (await signSentryManagementOperation(req, ctx, f.ownerKey)).complete,
    true
  );
  assert.throws(
    () =>
      reviewSentryManagementOperation(req, {
        ...ctx,
        approvedCollateralScript: PAYOUT,
      }),
    /approved replacement/
  );
  assert.throws(
    () =>
      reviewSentryManagementOperation(
        buildSentryRegistrarUpdate({
          ...options,
          outputs: [
            ...outputs,
            {
              valueSatoshis: (BigInt(amount) - 1n).toString(),
              scriptHex: target,
            },
          ],
        }),
        ctx
      ),
    /entire registered collateral/
  );
  const historical = decodeSentryTransaction(f.collateral);
  const raw = encodeTransaction({
    ...historical,
    outputs: [
      ...Array(256).fill({ valueSatoshis: '1', scriptHex: PAYOUT }),
      historical.outputs[0],
    ],
  });
  const outpoint = { txid: displayHash(hash256(raw)), vout: 256 };
  const node = { ...f.node, collateralOutpoint: outpoint };
  const batchRollover = buildSentryRegistrarUpdate({
    ...options,
    node,
    inputs: [...inputs, outpoint],
  });
  const historyContext = {
    ...ctx,
    node,
    previousTransactions: [funding, hex(raw)],
    registeredCollateralTransactionHex: undefined,
  };
  assert.equal(
    (
      await signSentryManagementOperation(
        batchRollover,
        historyContext,
        f.ownerKey
      )
    ).complete,
    true
  );
});
