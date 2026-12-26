import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { signWithOwner, shrincsOwnerReleaseProfile } from './owner-crypto.mjs';
import { shrincsKeyOrSignature, verifyShrincs } from '../dist/shrincs-verifier.js';
import {
  boundCollateralP2MRRoot,
  boundCollateralSpendLeaf,
  sentryColdKeyCommitment,
  sentryBootstrapOwnerAnchor,
  deriveSentryOwnerKey,
  sentryP2MRRoot,
  sentryCollateralRootFromCommitment,
  buildSentryRegistration,
  getSentryBoundRegistrationColdKeyCommitment,
  getSentryRegistrationColdKeyCommitment,
  validateSentryManagementRequest,
  decodeSentryTransaction,
  isSentryOwnerDraft,
  bindSentryOwnerDraft,
  reviewSentryOwnerDraft,
  reviewSentryManagementOperation,
  verifySentryManagementOperation,
  matchesSentryManagementIntent,
} from '../dist/index.js';
import { encodeTransaction, opReturn } from '../dist/codec.js';
import {
  managementPayload,
  managementPayloadBytes,
} from '../dist/management-codec.js';
import { GENESIS, PAYOUT, previousTransaction } from './fixture.mjs';

const chain = { genesisHash: GENESIS, era: 'pq-v4' };
const network = { bech32Hrp: 'tsys', pubKeyHash: 65, scriptHash: 196 };
const funding = previousTransaction();
const inputs = [{ txid: decodeSentryTransaction(funding).txid, vout: 0 }];
const base = {
  chain,
  inputs,
  outputs: [{ valueSatoshis: '998000', scriptHex: PAYOUT }],
  service: '127.0.0.1:18367',
  payoutScript: PAYOUT,
  operatorRewardBasisPoints: 0,
  pqVotingCommitment: '7a'.repeat(32),
};
const ctx = {
  chain,
  network,
  previousTransactions: [funding],
  maxFeeSatoshis: '10000',
  allowOwnerPreparation: true,
  shrincsOwnerReleaseProfile,
};
const reverse = (h) => Buffer.from(h, 'hex').reverse().toString('hex');
const cold = sentryColdKeyCommitment(GENESIS, 'a8'.repeat(48));

test('bound cold leaf matches the independent TapLeaf/TapBranch vector', () => {
  const args = [
    '00'.repeat(31) + '01',
    reverse('014e0b119da6628916449fab765f9416ddf818527225f4e95cd8221d1597baaa'),
    '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f',
  ];
  assert.equal(boundCollateralSpendLeaf(...args).length, 101);
  assert.equal(
    boundCollateralP2MRRoot(...args),
    '0368911a26601df267966a6d8624bdb3896efe78813c0b436c47bcaab19f0c60'
  );
});
test('blinded external registration signs the actual reviewed transaction and preserves the external coin', async () => {
  const master = '23'.repeat(32) + reverse(GENESIS);
  const owner = await deriveSentryOwnerKey(master);
  const bootstrap = sentryP2MRRoot(GENESIS, 'owner', owner.publicKey);
  const external = previousTransaction(
    '5220' + boundCollateralP2MRRoot(GENESIS, cold, bootstrap)
  );
  const outpoint = { txid: decodeSentryTransaction(external).txid, vout: 0 };
  const context = {
    ...ctx,
    registration: {
      collateralVout: 0,
      collateralTransactionHex: external,
      requiredCollateralSatoshis: '1000000',
    },
  };
  const draft = buildSentryRegistration({
    ...base,
    collateralOutpoint: outpoint,
    boundCollateral: { coldKeyCommitment: cold, bootstrapOwnerRoot: bootstrap },
  });
  assert.equal(isSentryOwnerDraft(draft), true);
  assert.equal(
    reviewSentryOwnerDraft(draft, context).authorizations[0].keyIdentity,
    bootstrap
  );
  assert.equal(draft.transactionHex.includes(owner.publicKey), false);
  const nonce = '11'.repeat(31) + '23';
  const anchor = sentryBootstrapOwnerAnchor(outpoint);
  const dh = (b) =>
    createHash('sha256')
      .update(createHash('sha256').update(b).digest())
      .digest();
  assert.equal(
    anchor,
    dh(Buffer.from(reverse(outpoint.txid) + '00000000', 'hex'))
      .reverse()
      .toString('hex')
  );
  const live = await deriveSentryOwnerKey(master, {
    proTxHash: anchor,
    keyVersion: 1,
    nonce,
  });
  const root = sentryP2MRRoot(GENESIS, 'owner', live.publicKey);
  const fields = {
    pqOwnerOpening: owner.publicKey,
    pqOwnerCommitment: root,
    pqOwnerDerivationNonce: nonce,
  };
  assert.throws(
    () =>
      bindSentryOwnerDraft(draft, context, {
        ...fields,
        pqOwnerCommitment: bootstrap,
      }),
    /separate/
  );
  assert.throws(
    () =>
      reviewSentryOwnerDraft(
        { ...draft, bootstrapOwnerRoot: 'ad'.repeat(32) },
        context
      ),
    /collateral/
  );
  const req = bindSentryOwnerDraft(draft, context, fields),
    result = await signWithOwner(req, context, owner, 'owner');
  const signed = { ...req, transactionHex: result.transactionHex };
  assert.equal(result.complete, true);
  assert.equal(getSentryBoundRegistrationColdKeyCommitment(signed.transactionHex), cold);
  assert.equal(await verifySentryManagementOperation(signed, context), true);
  assert.equal(matchesSentryManagementIntent(draft, signed), true);
  const tx = decodeSentryTransaction(signed.transactionHex);
  for (const change of [
    (t) => t.lockTime++,
    (t) => t.inputs[0].sequence--,
    (t) => (t.outputs[0].valueSatoshis = '997999'),
    (t) => t.outputs.reverse(),
  ]) {
    const modified = structuredClone(tx);
    change(modified);
    const wrong = {
      ...signed,
      transactionHex: Buffer.from(encodeTransaction(modified)).toString('hex'),
    };
    assert.equal(matchesSentryManagementIntent(draft, wrong), false);
    assert.equal(await verifySentryManagementOperation(wrong, context), false);
  }
});
test('selected registration funding binds the named input and a separate committed cold output', () => {
  const pay = previousTransaction(
    '5220' + sentryP2MRRoot(GENESIS, 'payment', '12'.repeat(48))
  );
  const selected = { txid: decodeSentryTransaction(pay).txid, vout: 0 };
  const target =
    '5220' + sentryCollateralRootFromCommitment(GENESIS, reverse(cold));
  const args = {
    ...base,
    inputs: [selected],
    fundingOutpoint: selected,
    fundingCollateralKeyCommitment: cold,
    collateralOutpoint: { txid: '00'.repeat(32), vout: 0 },
    pqOwnerCommitment: '0a'.repeat(32),
    outputs: [{ valueSatoshis: '998000', scriptHex: target }],
  };
  const context = {
    ...ctx,
    approvedCollateralScript: target,
    previousTransactions: [pay],
    registration: { collateralVout: 0, requiredCollateralSatoshis: '998000' },
  };
  const unset = buildSentryRegistration({...args,service:'0'});
  assert.equal(reviewSentryManagementOperation(unset,context).fields.service,'::');
  assert.throws(()=>buildSentryRegistration({...args,service:'127.0.0.1:0'}),/service port/);
  const req = buildSentryRegistration(args);
  assert.equal(getSentryBoundRegistrationColdKeyCommitment(req.transactionHex), undefined);
  assert.equal(
    reviewSentryManagementOperation(req, context).fields
      .selectedFundingOutpoint,
    selected.txid + ':0'
  );
  assert.throws(
    () => buildSentryRegistration({ ...args, inputs }),
    /selected funding output/
  );
  assert.throws(
    () =>
      buildSentryRegistration({
        ...args,
        fundingCollateralKeyCommitment: undefined,
      }),
    /cold commitment/
  );
  assert.throws(
    () =>
      reviewSentryManagementOperation(
        { ...req, fundingCollateralKeyCommitment: '18'.repeat(32) },
        context
      ),
    /cold collateral/
  );
});
test('ordinary and selected funded collateral authenticate the Core mode-4 commitment and designated output', () => {
  const commitment = Array.from({ length: 32 }, (_, i) =>
    (i + 1).toString(16).padStart(2, '0')
  ).join('');
  const target =
    '5220' + sentryCollateralRootFromCommitment(GENESIS, reverse(commitment));
  const ordinary = {
    ...base,
    fundingCollateralKeyCommitment: commitment,
    collateralOutpoint: { txid: '00'.repeat(32), vout: 0 },
    pqOwnerCommitment: '16'.repeat(32),
    outputs: [{ valueSatoshis: '998000', scriptHex: target }],
  };
  const request = buildSentryRegistration(ordinary);
  const context = {
    ...ctx,
    approvedCollateralScript: target,
    registration: { requiredCollateralSatoshis: '998000', collateralVout: 0 },
  };
  const { payload, outputIndex, tx } = managementPayload(
    request.transactionHex,
    'register'
  );
  const raw = managementPayloadBytes(payload);
  assert.equal(Buffer.from(raw.subarray(0, 6)).toString('hex'), '030000000400');
  assert.equal(
    Buffer.from(raw.subarray(-33)).toString('hex'),
    reverse(commitment) + '00'
  );
  assert.equal(
    getSentryRegistrationColdKeyCommitment(request.transactionHex, GENESIS),
    commitment
  );
  assert.equal(
    reviewSentryManagementOperation(request, context).fields
      .fundingCollateralKeyCommitment,
    commitment
  );
  const { fundingCollateralKeyCommitment: ignored, ...wireOnly } = request;
  assert.equal(
    validateSentryManagementRequest(wireOnly).fundingCollateralKeyCommitment,
    commitment
  );
  assert.throws(
    () =>
      getSentryRegistrationColdKeyCommitment(
        request.transactionHex,
        '41'.repeat(32)
      ),
    /committed cold/
  );
  assert.throws(
    () =>
      buildSentryRegistration({
        ...ordinary,
        fundingCollateralKeyCommitment: undefined,
      }),
    /cold commitment/
  );
  assert.throws(
    () =>
      buildSentryRegistration({
        ...ordinary,
        fundingCollateralKeyCommitment: reverse(commitment),
      }),
    /committed cold/
  );
  assert.throws(
    () => buildSentryRegistration({ ...ordinary, payoutScript: target }),
    /must be separate/
  );
  assert.throws(
    () =>
      buildSentryRegistration({
        ...ordinary,
        pqOwnerCommitment: target.slice(4),
      }),
    /must be separate/
  );
  const replace = (changed, outputs = tx.outputs) =>
    Buffer.from(
      encodeTransaction({
        ...tx,
        outputs: outputs.map((o, i) =>
          i === outputIndex
            ? {
                ...o,
                scriptHex: Buffer.from(
                  opReturn(managementPayloadBytes(changed))
                ).toString('hex'),
              }
            : o
        ),
      })
    ).toString('hex');
  assert.throws(
    () =>
      validateSentryManagementRequest({
        ...request,
        transactionHex: replace({
          ...payload,
          fundingCollateralKeyCommitment: undefined,
        }),
      }),
    /Unknown node type or mode/
  );
  assert.throws(
    () =>
      getSentryRegistrationColdKeyCommitment(
        replace({
          ...payload,
          fundingCollateralKeyCommitment: new Uint8Array(32),
        }),
        GENESIS
      ),
    /cold commitment/
  );
  assert.throws(
    () =>
      getSentryRegistrationColdKeyCommitment(
        replace({ ...payload, collateralTxid: '39'.repeat(32) }),
        GENESIS
      ),
    /funded registration mode/
  );
  assert.throws(
    () =>
      getSentryRegistrationColdKeyCommitment(
        replace({ ...payload, primarySignature: new Uint8Array(1) }),
        GENESIS
      ),
    /registration keys/
  );
  const wrongOutputs = tx.outputs.map((o, i) =>
    i === 0 ? { ...o, scriptHex: PAYOUT } : o
  );
  assert.throws(
    () =>
      getSentryRegistrationColdKeyCommitment(
        replace(payload, wrongOutputs),
        GENESIS
      ),
    /funded registration mode/
  );
  const old = previousTransaction(target);
  const recycled = buildSentryRegistration({
    ...ordinary,
    inputs: [{ txid: decodeSentryTransaction(old).txid, vout: 0 }],
  });
  assert.throws(
    () =>
      reviewSentryManagementOperation(recycled, {
        ...context,
        previousTransactions: [old],
      }),
    /fresh cold/
  );
});

test('verified Core bound key backup retains the bootstrap root and produces the cold spend witness', async () => {
  const {
    boundCollateralDescriptorFromBackup,
    signBoundCollateralSpendDigest,
  } = await import('../dist/index.js');
  const master = Buffer.alloc(32, 5);
  const genesis = Buffer.from(reverse(GENESIS), 'hex');
  const seed = createHmac('sha512', master).update('SYS_WALLET_SHRINCS_COLD_V1').update(genesis).digest().subarray(0, 48);
  const publicKey = await shrincsKeyOrSignature('collateral', seed);
  const bootstrapOwnerRoot = '03'.repeat(32);
  const bytes = Buffer.concat([
    Buffer.from('5350514b020204', 'hex'),
    publicKey, master, genesis,
    Buffer.from(bootstrapOwnerRoot, 'hex'),
  ]);
  const checksum = createHash('sha256')
    .update(createHash('sha256').update(bytes).digest())
    .digest()
    .subarray(0, 4);
  const backup =
    'syspqkey2:' + Buffer.concat([bytes, checksum]).toString('hex');
  const desc = await boundCollateralDescriptorFromBackup(
    backup,
    GENESIS,
    'tsys'
  );
  assert.equal(desc.bootstrapOwnerRoot, bootstrapOwnerRoot);
  const digest = '10'.repeat(32);
  const { witness } = await signBoundCollateralSpendDigest(
    backup,
    GENESIS,
    'tsys',
    digest,
    desc.address
  );
  assert.deepEqual(
    witness.map((i) => i.length / 2),
    [5777, 48, 101, 33]
  );
  const args = [publicKey, Buffer.from(digest, 'hex'), Buffer.from(witness[0], 'hex')];
  assert.equal(await verifyShrincs('collateral', ...args), true);
  assert.equal(await verifyShrincs('voting', ...args), false);
  assert.equal(await verifyShrincs('owner', ...args), false);
  await assert.rejects(boundCollateralDescriptorFromBackup(backup, '44'.repeat(32), 'tsys'));
  await assert.rejects(
    signBoundCollateralSpendDigest(
      backup,
      GENESIS,
      'sys',
      digest,
      desc.address
    ),
    /does not match/
  );
  await assert.rejects(
    boundCollateralDescriptorFromBackup(
      backup.replace('5350514b020204', '5350514b020208'),
      GENESIS,
      'tsys'
    ),
    /Invalid/
  );
});

test('the mined Core registration opens a valid compact owner proof without enabling regtest wallet signing', async () => {
  const {readFileSync}=await import('node:fs');
  const fixture=JSON.parse(readFileSync(new URL('./fixtures/bound-registration-core.json',import.meta.url)));
  const chain={genesisHash:fixture.genesisHash,era:'pq-v4'};
  const request={version:1,operation:'register',chain,transactionHex:fixture.signedHex};
  const context={chain,network:{bech32Hrp:'bcrt',pubKeyHash:111,scriptHash:196},previousTransactions:fixture.previousTransactions,
    allowOwnerPreparation:true,maxFeeSatoshis:'166020', registration:{collateralVout:fixture.collateralVout,collateralTransactionHex:fixture.collateralParentHex,
      requiredCollateralSatoshis:fixture.requiredCollateralSatoshis}};
  const { payload } = managementPayload(request.transactionHex, 'register');
  assert.equal(payload.ownerLeafVersion, 0xc6);
  assert.equal(payload.primarySignature.length, 548);
  assert.equal(await verifyShrincs('owner', payload.boundCollateral.opening, Buffer.from(reverse(fixture.authorizationHash), 'hex'), payload.primarySignature), true);
  assert.throws(() => reviewSentryManagementOperation(request, context));
  assert.equal(await verifySentryManagementOperation(request, context), false);
});

test('cold backup import preserves the exact Core collateral leaf and signs only that funding address', async () => {
  const { importSentryCollateralBackup, boundCollateralDescriptorFromBackup, shrincsCollateralOpening,
    sentryP2MRAddress, sentryP2MRRoot, signSentryCollateralSpendDigest } = await import('../dist/index.js');
  const master = Buffer.alloc(32, 21);
  const genesis = Buffer.from(reverse(GENESIS), 'hex');
  const seed = createHmac('sha512', master).update('SYS_WALLET_SHRINCS_COLD_V1').update(genesis).digest().subarray(0, 48);
  const pub = await shrincsKeyOrSignature('collateral', seed);
  const encode = (extra, role = 4) => {
    const bytes = Buffer.concat([Buffer.from('5350514b0202', 'hex'), Buffer.of(role), pub, master, genesis, extra]);
    const check = createHash('sha256').update(createHash('sha256').update(bytes).digest()).digest().subarray(0, 4);
    return 'syspqkey2:' + Buffer.concat([bytes, check]).toString('hex');
  };
  for (const binding of [Buffer.alloc(0), Buffer.alloc(32, 22)]) {
    const backup = encode(binding);
    const key = await importSentryCollateralBackup(backup, GENESIS);
    assert.equal(key.bootstrapOwnerRoot, binding.toString('hex') || undefined);
    const opening = shrincsCollateralOpening(GENESIS, key.publicKey, key.bootstrapOwnerRoot);
    const address = sentryP2MRAddress(opening.root, 'tsys');
    if (binding.length) assert.equal(address, (await boundCollateralDescriptorFromBackup(backup, GENESIS, 'tsys')).address);
    else {
      assert.equal(opening.root, sentryP2MRRoot(GENESIS, 'collateral', key.publicKey));
      await assert.rejects(boundCollateralDescriptorFromBackup(backup, GENESIS, 'tsys'));
    }
    const digest = Buffer.alloc(32, 7);
    const sign = (k, to = address) => signSentryCollateralSpendDigest(k, GENESIS, 'tsys', digest.toString('hex'), to);
    const { witness } = await sign(key);
    assert.deepEqual(witness.map(p => p.length / 2), [5777, 48, binding.length ? 101 : 67, 33]);
    assert.equal(witness[2], opening.leafScript);
    assert.equal(await verifyShrincs('collateral', pub, digest, Buffer.from(witness[0], 'hex')), true);
    await assert.rejects(sign(key, sentryP2MRAddress(opening.root, 'sys')));
    await assert.rejects(sign({ ...key, bootstrapOwnerRoot: '1a'.repeat(32) }));
    await assert.rejects(sign({ ...key, role: 'voting' }));
    await assert.rejects(sign({ ...key, secretKey: '11'.repeat(48) }));
    await assert.rejects(importSentryCollateralBackup(backup, '33'.repeat(32)));
    await assert.rejects(importSentryCollateralBackup(encode(binding, 1), GENESIS));
    await assert.rejects(importSentryCollateralBackup(backup.slice(0, -2) + (backup.endsWith('00') ? '01' : '00'), GENESIS));
  }
  await assert.rejects(importSentryCollateralBackup(encode(Buffer.alloc(32)), GENESIS));
  await assert.rejects(importSentryCollateralBackup(encode(Buffer.alloc(31)), GENESIS));
});
