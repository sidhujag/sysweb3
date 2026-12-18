import { ripemd160 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  findSentryCollateralOutput,
  readSentryCollateralOutput,
} from './historical-outputs.js';

import {
  concat,
  displayHash,
  fail,
  fromHex,
  hash256,
  hashBytes,
  hex,
  integerBytes,
  nonzero,
  vector,
} from './bytes.js';
import {
  decodeSentryTransaction,
  encodeTransaction,
  opReturn,
  validateOwnerRecord,
} from './codec.js';
import {
  MANAGEMENT_TX_VERSION,
  P2MR_OWNER_AUTHORITY,
  managementPayload,
  managementPayloadBytes,
  requiresShrincsOwner,
  isEnrolledOwnerPayload,
  isSentryOwnerDraft,
  validateSentryOwnerDraft,
  validateRegistrarEnrollment,
  registrationMessage,
  registrationMessageDigest,
  scriptAddress,
  validateSentryManagementRequest,
  type ManagementPayload,
} from './management-codec.js';
import {
  SENTRY_SHRINCS_OWNER_SUITE,
  SENTRY_SHRINCS_OWNER_CONTEXT,
  shrincsOwnerKeyPaysTo,
  boundCollateralP2MRRoot,
  sentryColdKeyCommitment,
  sentryCollateralRootFromCommitment,
  sentryP2MRAddress,
  sentryP2MRRoot,
} from './p2mr.js';
import {
  checkP2MRActivation,
  checkPaymentPayoutKey,
  reviewFunding,
  serializePQRecord,
} from './review.js';
import { importSentryOperatorKey } from './signing.js';

import type {
  SentryAuthorityKey,
  SentryAuthorityRole,
  SentryShrincsOwnerCrypto,
  SentryAuthorityScheme,
  SentryManagementContext,
  SentryManagementRequest,
  SentryManagementResponse,
  SentryManagementReview,
  SentryRequiredAuthorization,
  SentryOwnerOpening,
} from './management-types.js';

export function sentryKeyId(publicKeyHex: string): string {
  return hex(ripemd160(sha256(fromHex(publicKeyHex, 'public key'))));
}

export async function importSentryAuthorityKey(
  role: SentryAuthorityRole,
  scheme: SentryAuthorityScheme,
  secretKeyHex: string,
  crypto?: SentryShrincsOwnerCrypto,
  genesisHash?: string
): Promise<SentryAuthorityKey> {
  if (
    !['owner', 'operator', 'collateral', 'voting'].includes(role) ||
    (role === 'operator' && scheme === 'secp256k1') ||
    (role !== 'operator' && scheme === 'bls-basic')
  )
    fail('INVALID_KEY_ROLE', 'Key scheme cannot authorize this node role');
  if (role === 'operator' && scheme !== 'secp256k1')
    return { ...(await importSentryOperatorKey(scheme, secretKeyHex, genesisHash)), role };
  if (scheme === 'shrincs-sha256' && role !== 'operator') {
    const seed = fromHex(secretKeyHex, 'SHRINCS seed', 48);
    try {
      const publicKey = role === 'owner' && crypto ? await crypto.derivePublicKey(seed) :
        await (await import('./shrincs-verifier.js')).shrincsKeyOrSignature(role, seed);
      if (publicKey.length !== 48 || !nonzero(publicKey)) fail('INVALID_KEY', 'Invalid SHRINCS key');
      return { role, scheme, publicKey: hex(publicKey), secretKey: hex(seed) };
    } finally {
      seed.fill(0);
    }
  }
  if (scheme !== 'secp256k1') fail('UNSUPPORTED_SCHEME', 'Unsupported Sentry authority scheme');
  const secret = fromHex(secretKeyHex, 'secp256k1 key', 32);
  try {
    const { deriveSentryClassicalPublicKey } = await import(
      './classical-public-key.js'
    );
    const publicKey = await deriveSentryClassicalPublicKey(scheme, secret);
    return { role, scheme, publicKey: hex(publicKey), secretKey: hex(secret) };
  } catch {
    return fail('INVALID_SECRET_KEY', 'Invalid node authority key');
  } finally {
    secret.fill(0);
  }
}

export function ownerDigest(
  p: ManagementPayload,
  context: SentryManagementContext
): Uint8Array {
  if (p.kind !== 'updateRegistrar')
    fail('UNSUPPORTED_OPERATION', 'Expected an owner registrar update');
  const domain = 'SYS_PQ_OWNER_REGISTRAR_V1';
  return hash256(
    concat(
      vector(new TextEncoder().encode(domain)),
      hashBytes(context.chain.genesisHash),
      integerBytes(MANAGEMENT_TX_VERSION[p.kind], 4),
      hash256(managementPayloadBytes(p, true))
    )
  );
}

type CollateralProtectedPayload = Extract<
  ManagementPayload,
  { kind: 'updateRegistrar' } | { kind: 'registerOperator' | 'rotateOperator' }
>;

function requiresRegisteredCollateral(
  p: ManagementPayload
): p is CollateralProtectedPayload {
  return (
    p.kind === 'registerOperator' ||
    p.kind === 'rotateOperator' ||
    (p.kind === 'updateRegistrar' && p.version === 3)
  );
}

function checkRegisteredCollateral(
  context: SentryManagementContext,
  p: CollateralProtectedPayload
) {
  const outpoint = context.node?.collateralOutpoint;
  if (!outpoint)
    fail(
      'MISSING_COLLATERAL',
      'The registered collateral outpoint is required'
    );
  const supplied = context.registeredCollateralTransactionHex;
  const output =
    supplied !== undefined
      ? readSentryCollateralOutput(supplied, outpoint)
      : findSentryCollateralOutput(context.previousTransactions, outpoint);
  if (!output)
    fail(
      'MISSING_COLLATERAL',
      'The registered collateral transaction is required'
    );
  const script = output.scriptHex;
  const binding = context.node?.boundCollateral;
  if (
    binding &&
    script !==
      '5220' +
        boundCollateralP2MRRoot(
          context.chain.genesisHash,
          binding.coldKeyCommitment,
          binding.bootstrapOwnerRoot
        )
  )
    fail(
      'COLLATERAL_MISMATCH',
      'Bound collateral descriptor does not match its registered output'
    );
  if (/^5220[0-9a-f]{64}$/.test(script)) {
    const genesis = context.chain.genesisHash;
    const matchesRoot = (root: Uint8Array) =>
      nonzero(root) && script === '5220' + hex(root);
    if (
      matchesRoot(p.pqOwnerCommitment) ||
      (binding &&
        hex(p.pqOwnerCommitment) ===
          binding.bootstrapOwnerRoot.toLowerCase()) ||
      (nonzero(p.pqOwnerOpening) &&
        opensCollateral(
          genesis,
          script,
          hex(p.pqOwnerOpening),
          binding?.coldKeyCommitment
        )) ||
      (p.kind === 'updateRegistrar'
        ? matchesRoot(p.pqVotingCommitment) || script === hex(p.payoutScript)
        : opensCollateral(
            genesis,
            script,
            p.candidate.publicKey,
            binding?.coldKeyCommitment
          ))
    )
      fail(
        'KEY_REUSE',
        'Management authority or payout would reuse the registered collateral'
      );
  }
  return output;
}

function opensCollateral(
  genesis: string,
  script: string,
  publicKey: string,
  boundColdCommitment?: string
): boolean {
  if (boundColdCommitment)
    return (
      sentryColdKeyCommitment(genesis, publicKey) ===
      boundColdCommitment.toLowerCase()
    );
  return script === '5220' + sentryP2MRRoot(genesis, 'collateral', publicKey);
}

function checkOwnerPayoutKey(suite: number, genesis: string, key: string, ...scripts: string[]): void {
  if (suite !== SENTRY_SHRINCS_OWNER_SUITE) return checkPaymentPayoutKey(genesis, key, ...scripts);
  if (shrincsOwnerKeyPaysTo(genesis, key, ...scripts))
    fail('KEY_REUSE', 'A payment payout cannot use an exposed owner key');
}

function checkOwnerOpening(
  currentRoot: string,
  payload: Extract<
    ManagementPayload,
    | { kind: 'updateRegistrar' }
    | { kind: 'registerOperator' | 'rotateOperator' }
  >,
  genesisHash: string,
  votingCommitment?: string
): void {
  if (
    sentryP2MRRoot(
      genesisHash,
      'owner',
      hex(payload.pqOwnerOpening),
      payload.ownerLeafVersion
    ) !== currentRoot.toLowerCase()
  ) {
    fail('WRONG_KEY', 'Owner opening does not match the registered P2MR root');
  }
  if (
    votingCommitment &&
    sentryP2MRRoot(
      genesisHash,
      'voting',
      hex(payload.pqOwnerOpening)
    ) === votingCommitment.toLowerCase()
  )
    fail(
      'KEY_REUSE',
      'The opened owner key cannot serve as the voting delegate'
    );
  if (
    !nonzero(payload.pqOwnerCommitment) ||
    hex(payload.pqOwnerCommitment) === currentRoot.toLowerCase()
  )
    fail(
      'INVALID_OWNER',
      'The owner must authorize a fresh successor commitment'
    );
}

function addAuth(
  list: SentryRequiredAuthorization[],
  id: SentryRequiredAuthorization['id'],
  role: SentryAuthorityRole,
  scheme: SentryAuthorityScheme,
  keyIdentity: string,
  digest: Uint8Array,
  signature: Uint8Array,
  context?: string
): void {
  fromHex(
    keyIdentity,
    'authorization key identity',
    scheme === 'secp256k1' ? 20 : scheme === 'bls-basic' || (scheme === 'shrincs-sha256' && digest.length > 0) ? 48 : 32
  );
  if (!nonzero(fromHex(keyIdentity)))
    fail('INVALID_KEY', 'Authorization key cannot be empty');
  list.push({
    id,
    role,
    scheme,
    keyIdentity: keyIdentity.toLowerCase(),
    digest: hex(digest),
    context,
    signed: nonzero(signature),
  });
}

export function reviewSentryManagementOperation(
  value: unknown,
  context: SentryManagementContext
): SentryManagementReview {
  return reviewManagement(
    validateSentryManagementRequest(value),
    context,
    false
  );
}
export function reviewSentryOwnerDraft(
  value: unknown,
  context: SentryManagementContext
): SentryManagementReview {
  return reviewManagement(validateSentryOwnerDraft(value), context, true);
}

function reviewManagement(
  request: SentryManagementRequest,
  context: SentryManagementContext,
  ownerDraft: boolean
): SentryManagementReview {
  if (
    request.chain.genesisHash !== context.chain.genesisHash.toLowerCase() ||
    request.chain.era !== context.chain.era
  )
    fail(
      'CHAIN_MISMATCH',
      'Wallet chain/activation state differs from request'
    );
  const owner = context.node?.pqOwnerRecord;
  const tx = decodeSentryTransaction(request.transactionHex);
  const { payload: p, outputIndex } = managementPayload(
    request.transactionHex,
    undefined,
    ownerDraft
  );
  if (requiresShrincsOwner(p)) {
    const profile = context.shrincsOwnerReleaseProfile;
    if (profile?.shrincsOwnerActive !== true || profile.genesisHash !== request.chain.genesisHash ||
        profile.hrp !== context.network.bech32Hrp)
      fail('UNSUPPORTED_ERA', 'Core has not activated SHRINCS owner authorization');
  }
  if (owner && isEnrolledOwnerPayload(p) &&
      p.ownerLeafVersion !== (owner.leafVersion ?? SENTRY_SHRINCS_OWNER_SUITE))
    fail('INVALID_OWNER', 'Incumbent owner suite differs from the registered record');
  const ownerScheme = 'shrincs-sha256';
  validateOwnerRecord(
    owner,
    request.chain.era === 'pq-v4' &&
      (p.kind === 'registerOperator' ||
        p.kind === 'rotateOperator' ||
        p.kind === 'revoke')
  );
  if (
    p.kind === 'register' ||
    (p.kind === 'updateRegistrar' &&
      hex(p.payoutScript) !== context.node?.payoutScript.toLowerCase())
  )
    checkP2MRActivation(hex(p.payoutScript), context, 'payout');
  const isRollover = p.kind === 'updateRegistrar' && !!p.collateralRollover;
  const fee = reviewFunding(
    request,
    isRollover ? { ...context, node: undefined } : context,
    p.kind === 'register' && p.fundingCollateralKeyCommitment
      ? tx.outputs[p.collateralVout].scriptHex
      : undefined
  );
  const authorizations: SentryRequiredAuthorization[] = [],
    fields: Record<string, string> = {};
  if ('ownerLeafVersion' in p && p.ownerLeafVersion !== undefined)
    fields.ownerLeafVersion = String(p.ownerLeafVersion);
  if ('nextOwnerLeafVersion' in p && p.nextOwnerLeafVersion !== undefined)
    fields.nextOwnerLeafVersion = String(p.nextOwnerLeafVersion);
  if (ownerDraft && isEnrolledOwnerPayload(p)) {
    if (!owner)
      fail('OWNER_DOWNGRADE', 'Blind draft requires an enrolled owner');
    if (hex(p.pqOwnerCommitment) === owner.commitment.toLowerCase())
      fail('INVALID_OWNER', 'The successor must be fresh');
    fields.ownerSuccessorMode = nonzero(p.pqOwnerCommitment)
      ? 'transfer'
      : 'automatic';
    fields.previousPQOwnerCommitment = owner.commitment;
  }
  let proTxHash: string | undefined;
  if (p.kind === 'registerOperator' || p.kind === 'rotateOperator') {
    const node = context.node;
    if (!node || node.proTxHash.toLowerCase() !== p.proTxHash)
      fail('NODE_MISMATCH', 'Wallet must fetch the registered operator target');
    if (
      context.chain.era !== 'pq-v4' &&
      (p.kind !== 'registerOperator' || !context.allowOperatorPreparation)
    )
      fail('ERA_MISMATCH', 'Core has not enabled operator preparation');
    proTxHash = p.proTxHash;
    const candidate = p.candidate;
    const recordBytes = serializePQRecord(candidate, true);
    checkPaymentPayoutKey(
      context.chain.genesisHash,
      candidate.publicKey,
      node.payoutScript,
      node.operatorPayoutScript
    );
    if (p.ownerAuthority === P2MR_OWNER_AUTHORITY && !ownerDraft)
      checkOwnerPayoutKey(p.ownerLeafVersion,
        context.chain.genesisHash,
        hex(p.pqOwnerOpening),
        node.payoutScript,
        node.operatorPayoutScript
      );
    checkRegisteredCollateral(context, p);
    const prior = node.pqRecord;
    const candidateChild = fromHex(candidate.childKeyCommitmentHex);
    const candidateGeneration = new DataView(
      candidateChild.buffer,
      candidateChild.byteOffset
    ).getUint32(8, true);
    if (candidate.activatedHeight !== 0)
      fail('INVALID_CANDIDATE', 'Activation height is assigned by consensus');
    if (!prior) {
      if (
        p.kind !== 'registerOperator' ||
        candidate.keyVersion !== 1 ||
        candidateGeneration !== 1
      )
        fail(
          'INVALID_CANDIDATE',
          'Initial operator key must start at version and generation one'
        );
    } else {
      serializePQRecord(prior);
      if (
        candidate.keyVersion !== prior.keyVersion + 1 ||
        candidate.publicKey.toLowerCase() === prior.publicKey.toLowerCase()
      )
        fail(
          'INVALID_CANDIDATE',
          'Operator update requires next version and a different public key'
        );
      if ((p.kind === 'registerOperator') !== !!node.operatorRevoked)
        fail(
          'INVALID_CANDIDATE',
          'Recovery requires a revoked operator; active keys use rotation'
        );
      const previousChild = fromHex(prior.childKeyCommitmentHex);
      const previousGeneration = new DataView(
        previousChild.buffer,
        previousChild.byteOffset
      ).getUint32(8, true);
      const same =
        candidate.childKeyCommitmentHex.toLowerCase() ===
        prior.childKeyCommitmentHex.toLowerCase();
      const successor =
        candidateGeneration === previousGeneration + 1 &&
        hex(candidateChild.slice(16, 48)) !==
          hex(previousChild.slice(16, 48)) &&
        hex(candidateChild.slice(48)) !== hex(previousChild.slice(48));
      if ((!same && !successor) || (p.kind === 'registerOperator' && same))
        fail('INVALID_CANDIDATE', 'Invalid operator child-tree successor');
    }
    fields.previousOperatorPublicKey =
      prior?.publicKey ?? node.operatorPublicKey;
    fields.operatorPublicKey = candidate.publicKey;
    fields.globalKeyVersion = String(candidate.keyVersion);
    fields.childKeyCommitment = candidate.childKeyCommitmentHex;
    fields.action =
      p.kind === 'rotateOperator'
        ? 'Rotate active operator key'
        : prior
        ? 'Recover revoked operator'
        : 'Enroll initial PQ operator';
    if ((p.ownerAuthority === P2MR_OWNER_AUTHORITY) !== !!node.pqOwnerRecord)
      fail(
        'OWNER_DOWNGRADE',
        'Operator change must use the enrolled owner policy'
      );
    if (p.kind === 'registerOperator' || node.pqOwnerRecord) {
      const owner = node.pqOwnerRecord;
      if (
        (p.ownerAuthority === P2MR_OWNER_AUTHORITY) !== !!owner ||
        p.ownerKeyVersion !== (owner?.keyVersion ?? 0)
      )
        fail(
          'OWNER_DOWNGRADE',
          'Operator enrollment must use the current owner authority'
        );
      const domain = owner
        ? 'SYS_PQ_GLOBAL_P2MR_OWNER_REGISTER_V1'
        : 'SYS_PQ_GLOBAL_OWNER_REGISTER_V1';
      if (owner) {
        if (!ownerDraft)
          checkOwnerOpening(
            owner.commitment,
            p,
            context.chain.genesisHash,
            node.pqVotingCommitment
          );
        const candidateOpensOwner = sentryP2MRRoot(
          context.chain.genesisHash,
          'owner',
          candidate.publicKey
        );
        const candidateOpensVoter = sentryP2MRRoot(
          context.chain.genesisHash,
          'voting',
          candidate.publicKey
        );
        const nextOwnerRoot = hex(p.pqOwnerCommitment);
        if (
          candidateOpensOwner === nextOwnerRoot ||
          (prior &&
            sentryP2MRRoot(
              context.chain.genesisHash,
              'owner',
              prior.publicKey
            ) === nextOwnerRoot) ||
          candidate.publicKey.toLowerCase() === hex(p.pqOwnerOpening) ||
          (nonzero(p.pqOwnerCommitment) &&
            nextOwnerRoot === node.pqVotingCommitment) ||
          candidateOpensVoter === node.pqVotingCommitment ||
          [node.payoutScript, node.operatorPayoutScript].includes(
            '5220' + nextOwnerRoot
          )
        )
          fail(
            'KEY_REUSE',
            'Operator and owner, voting and payout authorities must be independent'
          );
        fields.pqOwnerCommitment = nextOwnerRoot;
        fields.pqOwnerDerivationNonce = displayHash(p.pqOwnerDerivationNonce);
        if (nonzero(p.pqOwnerCommitment))
          fields.ownerAddress = sentryP2MRAddress(
            fields.pqOwnerCommitment,
            context.network.bech32Hrp
          );
      }
      const ownerHash = hash256(
        concat(
          new TextEncoder().encode(domain),
          hashBytes(context.chain.genesisHash),
          integerBytes(86, 4),
          Uint8Array.of(
            p.version,
            p.ownerAuthority,
            p.kind === 'registerOperator' ? 1 : 2
          ),
          hashBytes(p.proTxHash),
          recordBytes,
          p.inputsHash,
          ...(owner
            ? [
                integerBytes(p.ownerKeyVersion, 4),
                Uint8Array.of(p.ownerLeafVersion),
                fromHex(owner.commitment),
                Uint8Array.of(p.nextOwnerLeafVersion!),
                p.pqOwnerCommitment,
                p.pqOwnerDerivationNonce,
              ]
            : [])
        )
      );
      addAuth(
        authorizations,
        'owner',
        'owner',
        owner ? ownerScheme : 'secp256k1',
        owner
          ? ownerDraft
            ? owner.commitment
            : hex(p.pqOwnerOpening)
          : node.ownerKeyId,
        ownerDraft ? new Uint8Array() : ownerHash,
        p.ownerProof,
        owner ? SENTRY_SHRINCS_OWNER_CONTEXT : undefined
      );
    }
    if (p.kind === 'registerOperator') {
      const registrationHash = prior ? hash256(concat(
        new TextEncoder().encode('SYS_OPERATOR_RECOVERY_POP_V2'),
        hashBytes(context.chain.genesisHash), hashBytes(p.proTxHash),
        serializePQRecord(prior), recordBytes, p.inputsHash
      )) : hash256(
        concat(
          new TextEncoder().encode('SYS_PQ_GLOBAL_REGISTER_V1'),
          hashBytes(context.chain.genesisHash),
          hashBytes(p.proTxHash),
          recordBytes.slice(0, -4),
          p.inputsHash
        )
      );
      addAuth(
        authorizations,
        'newOperator',
        'operator',
        'shrincs-sha256',
        candidate.publicKey,
        registrationHash,
        p.primarySignature,
        prior ? 'SYS_OPERATOR_RECOVERY_POP_V2' : 'SYS_PQ_GLOBAL_REGISTER_V1'
      );
    } else {
      if (!prior) fail('INVALID_CANDIDATE', 'No active operator to rotate');
      const rotationHash = hash256(
        concat(
          new TextEncoder().encode('SYS_PQ_GLOBAL_ROTATE_V1'),
          hashBytes(context.chain.genesisHash),
          hashBytes(p.proTxHash),
          serializePQRecord(prior).slice(0, -4),
          recordBytes.slice(0, -4),
          p.inputsHash
        )
      );
      addAuth(
        authorizations,
        'operator',
        'operator',
        'shrincs-sha256',
        prior.publicKey,
        rotationHash,
        p.primarySignature,
        'SYS_PQ_GLOBAL_ROTATE_V1'
      );
      addAuth(
        authorizations,
        'newOperator',
        'operator',
        'shrincs-sha256',
        candidate.publicKey,
        rotationHash,
        p.candidateProof,
        'SYS_PQ_GLOBAL_ROTATE_V1'
      );
    }
  } else if (p.kind === 'register') {
    const c = context.registration;
    if (!c)
      fail(
        'MISSING_COLLATERAL',
        'Wallet must independently fetch registration collateral'
      );
    const internal = !nonzero(fromHex(p.collateralTxid));
    if (c.collateralVout !== p.collateralVout)
      fail(
        'COLLATERAL_MISMATCH',
        'Registration points to another collateral output'
      );
    if (!internal && c.collateralTransactionHex === undefined)
      fail(
        'MISSING_COLLATERAL',
        'Wallet must independently fetch registration collateral'
      );
    const collateral = internal
      ? tx.outputs[p.collateralVout]
      : readSentryCollateralOutput(c.collateralTransactionHex!, {
          txid: p.collateralTxid,
          vout: p.collateralVout,
        });
    if (
      !collateral ||
      collateral.valueSatoshis !== c.requiredCollateralSatoshis
    )
      fail('COLLATERAL_AMOUNT', 'Registration collateral amount is incorrect');
    const script = collateral.scriptHex;
    if (internal) {
      if (
        !context.approvedCollateralScript ||
        script !== context.approvedCollateralScript.toLowerCase() ||
        !/^5220[0-9a-f]{64}$/.test(script) ||
        p.version !== 3 ||
        script === hex(p.payoutScript)
      )
        fail(
          'COLLATERAL_MISMATCH',
          'Funding must create the locally approved PQ collateral output'
        );
    } else {
      if (
        tx.inputs.some(
          (i) => i.txid === p.collateralTxid && i.vout === p.collateralVout
        )
      )
        fail('COLLATERAL_SPEND', 'Registration must not spend its collateral');
      if (p.boundCollateral) {
        const { coldKeyCommitment, opening, nonce } = p.boundCollateral;
        const genesis = context.chain.genesisHash;
        const bootstrapRoot = ownerDraft
          ? request.bootstrapOwnerRoot!
          : sentryP2MRRoot(genesis, 'owner', hex(opening), p.ownerLeafVersion);
        const cold = displayHash(coldKeyCommitment);
        if (
          (request.bootstrapOwnerRoot &&
            request.bootstrapOwnerRoot !== bootstrapRoot) ||
          script !==
            '5220' + boundCollateralP2MRRoot(genesis, cold, bootstrapRoot)
        )
          fail(
            'COLLATERAL_MISMATCH',
            'The bootstrap owner and cold commitment do not match the external collateral'
          );
        const payout = hex(p.payoutScript);
        if (
          payout === script ||
          payout === '5220' + bootstrapRoot ||
          hex(p.pqVotingCommitment) === bootstrapRoot ||
          (!ownerDraft &&
            (hex(p.pqOwnerCommitment) === bootstrapRoot ||
              (sentryColdKeyCommitment(genesis, hex(opening)) === cold ||
                sentryP2MRRoot(genesis, 'voting', hex(opening)) === hex(p.pqVotingCommitment)) ||
              shrincsOwnerKeyPaysTo(genesis, hex(opening), payout)))
        )
          fail(
            'KEY_REUSE',
            'Bootstrap owner, live owner, voting, payout and cold collateral must stay separate'
          );
        if (ownerDraft)
          fields.bootstrapEnrollmentIntent = hex(
            hash256(
              concat(
                hashBytes(genesis),
                managementPayloadBytes({
                  ...p,
                  inputsHash: new Uint8Array(32),
                  primarySignature: new Uint8Array(),
                })
              )
            )
          );
        fields.bootstrapOwnerRoot = bootstrapRoot;
        fields.bootstrapOwnerAddress = sentryP2MRAddress(
          bootstrapRoot,
          context.network.bech32Hrp
        );
        fields.coldKeyCommitment = cold;
        fields.ownerSuccessorMode = 'automatic';
        fields.pqOwnerDerivationNonce = displayHash(nonce);
        const domain = 'SYS_PQ_BOUND_COLLATERAL_REGISTER_V1';
        let digest = new Uint8Array();
        if (!ownerDraft) {
          const outputs = tx.outputs.map((o, i) =>
            i === outputIndex
              ? {
                  ...o,
                  scriptHex: hex(
                    opReturn(
                      managementPayloadBytes({
                        ...p,
                        primarySignature: new Uint8Array(),
                      })
                    )
                  ),
                }
              : o
          );
          const inputs = tx.inputs.map((i) => ({
            ...i,
            scriptHex: '',
            witness: [],
          }));
          digest = new Uint8Array(
            hash256(
              concat(
                vector(new TextEncoder().encode(domain)),
                hashBytes(genesis),
                encodeTransaction({ ...tx, inputs, outputs }, false)
              )
            )
          );
        }
        addAuth(
          authorizations,
          'owner',
          'owner',
          ownerScheme,
          ownerDraft ? bootstrapRoot : hex(opening),
          digest,
          p.primarySignature,
          SENTRY_SHRINCS_OWNER_CONTEXT
        );
      } else {
        const collateralKeyId = /^0014[0-9a-f]{40}$/.test(script)
          ? script.slice(4)
          : /^76a914[0-9a-f]{40}88ac$/.test(script)
          ? script.slice(6, -4)
          : undefined;
        if (!collateralKeyId)
          fail(
            'UNSUPPORTED_COLLATERAL',
            'External collateral must use a single-key P2PKH/P2WPKH output'
          );
        if (
          collateralKeyId === hex(p.ownerKeyId) ||
          collateralKeyId === hex(p.votingKeyId)
        )
          fail('KEY_REUSE', 'Collateral cannot reuse owner/voting authority');
        fields.collateralSigningMessage = registrationMessage(
          p,
          context.network
        );
        addAuth(
          authorizations,
          'collateral',
          'collateral',
          'secp256k1',
          collateralKeyId,
          registrationMessageDigest(p, context.network),
          p.primarySignature
        );
      }
    }
    if (p.version === 3) {
      const roleScripts = [
        '5220' + hex(p.pqOwnerCommitment),
        '5220' + hex(p.pqVotingCommitment),
      ];
      if (
        roleScripts.includes(script) ||
        roleScripts.includes(hex(p.payoutScript))
      )
        fail(
          'KEY_REUSE',
          'Owner, voting, collateral and payout addresses must be separate'
        );
      if (nonzero(p.pqOwnerCommitment))
        fields.ownerAddress = sentryP2MRAddress(
          hex(p.pqOwnerCommitment),
          context.network.bech32Hrp
        );
      fields.votingAddress = sentryP2MRAddress(
        hex(p.pqVotingCommitment),
        context.network.bech32Hrp
      );
    }
    if (p.fundingCollateralKeyCommitment)
      fields.fundingCollateralKeyCommitment = displayHash(
        p.fundingCollateralKeyCommitment
      );
    if (request.fundingOutpoint) {
      const prior = findSentryCollateralOutput(
        context.previousTransactions,
        request.fundingOutpoint
      );
      if (!prior || !/^5220[0-9a-f]{64}$/.test(prior.scriptHex))
        fail(
          'UNSUPPORTED_FUNDING',
          'Explicit registration funding requires a PAYMENT P2MR input'
        );
      fields.selectedFundingOutpoint =
        request.fundingOutpoint.txid + ':' + request.fundingOutpoint.vout;
      fields.selectedFundingAddress = scriptAddress(
        fromHex(prior.scriptHex),
        context.network
      );
    }
    fields.collateral = internal
      ? `funded output ${p.collateralVout}`
      : `${p.collateralTxid}:${p.collateralVout}`;
    fields.collateralAddress = scriptAddress(fromHex(script), context.network);
    fields.collateralSatoshis = collateral.valueSatoshis;
    fields.service = p.service.text;
    fields.ownerKeyId = hex(p.ownerKeyId);
    fields.votingKeyId = hex(p.votingKeyId);
    fields.payoutAddress = scriptAddress(p.payoutScript, context.network);
    fields.operatorRewardBasisPoints = String(p.reward);
    fields.operatorPublicKey = hex(p.operatorPublicKey);
    fields.pqVotingCommitment = hex(p.pqVotingCommitment);
    fields.pqOwnerCommitment = hex(p.pqOwnerCommitment);
  } else {
    const node = context.node;
    if (!node || p.proTxHash !== node.proTxHash.toLowerCase())
      fail('NODE_MISMATCH', 'Wallet must fetch the registered target node');
    proTxHash = p.proTxHash;
    if (p.kind === 'updateRegistrar') {
      if (
        request.chain.era === 'legacy-v3' &&
        p.version === 3 &&
        !context.allowOwnerPreparation
      )
        fail('ERA_MISMATCH', 'Core has not enabled owner preparation');
      validateRegistrarEnrollment(p, node, request.chain, ownerDraft);
      scriptAddress(p.payoutScript, context.network);
      fields.previousPayoutAddress = scriptAddress(
        fromHex(node.payoutScript),
        context.network
      );
      fields.payoutAddress = scriptAddress(p.payoutScript, context.network);
      fields.previousVotingKeyId = node.votingKeyId;
      fields.votingKeyId = hex(p.votingKeyId);
      fields.previousOperatorPublicKey = node.operatorPublicKey;
      fields.operatorPublicKey =
        p.version === 2 ? hex(p.operatorPublicKey) : node.operatorPublicKey;
      fields.previousPQVotingCommitment = node.pqVotingCommitment ?? '';
      fields.pqVotingCommitment = hex(p.pqVotingCommitment);
      fields.previousPQOwnerCommitment = node.pqOwnerRecord?.commitment ?? '';
      fields.pqOwnerCommitment = nonzero(p.pqOwnerCommitment)
        ? hex(p.pqOwnerCommitment)
        : ownerDraft
        ? ''
        : node.pqOwnerRecord?.commitment ?? '';
      if (p.version === 3) {
        const oldOutput = checkRegisteredCollateral(context, p);
        fields.pqOwnerDerivationNonce = p.ownerKeyVersion
          ? displayHash(p.pqOwnerDerivationNonce)
          : '';
        if (nonzero(p.pqOwnerCommitment))
          fields.ownerAddress = sentryP2MRAddress(
            hex(p.pqOwnerCommitment),
            context.network.bech32Hrp
          );
        if (nonzero(p.pqVotingCommitment))
          fields.votingAddress = sentryP2MRAddress(
            hex(p.pqVotingCommitment),
            context.network.bech32Hrp
          );
        const roles = [hex(p.pqOwnerCommitment), hex(p.pqVotingCommitment)];
        if (
          (nonzero(p.pqOwnerCommitment) && roles[0] === roles[1]) ||
          roles.some(
            (root) =>
              nonzero(fromHex(root)) &&
              [hex(p.payoutScript), node.operatorPayoutScript].includes(
                '5220' + root
              )
          )
        )
          fail(
            'KEY_REUSE',
            'Owner, delegate and payout addresses must be separate'
          );
        const operator = node.pqRecord?.publicKey;
        if (
          operator &&
          (nonzero(p.pqOwnerCommitment) || nonzero(p.pqVotingCommitment))
        )
          checkPaymentPayoutKey(
            context.chain.genesisHash,
            operator,
            hex(p.payoutScript)
          );
        if (node.pqOwnerRecord && !ownerDraft)
          checkOwnerPayoutKey(p.ownerLeafVersion,
            context.chain.genesisHash,
            hex(p.pqOwnerOpening),
            hex(p.payoutScript),
            node.operatorPayoutScript
          );
        if (
          operator &&
          (sentryP2MRRoot(context.chain.genesisHash, 'owner', operator) ===
            roles[0] ||
            sentryP2MRRoot(context.chain.genesisHash, 'voting', operator) ===
              roles[1])
        )
          fail(
            'KEY_REUSE',
            'The public operator key cannot control an owner or delegate address'
          );
        if (p.collateralRollover) {
          const prior = node.collateralOutpoint;
          const output = tx.outputs[p.collateralRollover.outputIndex];
          const target =
            '5220' +
            sentryCollateralRootFromCommitment(
              context.chain.genesisHash,
              hex(p.collateralRollover.keyCommitment)
            );
          const opening = nonzero(p.pqOwnerOpening)
            ? hex(p.pqOwnerOpening)
            : undefined;
          const exposedKeys = [operator, opening].filter(
            (key): key is string => !!key
          );
          if (
            !prior ||
            !tx.inputs.some(
              (i) => i.txid === prior.txid && i.vout === prior.vout
            ) ||
            target !== context.approvedCollateralScript?.toLowerCase() ||
            !output ||
            output.valueSatoshis !== oldOutput.valueSatoshis ||
            target !== output.scriptHex ||
            target === oldOutput.scriptHex ||
            target === hex(p.payoutScript) ||
            target === node.operatorPayoutScript ||
            exposedKeys.some((key) =>
              opensCollateral(context.chain.genesisHash, target, key)
            ) ||
            roles.some((r) => target === '5220' + r) ||
            (!ownerDraft && !nonzero(p.pqOwnerCommitment))
          )
            fail(
              'COLLATERAL_MISMATCH',
              'Rollover must move the entire registered collateral to the approved replacement'
            );
          fields.collateralAddress = scriptAddress(
            fromHex(target),
            context.network
          );
          fields.collateralSatoshis = output.valueSatoshis;
        }
      }
      if (p.version === 2) {
        if (node.pqOwnerRecord)
          fail(
            'OWNER_DOWNGRADE',
            'Enrolled PQ owner cannot fall back to ECDSA'
          );
        addAuth(
          authorizations,
          'owner',
          'owner',
          'secp256k1',
          node.ownerKeyId,
          hash256(managementPayloadBytes(p, true)),
          p.primarySignature
        );
      } else {
        const replaces = nonzero(p.pqOwnerCommitment),
          owner = node.pqOwnerRecord;
        if (p.ownerKeyVersion !== (owner?.keyVersion ?? 0))
          fail(
            'KEY_VERSION',
            'Registrar must use the currently enrolled owner version'
          );
        const digest = ownerDigest(p, context);
        if (owner) {
          if (
            owner.keyVersion < 1 ||
            owner.activatedHeight < 0
          )
            fail('INVALID_OWNER', 'Invalid current PQ owner record/signature');
          if (!ownerDraft)
            checkOwnerOpening(
              owner.commitment,
              p,
              context.chain.genesisHash,
              hex(p.pqVotingCommitment)
            );
          addAuth(
            authorizations,
            'owner',
            'owner',
            ownerScheme,
            ownerDraft ? owner.commitment : hex(p.pqOwnerOpening),
            ownerDraft ? new Uint8Array() : digest,
            p.primarySignature,
            SENTRY_SHRINCS_OWNER_CONTEXT
          );
        } else {
          if (p.primarySignature.length !== 65)
            fail(
              'INVALID_OWNER',
              'Legacy owner requires compact ECDSA authorization'
            );
          addAuth(
            authorizations,
            'owner',
            'owner',
            'secp256k1',
            node.ownerKeyId,
            replaces ? digest : hash256(managementPayloadBytes(p, true)),
            p.primarySignature
          );
        }
      }
    } else {
      if (p.kind !== 'revoke')
        fail('UNSUPPORTED_OPERATION', 'Unknown node management operation');
      fields.reason = String(p.reason);
      if (p.version === 2)
        addAuth(
          authorizations,
          'operator',
          'operator',
          'bls-basic',
          node.operatorPublicKey,
          hash256(managementPayloadBytes(p, true)),
          p.primarySignature
        );
      else {
        const record = node.pqRecord;
        if (
          !record ||
          record.keyVersion !== p.globalKeyVersion ||
          node.globalKeyVersion !== p.globalKeyVersion ||
          record.publicKey.toLowerCase() !==
            node.operatorPublicKey.toLowerCase()
        )
          fail(
            'KEY_VERSION',
            'Revocation requires current registered PQ operator'
          );
        const digest = hash256(
          concat(
            new TextEncoder().encode('SYS_PQ_PROVIDER_REVOKE_V1'),
            hashBytes(context.chain.genesisHash),
            integerBytes(2, 2),
            integerBytes(p.version, 2),
            hashBytes(p.proTxHash),
            integerBytes(p.globalKeyVersion, 4),
            integerBytes(record.version, 2),
            integerBytes(record.profile, 2),
            hash256(serializePQRecord(record)),
            integerBytes(p.reason, 2),
            p.inputsHash
          )
        );
        addAuth(
          authorizations,
          'operator',
          'operator',
          'shrincs-sha256',
          node.operatorPublicKey,
          digest,
          p.primarySignature,
          'SYS_PQ_PROVIDER_REVOKE_V1'
        );
      }
    }
  }
  return {
    operation: p.kind,
    chain: { ...request.chain },
    proTxHash,
    fields,
    authorizations,
    feeSatoshis: fee.toString(),
    outputs: tx.outputs.map((o, i) => ({ ...o, isPayload: i === outputIndex })),
  };
}

function signatureFor(
  p: ManagementPayload,
  auth: SentryRequiredAuthorization
): Uint8Array {
  if (
    (p.kind === 'registerOperator' || p.kind === 'rotateOperator') &&
    auth.id === 'owner'
  )
    return p.ownerProof;
  if (p.kind === 'rotateOperator' && auth.id === 'newOperator') return p.candidateProof;
  return p.primarySignature;
}

// Core signs a distinct purpose even when both operators authorize the same rotation.
function operatorPurpose(p: ManagementPayload, auth: SentryRequiredAuthorization) {
  if (p.kind === 'revoke') return 3;
  if (p.kind === 'rotateOperator') return auth.id === 'newOperator' ? 11 : 1;
  if (p.kind === 'registerOperator') return auth.context === 'SYS_OPERATOR_RECOVERY_POP_V2' ? 13 : 0;
  return fail('INVALID_KEY_ROLE', 'Unexpected operator authorization');
}

async function verifyAuthority(
  signature: Uint8Array,
  auth: SentryRequiredAuthorization,
  payload: ManagementPayload,
  crypto?: SentryShrincsOwnerCrypto
): Promise<boolean> {
  if (!nonzero(signature)) return false;
  const digest = fromHex(auth.digest);
  try {
    if (auth.scheme === 'shrincs-sha256') {
      if (auth.role === 'operator') {
        const { operatorDigest, verifyShrincs } = await import('./shrincs-verifier.js');
        return await verifyShrincs('operator', fromHex(auth.keyIdentity, 'operator key', 48),
          operatorDigest(digest, operatorPurpose(payload, auth)), signature);
      }
      if (auth.role !== 'owner' || auth.context !== SENTRY_SHRINCS_OWNER_CONTEXT) return false;
      const publicKey = fromHex(auth.keyIdentity, 'owner opening', 48);
      if (crypto) return await crypto.verify(publicKey, digest, auth.context, signature);
      const { verifyShrincsOwner } = await import('./shrincs-verifier.js');
      return await verifyShrincsOwner(publicKey, digest, signature);
    }
    if (auth.scheme === 'secp256k1') {
      if (signature.length !== 65 || signature[0] < 31 || signature[0] > 34)
        return false;
      const recovered = signature.slice();
      recovered[0] -= 31;
      const { secp256k1 } = await import('@noble/curves/secp256k1.js');
      if (
        secp256k1.Signature.fromBytes(signature.slice(1), 'compact').hasHighS()
      )
        return false;
      return (
        sentryKeyId(
          hex(secp256k1.recoverPublicKey(recovered, digest, { prehash: false }))
        ) === auth.keyIdentity
      );
    }
    if (auth.scheme === 'bls-basic') {
      const { bls12_381 } = await import('@noble/curves/bls12-381.js');
      return bls12_381.longSignatures.verify(
        signature,
        bls12_381.longSignatures.hash(
          digest,
          'BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_'
        ),
        fromHex(auth.keyIdentity)
      );
    }
    return false;
  } catch {
    return false;
  }
}

export async function verifySentryManagementOperation(
  value: unknown,
  context: SentryManagementContext,
  crypto?: SentryShrincsOwnerCrypto
): Promise<boolean> {
  try {
    const request = validateSentryManagementRequest(value),
      review = reviewSentryManagementOperation(request, context);
    const { payload } = managementPayload(request.transactionHex);
    for (const auth of review.authorizations)
      if (!(await verifyAuthority(signatureFor(payload, auth), auth, payload, crypto)))
        return false;
    return true;
  } catch {
    return false;
  }
}

export async function signSentryManagementOperation(
  value: unknown,
  context: SentryManagementContext,
  importedKey: SentryAuthorityKey,
  authorizationId?: SentryRequiredAuthorization['id'],
  crypto?: SentryShrincsOwnerCrypto
): Promise<SentryManagementResponse> {
  context = {
    ...context,
    chain: { ...context.chain },
    network: { ...context.network },
    previousTransactions: [...context.previousTransactions],
    registration: context.registration
      ? { ...context.registration }
      : undefined,
    node: context.node
      ? {
          ...context.node,
          pqOwnerRecord: context.node.pqOwnerRecord
            ? { ...context.node.pqOwnerRecord }
            : undefined,
          pqRecord: context.node.pqRecord
            ? { ...context.node.pqRecord }
            : undefined,
          collateralOutpoint: context.node.collateralOutpoint
            ? { ...context.node.collateralOutpoint }
            : undefined,
        }
      : undefined,
  };
  importedKey = { ...importedKey };
  const request = validateSentryManagementRequest(value),
    review = reviewSentryManagementOperation(request, context);
  const tx = decodeSentryTransaction(request.transactionHex),
    { payload, outputIndex } = managementPayload(request.transactionHex);
  if (tx.inputs.some((i) => i.scriptHex !== '' || i.witness.length))
    fail(
      'SIGNED_FUNDING',
      'Fee signatures must follow all node authorizations'
    );
  const key = await importSentryAuthorityKey(
    importedKey.role,
    importedKey.scheme,
    importedKey.secretKey,
    crypto,
    context.chain.genesisHash
  );
  if (key.publicKey !== importedKey.publicKey.toLowerCase())
    fail('KEY_MISMATCH', 'Imported authority key identity changed');
  const identity =
    key.scheme === 'secp256k1' ? sentryKeyId(key.publicKey) : key.publicKey;
  const candidates = review.authorizations.filter(
    (a) =>
      a.role === key.role &&
      a.scheme === key.scheme &&
      a.keyIdentity === identity &&
      (!authorizationId || a.id === authorizationId)
  );
  if (candidates.length !== 1)
    fail(
      'KEY_MISMATCH',
      'Select the exact required authority slot for this key'
    );
  const auth = candidates[0];
  if (auth.signed)
    fail('ALREADY_AUTHORIZED', 'This authority signature already exists');
  for (const existing of review.authorizations)
    if (
      existing.signed &&
      !(await verifyAuthority(
        signatureFor(payload, existing),
        existing,
        payload,
        crypto
      ))
    )
      fail('INVALID_SIGNATURE', 'Another authority signature is invalid');
  const secret = fromHex(key.secretKey),
    digest = fromHex(auth.digest);
  let signature: Uint8Array;
  try {
    if (key.scheme === 'shrincs-sha256' && key.role === 'operator') {
      const { operatorDigest, operatorSeed, shrincsKeyOrSignature } = await import('./shrincs-verifier.js');
      const seed = operatorSeed(secret, context.chain.genesisHash);
      try {
        signature = await shrincsKeyOrSignature('operator', seed,
          operatorDigest(digest, operatorPurpose(payload, auth)), fromHex(key.publicKey));
      } finally {
        seed.fill(0);
      }
    } else if (key.scheme === 'shrincs-sha256') {
      if (!crypto || auth.context !== SENTRY_SHRINCS_OWNER_CONTEXT) fail('INVALID_KEY_ROLE', 'SHRINCS owner signer required');
      signature = await crypto.sign(secret, digest, auth.context);
    } else if (key.scheme === 'secp256k1') {
      const { secp256k1 } = await import('@noble/curves/secp256k1.js');
      signature = secp256k1.sign(digest, secret, {
        prehash: false,
        format: 'recovered',
        lowS: true,
      });
      signature[0] += 31;
    } else if (key.scheme === 'bls-basic') {
      const { bls12_381 } = await import('@noble/curves/bls12-381.js');
      signature = bls12_381.longSignatures
        .sign(
          bls12_381.longSignatures.hash(
            digest,
            'BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_'
          ),
          secret
        )
        .toBytes();
    } else {
      fail('UNSUPPORTED_SCHEME', 'Unsupported Sentry authority scheme');
    }
  } finally {
    secret.fill(0);
    digest.fill(0);
  }
  if (!(await verifyAuthority(signature!, auth, payload, crypto)))
    fail('SIGNATURE_FAILED', 'Authority signature did not verify');
  if (
    (payload.kind === 'registerOperator' ||
      payload.kind === 'rotateOperator') &&
    auth.id === 'owner'
  )
    payload.ownerProof = signature!;
  else if (payload.kind === 'rotateOperator' && auth.id === 'newOperator')
    payload.candidateProof = signature!;
  else payload.primarySignature = signature!;
  tx.outputs[outputIndex].scriptHex = hex(
    opReturn(managementPayloadBytes(payload))
  );
  const next = { ...request, transactionHex: hex(encodeTransaction(tx)) };
  return {
    version: 1,
    operation: request.operation,
    transactionHex: next.transactionHex,
    signedAuthorization: auth.id,
    complete: await verifySentryManagementOperation(next, context, crypto),
  };
}

export function bindSentryOwnerDraft(
  value: unknown,
  context: SentryManagementContext,
  local: Required<Omit<SentryOwnerOpening, 'nextOwnerLeafVersion'>> & Pick<SentryOwnerOpening, 'nextOwnerLeafVersion'>
): SentryManagementRequest {
  const request = validateSentryOwnerDraft(value);
  reviewSentryOwnerDraft(request, context);
  const tx = decodeSentryTransaction(request.transactionHex);
  const { payload, outputIndex } = managementPayload(
    request.transactionHex,
    undefined,
    true
  );
  if (
    !(payload.kind === 'register' && payload.boundCollateral) &&
    !isEnrolledOwnerPayload(payload)
  )
    fail('INVALID_OWNER_DRAFT', 'Expected an owner authorization');
  const expectedSuite = payload.kind === 'register' ? payload.ownerLeafVersion : payload.nextOwnerLeafVersion;
  const selectedSuite = local.nextOwnerLeafVersion ?? SENTRY_SHRINCS_OWNER_SUITE;
  if (selectedSuite !== (expectedSuite ?? SENTRY_SHRINCS_OWNER_SUITE))
    fail('OWNER_INTENT', 'Locally selected successor suite differs from approved transaction');
  const successor = fromHex(local.pqOwnerCommitment, 'successor root', 32);
  const nonce = fromHex(
    local.pqOwnerDerivationNonce,
    'successor nonce',
    32
  ).reverse();
  if (nonzero(payload.pqOwnerCommitment)) {
    if (hex(successor) !== hex(payload.pqOwnerCommitment) || nonzero(nonce))
      fail(
        'OWNER_INTENT',
        'Explicit owner transfer must preserve its approved address and zero nonce'
      );
  } else if (!nonzero(successor) || !nonzero(nonce)) {
    fail(
      'OWNER_INTENT',
      'Automatic owner rotation requires a fresh derived address and nonce'
    );
  }
  const opening = fromHex(local.pqOwnerOpening, 'current owner opening', 48);
  if (payload.kind === 'register') {
    payload.boundCollateral!.opening = opening;
    payload.boundCollateral!.nonce = nonce;
  } else {
    payload.pqOwnerOpening = opening;
    payload.pqOwnerDerivationNonce = nonce;
  }
  payload.pqOwnerCommitment = successor;
  tx.outputs[outputIndex].scriptHex = hex(
    opReturn(managementPayloadBytes(payload))
  );
  const bound = { ...request, transactionHex: hex(encodeTransaction(tx)) };
  reviewSentryManagementOperation(bound, context);
  return bound;
}

export function matchesSentryManagementIntent(
  prepared: unknown,
  signed: unknown
): boolean {
  try {
    const draft = isSentryOwnerDraft(prepared);
    const a = draft
      ? validateSentryOwnerDraft(prepared)
      : validateSentryManagementRequest(prepared);
    const b = validateSentryManagementRequest(signed);
    if (
      a.operation !== b.operation ||
      a.chain.genesisHash !== b.chain.genesisHash ||
      a.chain.era !== b.chain.era ||
      a.fundingOutpoint?.txid !== b.fundingOutpoint?.txid ||
      a.fundingOutpoint?.vout !== b.fundingOutpoint?.vout ||
      a.fundingCollateralKeyCommitment !== b.fundingCollateralKeyCommitment
    )
      return false;
    const first = managementPayload(a.transactionHex, undefined, draft);
    const second = managementPayload(b.transactionHex);
    if (draft) {
      const blinded = first.payload,
        opened = second.payload;
      if (blinded.kind === 'register' && blinded.boundCollateral) {
        if (
          opened.kind !== 'register' ||
          !opened.boundCollateral ||
          sentryP2MRRoot(
            a.chain.genesisHash,
            'owner',
            hex(opened.boundCollateral.opening),
            opened.ownerLeafVersion
          ) !== a.bootstrapOwnerRoot ||
          (b.bootstrapOwnerRoot &&
            a.bootstrapOwnerRoot !== b.bootstrapOwnerRoot)
        )
          return false;
        opened.boundCollateral.opening.fill(0);
        opened.boundCollateral.nonce.fill(0);
        opened.pqOwnerCommitment.fill(0);
      } else {
        if (
          !isEnrolledOwnerPayload(blinded) ||
          !isEnrolledOwnerPayload(opened) ||
          !nonzero(opened.pqOwnerOpening) ||
          !nonzero(opened.pqOwnerCommitment)
        )
          return false;
        if (!nonzero(blinded.pqOwnerCommitment)) {
          if (!nonzero(opened.pqOwnerDerivationNonce)) return false;
          opened.pqOwnerCommitment.fill(0);
          opened.pqOwnerDerivationNonce.fill(0);
        }
        opened.pqOwnerOpening.fill(0);
      }
    }
    const clean = (
      req: SentryManagementRequest,
      payload: ManagementPayload,
      outputIndex: number
    ): string => {
      const tx = decodeSentryTransaction(req.transactionHex);
      const shrincs = 'ownerLeafVersion' in payload && payload.ownerLeafVersion === SENTRY_SHRINCS_OWNER_SUITE;
      if (shrincs && (payload.kind === 'registerOperator' || payload.kind === 'rotateOperator'))
        payload.ownerProof = new Uint8Array();
      else payload.ownerProof.fill(0);
      if (shrincs && (payload.kind === 'updateRegistrar' || (payload.kind === 'register' && payload.boundCollateral)))
        payload.primarySignature = new Uint8Array();
      else payload.primarySignature.fill(0);
      if (payload.kind === 'rotateOperator') payload.candidateProof.fill(0);
      tx.outputs[outputIndex].scriptHex = hex(
        opReturn(managementPayloadBytes(payload))
      );
      for (const input of tx.inputs) {
        input.scriptHex = '';
        input.witness = [];
      }
      return hex(encodeTransaction(tx));
    };
    return (
      clean(a, first.payload, first.outputIndex) ===
      clean(b, second.payload, second.outputIndex)
    );
  } catch {
    return false;
  }
}

export function inspectSentryManagementOperation(value: unknown) {
  return inspectManagement(validateSentryManagementRequest(value), false);
}
export function inspectSentryOwnerDraft(value: unknown) {
  return inspectManagement(validateSentryOwnerDraft(value), true);
}
function inspectManagement(request: SentryManagementRequest, draft: boolean) {
  const { payload } = managementPayload(
    request.transactionHex,
    undefined,
    draft
  );
  const tx = decodeSentryTransaction(request.transactionHex);
  const funded =
    payload.kind === 'register' && !nonzero(fromHex(payload.collateralTxid));
  function output(index: number) {
    const result = tx.outputs[index];
    if (!result)
      fail('COLLATERAL_MISMATCH', 'Missing designated collateral output');
    return { outputIndex: index, ...result };
  }
  return {
    operation: request.operation,
    requiresRegisteredCollateral: requiresRegisteredCollateral(payload),
    requiresShrincsOwner: requiresShrincsOwner(payload),
    proTxHash: payload.kind === 'register' ? undefined : payload.proTxHash,
    collateral:
      payload.kind === 'register' && !funded
        ? { txid: payload.collateralTxid, vout: payload.collateralVout }
        : undefined,
    fundedCollateral: funded ? output(payload.collateralVout) : undefined,
    rollover:
      payload.kind === 'updateRegistrar' && payload.collateralRollover
        ? output(payload.collateralRollover.outputIndex)
        : undefined,
    inputTxids: [...new Set(tx.inputs.map((i) => i.txid))],
  };
}

export function getSentryManagementCapabilities() {
  return {
    version: 1 as const,
    operations: [
      'register',
      'updateRegistrar',
      'revoke',
      'registerOperator',
      'rotateOperator',
    ] as const,
    roles: ['collateral', 'owner', 'operator', 'voting'] as const,
    schemes: ['secp256k1', 'bls-basic', 'shrincs-sha256'] as const,
    externalCollateralOnly: false,
    boundCollateralRegistration: true,
    selectedFundingRegistration: true,
    precomputedOperatorChildCommitmentRequired: true,
  };
}
