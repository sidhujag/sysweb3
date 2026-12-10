import { bech32, bech32m, base58check } from '@scure/base';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  MAX_STANDARD_TX_WEIGHT,
  Reader,
  amount,
  concat,
  displayHash,
  fail,
  fromHex,
  hash256,
  hashBytes,
  hex,
  integerBytes,
  nonzero,
  object,
  uint,
  vector,
} from './bytes.js';
import {
  BLS_SIGNATURE_SIZE,
  PQ_SIGNATURE_SIZE,
  type ServiceAddress,
  decodeSentryTransaction,
  encodeTransaction,
  extractOpReturn,
  opReturn,
  validateOwnerRecord,
  parseService,
  serviceFromBytes,
} from './codec.js';
import type {
  SentryChain,
  SentryPQRecord,
  SentryTxInput,
  SentryTxOutput,
} from './types.js';
import {
  checkSentryP2MRLeafVersion,
  checkShrincsOwnerGenesis,
  SENTRY_SLH_P2MR_LEAF_VERSION,
  sentryP2MRAddress,
  sentryCollateralRootFromCommitment,
} from './p2mr.js';
import { serializePQRecord } from './review.js';
import type {
  BuildSentryRegistration,
  BuildSentryRegistrarUpdate,
  BuildSentryRevocation,
  BuildSentryOperatorUpdate,
  SentryManagementRequest,
  SentryManagementNode,
  SentryNetworkEncoding,
} from './management-types.js';

// Core represents an unconfigured registration endpoint with an all-zero CService.
function registrationService(bytes: Uint8Array): ServiceAddress {
  return nonzero(bytes) ? serviceFromBytes(bytes) : {bytes, text:'::', network:2, address:bytes.subarray(0,16), port:0};
}

const SHRINCS_OWNER = 0xc6;
const SHRINCS_MAX_SIGNATURE = 5777;

export function requiresShrincsOwner(payload: ManagementPayload): boolean {
  return ('ownerLeafVersion' in payload && payload.ownerLeafVersion === SHRINCS_OWNER) ||
    ('nextOwnerLeafVersion' in payload && payload.nextOwnerLeafVersion === SHRINCS_OWNER);
}

function ownerSuite(version: number): number {
  return version === SHRINCS_OWNER ? version : checkSentryP2MRLeafVersion(version);
}

function openingSize(version: number): number {
  return version === SHRINCS_OWNER ? 48 : 32;
}

function validOwnerSignature(version: number, signature: Uint8Array): boolean {
  if (version !== SHRINCS_OWNER) return signature.length === PQ_SIGNATURE_SIZE;
  if (!signature.length) return true; // Wallets fill a detached proof after funding.
  const depth = 255 - signature[0];
  return signature.length === (depth === 0 ? SHRINCS_MAX_SIGNATURE :
    531 + Math.ceil(Math.min(depth, 64) / 8) + 16 * depth);
}

interface BasePayload {
  kind: SentryManagementRequest['operation'];
  version: 1 | 2 | 3;
  inputsHash: Uint8Array;
  primarySignature: Uint8Array;
  ownerProof: Uint8Array;
}
export interface RegistrationPayload extends BasePayload {
  kind: 'register';
  ownerLeafVersion?: number;
  fundingCollateralKeyCommitment?: Uint8Array;
  boundCollateral?: {
    coldKeyCommitment: Uint8Array;
    opening: Uint8Array;
    nonce: Uint8Array;
  };
  collateralTxid: string;
  collateralVout: number;
  service: ServiceAddress;
  ownerKeyId: Uint8Array;
  votingKeyId: Uint8Array;
  operatorPublicKey: Uint8Array;
  reward: number;
  payoutScript: Uint8Array;
  pqVotingCommitment: Uint8Array;
  pqOwnerCommitment: Uint8Array;
}
export interface RegistrarPayload extends BasePayload {
  kind: 'updateRegistrar';
  proTxHash: string;
  votingKeyId: Uint8Array;
  operatorPublicKey: Uint8Array;
  payoutScript: Uint8Array;
  pqVotingCommitment: Uint8Array;
  collateralRollover?: { outputIndex: number; keyCommitment: Uint8Array };
  nextOwnerLeafVersion?: number;
  ownerKeyVersion: number;
  ownerLeafVersion: number;
  pqOwnerOpening: Uint8Array;
  pqOwnerCommitment: Uint8Array;
  pqOwnerDerivationNonce: Uint8Array;
}
export interface RevokePayload extends BasePayload {
  kind: 'revoke';
  proTxHash: string;
  reason: number;
  globalKeyVersion: number;
}
export interface OperatorPayload extends BasePayload {
  kind: 'registerOperator' | 'rotateOperator';
  ownerAuthority: number;
  proTxHash: string;
  candidate: SentryPQRecord;
  nextOwnerLeafVersion?: number;
  ownerKeyVersion: number;
  ownerLeafVersion: number;
  pqOwnerOpening: Uint8Array;
  pqOwnerCommitment: Uint8Array;
  pqOwnerDerivationNonce: Uint8Array;
}
export type ManagementPayload =
  | RegistrationPayload
  | RegistrarPayload
  | RevokePayload
  | OperatorPayload;
export const P2MR_OWNER_AUTHORITY = 1;
export const MANAGEMENT_TX_VERSION = {
  register: 80,
  updateRegistrar: 82,
  revoke: 83,
  registerOperator: 86,
  rotateOperator: 86,
} as const;

export function managementPayloadBytes(
  p: ManagementPayload,
  hashing = false
): Uint8Array {
  const version = integerBytes(p.version, 2);
  if (p.kind === 'registerOperator' || p.kind === 'rotateOperator')
    return concat(
      Uint8Array.of(
        p.version,
        p.ownerAuthority,
        p.kind === 'registerOperator' ? 1 : 2
      ),
      hashBytes(p.proTxHash),
      serializePQRecord(p.candidate, true),
      p.inputsHash,
      ...(p.ownerAuthority === P2MR_OWNER_AUTHORITY
        ? [
            integerBytes(p.ownerKeyVersion, 4),
            Uint8Array.of(ownerSuite(p.ownerLeafVersion)),
            p.pqOwnerOpening,
            ...(p.version === 2 ? [Uint8Array.of(ownerSuite(p.nextOwnerLeafVersion!))] : []),
            p.pqOwnerCommitment,
            p.pqOwnerDerivationNonce,
          ]
        : []),
      ...(hashing ? [] : [p.ownerLeafVersion === SHRINCS_OWNER ? vector(p.ownerProof) : p.ownerProof, p.primarySignature])
    );
  const signatures = hashing
    ? new Uint8Array()
    : p.kind === 'revoke'
    ? p.primarySignature
    : vector(p.primarySignature);
  if (p.kind === 'register')
    return concat(
      version,
      integerBytes(0, 2),
      integerBytes(
        (p.boundCollateral ? 1 : p.fundingCollateralKeyCommitment ? 2 : 0) +
          (p.ownerLeafVersion === SHRINCS_OWNER ? 2 : 0),
        2
      ),
      fromHex(p.collateralTxid, 'collateral txid', 32).reverse(),
      integerBytes(p.collateralVout, 4),
      p.service.bytes,
      p.ownerKeyId,
      ...(p.version === 2 ? [p.operatorPublicKey] : []),
      p.votingKeyId,
      integerBytes(p.reward, 2),
      vector(p.payoutScript),
      p.inputsHash,
      ...(p.version === 3 ? [p.pqVotingCommitment, p.pqOwnerCommitment] : []),
      ...(p.boundCollateral
        ? [
            p.boundCollateral.coldKeyCommitment,
            p.boundCollateral.opening,
            p.boundCollateral.nonce,
          ]
        : p.fundingCollateralKeyCommitment
        ? [p.fundingCollateralKeyCommitment]
        : []),
      signatures
    );
  if (p.kind === 'updateRegistrar')
    return concat(
      version,
      hashBytes(p.proTxHash, 'proTxHash'),
      integerBytes((p.collateralRollover ? 1 : 0) | (p.nextOwnerLeafVersion === SHRINCS_OWNER ? 2 : 0), 2),
      ...(p.collateralRollover
        ? [
            integerBytes(p.collateralRollover.outputIndex, 4),
            p.collateralRollover.keyCommitment,
          ]
        : []),
      ...(p.version === 2 ? [p.operatorPublicKey] : []),
      p.votingKeyId,
      vector(p.payoutScript),
      p.inputsHash,
      ...(p.version === 3
        ? [
            p.pqVotingCommitment,
            integerBytes(p.ownerKeyVersion, 4),
            ...(p.ownerKeyVersion
              ? [
                  Uint8Array.of(ownerSuite(p.ownerLeafVersion)),
                  p.pqOwnerOpening,
                ]
              : []),
            p.pqOwnerCommitment,
            ...(p.ownerKeyVersion ? [p.pqOwnerDerivationNonce] : []),
          ]
        : []),
      signatures
    );
  if (p.kind !== 'revoke')
    fail('UNSUPPORTED_OPERATION', 'Unknown node payload');
  return concat(
    version,
    hashBytes(p.proTxHash, 'proTxHash'),
    integerBytes(p.reason, 2),
    p.inputsHash,
    ...(p.version === 3 ? [integerBytes(p.globalKeyVersion, 4)] : []),
    signatures
  );
}

export function managementPayload(
  txHex: string,
  expected?: SentryManagementRequest['operation'],
  ownerDraft = false
): {
  payload: ManagementPayload;
  outputIndex: number;
  tx: ReturnType<typeof decodeSentryTransaction>;
} {
  const tx = decodeSentryTransaction(txHex);
  let kind = (
    Object.keys(MANAGEMENT_TX_VERSION) as Array<
      SentryManagementRequest['operation']
    >
  ).find((k) => MANAGEMENT_TX_VERSION[k] === tx.version);
  if (!kind)
    fail(
      'UNSUPPORTED_OPERATION',
      'Unexpected node management transaction type'
    );
  const positions = tx.outputs.flatMap((o, i) =>
    o.scriptHex.startsWith('6a') ? [i] : []
  );
  if (positions.length !== 1 || tx.outputs[positions[0]].valueSatoshis !== '0')
    fail('INVALID_PAYLOAD', 'A single zero-value node payload is required');
  const outputIndex = positions[0];
  const bytes = extractOpReturn(fromHex(tx.outputs[outputIndex].scriptHex));
  const r = new Reader(bytes),
    version = r.number(tx.version === 86 ? 1 : 2);
  const ownerAuthority = tx.version === 86 ? r.number(1) : 0;
  if (tx.version === 86) {
    const operation = r.number(1);
    kind =
      operation === 1
        ? 'registerOperator'
        : operation === 2
        ? 'rotateOperator'
        : undefined;
    if (!kind || (version !== 1 && !(version === 2 && ownerAuthority === P2MR_OWNER_AUTHORITY)) || ownerAuthority > P2MR_OWNER_AUTHORITY)
      fail('UNSUPPORTED_ERA', 'Unknown global-operator payload');
  } else if (version !== 2 && version !== 3)
    fail(
      'UNSUPPORTED_ERA',
      'Only current legacy and PQ payloads are supported'
    );
  if (expected && kind !== expected)
    fail(
      'UNSUPPORTED_OPERATION',
      'Unexpected node management transaction type'
    );
  const empty = new Uint8Array();
  let payload: ManagementPayload;
  if (kind === 'registerOperator' || kind === 'rotateOperator') {
    const proTxHash = displayHash(r.read(32));
    hashBytes(proTxHash);
    const candidate = {
      version: r.number(2),
      profile: r.number(2),
      keyVersion: r.number(4),
      publicKey: hex(r.read(32)),
      childKeyCommitmentHex: hex(r.read(80)),
      activatedHeight: r.number(4),
    };
    if (candidate.activatedHeight !== 0)
      fail(
        'INVALID_CANDIDATE',
        'Operator candidate activation height must be zero'
      );
    serializePQRecord(candidate, true);
    const inputsHash = r.read(32),
      ownerKeyVersion =
        ownerAuthority === P2MR_OWNER_AUTHORITY ? r.number(4) : 0;
    const ownerLeafVersion =
      ownerAuthority === P2MR_OWNER_AUTHORITY
        ? ownerSuite(r.number(1))
        : 0;
    const pqOwnerOpening =
      ownerAuthority === P2MR_OWNER_AUTHORITY ? r.read(openingSize(ownerLeafVersion)) : empty;
    const nextOwnerLeafVersion = version === 2 ? ownerSuite(r.number(1)) : SENTRY_SLH_P2MR_LEAF_VERSION;
    if ((version === 2) !== (ownerLeafVersion === SHRINCS_OWNER || nextOwnerLeafVersion === SHRINCS_OWNER))
      fail('INVALID_PAYLOAD', 'Noncanonical operator owner suite version');
    const pqOwnerCommitment =
      ownerAuthority === P2MR_OWNER_AUTHORITY ? r.read(32) : empty;
    const pqOwnerDerivationNonce =
      ownerAuthority === P2MR_OWNER_AUTHORITY ? r.read(32) : empty;
    const ownerProof = ownerLeafVersion === SHRINCS_OWNER ? r.vector(SHRINCS_MAX_SIGNATURE) : r.read(
        ownerAuthority === P2MR_OWNER_AUTHORITY ? PQ_SIGNATURE_SIZE : 65
      ),
      primarySignature = r.read(PQ_SIGNATURE_SIZE);
    if (
      (ownerLeafVersion === SHRINCS_OWNER && !validOwnerSignature(ownerLeafVersion, ownerProof)) ||
      (kind === 'rotateOperator' &&
        ownerAuthority === 0 &&
        nonzero(ownerProof)) ||
      (ownerAuthority === P2MR_OWNER_AUTHORITY &&
        (ownerKeyVersion === 0 ||
          (!ownerDraft &&
            (!nonzero(pqOwnerOpening) || !nonzero(pqOwnerCommitment)))))
    )
      fail('INVALID_CANDIDATE', 'Invalid global-operator owner authorization');
    payload = {
      kind,
      version: version as 1 | 2,
      nextOwnerLeafVersion,
      ownerAuthority,
      proTxHash,
      candidate,
      inputsHash,
      ownerKeyVersion,
      ownerLeafVersion,
      pqOwnerOpening,
      pqOwnerCommitment,
      pqOwnerDerivationNonce,
      ownerProof,
      primarySignature,
    };
  } else if (kind === 'register') {
    const type = r.number(2),
      mode = r.number(2);
    if (
      type !== 0 ||
      (mode !== 0 && !(version === 3 && (mode >= 1 && mode <= 4)))
    )
      fail('INVALID_PAYLOAD', 'Unknown node type or mode');
    const collateralTxid = displayHash(r.read(32));
    const internal = !nonzero(fromHex(collateralTxid));
    const collateralVout = r.number(4),
      service = registrationService(r.read(18));
    if (service.port !== 0 && service.network !== 1)
      fail('UNSUPPORTED_SERVICE', 'Current Core requires IPv4');
    const ownerKeyId = r.read(20),
      operatorPublicKey = version === 2 ? r.read(48) : empty,
      votingKeyId = r.read(20);
    const reward = r.number(2),
      payoutScript = r.vector(10000),
      inputsHash = r.read(32);
    const pqVotingCommitment = version === 3 ? r.read(32) : empty,
      pqOwnerCommitment = version === 3 ? r.read(32) : empty;
    const ownerLeafVersion = mode >= 3 ? SHRINCS_OWNER : SENTRY_SLH_P2MR_LEAF_VERSION;
    const boundCollateral =
      mode === 1 || mode === 3
        ? {
            coldKeyCommitment: r.read(32),
            opening: r.read(openingSize(ownerLeafVersion)),
            nonce: r.read(32),
          }
        : undefined;
    const fundingCollateralKeyCommitment = (mode === 2 || mode === 4) ? r.read(32) : undefined;
    const p2mrFunding =
      internal &&
      /^5220[0-9a-f]{64}$/.test(tx.outputs[collateralVout]?.scriptHex ?? '');
    if (
      (version === 3 && p2mrFunding) !== (mode === 2 || mode === 4) ||
      (fundingCollateralKeyCommitment &&
        !nonzero(fundingCollateralKeyCommitment))
    )
      fail(
        'INVALID_PAYLOAD',
        'Internal PQ cold collateral requires its funded registration mode and cold commitment'
      );
    const primarySignature = r.vector(boundCollateral ? PQ_SIGNATURE_SIZE : 65);
    if (
      boundCollateral &&
      (internal ||
        !nonzero(boundCollateral.coldKeyCommitment) ||
        nonzero(ownerKeyId) ||
        nonzero(votingKeyId) ||
        (ownerDraft
          ? nonzero(boundCollateral.opening) ||
            nonzero(boundCollateral.nonce) ||
            nonzero(pqOwnerCommitment)
          : !nonzero(boundCollateral.opening) ||
            !nonzero(boundCollateral.nonce)))
    )
      fail('INVALID_PAYLOAD', 'Invalid bound collateral bootstrap fields');
    const ownerProof = empty;
    if (
      reward > 10000 ||
      (boundCollateral ? !validOwnerSignature(ownerLeafVersion, primarySignature) : primarySignature.length !== (internal ? 0 : 65)) ||
      (version === 2 &&
        (!nonzero(operatorPublicKey) ||
          !nonzero(ownerKeyId) ||
          !nonzero(votingKeyId))) ||
      (version === 3 &&
        (!nonzero(pqVotingCommitment) ||
          (!(boundCollateral && ownerDraft) && !nonzero(pqOwnerCommitment)) ||
          hex(pqVotingCommitment) === hex(pqOwnerCommitment)))
    )
      fail('INVALID_PAYLOAD', 'Invalid registration keys or reward');
    payload = {
      kind,
      version,
      boundCollateral,
      fundingCollateralKeyCommitment,
      ownerLeafVersion,
      collateralTxid,
      collateralVout,
      service,
      ownerKeyId,
      operatorPublicKey,
      votingKeyId,
      reward,
      payoutScript,
      inputsHash,
      pqVotingCommitment,
      pqOwnerCommitment,
      primarySignature,
      ownerProof,
    };
  } else if (kind === 'updateRegistrar') {
    const proTxHash = displayHash(r.read(32));
    hashBytes(proTxHash, 'proTxHash');
    const mode = r.number(2);
    if (mode !== 0 && !(version === 3 && mode <= 3))
      fail('INVALID_PAYLOAD', 'Unknown registrar mode');
    const nextOwnerLeafVersion = mode & 2 ? SHRINCS_OWNER : SENTRY_SLH_P2MR_LEAF_VERSION;
    const collateralRollover =
      mode & 1
        ? { outputIndex: r.number(4), keyCommitment: r.read(32) }
        : undefined;
    const operatorPublicKey = version === 2 ? r.read(48) : empty,
      votingKeyId = r.read(20),
      payoutScript = r.vector(10000),
      inputsHash = r.read(32);
    const pqVotingCommitment = version === 3 ? r.read(32) : empty;
    const ownerKeyVersion = version === 3 ? r.number(4) : 0;
    const ownerLeafVersion = ownerKeyVersion
      ? ownerSuite(r.number(1))
      : 0;
    const pqOwnerOpening = ownerKeyVersion ? r.read(openingSize(ownerLeafVersion)) : empty;
    const pqOwnerCommitment = version === 3 ? r.read(32) : empty;
    const pqOwnerDerivationNonce = ownerKeyVersion ? r.read(32) : empty;
    const primarySignature = r.vector(PQ_SIGNATURE_SIZE);
    const ownerProof = empty;
    if (
      (ownerKeyVersion ? !validOwnerSignature(ownerLeafVersion, primarySignature) : primarySignature.length !== 65) ||
      (!ownerDraft && !!ownerKeyVersion !== nonzero(pqOwnerOpening)) ||
      (version === 2 && (!nonzero(operatorPublicKey) || !nonzero(votingKeyId)))
    )
      fail('INVALID_PAYLOAD', 'Invalid registrar key or signature size');
    payload = {
      kind,
      version,
      proTxHash,
      operatorPublicKey,
      votingKeyId,
      payoutScript,
      inputsHash,
      pqVotingCommitment,
      pqOwnerCommitment,
      pqOwnerOpening,
      pqOwnerDerivationNonce,
      collateralRollover,
      nextOwnerLeafVersion,
      ownerKeyVersion,
      ownerLeafVersion,
      primarySignature,
      ownerProof,
    };
  } else {
    const proTxHash = displayHash(r.read(32));
    hashBytes(proTxHash, 'proTxHash');
    const reason = r.number(2),
      inputsHash = r.read(32),
      globalKeyVersion = version === 3 ? r.number(4) : 0;
    if (reason > 3 || (version === 3 && !globalKeyVersion))
      fail('INVALID_PAYLOAD', 'Invalid revocation reason/key version');
    payload = {
      kind,
      version,
      proTxHash,
      reason,
      inputsHash,
      globalKeyVersion,
      primarySignature: r.read(
        version === 3 ? PQ_SIGNATURE_SIZE : BLS_SIGNATURE_SIZE
      ),
      ownerProof: empty,
    };
  }
  r.end();
  if (
    ownerDraft &&
    ((!(payload.kind === 'register' && payload.boundCollateral) &&
      (!isEnrolledOwnerPayload(payload) ||
        nonzero(payload.pqOwnerOpening) ||
        nonzero(payload.pqOwnerDerivationNonce))) ||
      nonzero(payload.primarySignature) ||
      nonzero(payload.ownerProof) ||
      tx.inputs.some((input) => input.scriptHex || input.witness.length))
  ) {
    fail(
      'INVALID_OWNER_DRAFT',
      'Owner drafts require a blinded opening and entirely unsigned transaction'
    );
  }
  const actualInputs = hash256(
    concat(
      ...tx.inputs.map((i) =>
        concat(hashBytes(i.txid), integerBytes(i.vout, 4))
      )
    )
  );
  if (hex(actualInputs) !== hex(payload.inputsHash))
    fail(
      'INPUTS_MISMATCH',
      'Management payload does not bind these exact ordered inputs'
    );
  if (hex(managementPayloadBytes(payload)) !== hex(bytes))
    fail('NON_CANONICAL', 'Management payload is not canonical');
  return { payload, outputIndex, tx };
}

/** The cold key commitment from the canonical external registration, in Core display order. */
export function getSentryBoundRegistrationColdKeyCommitment(
  transactionHex: string
): string | undefined {
  const { payload } = managementPayload(transactionHex, 'register');
  if (payload.kind === 'register' && payload.boundCollateral)
    return displayHash(payload.boundCollateral.coldKeyCommitment);
  return undefined;
}

function checkFundedCollateral(
  payload: RegistrationPayload,
  tx: ReturnType<typeof decodeSentryTransaction>,
  genesisHash: string
): string | undefined {
  const cold = payload.fundingCollateralKeyCommitment;
  if (!cold) return;
  const script = tx.outputs[payload.collateralVout]?.scriptHex;
  if (
    script !==
    '5220' + sentryCollateralRootFromCommitment(genesisHash, hex(cold))
  )
    fail(
      'COLLATERAL_MISMATCH',
      'Funded registration must create the committed cold collateral output'
    );
  const authorities = [
    '5220' + hex(payload.pqOwnerCommitment),
    '5220' + hex(payload.pqVotingCommitment),
  ];
  if (
    script === hex(payload.payoutScript) ||
    authorities.includes(script) ||
    authorities.includes(hex(payload.payoutScript))
  )
    fail(
      'KEY_REUSE',
      'Owner, voting, collateral and payout addresses must be separate'
    );
  return displayHash(cold);
}

/** The authenticated cold commitment a PAYMENT fee signer must keep separate from its own key. */
export function getSentryRegistrationColdKeyCommitment(
  transactionHex: string,
  genesisHash: string
): string | undefined {
  const { payload, tx } = managementPayload(transactionHex, 'register');
  if (payload.kind === 'register')
    return payload.boundCollateral
      ? displayHash(payload.boundCollateral.coldKeyCommitment)
      : checkFundedCollateral(payload, tx, genesisHash);
}

export function isEnrolledOwnerPayload(
  payload: ManagementPayload
): payload is RegistrarPayload | OperatorPayload {
  return (
    (payload.kind === 'updateRegistrar' ||
      payload.kind === 'registerOperator' ||
      payload.kind === 'rotateOperator') &&
    payload.ownerKeyVersion > 0
  );
}

export function validateSentryManagementRequest(
  value: unknown
): SentryManagementRequest {
  return validateManagement(value, false);
}
export function validateSentryOwnerDraft(
  value: unknown
): SentryManagementRequest {
  return validateManagement(value, true);
}
export function isSentryOwnerDraft(value: unknown): boolean {
  try {
    validateSentryOwnerDraft(value);
    return true;
  } catch {
    return false;
  }
}
function validateManagement(
  value: unknown,
  ownerDraft: boolean
): SentryManagementRequest {
  const v = object(
    value,
    [
      'version',
      'operation',
      'chain',
      'transactionHex',
      'bootstrapOwnerRoot',
      'fundingOutpoint',
      'fundingCollateralKeyCommitment',
    ],
    'management request'
  );
  if (
    v.version !== 1 ||
    ![
      'register',
      'updateRegistrar',
      'revoke',
      'registerOperator',
      'rotateOperator',
    ].includes(String(v.operation))
  )
    fail('UNSUPPORTED_OPERATION', 'Unknown management operation');
  const c = object(v.chain, ['genesisHash', 'era'], 'chain');
  if (c.era !== 'legacy-v3' && c.era !== 'pq-v4')
    fail('UNSUPPORTED_ERA', 'Unknown management era');
  const chain = {
    genesisHash: displayHash(hashBytes(c.genesisHash)),
    era: c.era,
  } as SentryChain;
  const operation = v.operation as SentryManagementRequest['operation'],
    transactionHex = hex(fromHex(v.transactionHex, 'transaction', undefined, MAX_STANDARD_TX_WEIGHT));
  const { payload, tx } = managementPayload(
    transactionHex,
    operation,
    ownerDraft
  );
  if (requiresShrincsOwner(payload)) checkShrincsOwnerGenesis(chain.genesisHash);
  const isGlobal =
    operation === 'registerOperator' || operation === 'rotateOperator';
  if (
    !isGlobal &&
    payload.version !== (chain.era === 'pq-v4' ? 3 : 2) &&
    !(
      operation === 'updateRegistrar' &&
      payload.version === 3 &&
      chain.era === 'legacy-v3'
    )
  )
    fail('ERA_MISMATCH', 'Payload does not match the active management era');
  let bootstrapOwnerRoot: string | undefined;
  if (v.bootstrapOwnerRoot !== undefined) {
    if (payload.kind !== 'register' || !payload.boundCollateral)
      fail(
        'INVALID_REQUEST',
        'A bootstrap owner descriptor requires bound registration'
      );
    bootstrapOwnerRoot = hex(
      fromHex(v.bootstrapOwnerRoot, 'bootstrap owner root', 32)
    );
    if (!nonzero(fromHex(bootstrapOwnerRoot)))
      fail('INVALID_KEY', 'Empty bootstrap owner root');
  }
  if (
    payload.kind === 'register' &&
    payload.boundCollateral &&
    ownerDraft &&
    !bootstrapOwnerRoot
  )
    fail(
      'INVALID_OWNER_DRAFT',
      'Bound registration requires its bootstrap owner descriptor'
    );
  let fundingOutpoint: SentryManagementRequest['fundingOutpoint'];
  const fundingCollateralKeyCommitment =
    payload.kind === 'register'
      ? checkFundedCollateral(payload, tx, chain.genesisHash)
      : undefined;
  if (
    v.fundingCollateralKeyCommitment !== undefined &&
    displayHash(
      hashBytes(
        v.fundingCollateralKeyCommitment,
        'funding collateral key commitment'
      )
    ) !== fundingCollateralKeyCommitment
  )
    fail(
      'COLLATERAL_MISMATCH',
      'The supplied cold collateral commitment does not match the registration'
    );
  if (v.fundingOutpoint !== undefined) {
    if (payload.kind !== 'register' || !fundingCollateralKeyCommitment)
      fail(
        'INVALID_REQUEST',
        'Selected funding requires internal PQ registration'
      );
    const input = object(
      v.fundingOutpoint,
      ['txid', 'vout'],
      'selected funding outpoint'
    );
    fundingOutpoint = {
      txid: displayHash(hashBytes(input.txid)),
      vout: uint(input.vout, 32, 'selected funding vout'),
    };
    const { txid, vout } = fundingOutpoint;
    if (!tx.inputs.some((i) => i.txid === txid && i.vout === vout))
      fail(
        'INPUTS_MISMATCH',
        'Registration does not consume the selected funding output'
      );
  }
  return {
    version: 1,
    operation,
    chain,
    transactionHex,
    ...(bootstrapOwnerRoot && { bootstrapOwnerRoot }),
    ...(fundingOutpoint && { fundingOutpoint }),
    ...(fundingCollateralKeyCommitment && { fundingCollateralKeyCommitment }),
  };
}

function fund(
  p: ManagementPayload,
  chain: SentryChain,
  inputs: SentryTxInput[],
  outputs: SentryTxOutput[],
  lockTime = 0,
  hints?: Pick<
    SentryManagementRequest,
    'bootstrapOwnerRoot' | 'fundingOutpoint' | 'fundingCollateralKeyCommitment'
  >
): SentryManagementRequest {
  if (!inputs.length || inputs.length > 256 || outputs.length > 255)
    fail('LIMIT', 'Invalid funding size');
  const txInputs = inputs.map((i) => ({
    txid: displayHash(hashBytes(i.txid)),
    vout: uint(i.vout, 32, 'vout'),
    sequence: uint(i.sequence ?? 0xfffffffe, 32, 'sequence'),
    scriptHex: '',
    witness: [],
  }));
  p.inputsHash = hash256(
    concat(
      ...txInputs.map((i) => concat(hashBytes(i.txid), integerBytes(i.vout, 4)))
    )
  );
  const txOutputs = outputs.map((o) => {
    const script = fromHex(o.scriptHex);
    if (script[0] === 0x6a)
      fail('INVALID_OUTPUT', 'Only one node payload is permitted');
    return {
      valueSatoshis: amount(o.valueSatoshis, 'output').toString(),
      scriptHex: hex(script),
    };
  });
  txOutputs.push({
    valueSatoshis: '0',
    scriptHex: hex(opReturn(managementPayloadBytes(p))),
  });
  const request = {
    version: 1 as const,
    operation: p.kind,
    chain,
    ...hints,
    transactionHex: hex(
      encodeTransaction({
        version: MANAGEMENT_TX_VERSION[p.kind],
        inputs: txInputs,
        outputs: txOutputs,
        lockTime: uint(lockTime, 32, 'locktime'),
      })
    ),
  };
  return (p.kind === 'register' && p.boundCollateral) ||
    (isEnrolledOwnerPayload(p) && !nonzero(p.pqOwnerOpening))
    ? validateSentryOwnerDraft(request)
    : validateSentryManagementRequest(request);
}

export function buildSentryRegistration(
  o: BuildSentryRegistration
): SentryManagementRequest {
  const pq = o.chain.era === 'pq-v4';
  const bound = o.boundCollateral;
  const ownerLeafVersion = ownerSuite(o.ownerLeafVersion ?? SENTRY_SLH_P2MR_LEAF_VERSION);
  if (ownerLeafVersion === SHRINCS_OWNER && (!pq || (!bound && !o.fundingCollateralKeyCommitment)))
    fail('INVALID_REQUEST', 'SHRINCS registration requires bound or funded PQ collateral');
  const internal = !nonzero(
    fromHex(o.collateralOutpoint.txid, 'collateral txid', 32)
  );
  const fundingP2MR =
    pq &&
    internal &&
    /^5220[0-9a-f]{64}$/i.test(
      o.outputs[o.collateralOutpoint.vout]?.scriptHex ?? ''
    );
  if (
    fundingP2MR !== (o.fundingCollateralKeyCommitment !== undefined) ||
    (o.fundingOutpoint && !fundingP2MR)
  )
    fail(
      'INVALID_REQUEST',
      'Internal PQ collateral requires its destination cold commitment'
    );
  if (bound && (!pq || o.pqOwnerCommitment !== undefined || o.fundingOutpoint))
    fail(
      'INVALID_REQUEST',
      'Bound registration derives its live owner in the wallet'
    );
  return fund(
    {
      kind: 'register',
      ownerLeafVersion,
      version: pq ? 3 : 2,
      fundingCollateralKeyCommitment:
        o.fundingCollateralKeyCommitment === undefined
          ? undefined
          : hashBytes(
              o.fundingCollateralKeyCommitment,
              'funding collateral key commitment'
            ),
      boundCollateral: bound
        ? {
            coldKeyCommitment: hashBytes(
              bound.coldKeyCommitment,
              'cold key commitment'
            ),
            opening: new Uint8Array(openingSize(ownerLeafVersion)),
            nonce: new Uint8Array(32),
          }
        : undefined,
      inputsHash: new Uint8Array(32),
      collateralTxid: hex(
        fromHex(o.collateralOutpoint.txid, 'collateral txid', 32)
      ),
      collateralVout: uint(o.collateralOutpoint.vout, 32, 'collateralVout'),
      service: o.service === '0' || o.service === '::' ? registrationService(new Uint8Array(18)) : parseService(o.service),
      ownerKeyId: fromHex(
        o.ownerKeyId ?? (pq ? '00'.repeat(20) : undefined),
        'owner key id',
        20
      ),
      votingKeyId: fromHex(
        o.votingKeyId ?? (pq ? '00'.repeat(20) : undefined),
        'voting key id',
        20
      ),
      operatorPublicKey: pq
        ? new Uint8Array()
        : fromHex(o.operatorPublicKey, 'operator key', 48),
      pqOwnerCommitment: pq
        ? bound
          ? new Uint8Array(32)
          : fromHex(o.pqOwnerCommitment, 'PQ owner key', 32)
        : new Uint8Array(),
      pqVotingCommitment: pq
        ? fromHex(o.pqVotingCommitment, 'PQ voting key', 32)
        : new Uint8Array(),
      reward: uint(o.operatorRewardBasisPoints, 16, 'operator reward'),
      payoutScript: fromHex(o.payoutScript),
      primarySignature: new Uint8Array(
        bound
          ? (ownerLeafVersion === SHRINCS_OWNER ? 0 : PQ_SIGNATURE_SIZE)
          : nonzero(fromHex(o.collateralOutpoint.txid))
          ? 65
          : 0
      ),
      ownerProof: new Uint8Array(),
    },
    o.chain,
    o.inputs,
    o.outputs,
    o.lockTime,
    {
      ...(bound && { bootstrapOwnerRoot: bound.bootstrapOwnerRoot }),
      ...(o.fundingOutpoint && { fundingOutpoint: o.fundingOutpoint }),
    }
  );
}

export function validateRegistrarEnrollment(
  p: RegistrarPayload,
  node: SentryManagementNode,
  chain: SentryChain,
  ownerDraft: boolean
): void {
  if (p.version !== 3 || (chain.era === 'pq-v4' && node.pqOwnerRecord)) return;
  if (
    (!ownerDraft && !nonzero(p.pqOwnerCommitment)) ||
    hex(p.votingKeyId) !== node.votingKeyId.toLowerCase() ||
    hex(p.payoutScript) !== node.payoutScript.toLowerCase() ||
    (node.pqVotingCommitment !== undefined &&
      hex(p.pqVotingCommitment) !==
        hex(fromHex(node.pqVotingCommitment, 'current PQ voting key', 32)))
  )
    fail(
      'INVALID_OWNER_ENROLLMENT',
      'Owner enrollment or preparation must preserve the payout and existing voter and install a PQ owner'
    );
}

/** Size coin selection for the largest possible detached owner authorization before signing. */
export function sentryManagementFundingScript(request: SentryManagementRequest): Uint8Array {
  const { payload } = managementPayload(request.transactionHex, request.operation, isSentryOwnerDraft(request));
  if ('ownerLeafVersion' in payload && payload.ownerLeafVersion === SHRINCS_OWNER) {
    if (payload.kind === 'registerOperator' || payload.kind === 'rotateOperator')
      payload.ownerProof = new Uint8Array(SHRINCS_MAX_SIGNATURE);
    else if (payload.kind === 'updateRegistrar' || (payload.kind === 'register' && payload.boundCollateral))
      payload.primarySignature = new Uint8Array(SHRINCS_MAX_SIGNATURE);
  }
  return opReturn(managementPayloadBytes(payload));
}

export function buildSentryRegistrarUpdate(
  o: BuildSentryRegistrarUpdate
): SentryManagementRequest {
  const pq = o.chain.era === 'pq-v4' || o.ownerPreparation === true;
  if ((!pq || !o.node.pqOwnerRecord) && o.pqOwnerOpening !== undefined)
    fail(
      'INVALID_OWNER',
      'A registrar without an enrolled PQ owner does not open a key'
    );
  if (!pq && o.collateralRollover)
    fail(
      'UNSUPPORTED_OPERATION',
      'Collateral rollover requires PQ preparation or activation'
    );
  if (pq && o.operatorPublicKey !== undefined)
    fail(
      'UNSUPPORTED_OPERATION',
      'PQ operator rotation uses a separate global-key operation'
    );
  validateOwnerRecord(o.node.pqOwnerRecord, false);
  const ownerLeafVersion = ownerSuite(o.node.pqOwnerRecord?.leafVersion ?? SENTRY_SLH_P2MR_LEAF_VERSION);
  const nextOwnerLeafVersion = ownerSuite(o.nextOwnerLeafVersion ?? ownerLeafVersion);
  if (!pq && nextOwnerLeafVersion === SHRINCS_OWNER) fail('INVALID_REQUEST', 'SHRINCS requires PQ owner preparation');
  const payload: RegistrarPayload = {
    kind: 'updateRegistrar',
    version: pq ? 3 : 2,
    proTxHash: o.node.proTxHash,
    inputsHash: new Uint8Array(32),
    votingKeyId: fromHex(
      o.votingKeyId ?? o.node.votingKeyId,
      'voting key id',
      20
    ),
    operatorPublicKey: pq
      ? new Uint8Array()
      : fromHex(
          o.operatorPublicKey ?? o.node.operatorPublicKey,
          'operator key',
          48
        ),
    payoutScript: fromHex(o.payoutScript ?? o.node.payoutScript),
    pqVotingCommitment: pq
      ? fromHex(
          o.pqVotingCommitment ?? o.node.pqVotingCommitment ?? '00'.repeat(32),
          'PQ voting key',
          32
        )
      : new Uint8Array(),
    pqOwnerCommitment: pq
      ? fromHex(o.pqOwnerCommitment ?? '00'.repeat(32), 'PQ owner key', 32)
      : new Uint8Array(),
    nextOwnerLeafVersion,
    ownerLeafVersion: pq && o.node.pqOwnerRecord ? ownerLeafVersion : 0,
    pqOwnerOpening:
      pq && o.node.pqOwnerRecord
        ? fromHex(o.pqOwnerOpening ?? '00'.repeat(openingSize(ownerLeafVersion)), 'owner opening', openingSize(ownerLeafVersion))
        : new Uint8Array(),
    pqOwnerDerivationNonce:
      pq && o.node.pqOwnerRecord
        ? fromHex(
            o.pqOwnerDerivationNonce ?? '00'.repeat(32),
            'owner successor nonce',
            32
          ).reverse()
        : new Uint8Array(),
    collateralRollover: o.collateralRollover
      ? {
          outputIndex: uint(
            o.collateralRollover.outputIndex,
            32,
            'replacement output index'
          ),
          keyCommitment: fromHex(
            o.collateralRollover.keyCommitment,
            'replacement collateral commitment',
            32
          ).reverse(),
        }
      : undefined,
    ownerKeyVersion: pq ? o.node.pqOwnerRecord?.keyVersion ?? 0 : 0,
    primarySignature: new Uint8Array(
      pq && o.node.pqOwnerRecord ? (ownerLeafVersion === SHRINCS_OWNER ? 0 : PQ_SIGNATURE_SIZE) : 65
    ),
    ownerProof: new Uint8Array(),
  };
  validateRegistrarEnrollment(
    payload,
    o.node,
    o.chain,
    !!o.node.pqOwnerRecord && !nonzero(payload.pqOwnerOpening)
  );
  return fund(payload, o.chain, o.inputs, o.outputs, o.lockTime);
}

export function buildSentryOperatorUpdate(
  o: BuildSentryOperatorUpdate
): SentryManagementRequest {
  if (o.mode !== 'initial' && o.mode !== 'rotate')
    fail('UNSUPPORTED_OPERATION', 'Unknown operator update mode');
  validateOwnerRecord(o.node.pqOwnerRecord, o.chain.era === 'pq-v4');
  const pqOwner = !!o.node.pqOwnerRecord;
  const ownerLeafVersion = ownerSuite(o.node.pqOwnerRecord?.leafVersion ?? SENTRY_SLH_P2MR_LEAF_VERSION);
  const nextOwnerLeafVersion = ownerSuite(o.nextOwnerLeafVersion ?? ownerLeafVersion);
  const extended = ownerLeafVersion === SHRINCS_OWNER || nextOwnerLeafVersion === SHRINCS_OWNER;
  if (extended && !pqOwner)
    fail('INVALID_REQUEST', 'Extended global owner suites require a P2MR owner');
  return fund(
    {
      kind: o.mode === 'initial' ? 'registerOperator' : 'rotateOperator',
      version: extended ? 2 : 1,
      nextOwnerLeafVersion,
      ownerAuthority: pqOwner ? P2MR_OWNER_AUTHORITY : 0,
      proTxHash: o.node.proTxHash,
      candidate: { ...o.candidate },
      inputsHash: new Uint8Array(32),
      ownerKeyVersion: pqOwner ? o.node.pqOwnerRecord!.keyVersion : 0,
      ownerLeafVersion: pqOwner ? ownerLeafVersion : 0,
      pqOwnerOpening: pqOwner
        ? fromHex(o.pqOwnerOpening ?? '00'.repeat(openingSize(ownerLeafVersion)), 'owner opening', openingSize(ownerLeafVersion))
        : new Uint8Array(),
      pqOwnerCommitment: pqOwner
        ? fromHex(
            o.pqOwnerCommitment ?? '00'.repeat(32),
            'successor owner root',
            32
          )
        : new Uint8Array(),
      pqOwnerDerivationNonce: pqOwner
        ? fromHex(
            o.pqOwnerDerivationNonce ?? '00'.repeat(32),
            'owner successor nonce',
            32
          ).reverse()
        : new Uint8Array(),
      primarySignature: new Uint8Array(PQ_SIGNATURE_SIZE),
      ownerProof: new Uint8Array(pqOwner ? (ownerLeafVersion === SHRINCS_OWNER ? 0 : PQ_SIGNATURE_SIZE) : 65),
    },
    o.chain,
    o.inputs,
    o.outputs,
    o.lockTime
  );
}

export function buildSentryRevocation(
  o: BuildSentryRevocation
): SentryManagementRequest {
  const pq = o.chain.era === 'pq-v4';
  validateOwnerRecord(o.node.pqOwnerRecord, pq);
  return fund(
    {
      kind: 'revoke',
      version: pq ? 3 : 2,
      proTxHash: o.node.proTxHash,
      inputsHash: new Uint8Array(32),
      reason: uint(o.reason, 16, 'reason'),
      globalKeyVersion: pq
        ? uint(o.node.globalKeyVersion, 32, 'global key version')
        : 0,
      primarySignature: new Uint8Array(
        pq ? PQ_SIGNATURE_SIZE : BLS_SIGNATURE_SIZE
      ),
      ownerProof: new Uint8Array(),
    },
    o.chain,
    o.inputs,
    o.outputs,
    o.lockTime
  );
}

export function scriptAddress(
  script: Uint8Array,
  network: SentryNetworkEncoding
): string {
  if (!/^[a-z0-9]{1,20}$/.test(network.bech32Hrp))
    fail('INVALID_NETWORK', 'Invalid configured address prefix');
  const h = hex(script);
  if (/^76a914[0-9a-f]{40}88ac$/.test(h))
    return base58check(sha256).encode(
      concat(
        integerBytes(uint(network.pubKeyHash, 8, 'pubkey prefix'), 1),
        script.slice(3, 23)
      )
    );
  if (/^a914[0-9a-f]{40}87$/.test(h))
    return base58check(sha256).encode(
      concat(
        integerBytes(uint(network.scriptHash, 8, 'script prefix'), 1),
        script.slice(2, 22)
      )
    );
  const version =
    script[0] === 0
      ? 0
      : script[0] >= 0x51 && script[0] <= 0x60
      ? script[0] - 0x50
      : -1;
  if (
    version >= 0 &&
    script.length >= 4 &&
    script[1] === script.length - 2 &&
    script[1] <= 40 &&
    (version !== 0 || script[1] === 20 || script[1] === 32)
  ) {
    const coder = version === 0 ? bech32 : bech32m;
    return coder.encode(network.bech32Hrp, [
      version,
      ...coder.toWords(script.slice(2)),
    ]);
  }
  fail('INVALID_PAYOUT', 'Node payout must be a standard destination script');
}

export function registrationMessage(
  p: RegistrationPayload,
  network: SentryNetworkEncoding
): string {
  const owner =
    p.version === 3
      ? sentryP2MRAddress(hex(p.pqOwnerCommitment), network.bech32Hrp)
      : scriptAddress(concat(Uint8Array.of(0, 20), p.ownerKeyId), network);
  const voting =
    p.version === 3
      ? sentryP2MRAddress(hex(p.pqVotingCommitment), network.bech32Hrp)
      : scriptAddress(concat(Uint8Array.of(0, 20), p.votingKeyId), network);
  return `${scriptAddress(p.payoutScript, network)}|${
    p.reward
  }|${owner}|${voting}|${displayHash(
    hash256(managementPayloadBytes(p, true))
  )}`;
}

export function registrationMessageDigest(
  p: RegistrationPayload,
  network: SentryNetworkEncoding
): Uint8Array {
  return hash256(
    concat(
      vector(new TextEncoder().encode('Syscoin Signed Message:\n')),
      vector(new TextEncoder().encode(registrationMessage(p, network)))
    )
  );
}

/** Convert trusted Core owner/voting address fields into their signed key ID. */
export function sentryKeyIdFromAddress(
  value: string,
  network: SentryNetworkEncoding
): string {
  if (typeof value !== 'string' || value.length > 128)
    fail('INVALID_ADDRESS', 'Invalid node authority address');
  try {
    const decoded = bech32.decode(value as `${string}1${string}`);
    const bytes = bech32.fromWords(decoded.words.slice(1));
    if (
      decoded.prefix !== network.bech32Hrp ||
      decoded.words[0] !== 0 ||
      bytes.length !== 20
    )
      fail(
        'INVALID_ADDRESS',
        'Owner/voting address must be this network single-key address'
      );
    return hex(Uint8Array.from(bytes));
  } catch {
    try {
      const bytes = base58check(sha256).decode(value);
      if (bytes.length !== 21 || bytes[0] !== network.pubKeyHash)
        fail('INVALID_ADDRESS', 'Wrong node address network/type');
      return hex(bytes.slice(1));
    } catch {
      return fail(
        'INVALID_ADDRESS',
        'Owner/voting address must be this network single-key address'
      );
    }
  }
}
