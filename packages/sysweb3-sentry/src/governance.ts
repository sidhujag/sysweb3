import { base64 } from '@scure/base';

import {
  concat,
  displayHash,
  equal,
  fail,
  fromHex,
  hash256,
  hashBytes,
  hex,
  integerBytes,
  object,
  uint,
} from './bytes.js';
export { PQ_FUNDING_VOTE_BYTES } from './p2mr.js';
import {
  PQ_FUNDING_VOTE_BYTES,
  PQ_FUNDING_LEAF_OFFSET,
  verifyP2MRLeafSignature,
  checkSentryP2MRLeafVersion,
  SENTRY_SLH_P2MR_LEAF_VERSION,
  sentryColdKeyCommitment,
  sentryP2MRRoot,
} from './p2mr.js';
import { sentryKeyId } from './management.js';

import type { SentryAuthorityKey } from './management-types.js';

export const MAX_GOVERNANCE_VOTE_NODES = 20;
const FUNDING_DOMAIN = new TextEncoder().encode(
  'SYS_PQ_GOV_PROPOSAL_FUNDING_VOTE_V1'
);
const GOVERNANCE_FORMAT = 1;
const FUNDING_VOTER_AUTHORITY = 1;

interface SigningBlock {
  hash: string;
  height: number;
}
export interface SentryGovernanceOutpoint {
  txid: string;
  vout: number;
}
export interface SentryGovernanceVoteNode {
  proTxHash: string;
  collateralOutpoint: SentryGovernanceOutpoint;
}
export interface SentryGovernanceVoteFields {
  proposalHash: string;
  signal: 'funding';
  outcome: 'yes' | 'no' | 'abstain';
  timestamp: number;
  collateralOutpoint: SentryGovernanceOutpoint;
}
export interface SentryGovernanceVoteRequest
  extends Omit<SentryGovernanceVoteFields, 'collateralOutpoint'> {
  version: 1;
  chain: { genesisHash: string; era: 'legacy-v3' | 'pq-v4' };
  /** Optional PQ anchor, independently resolved and checked by the wallet. */
  signingBlock?: SigningBlock;
  nodes: SentryGovernanceVoteNode[];
}
export interface SentryGovernanceVotingNode extends SentryGovernanceVoteNode {
  /** Registered Hash160 on legacy networks, raw voting P2MR root on PQ networks. */
  votingKeyId: string;
  /** Current owner witness program in script byte order, required for PQ votes. */
  ownerCommitment?: string;
  boundCollateral?: { coldKeyCommitment: string; bootstrapOwnerRoot: string };
  votingKeyVersion?: number;
  votingKeyActivatedHeight?: number;
  /** First confirmed owner enrollment, retained across owner rotations. */
  ownerEnrolledHeight?: number;
  valid: true;
}
export interface SentryGovernanceVoteContext {
  chain: { genesisHash: string; era: 'legacy-v3' | 'pq-v4' };
  /** Independently resolved proposal and current time, not caller assertions. */
  proposalHash: string;
  /** Presentation metadata from the independently resolved proposal; not signed. */
  proposal?: { name: string; url?: string };
  now: number;
  /** Independently resolved reference block used for PQ funding votes. */
  signingBlock?: SigningBlock;
  nodes: SentryGovernanceVotingNode[];
}
export interface SentryGovernanceVoteReview {
  signingBlock?: SigningBlock;
  request: SentryGovernanceVoteRequest;
  proposal?: { name: string; url?: string };
  nodes: Array<
    SentryGovernanceVotingNode & { digest: string; voteHash: string }
  >;
}
export interface SentryGovernanceVoteResponse extends SentryGovernanceVoteNode {
  /** Canonical base64 of the era's Core funding authorization. */
  voteSig: string;
  /** Core uint256 display order; digest() returns the raw signing bytes instead. */
  signatureHash: string;
  voteHash: string;
}

function canonicalHash(value: unknown, name: string, size = 32): string {
  if (
    typeof value !== 'string' ||
    !new RegExp(`^[0-9a-f]{${size * 2}}$`).test(value) ||
    /^0+$/.test(value)
  )
    fail('INVALID_HASH', `${name} must be nonzero lowercase ${size}-byte hex`);
  return value;
}
function safeTime(value: unknown, name: string): number {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    Object.is(value, -0)
  )
    fail(
      'INVALID_TIME',
      `${name} must be a nonnegative safe integer of Unix seconds`
    );
  return value;
}
function outpoint(value: unknown): SentryGovernanceOutpoint {
  const p = object(value, ['txid', 'vout'], 'collateral outpoint');
  const vout = uint(p.vout, 32, 'collateral output index');
  // voteraw parses this RPC parameter as a signed C++ int before constructing COutPoint.
  if (vout > 0x7fffffff || Object.is(vout, -0))
    fail('INVALID_OUTPOINT', 'Collateral index exceeds voteraw range');
  return { txid: canonicalHash(p.txid, 'collateral txid'), vout };
}
function node(
  value: unknown,
  trusted = false,
  signingBlock?: SigningBlock
): SentryGovernanceVotingNode | SentryGovernanceVoteNode {
  const n = object(
    value,
    trusted
      ? [
          'proTxHash',
          'collateralOutpoint',
          'votingKeyId',
          'valid',
          ...(signingBlock
            ? [
                'ownerCommitment',
                'boundCollateral',
                'votingKeyVersion',
                'votingKeyActivatedHeight',
                'ownerEnrolledHeight',
              ]
            : []),
        ]
      : ['proTxHash', 'collateralOutpoint'],
    'voting node'
  );
  const result = {
    proTxHash: canonicalHash(n.proTxHash, 'proTxHash'),
    collateralOutpoint: outpoint(n.collateralOutpoint),
  };
  if (!trusted) return result;
  if (n.valid !== true)
    fail('INVALID_NODE', 'Voting node is not currently valid');
  if (signingBlock) {
    const version = uint(n.votingKeyVersion, 32, 'voting key version');
    const height = uint(
      n.votingKeyActivatedHeight,
      32,
      'voting key activation height'
    );
    const ownerEnrolledHeight = uint(
      n.ownerEnrolledHeight,
      32,
      'owner enrollment height'
    );
    if (ownerEnrolledHeight > signingBlock.height)
      fail('INVALID_NODE', 'PQ owner was not enrolled at the signing block');
    if (version === 0 || height > signingBlock.height)
      fail('INVALID_NODE', 'Voting key was not active at the signing block');
    const bound =
      n.boundCollateral === undefined
        ? undefined
        : object(
            n.boundCollateral,
            ['coldKeyCommitment', 'bootstrapOwnerRoot'],
            'bound collateral'
          );
    return {
      ...result,
      ...(bound && {
        boundCollateral: {
          coldKeyCommitment: canonicalHash(
            bound.coldKeyCommitment,
            'cold collateral key commitment'
          ),
          bootstrapOwnerRoot: canonicalHash(
            bound.bootstrapOwnerRoot,
            'bootstrap owner root'
          ),
        },
      }),
      votingKeyId: canonicalHash(n.votingKeyId, 'voting root'),
      ownerCommitment: canonicalHash(
        n.ownerCommitment,
        'current owner commitment'
      ),
      votingKeyVersion: version,
      votingKeyActivatedHeight: height,
      ownerEnrolledHeight,
      valid: true,
    };
  }
  return {
    ...result,
    votingKeyId: canonicalHash(n.votingKeyId, 'voting key ID', 20),
    valid: true,
  };
}
function chain(value: unknown) {
  const c = object(value, ['genesisHash', 'era'], 'chain');
  if (c.era !== 'legacy-v3' && c.era !== 'pq-v4')
    fail('UNSUPPORTED_ERA', 'Unsupported sentry governance era');
  return {
    genesisHash: canonicalHash(c.genesisHash, 'genesis hash'),
    era: c.era as 'legacy-v3' | 'pq-v4',
  };
}
function fields(value: unknown): SentryGovernanceVoteFields {
  const f = object(
    value,
    ['proposalHash', 'signal', 'outcome', 'timestamp', 'collateralOutpoint'],
    'vote fields'
  );
  if (f.signal !== 'funding')
    fail(
      'UNSUPPORTED_SIGNAL',
      'Only proposal funding votes use the voting key'
    );
  if (f.outcome !== 'yes' && f.outcome !== 'no' && f.outcome !== 'abstain')
    fail('INVALID_OUTCOME', 'Unsupported vote outcome');
  return {
    proposalHash: canonicalHash(f.proposalHash, 'proposal hash'),
    signal: 'funding',
    outcome: f.outcome,
    timestamp: safeTime(f.timestamp, 'timestamp'),
    collateralOutpoint: outpoint(f.collateralOutpoint),
  };
}
export function validateSentryGovernanceVoteRequest(
  value: unknown
): SentryGovernanceVoteRequest {
  const r = object(
    value,
    [
      'version',
      'chain',
      'signingBlock',
      'proposalHash',
      'signal',
      'outcome',
      'timestamp',
      'nodes',
    ],
    'governance vote'
  );
  if (r.version !== 1)
    fail('UNSUPPORTED_VERSION', 'Unsupported governance vote request');
  const c = chain(r.chain);
  if (r.signingBlock !== undefined && c.era !== 'pq-v4')
    fail('INVALID_BLOCK', 'Only PQ funding votes carry a signing block');
  const requestedBlock =
    r.signingBlock === undefined ? undefined : readSigningBlock(r.signingBlock);
  if (
    !Array.isArray(r.nodes) ||
    r.nodes.length < 1 ||
    r.nodes.length > MAX_GOVERNANCE_VOTE_NODES
  )
    fail('INVALID_BATCH', 'Select between 1 and 20 voting nodes');
  const nodes = r.nodes.map((n) => node(n) as SentryGovernanceVoteNode);
  const ids = new Set(nodes.map((n) => n.proTxHash));
  const outputs = new Set(
    nodes.map(
      (n) => `${n.collateralOutpoint.txid}:${n.collateralOutpoint.vout}`
    )
  );
  if (ids.size !== nodes.length || outputs.size !== nodes.length)
    fail('DUPLICATE_NODE', 'Duplicate voting node or collateral');
  const f = fields({
    proposalHash: r.proposalHash,
    signal: r.signal,
    outcome: r.outcome,
    timestamp: r.timestamp,
    collateralOutpoint: nodes[0].collateralOutpoint,
  });
  return {
    version: 1,
    chain: c,
    ...(requestedBlock ? { signingBlock: requestedBlock } : {}),
    proposalHash: f.proposalHash,
    signal: f.signal,
    outcome: f.outcome,
    timestamp: f.timestamp,
    nodes,
  };
}
function preimage(value: unknown, identity = false): Uint8Array {
  const f = fields(value);
  const outcome = { yes: 1, no: 2, abstain: 3 }[f.outcome];
  return concat(
    hashBytes(f.collateralOutpoint.txid),
    integerBytes(f.collateralOutpoint.vout, 4),
    hashBytes(f.proposalHash),
    integerBytes(identity ? 1 : outcome, 4),
    integerBytes(identity ? outcome : 1, 4),
    integerBytes(f.timestamp, 8)
  );
}
/** Raw digest bytes for GetSignatureHash: outcome then signal, unlike GetHash. */
export function governanceVoteDigest(
  value: SentryGovernanceVoteFields
): string {
  return hex(hash256(preimage(value)));
}
/** Core's vote identity uses signal then outcome, in uint256 display order. */
export function governanceVoteHash(value: SentryGovernanceVoteFields): string {
  return displayHash(hash256(preimage(value, true)));
}
/** Legacy funding votes support either registered public-key encoding. */
export async function governanceVotingKeyIds(
  compressedPublicKey: string
): Promise<{ compressed: string; uncompressed: string }> {
  if (!/^(02|03)[0-9a-f]{64}$/.test(compressedPublicKey))
    fail('INVALID_KEY', 'Expected a canonical compressed voting public key');
  const { secp256k1 } = await import('@noble/curves/secp256k1.js');
  const point = secp256k1.Point.fromBytes(fromHex(compressedPublicKey));
  return {
    compressed: sentryKeyId(compressedPublicKey),
    uncompressed: sentryKeyId(hex(point.toBytes(false))),
  };
}
function readSigningBlock(value: unknown): SigningBlock {
  const block = object(value, ['hash', 'height'], 'signing block');
  const height = uint(block.height, 32, 'signing block height');
  if (height > 0x7fffffff)
    fail('INVALID_HEIGHT', 'Signing height exceeds the Core range');
  return { height, hash: canonicalHash(block.hash, 'signing block hash') };
}

function fundingHeader(
  block: SigningBlock,
  node: SentryGovernanceVotingNode,
  leafVersion: number
): Uint8Array {
  return concat(
    Uint8Array.of(GOVERNANCE_FORMAT, FUNDING_VOTER_AUTHORITY),
    integerBytes(block.height, 4),
    hashBytes(block.hash),
    hashBytes(node.proTxHash),
    integerBytes(node.votingKeyVersion!, 4),
    Uint8Array.of(checkSentryP2MRLeafVersion(leafVersion))
  );
}

export function reviewSentryGovernanceVote(
  value: unknown,
  context: SentryGovernanceVoteContext
): SentryGovernanceVoteReview {
  return reviewGovernanceVote(value, context, SENTRY_SLH_P2MR_LEAF_VERSION);
}

function reviewGovernanceVote(
  value: unknown,
  context: SentryGovernanceVoteContext,
  leafVersion: number
): SentryGovernanceVoteReview {
  const request = validateSentryGovernanceVoteRequest(value);
  const c = chain(context.chain);
  if (
    c.era !== request.chain.era ||
    c.genesisHash !== request.chain.genesisHash
  )
    fail('CHAIN_MISMATCH', 'Voting network or protocol changed');
  if (
    canonicalHash(context.proposalHash, 'verified proposal hash') !==
    request.proposalHash
  )
    fail('PROPOSAL_MISMATCH', 'Verified proposal differs');
  const now = safeTime(context.now, 'current time');
  // Core rejects only future votes; new wallet approvals deliberately also
  // refuse stale timestamps rather than authorizing replayable old drafts.
  if (Math.abs(request.timestamp - now) > 3600)
    fail(
      'STALE_VOTE',
      'New vote approval must be within one hour of current time'
    );
  let proposal: SentryGovernanceVoteContext['proposal'];
  if (context.proposal !== undefined) {
    const p = object(context.proposal, ['name', 'url'], 'proposal metadata');
    if (typeof p.name !== 'string' || p.name.length < 1 || p.name.length > 256)
      fail('INVALID_PROPOSAL', 'Invalid proposal name');
    if (p.url !== undefined) {
      if (typeof p.url !== 'string' || p.url.length > 2048)
        fail('INVALID_PROPOSAL', 'Invalid proposal URL');
      try {
        if (!['https:', 'http:'].includes(new URL(p.url).protocol))
          throw new Error();
      } catch {
        fail('INVALID_PROPOSAL', 'Invalid proposal URL');
      }
    }
    proposal = {
      name: p.name,
      ...(p.url === undefined ? {} : { url: p.url as string }),
    };
  }
  if (
    !Array.isArray(context.nodes) ||
    context.nodes.length !== request.nodes.length
  )
    fail('NODE_MISMATCH', 'Every voting node requires verified context');
  const block =
    c.era === 'pq-v4' ? readSigningBlock(context.signingBlock) : undefined;
  if (
    request.signingBlock &&
    (block?.hash !== request.signingBlock.hash ||
      block?.height !== request.signingBlock.height)
  )
    fail(
      'BLOCK_MISMATCH',
      'The requested signing block differs from the verified anchor'
    );
  const verified = context.nodes.map(
    (n) => node(n, true, block) as SentryGovernanceVotingNode
  );
  if (new Set(verified.map((n) => n.proTxHash)).size !== verified.length)
    fail('DUPLICATE_NODE', 'Duplicate verified voting node');
  const nodes = request.nodes.map((n) => {
    const v = verified.find((v) => v.proTxHash === n.proTxHash);
    if (
      !v ||
      v.collateralOutpoint.txid !== n.collateralOutpoint.txid ||
      v.collateralOutpoint.vout !== n.collateralOutpoint.vout
    )
      fail(
        'NODE_MISMATCH',
        'Voting collateral differs from current registration'
      );
    const f = {
      proposalHash: request.proposalHash,
      signal: request.signal,
      outcome: request.outcome,
      timestamp: request.timestamp,
      collateralOutpoint: n.collateralOutpoint,
    };
    const voteDigest = governanceVoteDigest(f);
    const digest = block
      ? hex(
          hash256(
            concat(
              FUNDING_DOMAIN,
              hashBytes(c.genesisHash),
              fundingHeader(block, v, leafVersion),
              fromHex(v.votingKeyId),
              integerBytes(v.votingKeyActivatedHeight!, 4),
              fromHex(voteDigest)
            )
          )
        )
      : voteDigest;
    return {
      ...v,
      digest,
      voteHash: governanceVoteHash(f),
    };
  });
  return {
    request,
    ...(proposal ? { proposal } : {}),
    ...(block ? { signingBlock: block } : {}),
    nodes,
  };
}
export async function signSentryGovernanceVote(
  value: unknown,
  context: SentryGovernanceVoteContext,
  proTxHash: string,
  key: SentryAuthorityKey
): Promise<SentryGovernanceVoteResponse> {
  const review = reviewSentryGovernanceVote(value, context);
  const n = review.nodes.find((n) => n.proTxHash === proTxHash);
  if (!n) fail('NODE_MISMATCH', 'Selected voting node was not approved');
  if (review.request.chain.era === 'pq-v4') {
    if (key.role !== 'voting' || key.scheme !== 'slh-dsa-shake-128s')
      fail(
        'INVALID_KEY_ROLE',
        'PQ funding votes require the delegated SLH voting key'
      );
    const block = review.signingBlock!;
    const publicKey = fromHex(key.publicKey, 'voting public key', 32);
    if (
      sentryP2MRRoot(
        review.request.chain.genesisHash,
        'voting',
        key.publicKey,
        SENTRY_SLH_P2MR_LEAF_VERSION
      ) !== n.votingKeyId
    )
      fail('WRONG_KEY', 'Key does not match the registered voting root');
    if (
      sentryP2MRRoot(
        review.request.chain.genesisHash,
        'owner',
        key.publicKey,
        SENTRY_SLH_P2MR_LEAF_VERSION
      ) === n.ownerCommitment
    )
      fail('KEY_REUSE', 'The voting key exposes the current owner key');
    if (
      n.boundCollateral &&
      sentryColdKeyCommitment(
        review.request.chain.genesisHash,
        key.publicKey
      ) === n.boundCollateral.coldKeyCommitment
    )
      fail('KEY_REUSE', 'The voting key exposes the bound cold collateral key');
    const secret = fromHex(key.secretKey, 'voting secret', 64);
    try {
      const { slh_dsa_shake_128s } = await import(
        '@noble/post-quantum/slh-dsa.js'
      );
      const digest = fromHex(n.digest);
      const signature = slh_dsa_shake_128s.sign(digest, secret, {
        context: FUNDING_DOMAIN,
        extraEntropy: false,
      });
      if (
        !(await verifyP2MRLeafSignature(
          SENTRY_SLH_P2MR_LEAF_VERSION,
          publicKey,
          digest,
          signature,
          FUNDING_DOMAIN
        ))
      )
        fail(
          'SIGNATURE_FAILED',
          'Signature did not verify against the registered voting key'
        );
      return {
        proTxHash: n.proTxHash,
        collateralOutpoint: n.collateralOutpoint,
        voteSig: base64.encode(
          concat(
            fundingHeader(block, n, SENTRY_SLH_P2MR_LEAF_VERSION),
            publicKey,
            signature
          )
        ),
        signatureHash: displayHash(digest),
        voteHash: n.voteHash,
      };
    } finally {
      secret.fill(0);
    }
  }
  if (key.role !== 'voting' || key.scheme !== 'secp256k1')
    fail(
      'INVALID_KEY_ROLE',
      'Legacy governance requires a secp256k1 voting key'
    );
  const secret = fromHex(key.secretKey, 'voting secret', 32);
  try {
    const { secp256k1 } = await import('@noble/curves/secp256k1.js');
    const publicKey = hex(secp256k1.getPublicKey(secret, true));
    const ids = await governanceVotingKeyIds(publicKey);
    if (
      publicKey !== key.publicKey ||
      (ids.compressed !== n.votingKeyId && ids.uncompressed !== n.votingKeyId)
    )
      fail('WRONG_KEY', 'Key does not match the verified voting registration');
    const signature = secp256k1.sign(fromHex(n.digest), secret, {
      prehash: false,
      format: 'recovered',
      lowS: true,
    });
    signature[0] += ids.compressed === n.votingKeyId ? 31 : 27;
    return {
      proTxHash: n.proTxHash,
      collateralOutpoint: n.collateralOutpoint,
      voteSig: base64.encode(signature),
      signatureHash: displayHash(fromHex(n.digest)),
      voteHash: n.voteHash,
    };
  } finally {
    secret.fill(0);
  }
}
export async function verifySentryGovernanceVote(
  value: unknown,
  context: SentryGovernanceVoteContext,
  response: SentryGovernanceVoteResponse
): Promise<boolean> {
  try {
    const r = object(
      response,
      [
        'proTxHash',
        'collateralOutpoint',
        'voteSig',
        'signatureHash',
        'voteHash',
      ],
      'vote signature'
    );
    const pq = context.chain.era === 'pq-v4';
    if (
      typeof r.voteSig !== 'string' ||
      r.voteSig.length !== (pq ? 4 * Math.ceil(PQ_FUNDING_VOTE_BYTES / 3) : 88)
    )
      return false;
    const signature = base64.decode(r.voteSig);
    if (
      base64.encode(signature) !== r.voteSig ||
      signature.length !== (pq ? PQ_FUNDING_VOTE_BYTES : 65)
    )
      return false;
    const leafVersion = pq
      ? checkSentryP2MRLeafVersion(signature[PQ_FUNDING_LEAF_OFFSET])
      : 0;
    const review = reviewGovernanceVote(value, context, leafVersion);
    const n = review.nodes.find((n) => n.proTxHash === r.proTxHash);
    const p = outpoint(r.collateralOutpoint);
    if (
      !n ||
      p.txid !== n.collateralOutpoint.txid ||
      p.vout !== n.collateralOutpoint.vout ||
      r.signatureHash !== displayHash(fromHex(n.digest)) ||
      r.voteHash !== n.voteHash
    )
      return false;
    if (pq) {
      const header = fundingHeader(review.signingBlock!, n, leafVersion);
      const publicKey = signature.subarray(header.length, header.length + 32);
      if (
        !equal(signature.subarray(0, header.length), header) ||
        (n.boundCollateral &&
          sentryColdKeyCommitment(
            review.request.chain.genesisHash,
            hex(publicKey)
          ) === n.boundCollateral.coldKeyCommitment) ||
        sentryP2MRRoot(
          review.request.chain.genesisHash,
          'owner',
          hex(publicKey),
          leafVersion
        ) === n.ownerCommitment ||
        sentryP2MRRoot(
          review.request.chain.genesisHash,
          'voting',
          hex(publicKey),
          leafVersion
        ) !== n.votingKeyId
      )
        return false;
      return await verifyP2MRLeafSignature(
        leafVersion,
        publicKey,
        fromHex(n.digest),
        signature.subarray(header.length + 32),
        FUNDING_DOMAIN
      );
    }
    if (signature[0] < 27 || signature[0] > 34) return false;
    const { secp256k1 } = await import('@noble/curves/secp256k1.js');
    if (secp256k1.Signature.fromBytes(signature.slice(1), 'compact').hasHighS())
      return false;
    const compressed = signature[0] >= 31;
    signature[0] -= compressed ? 31 : 27;
    const recovered = secp256k1.recoverPublicKey(signature, fromHex(n.digest), {
      prehash: false,
    });
    return (
      sentryKeyId(
        hex(secp256k1.Point.fromBytes(recovered).toBytes(compressed))
      ) === n.votingKeyId
    );
  } catch {
    return false;
  }
}
