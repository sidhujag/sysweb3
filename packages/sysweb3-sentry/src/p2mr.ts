import { hmac } from '@noble/hashes/hmac.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { bech32m } from '@scure/base';

import {
  concat,
  fail,
  fromHex,
  hashBytes,
  hex,
  integerBytes,
  nonzero,
  uint,
  vector,
} from './bytes.js';
import type { SentryAuthorityKey } from './management-types.js';

export type SentryP2MRRole = 'collateral' | 'owner' | 'voting';
export const SENTRY_SLH_P2MR_LEAF_VERSION = 0xc2;
export const PQ_FUNDING_LEAF_OFFSET = 2 + 4 + 32 + 32 + 4;
export const PQ_FUNDING_VOTE_BYTES = PQ_FUNDING_LEAF_OFFSET + 1 + 32 + 7856;

export function checkSentryP2MRLeafVersion(version: number): number {
  if (version !== SENTRY_SLH_P2MR_LEAF_VERSION)
    fail(
      'UNSUPPORTED_LEAF_VERSION',
      'Unknown sentry P2MR authorization leaf version'
    );
  return version;
}

export async function verifyP2MRLeafSignature(
  leafVersion: number,
  publicKey: Uint8Array,
  digest: Uint8Array,
  signature: Uint8Array,
  context: Uint8Array
): Promise<boolean> {
  if (leafVersion !== SENTRY_SLH_P2MR_LEAF_VERSION) return false;
  const { slh_dsa_shake_128s } = await import('@noble/post-quantum/slh-dsa.js');
  return slh_dsa_shake_128s.verify(signature, digest, publicKey, { context });
}

const rolePolicy = {
  collateral: { tag: 'CollateralKey', prefix: [] },
  owner: { tag: 'OwnerKey', prefix: [0x51] },
  voting: { tag: 'VotingKey', prefix: [0x52] },
} as const;
const text = new TextEncoder();

function taggedHash(tag: string, ...fields: Uint8Array[]): Uint8Array {
  const tagHash = sha256(text.encode(tag));
  return sha256(concat(tagHash, tagHash, ...fields));
}
const sibling = taggedHash('TapLeaf', Uint8Array.of(0xc0, 1, 0x6a));

/** Core compares the raw 32 program bytes. genesisHash uses RPC display order. */
export function sentryP2MRRoot(
  genesisHash: string,
  role: SentryP2MRRole,
  publicKey: string,
  leafVersion: number = SENTRY_SLH_P2MR_LEAF_VERSION
): string {
  if (!Object.prototype.hasOwnProperty.call(rolePolicy, role))
    fail('INVALID_ROLE', 'Unknown P2MR authority role');
  const genesis = hashBytes(genesisHash, 'genesis hash');
  const key = fromHex(publicKey, 'SLH public key', 32);
  if (!nonzero(key)) fail('INVALID_KEY', 'SLH public key cannot be zero');
  const policy = rolePolicy[role];
  const commitment = taggedHash(
    'Syscoin/P2MR/SLH128s/' + policy.tag + '/v1',
    genesis,
    key
  );
  return authorityRoot(genesis, role, commitment, leafVersion);
}

function authorityRoot(
  genesis: Uint8Array,
  role: SentryP2MRRole,
  commitment: Uint8Array,
  leafVersion: number
): string {
  const script = concat(
    Uint8Array.from(rolePolicy[role].prefix),
    vector(genesis),
    vector(commitment),
    Uint8Array.of(0xac)
  );
  const leaf = taggedHash(
    'TapLeaf',
    Uint8Array.of(checkSentryP2MRLeafVersion(leafVersion)),
    vector(script)
  );
  const ordered = hex(leaf) < hex(sibling) ? [leaf, sibling] : [sibling, leaf];
  return hex(taggedHash('TapBranch', ...ordered));
}

export function sentryCollateralRootFromCommitment(
  genesisHash: string,
  commitmentHex: string
): string {
  const commitment = fromHex(commitmentHex, 'collateral key commitment', 32);
  if (!nonzero(commitment))
    fail('INVALID_KEY', 'Collateral key commitment cannot be zero');
  return authorityRoot(
    hashBytes(genesisHash, 'genesis hash'),
    'collateral',
    commitment,
    SENTRY_SLH_P2MR_LEAF_VERSION
  );
}

export function sentryP2MRAddress(rootHex: string, hrp: string): string {
  const root = fromHex(rootHex, 'P2MR root', 32);
  if (!/^[a-z0-9]{1,20}$/.test(hrp) || !nonzero(root))
    fail('INVALID_ADDRESS', 'Invalid P2MR root or network');
  return bech32m.encode(hrp, [2, ...bech32m.toWords(root)]);
}

export function sentryP2MRRootFromAddress(
  address: string,
  hrp: string
): string {
  try {
    const { prefix, words } = bech32m.decode(address as `${string}1${string}`);
    const root = bech32m.fromWords(words.slice(1));
    if (
      prefix !== hrp ||
      words[0] !== 2 ||
      root.length !== 32 ||
      !nonzero(root)
    )
      throw Error();
    return hex(root);
  } catch {
    return fail('INVALID_ADDRESS', 'Expected a P2MR address for this network');
  }
}

/** Core keeps the master offline and derives distinct initial and successor signers. */
export async function deriveSentryOwnerKey(
  masterHex: string,
  path?: { proTxHash: string; keyVersion: number; nonce: string }
): Promise<SentryAuthorityKey> {
  const master = fromHex(masterHex, 'owner master', 64);
  let seed: Uint8Array | undefined;
  let secret: Uint8Array | undefined;
  try {
    if (!nonzero(master.subarray(32)))
      fail('INVALID_KEY', 'Owner master must be bound to its network');
    if (path && uint(path.keyVersion, 32, 'owner version') < 2)
      fail('KEY_VERSION', 'A successor requires a later owner version');
    const suffix = path
      ? concat(
          hashBytes(path.proTxHash),
          integerBytes(path.keyVersion, 4),
          hashBytes(path.nonce, 'owner derivation nonce')
        )
      : new Uint8Array();
    const domain = path
      ? 'SYS_OWNER_WALLET_SUCCESSOR_SLH_V1'
      : 'SYS_OWNER_WALLET_INITIAL_SLH_V1';
    seed = hmac(
      sha512,
      master.subarray(0, 32),
      concat(text.encode(domain), master.subarray(32), suffix)
    );
    const { slh_dsa_shake_128s } = await import(
      '@noble/post-quantum/slh-dsa.js'
    );
    const pair = slh_dsa_shake_128s.keygen(seed.subarray(0, 48));
    secret = pair.secretKey;
    return {
      role: 'owner',
      scheme: 'slh-dsa-shake-128s',
      publicKey: hex(pair.publicKey),
      secretKey: hex(secret),
    };
  } finally {
    master.fill(0);
    seed?.fill(0);
    secret?.fill(0);
  }
}
