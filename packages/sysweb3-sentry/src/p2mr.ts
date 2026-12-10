import { hmac } from '@noble/hashes/hmac.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { bech32m } from '@scure/base';

import {
  concat,
  displayHash,
  equal,
  fail,
  fromHex,
  hashBytes,
  hash256,
  hex,
  integerBytes,
  nonzero,
  uint,
  vector,
} from './bytes.js';
import { verifySentrySlhSignature } from './slh-verification.js';
import type { SentryAuthorityKey, SentryShrincsOwnerCrypto } from './management-types.js';

export type SentryP2MRRole = 'collateral' | 'owner' | 'voting' | 'payment';
export const SENTRY_SLH_P2MR_LEAF_VERSION = 0xc2;
export const SENTRY_SHRINCS_OWNER_SUITE = 0xc6;
export const SHRINCS_PAYMENT_LEAF_VERSION = 0xc4;
export const SHRINCS_PAYMENT_RELEASE_SUITE = 'shrincs-sha256-v1' as const;
const shrincsReleaseNetworks = {
  57: {
    chain: 'main',
    genesisHash: '0000022642db0346b6e01c2a397471f4f12e65d4f4251ec96c1f85367a61a7ab',
    hrp: 'sys',
  },
  5700: {
    chain: 'test',
    genesisHash: '0000066e1a6b9cfeac8295dce0cc8d9170690a74bc4878cf8a0b412554f5c222',
    hrp: 'tsys',
  },
} as const;

type ShrincsReleaseProfile = Readonly<{
  chainId: 57 | 5700;
  genesisHash: string;
  hrp: 'sys' | 'tsys';
  nextBlockHeight: number;
}>;

export const SENTRY_SHRINCS_OWNER_CONTEXT = 'SYS_SENTRY_SHRINCS_OWNER_V1';
export const SYSCOIN_REGTEST_GENESIS = '28a2c2d251f46fac05ade79085cbcb2ae4ec67ea24f1f1c7b40a348c00521194';
export function checkShrincsOwnerGenesis(genesisHash: string): void {
  const genesis = genesisHash.toLowerCase();
  if (genesis !== SYSCOIN_REGTEST_GENESIS &&
      genesis !== shrincsReleaseNetworks[57].genesisHash &&
      genesis !== shrincsReleaseNetworks[5700].genesisHash)
    fail('INVALID_NETWORK', 'Unknown Syscoin SHRINCS owner network');
}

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
  return verifySentrySlhSignature(signature, digest, publicKey, context);
}

const rolePolicy = {
  collateral: { tag: 'CollateralKey', prefix: [] },
  owner: { tag: 'OwnerKey', prefix: [0x51] },
  voting: { tag: 'VotingKey', prefix: [0x52] },
  payment: { tag: 'PaymentKey', prefix: [0x53] },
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
  if (leafVersion === SENTRY_SHRINCS_OWNER_SUITE) {
    if (role !== 'owner') fail('INVALID_ROLE', 'This suite requires a Sentry owner');
    checkShrincsOwnerGenesis(genesisHash);
    const key = fromHex(publicKey, 'SHRINCS owner public key', 48);
    if (!nonzero(key)) fail('INVALID_KEY', 'Owner public key cannot be zero');
    return shrincsOwnerRootFromKey(genesis, key);
  }
  const commitment = slhKeyCommitment(genesis, role, publicKey);
  return authorityRoot(genesis, role, commitment, leafVersion);
}

function slhKeyCommitment(genesis: Uint8Array, role: SentryP2MRRole, publicKey: string): Uint8Array {
  const key = fromHex(publicKey, 'SLH public key', 32);
  if (!nonzero(key)) fail('INVALID_KEY', 'SLH public key cannot be zero');
  const policy = rolePolicy[role];
  return taggedHash(
    'Syscoin/P2MR/SLH128s/' + policy.tag + '/v1',
    genesis,
    key
  );
}

export function paymentP2MRKeyCommitment(genesisHash: string, publicKey: string): string {
  return hex(slhKeyCommitment(hashBytes(genesisHash, 'genesis hash'), 'payment', publicKey));
}

export function paymentP2MRRootFromCommitment(genesisHash: string, commitmentHex: string): string {
  const commitment = fromHex(commitmentHex, 'payment key commitment', 32);
  if (!nonzero(commitment)) fail('INVALID_KEY', 'Payment key commitment cannot be zero');
  return authorityRoot(hashBytes(genesisHash, 'genesis hash'), 'payment', commitment, SENTRY_SLH_P2MR_LEAF_VERSION);
}

/** Ordinary payment keys use a separate leaf and key commitment from Sentry keys. */
export function paymentP2MRRoot(genesisHash: string, publicKey: string): string {
  return sentryP2MRRoot(genesisHash, 'payment', publicKey);
}

function paymentSpendLeaf(genesisHash: string, publicKey: string): Uint8Array {
  const genesis = hashBytes(genesisHash, 'genesis hash');
  const commitment = slhKeyCommitment(genesis, 'payment', publicKey);
  return concat(Uint8Array.of(0x53), vector(genesis), vector(commitment), Uint8Array.of(0xac));
}

const SHRINCS_BACKUP_PREFIX = 'sysshrincsdev1:';

export function encodeRegtestShrincsBackup(seed: Uint8Array): string {
  if (seed.length !== 48 || !nonzero(seed)) fail('INVALID_KEY', 'Invalid regtest SHRINCS seed');
  const checksum = hash256(concat(text.encode(SHRINCS_BACKUP_PREFIX), seed));
  return SHRINCS_BACKUP_PREFIX + hex(seed) + hex(checksum.subarray(0, 4));
}

export function decodeRegtestShrincsBackup(backup: string): Uint8Array {
  if (!backup.startsWith(SHRINCS_BACKUP_PREFIX)) fail('INVALID_BACKUP', 'Unknown regtest SHRINCS backup');
  const record = fromHex(backup.slice(SHRINCS_BACKUP_PREFIX.length), 'regtest SHRINCS backup', 52);
  try {
    const seed = record.subarray(0, 48);
    const checksum = hash256(concat(text.encode(SHRINCS_BACKUP_PREFIX), seed));
    if (!nonzero(seed) || !equal(checksum.subarray(0, 4), record.subarray(48)))
      fail('INVALID_BACKUP', 'Invalid regtest SHRINCS backup');
    return seed.slice();
  } finally {
    record.fill(0);
  }
}

function openShrincsPayment(genesisHash: string, publicKey: string) {
  const genesis = hashBytes(genesisHash, 'genesis hash');
  const key = fromHex(publicKey, 'SHRINCS public key', 48);
  if (!nonzero(key)) fail('INVALID_KEY', 'SHRINCS public key cannot be zero');
  // Existing test vectors bind these literal bytes. Promote the schedule,
  // not the hash domain or the witness encoding.
  const commitment = taggedHash('Syscoin/P2MR/SHRINCS/PaymentKey/dev', genesis, key);
  const script = concat(Uint8Array.of(0x53), vector(genesis), vector(commitment), Uint8Array.of(0xac));
  const leaf = taggedHash('TapLeaf', Uint8Array.of(SHRINCS_PAYMENT_LEAF_VERSION), vector(script));
  return {
    scriptPubKey: '5220' + rootWithSibling(leaf),
    leafScript: hex(script),
    leafHash: hex(leaf),
    controlBlock: hex(concat(Uint8Array.of(SHRINCS_PAYMENT_LEAF_VERSION | 1), sibling)),
  };
}

/** Compare exposed owner material against payment outputs on the review's network. */
export function shrincsOwnerKeyPaysTo(genesisHash: string, publicKey: string, ...scripts: string[]): boolean {
  checkShrincsOwnerGenesis(genesisHash);
  const payment = openShrincsPayment(genesisHash, publicKey).scriptPubKey;
  return scripts.some((script) => script.toLowerCase() === payment);
}

/** Opening for the opted-in Core regtest payment leaf. Genesis uses RPC order. */
export function regtestShrincsPaymentOpening(genesisHash: string, publicKey: string) {
  if (genesisHash.toLowerCase() !== SYSCOIN_REGTEST_GENESIS)
    fail('INVALID_NETWORK', 'SHRINCS payment openings require the Syscoin regtest genesis');
  return openShrincsPayment(genesisHash, publicKey);
}

/**
 * Parse a fresh snapshot from a wallet-owned Core RPC or its verified Blockbook backend.
 * A generic P2MR or prototype activation boolean cannot select the public payment suite.
 * No chain, height, or suite from a dapp or signing request is trusted by this API.
 */
export function readShrincsPaymentReleaseProfile(
  chainId: number,
  status: unknown
): ShrincsReleaseProfile | undefined {
  if (chainId !== 57 && chainId !== 5700) return undefined;
  if (!status || typeof status !== 'object' || Array.isArray(status)) return undefined;
  const network = shrincsReleaseNetworks[chainId];
  const snapshot = status as { chain?: unknown; blocks?: unknown; p2mr?: unknown; error?: unknown };
  const { chain, blocks, p2mr } = snapshot;
  if (snapshot.error || chain !== network.chain ||
      typeof blocks !== 'number' || !Number.isSafeInteger(blocks) ||
      blocks < 0 || blocks >= 0x7fffffff ||
      !p2mr || typeof p2mr !== 'object' || Array.isArray(p2mr))
    return undefined;
  const rules = p2mr as Record<string, unknown>;
  if (rules.genesisHash !== network.genesisHash ||
      rules.nextBlockHeight !== blocks + 1 ||
      rules.preparationActive !== true ||
      rules.shrincsPaymentActive !== true ||
      rules.paymentSignatureSuite !== SHRINCS_PAYMENT_RELEASE_SUITE)
    return undefined;
  return Object.freeze({
    chainId, genesisHash: network.genesisHash, hrp: network.hrp,
    nextBlockHeight: blocks + 1,
  });
}

export type ShrincsOwnerReleaseProfile = ShrincsReleaseProfile & Readonly<{ shrincsOwnerActive: true }>;

/** A wallet-owned next-block snapshot must enable both payment and owner authorization. */
export function readShrincsOwnerReleaseProfile(
  chainId: number,
  status: unknown
): ShrincsOwnerReleaseProfile | undefined {
  const profile = readShrincsPaymentReleaseProfile(chainId, status);
  if (!profile || (status as { p2mr: { shrincsOwnerActive?: unknown } }).p2mr.shrincsOwnerActive !== true)
    return undefined;
  return Object.freeze({ ...profile, shrincsOwnerActive: true });
}

/** Derive only a published release payment opening, not collateral or Bridge authorization. */
export function shrincsReleasePaymentOpening(chainId: number, trustedStatus: unknown, publicKey: string) {
  const profile = readShrincsPaymentReleaseProfile(chainId, trustedStatus);
  if (!profile) fail('INVALID_NETWORK', 'Release SHRINCS payment rules are not active for this network');
  const opening = openShrincsPayment(profile.genesisHash, publicKey);
  return Object.freeze({
    ...opening,
    address: sentryP2MRAddress(opening.scriptPubKey.slice(4), profile.hrp),
    profile,
  });
}

export function paymentP2MRLeafHash(genesisHash: string, publicKey: string): string {
  const script = paymentSpendLeaf(genesisHash, publicKey);
  return hex(taggedHash('TapLeaf', Uint8Array.of(SENTRY_SLH_P2MR_LEAF_VERSION), vector(script)));
}

/** Create an independent Core-compatible payment key with a secure OS RNG. */
export async function generateP2MRPaymentBackup(): Promise<{
  backup: string;
  publicKey: string;
}> {
  if (!globalThis.crypto?.getRandomValues)
    fail('UNAVAILABLE_RNG', 'Secure random number generator is unavailable');
  const seed = new Uint8Array(48);
  globalThis.crypto.getRandomValues(seed);
  try {
    return await p2mrPaymentBackupFromSeed(seed);
  } finally {
    seed.fill(0);
  }
}

/** Encode a payment-only 48-byte SLH keygen seed as a Core purpose-8 backup. */
export async function p2mrPaymentBackupFromSeed(input: Uint8Array): Promise<{
  backup: string;
  publicKey: string;
}> {
  if (!(input instanceof Uint8Array) || input.length !== 48)
    fail('INVALID_KEY', 'Expected a 48-byte payment keygen seed');
  const seed = input.slice();
  try {
    const { slh_dsa_shake_128s } = await import('@noble/post-quantum/slh-dsa.js');
    const key = slh_dsa_shake_128s.keygen(seed);
    try {
      const payload = concat(
        Uint8Array.of(0x53, 0x50, 0x51, 0x4b, 1, 1, 8),
        key.publicKey,
        key.secretKey
      );
      try {
        const backup = 'syspqkey1:' + hex(concat(payload, hash256(payload).subarray(0, 4)));
        return { backup, publicKey: hex(key.publicKey) };
      } finally {
        payload.fill(0);
      }
    } finally {
      key.secretKey.fill(0);
    }
  } finally {
    seed.fill(0);
  }
}

function readPaymentBackup(encoded: string): Uint8Array {
  const prefix = 'syspqkey1:';
  if (typeof encoded !== 'string' || !encoded.startsWith(prefix))
    fail('INVALID_BACKUP', 'Expected a Core P2MR payment backup');
  const record = fromHex(encoded.slice(prefix.length), 'Core payment backup', 107);
  if (hex(record.subarray(0, 7)) !== '5350514b010108' ||
      !equal(hash256(record.subarray(0, 103)).subarray(0, 4), record.subarray(103))) {
    record.fill(0);
    fail('INVALID_BACKUP', 'Invalid Core P2MR payment backup');
  }
  if (!equal(record.subarray(7, 39), record.subarray(71, 103))) {
    record.fill(0);
    fail('INVALID_BACKUP', 'Core P2MR payment key does not match its backup');
  }
  return record;
}

/** Read the declared public key for input selection. Signing authenticates the root. */
export function paymentP2MRBackupPublicKey(encoded: string): string {
  const record = readPaymentBackup(encoded);
  try {
    return hex(record.subarray(7, 39));
  } finally {
    record.fill(0);
  }
}

/** Validate the Core payment key by regenerating its root from the secret seed. */
export async function decodeP2MRPaymentBackup(encoded: string): Promise<{
  publicKey: string;
  secretKey: string;
}> {
  const record = readPaymentBackup(encoded);
  try {
    const { slh_dsa_shake_128s } = await import('@noble/post-quantum/slh-dsa.js');
    const derived = slh_dsa_shake_128s.keygen(record.subarray(39, 87));
    try {
      if (!equal(derived.secretKey, record.subarray(39, 103)))
        fail('INVALID_BACKUP', 'Core P2MR payment key does not match its backup');
      return { publicKey: hex(derived.publicKey), secretKey: hex(derived.secretKey) };
    } finally {
      derived.secretKey.fill(0);
    }
  } finally {
    record.fill(0);
  }
}

/**
 * Low-level local signer. The caller must derive this BIP341 script-path
 * SIGHASH_DEFAULT digest from the approved transaction and every authenticated
 * input prevout. Never accept a digest supplied by a dapp or remote peer.
 */
export async function signP2MRPaymentDigest(
  encodedBackup: string,
  genesisHash: string,
  digestHex: string,
  hrp: string,
  signLocally?: (secretKey: string, digest: string) => Promise<string>
): Promise<{
  address: string;
  publicKey: string;
  leafHash: string;
  witness: string[];
}> {
  const record = readPaymentBackup(encodedBackup);
  try {
    const publicKey = hex(record.subarray(7, 39));
    const digest = fromHex(digestHex, 'P2MR signing digest', 32);
    const secret = record.subarray(39, 103);
    const context = text.encode('SYS_P2MR_SLH128S_SPEND_V1');
    const { slh_dsa_shake_128s } = await import('@noble/post-quantum/slh-dsa.js');
    let signature: Uint8Array;
    if (signLocally) {
      signature = fromHex(await signLocally(hex(secret), hex(digest)), 'P2MR signature', 7856);
    } else {
      signature = slh_dsa_shake_128s.sign(digest, secret, { context });
    }
    // Independent verification authenticates the backup root and the exact payment transcript.
    if (!slh_dsa_shake_128s.verify(signature, digest, record.subarray(7, 39), { context }))
      fail('INVALID_SIGNATURE', 'Invalid P2MR payment signature');
    const leaf = paymentSpendLeaf(genesisHash, publicKey);
    return {
      address: sentryP2MRAddress(paymentP2MRRoot(genesisHash, publicKey), hrp),
      publicKey: publicKey,
      leafHash: paymentP2MRLeafHash(genesisHash, publicKey),
      witness: [hex(signature), publicKey, hex(leaf), hex(concat(Uint8Array.of(0xc3), sibling))],
    };
  } finally {
    record.fill(0);
  }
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
  return scriptRoot(script, leafVersion);
}

function scriptRoot(script: Uint8Array, leafVersion: number): string {
  const leaf = taggedHash(
    'TapLeaf',
    Uint8Array.of(checkSentryP2MRLeafVersion(leafVersion)),
    vector(script)
  );
  return rootWithSibling(leaf);
}

function rootWithSibling(leaf: Uint8Array): string {
  const ordered = hex(leaf) < hex(sibling) ? [leaf, sibling] : [sibling, leaf];
  return hex(taggedHash('TapBranch', ...ordered));
}

// Canonical candidate openings from Core #640. This codec contains no
// activation, signature verification, fee selection or key import policy.
type ShrincsSentryOpening = Readonly<{
  root: string;
  leafScript: string;
  controlBlock: string;
}>;

function shrincsSentryRoleLeaf(
  ...args: [role: 0x51 | 0x52, genesis: Uint8Array, commitment: Uint8Array] |
    [role: 0x54, genesis: Uint8Array, commitment: Uint8Array, owner: Uint8Array]
): Uint8Array {
  const [role, genesis, commitment] = args;
  return concat(
    Uint8Array.of(role),
    vector(genesis),
    vector(commitment),
    ...(role === 0x54 ? [vector(args[3])] : []),
    Uint8Array.of(0xac)
  );
}
function shrincsSentryRoleRoot(leaf: Uint8Array): string {
  return rootWithSibling(taggedHash('TapLeaf', Uint8Array.of(SHRINCS_PAYMENT_LEAF_VERSION), vector(leaf)));
}

function shrincsSentryRoleOpening(leaf: Uint8Array): ShrincsSentryOpening {
  return Object.freeze({
    root: shrincsSentryRoleRoot(leaf),
    leafScript: hex(leaf),
    controlBlock: hex(concat(Uint8Array.of(SHRINCS_PAYMENT_LEAF_VERSION | 1), sibling)),
  });
}

function shrincsOwnerRootFromKey(genesis: Uint8Array, key: Uint8Array): string {
  const commitment = taggedHash('Syscoin/SHRINCS/OwnerAuthority/v1', genesis, key);
  return shrincsSentryRoleRoot(shrincsSentryRoleLeaf(0x51, genesis, commitment));
}

function shrincsSentryOpeningKey(publicKey: string): Uint8Array {
  const key = fromHex(publicKey, 'SHRINCS public key', 48);
  if (!nonzero(key)) fail('INVALID_KEY', 'SHRINCS public key cannot be zero');
  return key;
}

function shrincsColdCommitment(genesis: Uint8Array, key: Uint8Array): Uint8Array {
  return taggedHash('Syscoin/P2MR/SHRINCS/ColdCollateralKey/v1', genesis, key);
}

/** genesisHash is RPC display order; the result is raw commitment bytes,
 * not a display-order uint256, and not the outpoint or witness program. */
export function shrincsColdCollateralKeyCommitment(genesisHash: string, coldPublicKey: string): string {
  const genesis = hashBytes(genesisHash, 'genesis hash');
  return hex(shrincsColdCommitment(genesis, shrincsSentryOpeningKey(coldPublicKey)));
}

/** Commitment and owner root are raw bytes. A commitment-only caller cannot
 * prove that the concealed cold and bootstrap owner public keys differ. */
export function shrincsBoundCollateralRootFromCommitment(
  genesisHash: string, coldCommitment: string, bootstrapOwnerRoot: string
): string {
  const genesis = hashBytes(genesisHash, 'genesis hash');
  const cold = fromHex(coldCommitment, 'cold collateral commitment', 32);
  const owner = fromHex(bootstrapOwnerRoot, 'bootstrap owner root', 32);
  if (!nonzero(cold) || !nonzero(owner))
    fail('INVALID_KEY', 'Bound collateral requires nonzero cold and bootstrap owner commitments');
  return shrincsSentryRoleRoot(shrincsSentryRoleLeaf(0x54, genesis, cold, owner));
}

export function shrincsVotingOpening(genesisHash: string, voterPublicKey: string): ShrincsSentryOpening {
  const genesis = hashBytes(genesisHash, 'genesis hash');
  const key = shrincsSentryOpeningKey(voterPublicKey);
  const commitment = taggedHash('Syscoin/SHRINCS/VotingAuthority/v1', genesis, key);
  return shrincsSentryRoleOpening(shrincsSentryRoleLeaf(0x52, genesis, commitment));
}

export function shrincsBoundCollateralOpening(
  genesisHash: string, bootstrapOwnerRoot: string, coldPublicKey: string
): ShrincsSentryOpening {
  const genesis = hashBytes(genesisHash, 'genesis hash');
  const coldKey = shrincsSentryOpeningKey(coldPublicKey);
  const owner = fromHex(bootstrapOwnerRoot, 'bootstrap owner root', 32);
  if (!nonzero(owner)) fail('INVALID_KEY', 'Bootstrap owner root cannot be zero');
  if (shrincsOwnerRootFromKey(genesis, coldKey) === hex(owner))
    fail('KEY_REUSE', 'Cold collateral cannot share the bootstrap owner key');
  const commitment = shrincsColdCommitment(genesis, coldKey);
  if (!nonzero(commitment)) fail('INVALID_KEY', 'Cold collateral commitment cannot be zero');
  return shrincsSentryRoleOpening(shrincsSentryRoleLeaf(0x54, genesis, commitment, owner));
}

/** Authenticate the opening against a root obtained from trusted Sentry
 * registration context. This checks canonical bytes, never signatures. */
export function checkShrincsVotingOpening(
  genesisHash: string, votingRoot: string, leaf: string, control: string, voterPublicKey: string
): boolean {
  try {
    const root = fromHex(votingRoot, 'registered voting root', 32, 32);
    const leafScript = fromHex(leaf, 'voting leaf', 68, 68);
    const controlBlock = fromHex(control, 'voting control block', 33, 33);
    const expected = shrincsVotingOpening(genesisHash, voterPublicKey);
    return nonzero(root) && expected.root === hex(root) &&
      expected.leafScript === hex(leafScript) && expected.controlBlock === hex(controlBlock);
  } catch {
    return false;
  }
}

/** Authenticate against the exact prevout script and its registered bootstrap
 * owner root. Never use the displayed address or a claimed root as authority. */
export function checkShrincsBoundCollateralOpening(
  genesisHash: string, collateralScriptPubKey: string, bootstrapOwnerRoot: string,
  leaf: string, control: string, coldPublicKey: string
): boolean {
  try {
    const prevout = fromHex(collateralScriptPubKey, 'collateral scriptPubKey', 34, 34);
    const leafScript = fromHex(leaf, 'bound collateral leaf', 101, 101);
    const controlBlock = fromHex(control, 'bound collateral control block', 33, 33);
    const expected = shrincsBoundCollateralOpening(genesisHash, bootstrapOwnerRoot, coldPublicKey);
    return nonzero(prevout.subarray(2)) && '5220' + expected.root === hex(prevout) &&
      expected.leafScript === hex(leafScript) && expected.controlBlock === hex(controlBlock);
  } catch {
    return false;
  }
}

/**
 * Check the four-item candidate cold witness encoding from Core #644.
 * The caller must supply wallet/Core-authenticated chain, exact prevout script,
 * and bootstrap owner root, not extract authority values from the witness.
 *
 * This does NOT verify the signature, SIGHASH_DEFAULT (including prevout
 * amount and outpoint), activation, or live registration. A correctly shaped
 * but invalid signature may return true. Never use this as a signing gate on
 * its own or fall back to the retired 0xc2 decoder on false.
 */
export function checkShrincsBoundCollateralWitnessEncoding(
  trustedGenesisHash: string,
  trustedPrevoutScriptPubKey: string,
  trustedBootstrapOwnerRoot: string,
  witness: unknown
): boolean {
  if (!Array.isArray(witness) || witness.length !== 4) return false;
  const [signature, publicKey, leafScript, controlBlock] = witness;
  if (typeof signature !== 'string' || signature.length !== 5777 * 2 ||
      !/^ff[0-9a-f]{11552}$/i.test(signature) ||
      typeof publicKey !== 'string' || typeof leafScript !== 'string' ||
      typeof controlBlock !== 'string') return false;
  return checkShrincsBoundCollateralOpening(
    trustedGenesisHash, trustedPrevoutScriptPubKey, trustedBootstrapOwnerRoot,
    leafScript, controlBlock, publicKey
  );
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

/** The cold commitment uses RPC uint256 display order; the owner root uses raw witness bytes. */
export function boundCollateralSpendLeaf(
  genesisHash: string, coldKeyCommitment: string, bootstrapOwnerRoot: string
): Uint8Array {
  const cold = hashBytes(coldKeyCommitment, 'cold key commitment');
  const owner = fromHex(bootstrapOwnerRoot, 'bootstrap owner root', 32);
  if (!nonzero(cold) || !nonzero(owner))
    fail('INVALID_KEY', 'Bound collateral requires distinct cold and bootstrap owner authorities');
  return concat(Uint8Array.of(0x54), vector(hashBytes(genesisHash)), vector(cold), vector(owner), Uint8Array.of(0xac));
}

export function boundCollateralP2MRRoot(
  genesisHash: string, coldKeyCommitment: string, bootstrapOwnerRoot: string
): string {
  return scriptRoot(boundCollateralSpendLeaf(genesisHash, coldKeyCommitment, bootstrapOwnerRoot), SENTRY_SLH_P2MR_LEAF_VERSION);
}

export function sentryColdKeyCommitment(genesisHash: string, publicKey: string): string {
  return hex(taggedHash('Syscoin/P2MR/SLH128s/CollateralKey/v1',
    hashBytes(genesisHash), fromHex(publicKey, 'cold public key', 32)).reverse());
}

/** Derive the public descriptor from a Core bound cold backup, without exposing its secret. */
export async function boundCollateralDescriptorFromBackup(
  encoded: string, genesisHash: string, hrp: string
): Promise<{coldKeyCommitment:string; bootstrapOwnerRoot:string; address:string}> {
  return withBoundCollateralBackup(encoded, genesisHash, hrp, (_secret, _publicKey, descriptor) => descriptor);
}

/** Sign a wallet-computed BIP341 SIGHASH_DEFAULT digest for the specified external collateral. */
export async function signBoundCollateralSpendDigest(
  encoded: string, genesisHash: string, hrp: string, digestHex: string, expectedAddress: string
): Promise<{ leafHash: string; witness: string[] }> {
  return withBoundCollateralBackup(encoded, genesisHash, hrp, async (secret, publicKey, descriptor) => {
    if (descriptor.address !== expectedAddress)
      fail('COLLATERAL_MISMATCH', 'The cold backup does not match the reviewed collateral address');
    const leaf = boundCollateralSpendLeaf(genesisHash, descriptor.coldKeyCommitment, descriptor.bootstrapOwnerRoot);
    const {slh_dsa_shake_128s} = await import('@noble/post-quantum/slh-dsa.js');
    const signature = slh_dsa_shake_128s.sign(fromHex(digestHex,'spend digest',32), secret,
      {context:text.encode('SYS_P2MR_SLH128S_SPEND_V1'),extraEntropy:false});
    return {leafHash: hex(taggedHash('TapLeaf',Uint8Array.of(SENTRY_SLH_P2MR_LEAF_VERSION),vector(leaf))),
      witness:[hex(signature),hex(publicKey),hex(leaf),hex(concat(Uint8Array.of(0xc3),sibling))]};
  });
}

async function withBoundCollateralBackup<T>(
  encoded: string, genesisHash: string, hrp: string,
  use: (secret:Uint8Array, publicKey:Uint8Array, descriptor:{coldKeyCommitment:string;bootstrapOwnerRoot:string;address:string}) => T | Promise<T>
): Promise<T> {
  const prefix = 'syspqkey1:';
  if (typeof encoded !== 'string' || !encoded.startsWith(prefix))
    fail('INVALID_BACKUP','Expected a bound Core collateral backup');
  const bytes = fromHex(encoded.slice(prefix.length),'bound collateral backup',139);
  try {
    if (hex(bytes.subarray(0,7)) !== '5350514b010104' ||
        !equal(hash256(bytes.subarray(0,135)).subarray(0,4),bytes.subarray(135)))
      fail('INVALID_BACKUP','Invalid bound collateral backup');
    const secret = bytes.subarray(39,103), publicKey = bytes.subarray(7,39);
    const {slh_dsa_shake_128s} = await import('@noble/post-quantum/slh-dsa.js');
    const pair = slh_dsa_shake_128s.keygen(secret.subarray(0,48));
    try {
      if (!equal(pair.secretKey,secret) || !equal(pair.publicKey,publicKey))
        fail('INVALID_BACKUP','The collateral key does not match its backup');
    } finally {pair.secretKey.fill(0);}
    const coldKeyCommitment = sentryColdKeyCommitment(genesisHash,hex(publicKey));
    const bootstrapOwnerRoot = hex(bytes.subarray(103,135));
    const address = sentryP2MRAddress(boundCollateralP2MRRoot(genesisHash,coldKeyCommitment,bootstrapOwnerRoot),hrp);
    if (sentryP2MRRoot(genesisHash,'owner',hex(publicKey)) === bootstrapOwnerRoot)
      fail('KEY_REUSE','Cold collateral cannot share the bootstrap owner key');
    return await use(secret,publicKey,{coldKeyCommitment,bootstrapOwnerRoot,address});
  } finally {bytes.fill(0);}
}

/** RPC display order for the registration-time owner derivation anchor. */
export function sentryBootstrapOwnerAnchor(outpoint: {txid: string; vout: number}): string {
  return hex(hash256(concat(hashBytes(outpoint.txid), integerBytes(uint(outpoint.vout, 32, 'collateral output'), 4))).reverse());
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
  path?: { proTxHash: string; keyVersion: number; nonce: string },
  options?: { scheme: 'shrincs-sha256'; crypto: SentryShrincsOwnerCrypto }
): Promise<SentryAuthorityKey> {
  const master = fromHex(masterHex, 'owner master', 64);
  let seed: Uint8Array | undefined;
  let secret: Uint8Array | undefined;
  try {
    if (!nonzero(master.subarray(32)))
      fail('INVALID_KEY', 'Owner master must be bound to its network');
    if (
      path &&
      (!uint(path.keyVersion, 32, 'owner version') ||
        !nonzero(hashBytes(path.nonce, 'owner derivation nonce')) ||
        !nonzero(hashBytes(path.proTxHash, 'owner derivation anchor')))
    )
      fail(
        'KEY_VERSION',
        'A derived owner requires a nonzero version, anchor and nonce'
      );
    const suffix = path
      ? concat(
          hashBytes(path.proTxHash),
          integerBytes(path.keyVersion, 4),
          hashBytes(path.nonce, 'owner derivation nonce')
        )
      : new Uint8Array();
    const role = !path ? 'INITIAL' : path.keyVersion === 1 ? 'BOOTSTRAP' : 'SUCCESSOR';
    const profile = options ? 'SHRINCS' : 'SLH';
    if (options) {
      if (options.scheme !== 'shrincs-sha256') fail('INVALID_KEY', 'Unknown owner key scheme');
      checkShrincsOwnerGenesis(displayHash(master.subarray(32)));
    }
    const domain = 'SYS_OWNER_WALLET_' + role + '_' + profile + '_V1';
    seed = hmac(
      sha512,
      master.subarray(0, 32),
      concat(text.encode(domain), master.subarray(32), suffix)
    );
    if (options) {
      const publicKey = await options.crypto.derivePublicKey(seed.subarray(0, 48));
      if (publicKey.length !== 48 || !nonzero(publicKey))
        fail('INVALID_KEY', 'Invalid SHRINCS owner public key');
      return { role: 'owner', scheme: options.scheme, publicKey: hex(publicKey), secretKey: hex(seed.subarray(0, 48)) };
    }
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

/** The original portable payment backup recovers receive/0 and both private child branches. */
export async function deriveP2MRPaymentChildBackup(
  parentBackup: string, genesisHash: string, branch: 0 | 1, index: number
): Promise<string> {
  if ((branch !== 0 && branch !== 1) || !Number.isSafeInteger(index) || index < 0 || index >= 0x80000000)
    fail('INVALID_KEY', 'Invalid payment child position');
  const genesis = hex(fromHex(genesisHash, 'payment genesis', 32));
  const shrincs = parentBackup.startsWith(SHRINCS_BACKUP_PREFIX);
  if (shrincs && genesis !== SYSCOIN_REGTEST_GENESIS)
    fail('INVALID_NETWORK', 'SHRINCS payment keys require regtest');
  const secret = shrincs ? decodeRegtestShrincsBackup(parentBackup) : readPaymentBackup(parentBackup);
  try {
    if (branch === 0 && index === 0) return parentBackup;
    const domain = text.encode(`PALI/P2MR/child/v1/${shrincs ? 'SHRINCS-SHA256-regtest' : 'SLH-DSA-SHAKE-128s'}/${genesis}/${branch === 0 ? 'receive' : 'change'}/${index}`);
    const derived = hmac(sha512, shrincs ? secret : secret.subarray(39,87), domain);
    try {
      const seed = derived.subarray(0,48);
      return shrincs ? encodeRegtestShrincsBackup(seed) : (await p2mrPaymentBackupFromSeed(seed)).backup;
    } finally { derived.fill(0); }
  } finally { secret.fill(0); }
}
