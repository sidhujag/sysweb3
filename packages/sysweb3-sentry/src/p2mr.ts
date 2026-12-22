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

import type { SentryAuthorityKey, SentryShrincsOwnerCrypto } from './management-types.js';

export type SentryP2MRRole = 'collateral' | 'owner' | 'voting' | 'payment';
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
  if (genesis !== shrincsReleaseNetworks[57].genesisHash &&
      genesis !== shrincsReleaseNetworks[5700].genesisHash)
    fail('INVALID_NETWORK', 'Unknown Syscoin SHRINCS owner network');
}

export const PQ_FUNDING_LEAF_OFFSET = 2 + 4 + 32 + 32 + 4;
export const PQ_FUNDING_VOTE_BYTES = PQ_FUNDING_LEAF_OFFSET + 1 + 48 + 5777;

export function checkSentryP2MRLeafVersion(version: number): number {
  if (version !== SHRINCS_PAYMENT_LEAF_VERSION)
    fail(
      'UNSUPPORTED_LEAF_VERSION',
      'Unknown sentry P2MR authorization leaf version'
    );
  return version;
}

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
  leafVersion: number = role === 'owner' ? SENTRY_SHRINCS_OWNER_SUITE : SHRINCS_PAYMENT_LEAF_VERSION
): string {
  if (role === 'owner') {
    if (leafVersion !== SENTRY_SHRINCS_OWNER_SUITE) fail('UNSUPPORTED_LEAF_VERSION', 'Expected SHRINCS owner suite');
    // A local Core fixture may be inspected without enabling its owner signer.
    if (genesisHash.toLowerCase() !== SYSCOIN_REGTEST_GENESIS) checkShrincsOwnerGenesis(genesisHash);
    return shrincsOwnerRootFromKey(hashBytes(genesisHash), shrincsSentryOpeningKey(publicKey));
  }
  checkSentryP2MRLeafVersion(leafVersion);
  if (role === 'voting') return shrincsVotingOpening(genesisHash, publicKey).root;
  if (role === 'collateral')
    return sentryCollateralRootFromCommitment(genesisHash, shrincsColdCollateralKeyCommitment(genesisHash, publicKey));
  if (role === 'payment') return openShrincsPayment(genesisHash, publicKey).scriptPubKey.slice(4);
  return fail('INVALID_ROLE', 'Unknown P2MR authority role');
}

export function paymentP2MRKeyCommitment(genesisHash: string, publicKey: string): string {
  const key = fromHex(publicKey, 'SHRINCS payment public key', 48);
  if (!nonzero(key)) fail('INVALID_KEY', 'SHRINCS public key cannot be zero');
  return hex(taggedHash('Syscoin/P2MR/SHRINCS/PaymentKey/v1', hashBytes(genesisHash), key));
}

export function paymentP2MRRootFromCommitment(genesisHash: string, commitmentHex: string): string {
  const commitment = fromHex(commitmentHex, 'payment key commitment', 32);
  if (!nonzero(commitment)) fail('INVALID_KEY', 'Payment key commitment cannot be zero');
  return authorityRoot(hashBytes(genesisHash), 'payment', commitment, SHRINCS_PAYMENT_LEAF_VERSION);
}

/** Ordinary payment keys use a separate leaf and key commitment from Sentry keys. */
export function paymentP2MRRoot(genesisHash: string, publicKey: string): string {
  return sentryP2MRRoot(genesisHash, 'payment', publicKey);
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
  const commitment = fromHex(paymentP2MRKeyCommitment(genesisHash, publicKey), 'payment key commitment', 32);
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
  return openShrincsPayment(genesisHash, publicKey).leafHash;
}

const PAYMENT_PREFIX = 'syspqkey2:';
const PAYMENT_HEADER = Uint8Array.of(0x53, 0x50, 0x51, 0x4b, 2, 2, 8);

function paymentSeed(master: Uint8Array): Uint8Array {
  return hmac(sha512, master.subarray(0, 32),
    concat(text.encode('SYS_WALLET_SHRINCS_PAYMENT_V1'), master.subarray(32)));
}

export async function generateP2MRPaymentBackup(genesisHash: string) {
  if (!globalThis.crypto?.getRandomValues)
    fail('UNAVAILABLE_RNG', 'Secure random number generator is unavailable');
  const seed = globalThis.crypto.getRandomValues(new Uint8Array(32));
  try {
    return await p2mrPaymentBackupFromSeed(seed, genesisHash);
  } finally {
    seed.fill(0);
  }
}

/** Core stores a 32-byte master followed by the genesis hash in wire order. */
export async function p2mrPaymentBackupFromSeed(input: Uint8Array, genesisHash: string) {
  const genesis = hashBytes(genesisHash, 'genesis hash');
  if (!(input instanceof Uint8Array) || input.length !== 32 || !nonzero(input) || !nonzero(genesis))
    fail('INVALID_KEY', 'Expected a payment master and genesis');
  const master = concat(input, genesis);
  const seed = paymentSeed(master);
  try {
    const { shrincsKeyOrSignature } = await import('./shrincs-verifier.js');
    const key = await shrincsKeyOrSignature('payment', seed.subarray(0, 48));
    const payload = concat(PAYMENT_HEADER, key, master);
    try {
      return { backup: PAYMENT_PREFIX + hex(payload) + hex(hash256(payload).subarray(0, 4)), publicKey: hex(key) };
    } finally {
      payload.fill(0);
    }
  } finally {
    master.fill(0);
    seed.fill(0);
  }
}

function readPaymentBackup(encoded: string, genesisHash: string): Uint8Array {
  const genesis = hashBytes(genesisHash, 'genesis hash');
  if (typeof encoded !== 'string' || !/^syspqkey2:[0-9a-f]{246}$/.test(encoded))
    fail('INVALID_BACKUP', 'Invalid Core SHRINCS payment backup');
  const record = fromHex(encoded.slice(PAYMENT_PREFIX.length), 'Core payment backup', 123);
  if (!equal(record.subarray(0, 7), PAYMENT_HEADER) || !nonzero(record.subarray(55, 87)) ||
      !nonzero(genesis) || !equal(record.subarray(87, 119), genesis) ||
      !equal(hash256(record.subarray(0, 119)).subarray(0, 4), record.subarray(119))) {
    record.fill(0);
    fail('INVALID_BACKUP', 'Invalid payment backup for this network');
  }
  return record;
}

export function paymentP2MRBackupPublicKey(encoded: string, genesisHash: string): string {
  const record = readPaymentBackup(encoded, genesisHash);
  try {
    return hex(record.subarray(7, 55));
  } finally {
    record.fill(0);
  }
}

export async function decodeP2MRPaymentBackup(encoded: string, genesisHash: string) {
  const record = readPaymentBackup(encoded, genesisHash);
  const seed = paymentSeed(record.subarray(55, 119));
  try {
    const { shrincsKeyOrSignature } = await import('./shrincs-verifier.js');
    const derived = await shrincsKeyOrSignature('payment', seed.subarray(0, 48));
    if (!equal(derived, record.subarray(7, 55)))
      fail('INVALID_BACKUP', 'Payment key does not match its backup');
    return { publicKey: hex(derived) };
  } finally {
    seed.fill(0);
    record.fill(0);
  }
}

/** Caller must recompute the signing digest from the complete authenticated PSBT. */
export async function signP2MRPaymentDigest(
  encodedBackup: string,
  genesisHash: string,
  digestHex: string,
  hrp: string,
  signLocally?: (secretKey: string, digest: string) => Promise<string>
) {
  const record = readPaymentBackup(encodedBackup, genesisHash);
  const seed = paymentSeed(record.subarray(55, 119));
  try {
    const digest = fromHex(digestHex, 'P2MR signing digest', 32);
    const key = record.subarray(7, 55);
    const { shrincsKeyOrSignature, verifyShrincs } = await import('./shrincs-verifier.js');
    const secret = seed.subarray(0, 48);
    const signature = signLocally
      ? fromHex(await signLocally(hex(secret), hex(digest)), 'P2MR signature', 5777)
      : await shrincsKeyOrSignature('payment', secret, digest, key);
    if (!await verifyShrincs('payment', key, digest, signature))
      fail('INVALID_SIGNATURE', 'Invalid P2MR payment signature');
    const publicKey = hex(key);
    const opening = openShrincsPayment(genesisHash, publicKey);
    return {
      address: sentryP2MRAddress(opening.scriptPubKey.slice(4), hrp),
      publicKey,
      leafHash: opening.leafHash,
      witness: [hex(signature), publicKey, opening.leafScript, opening.controlBlock],
    };
  } finally {
    seed.fill(0);
    record.fill(0);
  }
}

function authorityRoot(
  genesis: Uint8Array,
  role: 'payment' | 'collateral',
  commitment: Uint8Array,
  leafVersion: number
): string {
  return scriptRoot(authorityLeaf(genesis, role, commitment), leafVersion);
}

function authorityLeaf(genesis: Uint8Array, role: 'payment' | 'collateral', commitment: Uint8Array): Uint8Array {
  return concat(
    role === 'payment' ? Uint8Array.of(0x53) : new Uint8Array(),
    vector(genesis),
    vector(commitment),
    Uint8Array.of(0xac)
  );
}

function scriptRoot(script: Uint8Array, leafVersion: number): string {
  const leaf = taggedHash(
    'TapLeaf',
    Uint8Array.of(leafVersion),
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
    SHRINCS_PAYMENT_LEAF_VERSION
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
  return shrincsSentryRoleRoot(boundCollateralSpendLeaf(genesisHash, coldKeyCommitment, bootstrapOwnerRoot));
}

export function sentryColdKeyCommitment(genesisHash: string, publicKey: string): string {
  return displayHash(shrincsColdCommitment(hashBytes(genesisHash), shrincsSentryOpeningKey(publicKey)));
}

/** Match Core's 67-byte unbound and 101-byte registration-bound cold leaves. */
export function shrincsCollateralOpening(
  genesisHash: string, publicKey: string, bootstrapOwnerRoot?: string
): ShrincsSentryOpening {
  if (bootstrapOwnerRoot !== undefined)
    return shrincsBoundCollateralOpening(genesisHash, bootstrapOwnerRoot, publicKey);
  const genesis = hashBytes(genesisHash, 'genesis hash');
  const commitment = shrincsColdCommitment(genesis, shrincsSentryOpeningKey(publicKey));
  return shrincsSentryRoleOpening(authorityLeaf(genesis, 'collateral', commitment));
}

/** A Core backup authenticates the original owner root. Never substitute a later owner from the live roster. */
export async function importSentryCollateralBackup(encoded: string, genesisHash: string): Promise<SentryAuthorityKey> {
  return withRoleBackup(encoded, genesisHash, 'collateral', (seed, key, owner) => {
    const publicKey = hex(key);
    const bootstrapOwnerRoot = owner.length ? hex(owner) : undefined;
    shrincsCollateralOpening(genesisHash, publicKey, bootstrapOwnerRoot);
    return {
      role: 'collateral', scheme: 'shrincs-sha256', secretKey: hex(seed), publicKey,
      ...(bootstrapOwnerRoot ? { bootstrapOwnerRoot } : {}),
    };
  });
}

/** Only signs a cold spend for the exact reviewed funding address. */
export async function signSentryCollateralSpendDigest(
  key: SentryAuthorityKey, genesisHash: string, hrp: string, digestHex: string, expectedAddress: string
): Promise<{ leafHash: string; witness: string[] }> {
  if (key.role !== 'collateral' || key.scheme !== 'shrincs-sha256')
    fail('INVALID_KEY_ROLE', 'Expected a cold collateral key');
  const opening = shrincsCollateralOpening(genesisHash, key.publicKey, key.bootstrapOwnerRoot);
  if (sentryP2MRAddress(opening.root, hrp) !== expectedAddress)
    fail('COLLATERAL_MISMATCH', 'The cold key does not match the reviewed collateral address');
  const secret = fromHex(key.secretKey, 'cold key', 48);
  try {
    return await signColdOpening(secret, shrincsSentryOpeningKey(key.publicKey), opening, digestHex);
  } finally {
    secret.fill(0);
  }
}

async function signColdOpening(secret: Uint8Array, publicKey: Uint8Array, opening: ShrincsSentryOpening, digestHex: string) {
  const { shrincsKeyOrSignature, verifyShrincs } = await import('./shrincs-verifier.js');
  const digest = fromHex(digestHex, 'spend digest', 32);
  const signature = await shrincsKeyOrSignature('collateral', secret, digest, publicKey);
  if (!await verifyShrincs('collateral', publicKey, digest, signature))
    fail('INVALID_SIGNATURE', 'Invalid cold collateral signature');
  return {
    leafHash: hex(taggedHash('TapLeaf', Uint8Array.of(SHRINCS_PAYMENT_LEAF_VERSION), vector(fromHex(opening.leafScript)))),
    witness: [hex(signature), hex(publicKey), opening.leafScript, opening.controlBlock],
  };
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
    const opening = shrincsBoundCollateralOpening(genesisHash, descriptor.bootstrapOwnerRoot, hex(publicKey));
    return signColdOpening(secret, publicKey, opening, digestHex);
  });
}

// Core commits each master to a genesis and derives a separate key per purpose.
// Validate the encoded key before releasing any signing material to the caller.
async function withRoleBackup<T>(
  encoded: string, genesisHash: string, role: 'voting' | 'collateral',
  use: (seed: Uint8Array, publicKey: Uint8Array, owner: Uint8Array) => T | Promise<T>
): Promise<T> {
  const invalid = () => fail('INVALID_BACKUP', 'Invalid Core SHRINCS ' + role + ' backup');
  const prefix = 'syspqkey2:';
  const voting = role === 'voting';
  if (typeof encoded !== 'string' || !encoded.startsWith(prefix) || encoded !== encoded.toLowerCase()) invalid();
  const payload = encoded.slice(prefix.length);
  const bytes = fromHex(payload, 'Core SHRINCS backup', !voting && payload.length === 310 ? 155 : 123);
  let secret: Uint8Array | undefined;
  try {
    const genesis = hashBytes(genesisHash, 'genesis hash');
    if (hex(bytes.subarray(0, 7)) !== (voting ? '5350514b020201' : '5350514b020204') ||
        !equal(hash256(bytes.subarray(0, -4)).subarray(0, 4), bytes.subarray(-4)) ||
        !nonzero(genesis) || !equal(genesis, bytes.subarray(87, 119))) invalid();
    const domain = voting ? 'SYS_WALLET_SHRINCS_VOTE_V1' : 'SYS_WALLET_SHRINCS_COLD_V1';
    secret = hmac(sha512, bytes.subarray(55, 87), concat(text.encode(domain), genesis));
    const seed = secret.subarray(0, 48), key = bytes.subarray(7, 55);
    const { shrincsKeyOrSignature } = await import('./shrincs-verifier.js');
    if (!equal(await shrincsKeyOrSignature(role, seed), key)) invalid();
    return await use(seed, key, bytes.subarray(119, -4));
  } finally {
    secret?.fill(0);
    bytes.fill(0);
  }
}

export function importSentryVotingBackup(encoded: string, genesisHash: string): Promise<SentryAuthorityKey> {
  return withRoleBackup(encoded, genesisHash, 'voting', (seed, key) => ({
    role: 'voting', scheme: 'shrincs-sha256', secretKey: hex(seed), publicKey: hex(key),
  }));
}

async function withBoundCollateralBackup<T>(
  encoded: string, genesisHash: string, hrp: string,
  use: (secret: Uint8Array, publicKey: Uint8Array, descriptor: { coldKeyCommitment: string; bootstrapOwnerRoot: string; address: string }) => T | Promise<T>
): Promise<T> {
  return withRoleBackup(encoded, genesisHash, 'collateral', (seed, key, owner) => {
    if (owner.length !== 32) fail('INVALID_BACKUP', 'Expected a bound cold collateral backup');
    const bootstrapOwnerRoot = hex(owner);
    const opening = shrincsBoundCollateralOpening(genesisHash, bootstrapOwnerRoot, hex(key));
    return use(seed, key, {
      coldKeyCommitment: sentryColdKeyCommitment(genesisHash, hex(key)), bootstrapOwnerRoot,
      address: sentryP2MRAddress(opening.root, hrp),
    });
  });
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
    if (options && options.scheme !== 'shrincs-sha256') fail('INVALID_KEY', 'Unknown owner key scheme');
    checkShrincsOwnerGenesis(displayHash(master.subarray(32)));
    const domain = 'SYS_OWNER_WALLET_' + role + '_SHRINCS_V1';
    seed = hmac(
      sha512,
      master.subarray(0, 32),
      concat(text.encode(domain), master.subarray(32), suffix)
    );
    const raw = seed.subarray(0, 48);
    const publicKey = options ? await options.crypto.derivePublicKey(raw) :
      await (await import('./shrincs-verifier.js')).shrincsKeyOrSignature('owner', raw);
    if (publicKey.length !== 48 || !nonzero(publicKey))
      fail('INVALID_KEY', 'Invalid SHRINCS owner public key');
    return { role: 'owner', scheme: 'shrincs-sha256', publicKey: hex(publicKey), secretKey: hex(raw) };
  } finally {
    master.fill(0);
    seed?.fill(0);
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
  const secret = shrincs ? decodeRegtestShrincsBackup(parentBackup) : readPaymentBackup(parentBackup, genesisHash);
  try {
    if (branch === 0 && index === 0) return parentBackup;
    const domain = text.encode(`PALI/P2MR/child/v1/${shrincs ? 'SHRINCS-SHA256-regtest' : 'SHRINCS-SHA256'}/${genesis}/${branch === 0 ? 'receive' : 'change'}/${index}`);
    const derived = hmac(sha512, shrincs ? secret : secret.subarray(55,87), domain);
    try {
      return shrincs ? encodeRegtestShrincsBackup(derived.subarray(0,48))
        : (await p2mrPaymentBackupFromSeed(derived.subarray(0,32), genesisHash)).backup;
    } finally { derived.fill(0); }
  } finally { secret.fill(0); }
}
