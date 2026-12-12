import { INetworkType } from '@sidhujag/sysweb3-network';
import { findUtxoCoinByRegistration } from '@sidhujag/sysweb3-network/cjs/coin-utils.js';
import {
  deriveP2MRPaymentChildBackup,
  decodeP2MRPaymentBackup,
  decodeRegtestShrincsBackup,
  regtestShrincsPaymentOpening,
  readShrincsPaymentReleaseProfile,
  shrincsReleasePaymentOpening,
  shrincsOwnerKeyPaysTo,
  generateP2MRPaymentBackup,
  p2mrPaymentBackupFromSeed,
  paymentP2MRBackupPublicKey,
  paymentP2MRKeyCommitment,
  paymentP2MRLeafHash,
  paymentP2MRRoot,
  sentryColdKeyCommitment,
  sentryP2MRAddress,
  sentryP2MRRoot,
  signP2MRPaymentDigest,
} from '@sidhujag/sysweb3-sentry/p2mr';
import { getSentryRegistrationColdKeyCommitment } from '@sidhujag/sysweb3-sentry/registration';
import { Psbt, Transaction } from 'bitcoinjs-lib';
import { Buffer } from 'buffer';
import { utils as syscoinUtils } from 'syscoinjs-lib';

import {
  readPaymentSuccessor,
  type PaymentSuccessorSeed,
} from './payment-successor';
import {
  parsePaymentWindow,
  validatePaymentRange,
  type PaymentWindow,
  type PaymentWindowRequest,
} from './payment-window';
import { serializeWitness } from './utils/witness';

import type { INetwork } from '@sidhujag/sysweb3-network';

/** Bind a network-independent Core payment backup to exactly one selected chain. */
export function paymentP2MRNetwork(network: INetwork): {
  genesisHash: string;
  hrp: string;
} {
  if (
    network.kind !== INetworkType.Syscoin ||
    !(
      (network.chainId === 57 && network.slip44 === 57) ||
      (network.chainId === 5700 && network.slip44 === 1)
    )
  )
    throw new Error('P2MR payment keys require a supported Syscoin network');
  const coin = findUtxoCoinByRegistration(network);
  if (!coin?.hashGenesisBlock || !coin.bech32Prefix)
    throw new Error('P2MR payment network parameters unavailable');
  return { genesisHash: coin.hashGenesisBlock, hrp: coin.bech32Prefix };
}

export function paymentAddressForPublicKey(
  genesisHash: string,
  hrp: string,
  publicKey: string
): string {
  return sentryP2MRAddress(paymentP2MRRoot(genesisHash, publicKey), hrp);
}

export async function previewP2MRPaymentBackup(
  encoded: string,
  network: INetwork
): Promise<{ address: string; paymentCommitment: string; publicKey: string }> {
  const { genesisHash, hrp } = paymentP2MRNetwork(network);
  const { publicKey } = await decodeP2MRPaymentBackup(encoded);
  return {
    address: paymentAddressForPublicKey(genesisHash, hrp, publicKey),
    paymentCommitment: paymentP2MRKeyCommitment(genesisHash, publicKey),
    publicKey,
  };
}

export { generateP2MRPaymentBackup, p2mrPaymentBackupFromSeed };

export type SignP2MRPayment = (
  secretKey: string,
  digest: string,
  assertCurrent: () => void
) => Promise<string>;

/** Sign only inputs for the selected payment address, using verified full parents. */
export async function signP2MRPaymentPsbt(
  psbt: Psbt,
  encodedBackup: string,
  network: INetwork,
  accountAddress: string,
  signLocally?: SignP2MRPayment,
  assertCurrent: () => void = () => undefined
): Promise<Psbt> {
  const { genesisHash, hrp } = paymentP2MRNetwork(network);
  assertCurrent();
  const publicKey = paymentP2MRBackupPublicKey(encodedBackup);
  const derivedAddress = paymentAddressForPublicKey(
    genesisHash,
    hrp,
    publicKey
  );
  if (accountAddress !== derivedAddress)
    throw new Error('P2MR payment account does not match the selected network');
  const approvedScript = Buffer.from(
    `5220${paymentP2MRRoot(genesisHash, publicKey)}`,
    'hex'
  );
  const unsigned = Transaction.fromBuffer(
    Buffer.from(psbt.data.globalMap.unsignedTx.toBuffer())
  );
  if (unsigned.ins.length !== psbt.data.inputs.length || !unsigned.ins.length)
    throw new Error('Invalid P2MR payment PSBT');

  if (unsigned.version === 80) {
    const reusedCold = Buffer.from(
      '5220' + sentryP2MRRoot(genesisHash, 'collateral', publicKey),
      'hex'
    );
    if (
      unsigned.outs.some((output) =>
        Buffer.from(output.script).equals(reusedCold)
      ) ||
      getSentryRegistrationColdKeyCommitment(unsigned.toHex(), genesisHash) ===
        sentryColdKeyCommitment(genesisHash, publicKey)
    )
      throw new Error(
        'Registration collateral cannot reuse its funding payment key'
      );
  }

  const leafHash = paymentP2MRLeafHash(genesisHash, publicKey);
  return finalizePaymentInputs(
    psbt,
    unsigned,
    approvedScript,
    leafHash,
    assertCurrent,
    async (digest) => {
      const opening = await signP2MRPaymentDigest(
        encodedBackup,
        genesisHash,
        digest,
        hrp,
        signLocally &&
          ((secret, hash) => {
            assertCurrent();
            return signLocally(secret, hash, assertCurrent);
          })
      );
      if (opening.address !== derivedAddress || opening.leafHash !== leafHash)
        throw new Error('P2MR signer returned an unexpected payment key');
      return opening.witness;
    }
  );
}

export interface RegtestShrincsPorts {
  /** Wallet-owned online reader; it must authenticate the selected network
   * and indexed tip before returning Core's exact next-block rules. */
  readPublicShrincsPaymentStatus?: (
    network: INetwork,
    assertCurrent: () => void
  ) => Promise<unknown>;
  requireRegtestShrincsPayment?: (
    network: INetwork,
    assertCurrent: () => void
  ) => Promise<void>;
  deriveRegtestShrincsPaymentPublicKey?: (
    seed: string,
    assertCurrent: () => void
  ) => Promise<string>;
  signRegtestShrincsPayment?: SignP2MRPayment;
  signReservedPaymentSuccessor?: PaymentSuccessorSigning['signReserved'];
  signFreshRegtestShrincsPayment?: (
    account: Readonly<{
      id: number;
      address: string;
      publicKey: string;
      genesisHash: string;
    }>,
    digest: string,
    assertCurrent: () => void
  ) => Promise<string | undefined>;
  verifyRegtestShrincsPayment?: (
    publicKey: string,
    digest: string,
    signature: string,
    assertCurrent: () => void
  ) => Promise<boolean>;
}

export type PaymentSuccessorOutput = Readonly<{
  genesisHash: string;
  publicKey: string;
  txid: string;
  vout: number;
  script: string;
}>;

/** The host owns the approved transaction, fresh chain observation and
 * non-portable durable reservation. This is not a dapp/PSBT option. */
export type PaymentSuccessorSigning = Readonly<{
  reserve(
    output: PaymentSuccessorOutput,
    digest: string,
    assertCurrent: () => void
  ): Promise<0 | undefined>;
  signReserved(
    secretKey: string,
    digest: string,
    expectedPublicKey: string,
    assertCurrent: () => void
  ): Promise<string>;
}>;

export function regtestPaymentNetwork(network: INetwork) {
  if (
    network.kind !== INetworkType.Syscoin ||
    network.chainId !== 31337 ||
    network.slip44 !== 1
  )
    throw new Error('SHRINCS payments require the Syscoin regtest network');
  const coin = findUtxoCoinByRegistration(network);
  if (
    !coin ||
    coin.hashGenesisBlock !==
      '28a2c2d251f46fac05ade79085cbcb2ae4ec67ea24f1f1c7b40a348c00521194' ||
    coin.bech32Prefix !== 'bcrt'
  )
    throw new Error('Syscoin regtest SHRINCS capability unavailable');
  return { genesisHash: coin.hashGenesisBlock, hrp: coin.bech32Prefix };
}

export async function requireShrincsNetwork(
  network: INetwork,
  ports: RegtestShrincsPorts,
  assertCurrent: () => void
) {
  assertCurrent();
  const registration = regtestPaymentNetwork(network);
  if (!ports.requireRegtestShrincsPayment)
    throw new Error('Syscoin regtest SHRINCS capability unavailable');
  await ports.requireRegtestShrincsPayment(network, assertCurrent);
  assertCurrent();
  return registration;
}

export type ShrincsRegistration = Readonly<{
  genesisHash: string;
  hrp: string;
  open(publicKey: string): ReturnType<typeof regtestShrincsPaymentOpening>;
  releaseStatus?: Readonly<{
    chain: string;
    blocks: number;
    p2mr: Readonly<Record<string, unknown>>;
  }>;
}>;

function regtestShrincsRegistration(network: INetwork): ShrincsRegistration {
  const registration = regtestPaymentNetwork(network);
  return {
    ...registration,
    open: (key) => regtestShrincsPaymentOpening(registration.genesisHash, key),
  };
}

async function requireShrincsPaymentWindowNetwork(
  network: INetwork,
  source: PaymentSource,
  ports: RegtestShrincsPorts,
  assertCurrent: () => void
): Promise<ShrincsRegistration> {
  assertCurrent();
  if (network.chainId === 31337) {
    await requireShrincsNetwork(network, ports, assertCurrent);
    return regtestShrincsRegistration(network);
  }
  if (typeof source === 'string')
    throw new Error('Public SHRINCS requires a mnemonic payment account');
  return requirePublicShrincsPaymentNetwork(network, ports, assertCurrent);
}

/** Public mnemonic payments require a positive, wallet-owned release profile. */
export async function requirePublicShrincsPaymentNetwork(
  network: INetwork,
  ports: RegtestShrincsPorts,
  assertCurrent: () => void
): Promise<ShrincsRegistration> {
  assertCurrent();
  const chainId = network.chainId;
  if (!ports.readPublicShrincsPaymentStatus)
    throw new Error('Public SHRINCS payment release capability is unavailable');
  const selected = paymentP2MRNetwork(network);
  const raw = await ports.readPublicShrincsPaymentStatus(
    network,
    assertCurrent
  );
  assertCurrent();
  const profile = readShrincsPaymentReleaseProfile(chainId, raw);
  if (
    !profile ||
    selected.genesisHash !== profile.genesisHash ||
    selected.hrp !== profile.hrp
  )
    throw new Error('SHRINCS payment release capability is unavailable');
  // Keep a canonical snapshot of the validated fields; don't pass a reference
  // to another caller's mutable response through async key derivation.
  const snapshot = Object.freeze({
    chain: chainId === 57 ? 'main' : 'test',
    blocks: profile.nextBlockHeight - 1,
    p2mr: Object.freeze({
      genesisHash: profile.genesisHash,
      nextBlockHeight: profile.nextBlockHeight,
      preparationActive: true,
      shrincsPaymentActive: true,
      paymentSignatureSuite: 'shrincs-sha256-v1',
    }),
  });
  return {
    ...selected,
    releaseStatus: snapshot,
    open: (key) => shrincsReleasePaymentOpening(chainId, snapshot, key),
  };
}

export async function regtestShrincsDescriptor(
  backup: string,
  network: INetwork,
  ports: RegtestShrincsPorts,
  assertCurrent: () => void
) {
  assertCurrent();
  return describeShrincsPayment(
    backup,
    regtestShrincsRegistration(network),
    ports,
    assertCurrent
  );
}

async function describeShrincsPayment(
  backup: string,
  registration: ShrincsRegistration,
  ports: RegtestShrincsPorts,
  assertCurrent: () => void
) {
  const publicKey = await deriveShrincsPublicKey(backup, ports, assertCurrent);
  const opening = registration.open(publicKey);
  const address = sentryP2MRAddress(
    opening.scriptPubKey.slice(4),
    registration.hrp
  );
  return { publicKey, address, opening };
}

async function deriveShrincsPublicKey(
  backup: string,
  ports: Pick<RegtestShrincsPorts, 'deriveRegtestShrincsPaymentPublicKey'>,
  assertCurrent: () => void
) {
  assertCurrent();
  if (!ports.deriveRegtestShrincsPaymentPublicKey)
    throw new Error('SHRINCS key derivation unavailable');
  const seed = decodeRegtestShrincsBackup(backup);
  try {
    const publicKey = await ports.deriveRegtestShrincsPaymentPublicKey(
      Buffer.from(seed.buffer, seed.byteOffset, seed.byteLength).toString(
        'hex'
      ),
      assertCurrent
    );
    assertCurrent();
    return publicKey;
  } finally {
    seed.fill(0);
  }
}

/** Compare each saved payment output against the phrase, without issuing addresses or reading activation. */
export async function verifySavedShrincsWindow(
  source: Exclude<PaymentSource, string>,
  network: INetwork,
  descriptor: string,
  ports: Pick<RegtestShrincsPorts, 'deriveRegtestShrincsPaymentPublicKey'>,
  assertCurrent: () => void
): Promise<boolean> {
  assertCurrent();
  const { genesisHash, hrp } = paymentP2MRNetwork(network);
  let page: PaymentWindow;
  try {
    page = parsePaymentWindow(descriptor, genesisHash, hrp);
  } catch {
    return false;
  }
  if (page.receive.length !== page.change.length) return false;
  for (const [branch, children] of [
    [0, page.receive],
    [1, page.change],
  ] as const) {
    for (const { index, root } of children) {
      const publicKey = await deriveShrincsPublicKey(
        source.childBackup(branch, index),
        ports,
        assertCurrent
      );
      if (!shrincsOwnerKeyPaysTo(genesisHash, publicKey, '5220' + root))
        return false;
    }
  }
  return true;
}

export async function signRegtestShrincsPsbt(
  psbt: Psbt,
  backup: string,
  network: INetwork,
  address: string,
  ports: RegtestShrincsPorts,
  assertCurrent: () => void,
  accountId?: number
) {
  const snapshot = Buffer.from(psbt.toBuffer());
  const current = () => {
    assertCurrent();
    if (!snapshot.equals(Buffer.from(psbt.toBuffer())))
      throw new Error('P2MR payment PSBT changed during signing');
  };
  await requireShrincsNetwork(network, ports, current);
  current();
  return signRegisteredShrincsPsbt(
    psbt,
    backup,
    regtestShrincsRegistration(network),
    address,
    ports,
    current,
    accountId
  );
}

async function signRegisteredShrincsPsbt(
  psbt: Psbt,
  backup: string,
  registration: ShrincsRegistration,
  address: string,
  ports: RegtestShrincsPorts,
  assertCurrent: () => void,
  accountId?: number,
  successor?: Readonly<{
    outpoint: { txid: string; vout: number };
    signing?: PaymentSuccessorSigning;
  }>
) {
  const snapshot = Buffer.from(psbt.toBuffer());
  const guard = () => {
    assertCurrent();
    if (!snapshot.equals(Buffer.from(psbt.toBuffer())))
      throw new Error('P2MR payment PSBT changed during signing');
  };
  const { genesisHash } = registration;
  const {
    publicKey,
    address: derived,
    opening,
  } = await describeShrincsPayment(backup, registration, ports, guard);
  const sign = ports.signRegtestShrincsPayment;
  const verify = ports.verifyRegtestShrincsPayment;
  if (derived !== address || !sign || !verify)
    throw new Error('SHRINCS payment signer or account mismatch');
  const unsigned = Transaction.fromBuffer(
    Buffer.from(psbt.data.globalMap.unsignedTx.toBuffer())
  );
  if (
    unsigned.version !== 2 ||
    !unsigned.ins.length ||
    unsigned.ins.length !== psbt.data.inputs.length
  )
    throw new Error(
      'SHRINCS wallet payments require an ordinary version-2 transaction'
    );
  const account =
    accountId === undefined
      ? undefined
      : Object.freeze({ id: accountId, address, publicKey, genesisHash });
  return finalizePaymentInputs(
    psbt,
    unsigned,
    Buffer.from(opening.scriptPubKey, 'hex'),
    opening.leafHash,
    guard,
    async (digest, inputIndex) => {
      // Only a live enrollment host can reserve a short leaf. Restores share the portable key.
      let signature =
        account &&
        (await ports.signFreshRegtestShrincsPayment?.(account, digest, guard));
      guard();
      if (signature === undefined) {
        const input = unsigned.ins[inputIndex]!;
        const txid = Buffer.from(input.hash).reverse().toString('hex');
        const signing = successor?.signing;
        let slot: 0 | undefined;
        if (
          signing &&
          input.index === successor.outpoint.vout &&
          txid === successor.outpoint.txid
        ) {
          try {
            slot = await signing.reserve(
              Object.freeze({
                genesisHash,
                publicKey,
                txid,
                vout: input.index,
                script: opening.scriptPubKey,
              }),
              digest,
              guard
            );
          } catch {
            guard(); // An unavailable grant can only fall back to stateless signing within the same operation.
          }
        }
        guard();
        if (slot !== undefined && slot !== 0)
          throw new Error('Unexpected SHRINCS successor slot');
        const seed = decodeRegtestShrincsBackup(backup);
        try {
          const key = Buffer.from(
            seed.buffer,
            seed.byteOffset,
            seed.byteLength
          ).toString('hex');
          signature =
            slot === 0
              ? await signing!.signReserved(key, digest, publicKey, guard)
              : await sign(key, digest, guard);
        } finally {
          seed.fill(0);
        }
        if (slot === 0) {
          if (!/^fe[0-9a-f]{1094}$/i.test(signature))
            throw new Error('Expected a slot-zero SHRINCS successor signature');
        } else if (!/^ff[0-9a-f]{11552}$/i.test(signature)) {
          throw new Error('Expected a stateless SHRINCS payment signature');
        }
      } else {
        const depth = 255 - Number.parseInt(signature.slice(0, 2), 16);
        const expectedBytes = depth === 0 ? 5777 : 532 + 16 * depth;
        if (
          !Number.isInteger(depth) ||
          depth < 0 ||
          depth > 3 ||
          signature.length !== 2 * expectedBytes ||
          !/^[0-9a-f]+$/i.test(signature)
        )
          throw new Error('Unexpected SHRINCS signature from fresh signer');
      }
      guard();
      if ((await verify(publicKey, digest, signature, guard)) !== true)
        throw new Error('Invalid SHRINCS payment signature');
      return [signature, publicKey, opening.leafScript, opening.controlBlock];
    },
    true
  );
}

async function finalizePaymentInputs(
  psbt: Psbt,
  unsigned: Transaction,
  approvedScript: Buffer,
  leafHashHex: string,
  assertCurrent: () => void,
  signDigest: (digest: string, inputIndex: number) => Promise<string[]>,
  nativeOnly = false
): Promise<Psbt> {
  const prevouts = psbt.data.inputs.map((input, index) => {
    if (!input.nonWitnessUtxo)
      throw new Error(
        `P2MR input ${index} requires its complete previous transaction`
      );
    const previous = Transaction.fromBuffer(Buffer.from(input.nonWitnessUtxo));
    const outpoint = unsigned.ins[index]!;
    if (!Buffer.from(previous.getHash()).equals(Buffer.from(outpoint.hash)))
      throw new Error(`P2MR input ${index} previous transaction mismatch`);
    if (
      nativeOnly &&
      (previous.version === 128 ||
        previous.version === 0x7400 ||
        (previous.version >= 138 && previous.version <= 142))
    ) {
      // The indexer may omit an allocation. Only the authenticated parent commits to it.
      const allocations = syscoinUtils.getAllocationsFromTx(previous);
      if (
        !allocations.length ||
        allocations.some(
          (allocation) =>
            !Array.isArray(allocation.values) ||
            allocation.values.some(
              (output) => Number(output.n) === outpoint.index
            )
        )
      )
        throw new Error(
          'Ordinary SHRINCS payments cannot spend asset allocations'
        );
    }
    const output = previous.outs[outpoint.index];
    if (!output)
      throw new Error(`P2MR input ${index} previous output is missing`);
    if (
      input.witnessUtxo &&
      (input.witnessUtxo.value !== output.value ||
        !Buffer.from(input.witnessUtxo.script).equals(
          Buffer.from(output.script)
        ))
    )
      throw new Error(
        `P2MR input ${index} witness data conflicts with its parent`
      );
    return output;
  });
  const scripts = prevouts.map((output) => output.script);
  const amounts = prevouts.map((output) => output.value);
  const leafHash = Buffer.from(leafHashHex, 'hex');
  const approvedPsbt = psbt.toBuffer();
  const witnesses = new Map<number, Buffer>();
  for (const [index, input] of psbt.data.inputs.entries()) {
    if (input.finalScriptSig || input.finalScriptWitness) continue;
    if (!Buffer.from(scripts[index]!).equals(approvedScript)) continue;
    if (
      input.sighashType !== undefined &&
      input.sighashType !== Transaction.SIGHASH_DEFAULT
    )
      throw new Error('P2MR payment requires SIGHASH_DEFAULT');
    const digest = unsigned.hashForWitnessV1(
      index,
      scripts,
      amounts,
      Transaction.SIGHASH_DEFAULT,
      leafHash
    );
    assertCurrent();
    const witness = await signDigest(
      Buffer.from(digest).toString('hex'),
      index
    );
    assertCurrent();
    witnesses.set(
      index,
      serializeWitness(witness.map((item) => Buffer.from(item, 'hex')))
    );
  }
  if (!witnesses.size)
    throw new Error('PSBT has no unsigned input for this P2MR account');
  assertCurrent();
  if (!Buffer.from(approvedPsbt).equals(Buffer.from(psbt.toBuffer())))
    throw new Error('P2MR payment PSBT changed during signing');
  for (const [index, finalScriptWitness] of witnesses)
    psbt.updateInput(index, { finalScriptWitness });
  return psbt;
}

export type PaymentSource =
  | string
  | import('./payment-slip27').Slip27PaymentAccount;

/** Derive payment-only public change material without granting any slot. */
export async function derivePaymentSuccessor(
  source: Exclude<PaymentSource, string>,
  network: INetwork,
  seed: PaymentSuccessorSeed,
  ports: RegtestShrincsPorts,
  guard: () => void
) {
  const registration = await requireShrincsPaymentWindowNetwork(
    network,
    source,
    ports,
    guard
  );
  return deriveRegisteredPaymentSuccessor(
    source,
    registration,
    seed,
    ports,
    guard
  );
}

export async function deriveRegisteredPaymentSuccessor(
  source: Exclude<PaymentSource, string>,
  registration: ShrincsRegistration,
  seed: PaymentSuccessorSeed,
  ports: RegtestShrincsPorts,
  guard: () => void
) {
  if (seed.genesis !== registration.genesisHash)
    throw new Error('SHRINCS successor network mismatch');
  const { publicKey, address, opening } = await describeShrincsPayment(
    source.successorBackup(seed),
    registration,
    ports,
    guard
  );
  guard();
  return Object.freeze({ publicKey, address, script: opening.scriptPubKey });
}

type SuccessorOutpoint = Readonly<{ txid: string; vout: number }>;
type SuccessorParentProof = Readonly<{ hex: string; vout: number }>;
export type GetPaymentSuccessorOrigin = (
  txid: string,
  vout: number
) => Promise<SuccessorParentProof | undefined>;
export type RecoveredPaymentSuccessor = PaymentSuccessorOutput &
  Readonly<{ address: string; value: string; origin?: SuccessorOutpoint }>;
export type DiscoverCompactOutputs = (
  derive: (
    parentHex: string,
    vout: number
  ) => Promise<RecoveredPaymentSuccessor | undefined>,
  guard: () => void
) => Promise<
  readonly Readonly<{
    txid: string;
    vout: number;
    hex: string;
    confirmations: number;
    origin?: SuccessorParentProof;
  }>[]
>;

function parseSuccessorParent(hex: string): Transaction {
  if (
    typeof hex !== 'string' ||
    !hex.length ||
    hex.length > 8000000 ||
    hex.length & 1 ||
    !/^[0-9a-f]+$/i.test(hex)
  )
    throw new Error('Invalid payment successor parent');
  return Transaction.fromHex(hex);
}

/** A marker recovers the private path but never attests exclusive custody of its leaf. */
export async function discoverPaymentSuccessors(
  registration: ShrincsRegistration,
  discover: DiscoverCompactOutputs,
  guard: () => void,
  deriveKey: (
    seed: PaymentSuccessorSeed
  ) => Promise<Readonly<{ publicKey: string; address: string; script: string }>>
) {
  const { genesisHash } = registration;
  const verified = new Map<string, RecoveredPaymentSuccessor>();
  let active = true;
  const check = () => {
    guard();
    if (!active) throw new Error('Payment discovery ended');
  };
  const derive = async (
    hex: string,
    vout: number
  ): Promise<RecoveredPaymentSuccessor | undefined> => {
    check();
    const parent = parseSuccessorParent(hex);
    const txid = parent.getId();
    const seed = readPaymentSuccessor(parent, { txid, vout }, genesisHash);
    if (!seed) return;
    const id = txid + ':' + vout;
    if (verified.has(id)) return verified.get(id);
    const { publicKey, address, script } = await deriveKey(seed);
    check();
    const output = parent.outs[vout]!;
    if (script !== Buffer.from(output.script).toString('hex')) return;
    const owned = Object.freeze({
      txid,
      vout,
      genesisHash,
      publicKey,
      script,
      address,
      value: output.value.toString(),
    });
    verified.set(id, owned);
    return owned;
  };
  try {
    const rows = await discover(derive, check);
    check();
    const seen = new Set<string>();
    const outputs: (RecoveredPaymentSuccessor & { confirmations: number })[] =
      [];
    for (const row of rows) {
      const { txid, vout, hex, confirmations, origin } = row;
      const id = txid + ':' + vout;
      if (
        !Number.isSafeInteger(confirmations) ||
        confirmations < 0 ||
        seen.has(id)
      )
        throw new Error('Invalid recovered payment successor');
      const recovered = await derive(origin?.hex ?? hex, origin?.vout ?? vout);
      if (!recovered) throw new Error('Invalid recovered payment successor');
      let funding: RecoveredPaymentSuccessor = recovered;
      if (origin) {
        const parent = parseSuccessorParent(hex);
        if (
          parent.getId() !== txid ||
          !Number.isSafeInteger(vout) ||
          vout < 0 ||
          vout >= parent.outs.length
        )
          throw new Error('Invalid payment funding outpoint');
        const output = parent.outs[vout]!;
        if (
          output.value <= 0n ||
          recovered.script !== Buffer.from(output.script).toString('hex')
        )
          throw new Error(
            'Payment deposit does not match its recovered script'
          );
        funding = {
          ...recovered,
          txid,
          vout,
          value: output.value.toString(),
          origin: { txid: recovered.txid, vout: recovered.vout },
        };
      } else if (recovered.txid !== txid || recovered.vout !== vout) {
        throw new Error('Invalid recovered payment successor');
      }
      seen.add(id);
      outputs.push({ ...funding, confirmations });
    }
    return outputs;
  } finally {
    active = false;
  }
}

function paymentChild(
  source: PaymentSource,
  genesis: string,
  branch: 0 | 1,
  index: number
) {
  return typeof source === 'string'
    ? deriveP2MRPaymentChildBackup(source, genesis, branch, index)
    : source.childBackup(branch, index);
}

/** Only the returned script roots and their indices may leave the wallet. */
export async function derivePaymentWindow(
  backup: PaymentSource,
  network: INetwork,
  range: PaymentWindowRequest,
  ports: RegtestShrincsPorts,
  guard: () => void
): Promise<PaymentWindow> {
  validatePaymentRange(range.receiveStart, range.count);
  validatePaymentRange(range.changeStart, range.count);
  const shrincs =
    typeof backup !== 'string' || backup.startsWith('sysshrincsdev1:');
  const registration = shrincs
    ? network.chainId === 31337
      ? regtestShrincsRegistration(network)
      : await requireShrincsPaymentWindowNetwork(network, backup, ports, guard)
    : undefined;
  const { genesisHash, hrp } = registration ?? paymentP2MRNetwork(network);
  const branches: string[] = [];
  for (const branch of [0, 1] as const) {
    const roots: string[] = [];
    const start = branch === 0 ? range.receiveStart : range.changeStart;
    for (let offset = 0; offset < range.count; offset++) {
      guard();
      const child = await paymentChild(
        backup,
        genesisHash,
        branch,
        start + offset
      );
      const root = registration
        ? (
            await describeShrincsPayment(child, registration, ports, guard)
          ).opening.scriptPubKey.slice(4)
        : paymentP2MRRoot(genesisHash, paymentP2MRBackupPublicKey(child));
      guard();
      roots.push(root);
    }
    branches.push(roots.join(''));
  }
  return parsePaymentWindow(
    [
      'p2mrw1',
      genesisHash,
      range.receiveStart,
      range.changeStart,
      ...branches,
    ].join(':'),
    genesisHash,
    hrp
  );
}

export async function signPaymentWindowPsbt(
  psbt: Psbt,
  backup: PaymentSource,
  descriptor: string,
  network: INetwork,
  ports: RegtestShrincsPorts,
  guard: () => void,
  signSlh?: SignP2MRPayment,
  freshParentAccountId?: number,
  watchPages: readonly string[] = [],
  successorSigning?: PaymentSuccessorSigning,
  getSuccessorOrigin?: GetPaymentSuccessorOrigin
) {
  const shrincs =
    typeof backup !== 'string' || backup.startsWith('sysshrincsdev1:');
  // Finalize on a copy so a rejected later input cannot publish partial signatures.
  const snapshot = Buffer.from(psbt.toBuffer());
  const working = psbt.clone();
  const current = () => {
    guard();
    if (!snapshot.equals(Buffer.from(psbt.toBuffer())))
      throw new Error('Payment PSBT changed');
  };
  const registration = shrincs
    ? await requireShrincsPaymentWindowNetwork(network, backup, ports, current)
    : undefined;
  current();
  const { genesisHash, hrp } = registration ?? paymentP2MRNetwork(network);
  const windows = [...new Set([descriptor, ...watchPages])].map((page) =>
    parsePaymentWindow(page, genesisHash, hrp)
  );
  const groups: [0 | 1, PaymentWindow['receive']][] = windows.flatMap(
    (page) =>
      [
        [0, page.receive],
        [1, page.change],
      ] as [0 | 1, PaymentWindow['receive']][]
  );
  const tx = Transaction.fromBuffer(
    Buffer.from(working.data.globalMap.unsignedTx.toBuffer())
  );
  const extra: [0 | 1, { index: number; root: string; address: string }][] = [];
  const possibleSuccessors: readonly [
    Transaction,
    { txid: string; vout: number }
  ][] = tx.ins.map((input, index) => {
    const full = working.data.inputs[index]?.nonWitnessUtxo;
    if (!full) throw new Error('P2MR payment requires complete parents');
    const parent = Transaction.fromBuffer(Buffer.from(full));
    if (
      !Buffer.from(parent.getHash()).equals(Buffer.from(input.hash)) ||
      !parent.outs[input.index]
    )
      throw new Error('P2MR payment parent mismatch');
    return [parent, { txid: parent.getId(), vout: input.index }];
  });
  const known = new Set(
    groups.flatMap(([, children]) => children.map((child) => child.root))
  );
  const roots = new Set(
    tx.ins.map((input, i) => {
      const data = working.data.inputs[i];
      const full = data?.nonWitnessUtxo;
      if (!full) throw new Error('P2MR payment requires complete parents');
      const prev = Transaction.fromBuffer(Buffer.from(full));
      if (
        !Buffer.from(prev.getHash()).equals(Buffer.from(input.hash)) ||
        !prev.outs[input.index]
      )
        throw new Error('P2MR payment parent mismatch');
      if (data.finalScriptSig || data.finalScriptWitness) return;
      const script = Buffer.from(prev.outs[input.index]!.script).toString(
        'hex'
      );
      const root = script.slice(4);
      if (script.startsWith('5220') && root.length === 64 && !known.has(root)) {
        const hints =
          data.unknownKeyVals?.filter(
            (kv) => Buffer.from(kv.key).toString() === 'path'
          ) ?? [];
        if (hints.length > 1) throw new Error('Ambiguous P2MR input path');
        if (hints.length) {
          const path = /^p2mr\/([01])\/(0|[1-9][0-9]{0,9})$/.exec(
            Buffer.from(hints[0]!.value).toString()
          );
          if (path) {
            const index = Number(path[2]);
            validatePaymentRange(index, 1);
            extra.push([
              Number(path[1]) as 0 | 1,
              { index, root, address: sentryP2MRAddress(root, hrp) },
            ]);
            known.add(root);
          }
        }
      }
      return script;
    })
  );
  let signed = false;
  for (const [branch, child] of extra) groups.push([branch, [child]]);
  const processed = new Set<string>();
  for (const [branch, children] of groups) {
    for (const child of children) {
      if (!roots.has('5220' + child.root) || processed.has(child.root))
        continue;
      processed.add(child.root);
      current();
      const secret = await paymentChild(
        backup,
        genesisHash,
        branch,
        child.index
      );
      if (registration)
        await signRegisteredShrincsPsbt(
          working,
          secret,
          registration,
          child.address,
          ports,
          current,
          network.chainId === 31337 &&
            typeof backup === 'string' &&
            branch === 0 &&
            child.index === 0
            ? freshParentAccountId
            : undefined
        );
      else
        await signP2MRPaymentPsbt(
          working,
          secret,
          network,
          child.address,
          signSlh,
          current
        );
      signed = true;
    }
  }
  if (registration && typeof backup !== 'string') {
    const signFromMarker = async (
      parent: Transaction,
      outpoint: SuccessorOutpoint,
      prevout: string,
      original: boolean
    ) => {
      const seed = readPaymentSuccessor(parent, outpoint, genesisHash);
      if (
        !seed ||
        Buffer.from(parent.outs[outpoint.vout]!.script).toString('hex') !==
          prevout
      )
        return false;
      current();
      const recovered = backup.successorBackup(seed);
      const { address, opening } = await describeShrincsPayment(
        recovered,
        registration,
        ports,
        current
      );
      current();
      if (opening.scriptPubKey !== prevout) return false;
      processed.add(prevout.slice(4));
      await signRegisteredShrincsPsbt(
        working,
        recovered,
        registration,
        address,
        ports,
        current,
        undefined,
        original ? { outpoint, signing: successorSigning } : undefined
      );
      signed = true;
      return true;
    };
    // Process original outpoints first regardless of input order. Within each script group only
    // that exact input can reserve a compact witness; additional deposits always sign stateless.
    for (const [parent, outpoint] of possibleSuccessors) {
      const prevout = Buffer.from(parent.outs[outpoint.vout]!.script).toString(
        'hex'
      );
      if (!processed.has(prevout.slice(4)))
        await signFromMarker(parent, outpoint, prevout, true);
    }
    if (getSuccessorOrigin) {
      for (const [parent, outpoint] of possibleSuccessors) {
        const prevout = Buffer.from(
          parent.outs[outpoint.vout]!.script
        ).toString('hex');
        if (processed.has(prevout.slice(4))) continue;
        current();
        const proof = await getSuccessorOrigin(outpoint.txid, outpoint.vout);
        current();
        if (!proof) continue;
        const origin = parseSuccessorParent(proof.hex);
        if (
          !(await signFromMarker(
            origin,
            { txid: origin.getId(), vout: proof.vout },
            prevout,
            false
          ))
        )
          throw new Error(
            'Payment deposit origin does not match its funding script'
          );
      }
    }
  }
  if (!signed) throw new Error('No owned payment input in watch window');
  current();
  for (const [i, input] of working.data.inputs.entries()) {
    if (input.finalScriptWitness && !psbt.data.inputs[i]!.finalScriptWitness)
      psbt.updateInput(i, { finalScriptWitness: input.finalScriptWitness });
  }
  return psbt;
}
