import { sha256 } from '@noble/hashes/sha2.js';
import { hexToBytes } from '@noble/hashes/utils.js';
import {
  displayHash,
  fail,
  hashBytes,
  MAX_MONEY,
  Reader,
  uint,
} from './bytes.js';
import type { SentryTxOutput } from './types.js';

// Raw transaction RPC serialization omits PoDA sidecars. A transaction fits within
// Core's four-million-weight-unit block, including all its witness bytes.
const MAX_BLOCK_WEIGHT = 4_000_000;
type Outpoint = { txid: string; vout: number };

function skipVector(reader: Reader): void {
  reader.skip(reader.size(reader.bytes.length - reader.offset));
}

// Scan the original bytes, preserving Core's non-witness txid serialization.
// Allocate scripts only for outputs the caller actually needs.
export function readHistoricalOutputs(
  raw: string,
  wanted: ReadonlyMap<string, ReadonlySet<number>>
) {
  if (typeof raw !== 'string' || raw.length > 2 * MAX_BLOCK_WEIGHT)
    fail('LIMIT', 'Historical transaction exceeds the block size bound');
  let bytes: Uint8Array;
  try {
    bytes = hexToBytes(raw);
  } catch {
    return fail(
      'INVALID_HEX',
      'Historical transaction must be canonical byte hex'
    );
  }
  const reader = new Reader(bytes);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  reader.skip(4); // version
  const witness = bytes[reader.offset] === 0;
  if (witness) {
    reader.skip(2);
    if (bytes[reader.offset - 1] !== 1)
      fail('INVALID_TRANSACTION', 'Unknown witness flag');
  }
  const bodyStart = reader.offset;
  const inputCount = reader.size(Math.floor(bytes.length / 41));
  if (!inputCount) fail('INVALID_TRANSACTION', 'Transaction has no inputs');
  for (let i = 0; i < inputCount; i++) {
    reader.skip(36); // prevout
    skipVector(reader); // scriptSig
    reader.skip(4); // sequence
  }
  const outputCount = reader.size(Math.floor(bytes.length / 9));
  if (!outputCount) fail('INVALID_TRANSACTION', 'Transaction has no outputs');
  const outputsStart = reader.offset;
  let total = 0n;
  for (let i = 0; i < outputCount; i++) {
    reader.skip(8);
    total += view.getBigUint64(reader.offset - 8, true);
    if (total > MAX_MONEY)
      fail('INVALID_AMOUNT', 'Transaction output value exceeds MAX_MONEY');
    skipVector(reader);
  }
  const bodyEnd = reader.offset;
  if (witness) {
    let hasWitness = false;
    for (let i = 0; i < inputCount; i++) {
      const count = reader.size(bytes.length - reader.offset);
      if (count) hasWitness = true;
      for (let j = 0; j < count; j++) skipVector(reader);
    }
    if (!hasWitness) fail('NON_CANONICAL', 'Superfluous witness encoding');
  }
  const lockTimeStart = reader.offset;
  reader.skip(4);
  reader.end();
  // A valid block bounds the stripped transaction to at most one million bytes.
  const strippedSize = 4 + (bodyEnd - bodyStart) + 4;
  if (bytes.length + 3 * strippedSize > MAX_BLOCK_WEIGHT)
    fail('LIMIT', 'Historical transaction exceeds the block weight bound');
  const strippedHash = sha256
    .create()
    .update(bytes.subarray(0, 4))
    .update(bytes.subarray(bodyStart, bodyEnd))
    .update(bytes.subarray(lockTimeStart))
    .digest();
  const txid = displayHash(sha256(strippedHash));
  const outputs = new Map<number, SentryTxOutput>();
  const indexes = wanted.get(txid);
  if (indexes?.size) {
    reader.offset = outputsStart;
    for (let i = 0; i < outputCount && outputs.size < indexes.size; i++) {
      const valueOffset = reader.offset;
      reader.skip(8);
      const length = reader.size(bodyEnd - reader.offset);
      const scriptStart = reader.offset;
      reader.skip(length);
      if (indexes.has(i))
        outputs.set(i, {
          valueSatoshis: view.getBigUint64(valueOffset, true).toString(),
          scriptHex: raw
            .slice(2 * scriptStart, 2 * reader.offset)
            .toLowerCase(),
        });
    }
  }
  return { txid, outputs, bodyStart, bodyEnd };
}

function findCollateral(sources: readonly string[], outpoint: Outpoint) {
  const txid = displayHash(
    hashBytes(outpoint.txid, 'registered collateral txid')
  );
  const index = uint(outpoint.vout, 32, 'registered collateral output index');
  const wanted = new Map([[txid, new Set([index])]]);
  for (const raw of sources) {
    const parent = readHistoricalOutputs(raw, wanted);
    if (parent.txid !== txid) continue;
    const output = parent.outputs.get(index);
    if (output)
      return { output, bodyStart: parent.bodyStart, bodyEnd: parent.bodyEnd };
    return fail(
      'COLLATERAL_MISMATCH',
      'Transaction does not match the registered collateral output index'
    );
  }
  return undefined;
}

export function findSentryCollateralOutput(
  sources: readonly string[],
  outpoint: Outpoint
): SentryTxOutput | undefined {
  return findCollateral(sources, outpoint)?.output;
}

function requireCollateral(raw: string, outpoint: Outpoint) {
  return (
    findCollateral([raw], outpoint) ??
    fail(
      'COLLATERAL_MISMATCH',
      'Transaction does not match the registered collateral outpoint'
    )
  );
}

/** Verify the exact registered txid and output index before using its script. */
export function readSentryCollateralOutput(
  raw: string,
  outpoint: Outpoint
): SentryTxOutput {
  return requireCollateral(raw, outpoint).output;
}

/** The stripped bytes retain the same verified txid and outpoint for transport. */
export function stripSentryCollateralWitness(
  raw: string,
  outpoint: Outpoint
): string {
  const { bodyStart, bodyEnd } = requireCollateral(raw, outpoint);
  return (
    raw.slice(0, 8) +
    raw.slice(bodyStart * 2, bodyEnd * 2) +
    raw.slice(-8)
  ).toLowerCase();
}
