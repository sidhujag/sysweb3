import CryptoJS from 'crypto-js';
import { encodeRegtestShrincsBackup } from '@sidhujag/sysweb3-sentry/p2mr';

export type PaymentKeyDerivation =
  | 'slip27-shrincs-v2'
  | 'slip27-shrincs-v1'
  | 'pali-development-v1';

export function paymentKeyDerivation(
  value: unknown,
  fallback: PaymentKeyDerivation
): PaymentKeyDerivation {
  if (value === undefined) return fallback;
  if (
    value === 'slip27-shrincs-v2' ||
    value === 'slip27-shrincs-v1' ||
    value === 'pali-development-v1'
  )
    return value;
  throw new Error('Unsupported SHRINCS payment derivation');
}

type Node = CryptoJS.lib.WordArray;
const words = (array: number[]) => CryptoJS.lib.WordArray.create(array);
const scheme = 'SHRINCS-SHA256-UXMSS-8-v1';

function childNode(parent: Node, label: string): Node {
  const key = words(parent.words.slice(0, 8));
  try {
    return CryptoJS.HmacSHA512('\x00' + label, key);
  } finally {
    key.words.fill(0);
  }
}

// The seed is caller-owned. Intermediate SLIP-21 nodes are private even when
// the final leaf contributes to a public key.
export function deriveSlip21Node(seed: Node, labels: readonly string[]): Node {
  let node = CryptoJS.HmacSHA512(seed, 'Symmetric key seed');
  for (const label of labels) {
    const previous = node;
    try {
      node = childNode(previous, label);
    } finally {
      previous.words.fill(0);
    }
  }
  return node;
}

function integerLabel(value: number): string {
  if (!Number.isInteger(value) || value < 0 || value >= 0x80000000)
    throw new Error('Invalid payment child index');
  return String(value);
}

export class Slip27PaymentAccount {
  private constructor(
    private readonly node: Node,
    private readonly rotationLabel = false
  ) {}

  static fromV2Node(node: Node) {
    return new Slip27PaymentAccount(node, true);
  }

  static fromMnemonic(mnemonic: string, coin: number, account: number) {
    if (coin !== 1 && coin !== 57)
      throw new Error('Invalid Syscoin SLIP-44 coin type');
    const labels = [
      'Syscoin-Wallet-v1',
      String(coin),
      integerLabel(account),
      'p2mr',
      scheme,
    ];
    const seed = CryptoJS.PBKDF2(mnemonic.normalize('NFKD'), 'mnemonic', {
      hasher: CryptoJS.algo.SHA512,
      iterations: 2048,
      keySize: 16,
    });
    try {
      return new Slip27PaymentAccount(deriveSlip21Node(seed, labels));
    } finally {
      seed.words.fill(0);
    }
  }

  identity(): string {
    const key = words(this.node.words.slice(8, 16));
    try {
      return CryptoJS.SHA256(key).toString();
    } finally {
      key.words.fill(0);
    }
  }

  childSeed(branch: 0 | 1, index: number): Uint8Array {
    if (branch !== 0 && branch !== 1) throw new Error('Invalid payment branch');
    const label = integerLabel(index);
    const chain = childNode(this.node, String(branch));
    const seed = new Uint8Array(48);
    try {
      const position = childNode(chain, label);
      const leaf = this.rotationLabel ? childNode(position, '0') : position;
      if (this.rotationLabel) position.words.fill(0);
      try {
        for (const [component, inputLabel] of [
          'sk_seed',
          'sk_prf',
          'pk_seed',
        ].entries()) {
          const input = childNode(leaf, inputLabel);
          try {
            for (let i = 0; i < 16; i++)
              seed[16 * component + i] =
                input.words[8 + (i >>> 2)] >>> (24 - 8 * (i % 4));
          } finally {
            input.words.fill(0);
          }
        }
        return seed;
      } finally {
        leaf.words.fill(0);
      }
    } catch (error) {
      seed.fill(0);
      throw error;
    } finally {
      chain.words.fill(0);
    }
  }

  childBackup(branch: 0 | 1, index: number): string {
    const seed = this.childSeed(branch, index);
    try {
      return encodeRegtestShrincsBackup(seed);
    } finally {
      seed.fill(0);
    }
  }

  destroy() {
    this.node.words.fill(0);
  }
}
