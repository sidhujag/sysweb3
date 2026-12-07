import CryptoJS from 'crypto-js';
import type { PaymentWindow } from './payment-window';
import * as BIP84 from 'syscoinjs-lib/bip84-replacement';
import { deriveSlip21Node, Slip27PaymentAccount } from './payment-slip27';

const scheme = 'SHRINCS-SHA256-UXMSS-8-v1';
const networks = {
  'syscoin-mainnet': [
    '57',
    'utxo',
    '0000022642db0346b6e01c2a397471f4f12e65d4f4251ec96c1f85367a61a7ab',
    '0',
  ],
  'syscoin-testnet': [
    '1',
    'utxo',
    '0000066e1a6b9cfeac8295dce0cc8d9170690a74bc4878cf8a0b412554f5c222',
    '0',
  ],
  'syscoin-regtest': [
    '1',
    'utxo',
    '28a2c2d251f46fac05ade79085cbcb2ae4ec67ea24f1f1c7b40a348c00521194',
    '0',
  ],
  'nevm-mainnet': [
    '57',
    'evm',
    '2112327cad6deec6ada8bd7e5d33d263b57742a8495f3b641faa326b55b1c666',
    '57',
  ],
  'nevm-testnet': [
    '1',
    'evm',
    '5fb22cd4425cea75d2ddaf5fbafb247bb682f407575c599d954b811214c3617c',
    '5700',
  ],
} as const;
export type SyscoinPQNetwork = keyof typeof networks;
export type SyscoinPQPaymentNetwork = Extract<
  SyscoinPQNetwork,
  `syscoin-${string}`
>;
export type SyscoinPQAuthorizationNetwork = Extract<
  SyscoinPQNetwork,
  `nevm-${string}`
>;

function decimal(value: string, max: string): string {
  if (
    typeof value !== 'string' ||
    !/^(0|[1-9][0-9]*)$/.test(value) ||
    value.length > max.length ||
    (value.length === max.length && value > max)
  )
    throw new Error('Invalid Syscoin wallet profile position');
  return value;
}

function bytes(
  value: CryptoJS.lib.WordArray,
  offset: number,
  count: number
): Uint8Array {
  return Uint8Array.from(
    { length: count },
    (_, i) => value.words[(i + offset) >>> 2] >>> (24 - ((i + offset) % 4) * 8)
  );
}

export function syscoinWalletSeed(
  mnemonic: string,
  passphrase: string
): Uint8Array {
  if (typeof mnemonic !== 'string' || typeof passphrase !== 'string')
    throw new Error('Invalid BIP39 wallet input');
  const phrase = mnemonic.normalize('NFKD');
  if (!BIP84.validateMnemonic(phrase))
    throw new Error('Invalid BIP39 mnemonic');
  const seed = CryptoJS.PBKDF2(
    phrase,
    'mnemonic' + passphrase.normalize('NFKD'),
    {
      hasher: CryptoJS.algo.SHA512,
      iterations: 2048,
      keySize: 16,
    }
  );
  try {
    return bytes(seed, 0, 64);
  } finally {
    seed.words.fill(0);
  }
}

function nodeFor(seed: Uint8Array, labels: readonly string[]) {
  if (!(seed instanceof Uint8Array) || seed.length !== 64)
    throw new Error('Expected a 64-byte BIP39 seed');
  const words = CryptoJS.lib.WordArray.create(seed);
  try {
    return deriveSlip21Node(words, labels);
  } finally {
    words.words.fill(0);
  }
}

function domain(network: SyscoinPQNetwork, realm: 'utxo' | 'evm') {
  if (
    typeof network !== 'string' ||
    !Object.prototype.hasOwnProperty.call(networks, network) ||
    networks[network][1] !== realm
  )
    throw new Error('Unsupported Syscoin wallet network');
  return networks[network];
}

export function syscoinPaymentNetworkForGenesis(
  genesis: string
): SyscoinPQPaymentNetwork {
  for (const network of [
    'syscoin-mainnet',
    'syscoin-testnet',
    'syscoin-regtest',
  ] as const)
    if (networks[network][2] === genesis) return network;
  throw new Error('Unrecognized Syscoin payment genesis');
}

export function syscoinV2PaymentAccount(
  seed: Uint8Array,
  network: SyscoinPQPaymentNetwork,
  account: string
) {
  const labels = [
    'Syscoin-Wallet-v2',
    ...domain(network, 'utxo'),
    decimal(account, '2147483647'),
    'payment',
    'p2mr-shrincs-v1',
    scheme,
  ];
  return Slip27PaymentAccount.fromV2Node(nodeFor(seed, labels));
}

export function deriveSyscoinV2Authorization(
  seed: Uint8Array,
  network: SyscoinPQAuthorizationNetwork,
  account: string,
  rotation: string
): { seed48: Uint8Array; blind: Uint8Array } {
  const prefix = [
    'Syscoin-Wallet-v2',
    ...domain(network, 'evm'),
    decimal(account, '2147483647'),
  ];
  const suffix = [
    'native-pq-v1',
    scheme,
    '0',
    '0',
    decimal(rotation, '18446744073709551615'),
  ];
  const signing = new Uint8Array(48);
  for (const [i, input] of ['sk_seed', 'sk_prf', 'pk_seed'].entries()) {
    const node = nodeFor(seed, [...prefix, 'authorization', ...suffix, input]);
    try {
      const part = bytes(node, 32, 16);
      signing.set(part, i * 16);
      part.fill(0);
    } finally {
      node.words.fill(0);
    }
  }
  const node = nodeFor(seed, [
    ...prefix,
    'commitment-blind',
    ...suffix,
    'blind',
  ]);
  try {
    return { seed48: signing, blind: bytes(node, 32, 32) };
  } finally {
    node.words.fill(0);
  }
}

export function deriveSyscoinV2PaymentKey(
  seed: Uint8Array,
  network: SyscoinPQPaymentNetwork,
  account: string,
  branch: '0' | '1',
  index: string
): Uint8Array {
  if (branch !== '0' && branch !== '1')
    throw new Error('Invalid Syscoin payment branch');
  const addressIndex = Number(decimal(index, '2147483647'));
  const source = syscoinV2PaymentAccount(seed, network, account);
  try {
    return source.childSeed(branch === '0' ? 0 : 1, addressIndex);
  } finally {
    source.destroy();
  }
}

export function pqWatchWindow(
  network: SyscoinPQPaymentNetwork,
  account: string,
  page: PaymentWindow
) {
  const [coinType, realm, genesis, chainId] = domain(network, 'utxo');
  const branch = (number: '0' | '1', children: PaymentWindow['receive']) => ({
    branch: number,
    start: String(children[0]!.index),
    count: String(children.length),
    roots: children.map((child) => child.root),
  });
  return {
    profile: 'Syscoin-Wallet-v2' as const,
    network,
    coinType,
    realm,
    genesis,
    chainId,
    account: decimal(account, '2147483647'),
    role: 'payment' as const,
    policy: 'p2mr-shrincs-v1' as const,
    scheme,
    rotation: '0' as const,
    branches: [branch('0', page.receive), branch('1', page.change)],
    descriptor: page.descriptor,
  };
}
export type PQWatchWindow = ReturnType<typeof pqWatchWindow>;
