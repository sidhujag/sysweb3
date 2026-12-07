import {
  decodeRegtestShrincsBackup,
  regtestShrincsPaymentOpening,
  sentryP2MRAddress,
} from '@sidhujag/sysweb3-sentry/p2mr';
import CryptoJS from 'crypto-js';
import { deriveSlip21Node, Slip27PaymentAccount } from '../src/payment-slip27';
import fixtures from './fixtures/slip27-shrincs.json';

test('Syscoin SHRINCS leaves match independent SLIP-0027 input vectors', () => {
  for (const { coin, account, branch, index, entropy48 } of fixtures.vectors) {
    const source = Slip27PaymentAccount.fromMnemonic(
      fixtures.mnemonic,
      coin,
      account
    );
    try {
      expect(
        Buffer.from(
          decodeRegtestShrincsBackup(source.childBackup(branch as 0 | 1, index))
        ).toString('hex')
      ).toBe(entropy48);
    } finally {
      source.destroy();
    }
  }
});

test('matches the SLIP-0027 P2MR example using the registered SLH input labels', () => {
  const seed = CryptoJS.enc.Hex.parse(
    'c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8'
  );
  const account = [
    'SLIP-9999',
    '0',
    '2',
    'p2mr',
    'SLH-DSA-SHAKE-128s',
    '1',
    '14',
  ];
  for (const [label, expected] of Object.entries({
    'SK.seed': 'a17cdd18bc16250c2a50d90450229429',
    'SK.prf': '309bf6db3a8e55ba22948cbf4e78782f',
    'PK.seed': 'edc4acf383e1d15a407a2bf22a75b930',
  })) {
    const node = deriveSlip21Node(seed, [...account, label]);
    expect(
      CryptoJS.lib.WordArray.create(node.words.slice(8, 12)).toString()
    ).toBe(expected);
  }
});

import v2 from './fixtures/slip27-shrincs-v2.json';
import {
  deriveSyscoinV2Authorization,
  deriveSyscoinV2PaymentKey,
  syscoinWalletSeed,
  type SyscoinPQPaymentNetwork,
  type SyscoinPQAuthorizationNetwork,
} from '../src/payment-profile-v2';

test('Syscoin-Wallet-v2 matches independent Python vectors for inputs and blinds', () => {
  for (const row of v2.vectors) {
    const seed = syscoinWalletSeed(v2.mnemonic, row.passphrase);
    expect(Buffer.from(seed).toString('hex')).toBe(row.seed64);
    if ('blind' in row) {
      const result = deriveSyscoinV2Authorization(
        seed,
        row.network as SyscoinPQAuthorizationNetwork,
        row.account,
        row.rotation
      );
      expect(Buffer.from(result.blind).toString('hex')).toBe(row.blind);
      expect(Buffer.from(result.seed48).toString('hex')).toBe(row.seed48);
    } else {
      const result = deriveSyscoinV2PaymentKey(
        seed,
        row.network as SyscoinPQPaymentNetwork,
        row.account,
        row.branch as '0' | '1',
        row.index
      );
      expect(Buffer.from(result).toString('hex')).toBe(row.seed48);
    }
  }
});

test('BIP39 validation, canonical labels and trusted domains fail closed', () => {
  expect(() => syscoinWalletSeed('abandon '.repeat(12).trim(), '')).toThrow();
  expect(syscoinWalletSeed(v2.mnemonic, 'TŘEZOR')).toEqual(
    syscoinWalletSeed(v2.mnemonic, 'TŘEZOR'.normalize('NFKD'))
  );
  const seed = syscoinWalletSeed(v2.mnemonic, '');
  for (const value of ['01', '-1', ' 1', '1e2', '2147483648', '', 1, null]) {
    expect(() =>
      deriveSyscoinV2PaymentKey(
        seed,
        'syscoin-regtest',
        '0',
        '0',
        value as string
      )
    ).toThrow();
  }
  for (const network of [
    'unknown',
    '__proto__',
    'nevm-mainnet',
    'zksys-mainnet',
  ]) {
    expect(() =>
      deriveSyscoinV2PaymentKey(
        seed,
        network as SyscoinPQPaymentNetwork,
        '0',
        '0',
        '0'
      )
    ).toThrow();
  }
  expect(() =>
    deriveSyscoinV2Authorization(
      seed,
      'nevm-mainnet',
      '0',
      '18446744073709551616'
    )
  ).toThrow();
  expect(() =>
    deriveSyscoinV2Authorization(seed, 'syscoin-regtest' as any, '0', '0')
  ).toThrow();
  expect(() =>
    deriveSyscoinV2PaymentKey(
      seed.subarray(0, 63),
      'syscoin-regtest',
      '0',
      '0',
      '0'
    )
  ).toThrow();
});

test('the active private-chain script policy reproduces the v2 public vectors', () => {
  for (const row of v2.vectors.filter((v) => v.network === 'syscoin-regtest')) {
    const genesis = v2.networks['syscoin-regtest'][2];
    const opening = regtestShrincsPaymentOpening(genesis, row.publicKey);
    expect(opening.scriptPubKey).toBe(row.scriptPubKey);
    expect(sentryP2MRAddress(opening.scriptPubKey.slice(4), 'bcrt')).toBe(
      row.address
    );
  }
});
