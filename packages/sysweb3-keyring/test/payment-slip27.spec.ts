import { decodeRegtestShrincsBackup } from '@sidhujag/sysweb3-sentry/p2mr';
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
