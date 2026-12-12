import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import {
  readShrincsPaymentReleaseProfile,
  regtestShrincsPaymentOpening,
  shrincsReleasePaymentOpening,
} from '../dist/p2mr.js';

const networks = [
  [57, 'main', '0000022642db0346b6e01c2a397471f4f12e65d4f4251ec96c1f85367a61a7ab', 'sys'],
  [5700, 'test', '0000066e1a6b9cfeac8295dce0cc8d9170690a74bc4878cf8a0b412554f5c222', 'tsys'],
];
const pk = 'ed'.repeat(48);
const genesisDev = '28a2c2d251f46fac05ade79085cbcb2ae4ec67ea24f1f1c7b40a348c00521194';
const sha = bytes => createHash('sha256').update(bytes).digest();
const tagged = (name, ...parts) => sha(Buffer.concat([sha(name), sha(name), ...parts]));
function independentOpening(genesis) {
  const bytes = Buffer.from(genesis, 'hex').reverse();
  const commitment = tagged('Syscoin/P2MR/SHRINCS/PaymentKey/dev', bytes, Buffer.from(pk, 'hex'));
  const script = Buffer.concat([Buffer.of(0x53, 32), bytes, Buffer.of(32), commitment, Buffer.of(0xac)]);
  const leaf = tagged('TapLeaf', Buffer.of(0xc4, script.length), script);
  const sibling = tagged('TapLeaf', Buffer.of(0xc0, 1, 0x6a));
  const root = tagged('TapBranch', ...[sibling, leaf].sort(Buffer.compare));
  return {
    scriptPubKey: '5220' + root.toString('hex'),
    leafScript: script.toString('hex'),
    leafHash: leaf.toString('hex'),
    controlBlock: 'c5' + sibling.toString('hex'),
  };
}
function snapshot(chain, genesisHash, override = {}) {
  return {
    chain, blocks: 4000,
    p2mr: {
      genesisHash, nextBlockHeight: 4001, preparationActive: true,
      shrincsPaymentActive: true, paymentSignatureSuite: 'shrincs-sha256-v1',
      ...override,
    },
  };
}

for (const [id, chain, genesis, hrp] of networks) {
  test(`release SHRINCS opening follows verified ${chain} capability and canonical leaf`, () => {
    const status = snapshot(chain, genesis);
    const { profile, address, ...opening } = shrincsReleasePaymentOpening(id, status, pk);
    assert.deepEqual(profile, { chainId: id, genesisHash: genesis, hrp, nextBlockHeight: 4001 });
    assert.ok(address.startsWith(hrp + '1z'));
    assert.deepEqual(opening, independentOpening(genesis));
  });
  test(`release ${chain} rejects absent, stale, foreign and prototype-only selectors`, () => {
    for (const bad of [
      snapshot(chain, genesis, { paymentSignatureSuite: undefined }),
      snapshot(chain, genesis, { paymentSignatureSuite: 'slh-shake-128s' }),
      snapshot(chain, genesis, { nextBlockHeight: 4000 }),
      snapshot(chain, genesisDev),
      snapshot(chain, genesis, { shrincsPaymentActive: false }),
      snapshot(chain, genesis, { preparationActive: false }),
      { ...snapshot(chain, genesis), error: 'offline' },
      { ...snapshot(chain, genesis), chain: 'regtest' },
    ]) {
      assert.equal(readShrincsPaymentReleaseProfile(id, bad), undefined);
      assert.throws(() => shrincsReleasePaymentOpening(id, bad, pk));
    }
  });
}
test('regtest opening retains its bytes and cannot supply public release evidence', () => {
  assert.deepEqual(regtestShrincsPaymentOpening(genesisDev, pk), independentOpening(genesisDev));
  assert.equal(readShrincsPaymentReleaseProfile(31337, snapshot('regtest', genesisDev)), undefined);
});
