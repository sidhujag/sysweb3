import assert from 'node:assert/strict';
import test from 'node:test';
import { parsePaymentWindow } from '../dist/payment-window.js';

const genesis = '28a2c2d251f46fac05ade79085cbcb2ae4ec67ea24f1f1c7b40a348c00521194';
const r = '11'.repeat(32), c = '22'.repeat(32);
const page = (start, receive, change) => ['p2mrw1', genesis, start, '8', receive, change].join(':');

test('bounded public pages bind both branches to exact genesis, offsets and roots', () => {
  const descriptor = page(2147483647, r, c);
  const parsed = parsePaymentWindow(descriptor, genesis, 'bcrt');
  assert.equal(parsed.receive[0].index, 2147483647);
  assert.equal(parsed.change[0].index, 8);
  assert.match(parsed.change[0].address, /^bcrt1z/);
  assert.notEqual(parsed.receive[0].address, parsed.change[0].address);
  for (const bad of [page(2147483647,r+c,c), page('01',r,c), page(0,r,r),
    page(0,'00'.repeat(32),c), page(0,r,'zz'.repeat(32)), page(0,r.repeat(21),c),
    descriptor.replace(genesis, 'ab'.repeat(32))])
    assert.throws(() => parsePaymentWindow(bad, genesis, 'bcrt'));
});
