import { networks, Psbt, Transaction } from 'bitcoinjs-lib';

import { readPaymentSuccessor } from '../src/payment-successor';
import { buildPaymentSuccessorQuote } from '../src/payment-successor-quote';

const app = Buffer.from('5220' + '11'.repeat(32), 'hex');
const old = Buffer.from('5220' + '22'.repeat(32), 'hex');
const next = '5220' + '33'.repeat(32);
const genesis = '44'.repeat(32);
const pk = '55'.repeat(48);
const nonce = '66'.repeat(16);
const clean = () => undefined;
function original(change = 8_000n) {
  const parent = new Transaction();
  parent.addInput(Buffer.alloc(32, 7), 0);
  parent.addOutput(old, 100_000n);
  const psbt = new Psbt({ network: networks.bitcoin });
  psbt.setVersion(2).setLocktime(721);
  psbt.addInput({
    hash: parent.getHash(),
    index: 0,
    sequence: 0xfffffffd,
    nonWitnessUtxo: parent.toBuffer(),
  });
  psbt.addUnknownKeyValToInput(0, {
    key: Buffer.from('path'),
    value: Buffer.from('p2mr/0/1'),
  });
  psbt.addOutput({ script: app, value: 90_000n });
  psbt.addOutput({ script: old, value: change });
  return psbt;
}
function setup() {
  return {
    genesis,
    network: networks.bitcoin,
    feeRateSatoshis: 3,
    minimumChangeSatoshis: 1_000n,
    reviewedRecipientScript: app,
    ownedOriginalChangeScript: old,
    freshNonce: () => nonce,
    derive: jest.fn(async () => ({ publicKey: pk, script: next })),
    assertCurrent: clean,
  };
}

test('ordinary quote preserves review intent and pays for the exact marker from change', async () => {
  const source = original();
  const before = source.toHex();
  const candidate = await buildPaymentSuccessorQuote(source, setup());
  expect(candidate).toBeDefined();
  expect(source.toHex()).toBe(before);
  const quote = candidate!.psbt;
  expect(candidate!.feeSatoshis).toBe(2_105n);
  expect(quote.locktime).toBe(721);
  expect(quote.txInputs).toEqual(source.txInputs);
  expect(quote.data.inputs).toEqual(source.data.inputs);
  expect(quote.txOutputs[0]).toEqual(source.txOutputs[0]);
  expect(Buffer.from(quote.txOutputs[1]!.script).toString('hex')).toBe(next);
  expect(quote.txOutputs[1]!.value).toBe(7_895n);
  expect(quote.txOutputs[2]!.value).toBe(0n);
  const parent = Transaction.fromBuffer(
    quote.data.globalMap.unsignedTx.toBuffer()
  );
  const seed = readPaymentSuccessor(parent, candidate!.successor, genesis);
  expect(seed?.nonce).toBe(nonce);
  expect(seed?.anchorTxid).toBe(
    Buffer.from(source.txInputs[0]!.hash).reverse().toString('hex')
  );
  expect(candidate!.successor.publicKey).toBe(pk);
});

test('unrecognized or dust-sized change leaves the ordinary quote alone', async () => {
  const ports = setup();
  expect(
    await buildPaymentSuccessorQuote(original(1_050n), ports)
  ).toBeUndefined();
  expect(
    await buildPaymentSuccessorQuote(original(), {
      ...ports,
      ownedOriginalChangeScript: app,
    })
  ).toBeUndefined();
  expect(ports.derive).not.toHaveBeenCalled();
});

test('does not substitute an existing key or publish work after the quote changes', async () => {
  const source = original();
  const ports = setup();
  await expect(
    buildPaymentSuccessorQuote(source, {
      ...ports,
      derive: async () => ({ publicKey: pk, script: old.toString('hex') }),
    })
  ).rejects.toThrow(/not fresh/);
  await expect(
    buildPaymentSuccessorQuote(source, {
      ...ports,
      derive: async () => {
        source.setLocktime(722);
        return { publicKey: pk, script: next };
      },
    })
  ).rejects.toThrow(/quote changed/);
});
