import { Buffer } from 'buffer';

import type { Transaction } from 'bitcoinjs-lib';

const tag = Buffer.from('PSR1', 'ascii');
const hex32 = /^[0-9a-f]{64}$/;
const nonce16 = /^(?!0{32}$)[0-9a-f]{32}$/;
const uint32 = (x: number) => Number.isInteger(x) && x >= 0 && x <= 0xffffffff;

export type PaymentSuccessorSeed = Readonly<{
  genesis: string;
  anchorTxid: string;
  anchorVout: number;
  changeVout: number;
  nonce: string;
}>;

/** Restricted to a distinct derivation subtree; never a regular HD child. */
export function paymentSuccessorLabels(seed: PaymentSuccessorSeed) {
  const { genesis, anchorTxid, anchorVout, changeVout, nonce } = seed;
  if (
    !hex32.test(genesis) ||
    !hex32.test(anchorTxid) ||
    !uint32(anchorVout) ||
    !uint32(changeVout) ||
    !nonce16.test(nonce)
  )
    throw new Error('Invalid SHRINCS payment successor');
  return [
    'payment-successor-v1',
    genesis,
    anchorTxid,
    String(anchorVout),
    String(changeVout),
    nonce,
  ] as const;
}

/** Versioned recovery data. Contains no key material or authority grant. */
export function paymentSuccessorScript(
  changeVout: number,
  nonce: string
): Buffer {
  if (!uint32(changeVout) || !nonce16.test(nonce))
    throw new Error('Invalid SHRINCS payment successor marker');
  const script = Buffer.alloc(26);
  script[0] = 0x6a; // OP_RETURN
  script[1] = 24; // minimal direct push
  tag.copy(script, 2);
  script.writeUInt32LE(changeVout, 6);
  Buffer.from(nonce, 'hex').copy(script, 10);
  return script;
}

/** Return metadata only after checking the exact parent and canonical encoding.
 * The caller must independently verify the rederived output script and chain. */
export function readPaymentSuccessor(
  parent: Transaction,
  outpoint: Readonly<{ txid: string; vout: number }>,
  genesis: string
): PaymentSuccessorSeed | undefined {
  if (
    parent.version !== 2 ||
    !hex32.test(genesis) ||
    !hex32.test(outpoint.txid) ||
    !uint32(outpoint.vout) ||
    parent.getId() !== outpoint.txid ||
    !parent.ins.length ||
    parent.outs.length < 2 ||
    (outpoint.vout === 0 && parent.outs.length !== 2) ||
    outpoint.vout >= parent.outs.length - 1
  )
    return;
  if (parent.outs.slice(0, -1).some(({ script }) => script[0] === 0x6a)) return;
  const marker = parent.outs.at(-1)!;
  const change = parent.outs[outpoint.vout]!;
  const anchor = parent.ins[0]!;
  const b = Buffer.from(marker.script);
  if (
    marker.value !== 0n ||
    b.length !== 26 ||
    !Buffer.from(change.script)
      .subarray(0, 2)
      .equals(Buffer.from([0x52, 0x20])) ||
    change.script.length !== 34 ||
    change.value <= 0n ||
    !Number.isInteger(anchor.index) ||
    anchor.index === 0xffffffff
  )
    return;
  const nonce = b.subarray(10).toString('hex');
  if (
    b.readUInt32LE(6) !== outpoint.vout ||
    !nonce16.test(nonce) ||
    !b.equals(paymentSuccessorScript(outpoint.vout, nonce))
  )
    return;
  const result = {
    genesis,
    anchorTxid: Buffer.from(anchor.hash).reverse().toString('hex'),
    anchorVout: anchor.index,
    changeVout: outpoint.vout,
    nonce,
  };
  paymentSuccessorLabels(result);
  return Object.freeze(result);
}
