import { address, Psbt, Transaction, type Network } from 'bitcoinjs-lib';
import { Buffer } from 'buffer';

import {
  paymentSuccessorScript,
  readPaymentSuccessor,
  type PaymentSuccessorSeed,
} from './payment-successor';

type QuotePorts = Readonly<{
  genesis: string;
  network: Network;
  feeRateSatoshis: number;
  minimumChangeSatoshis: bigint;
  reviewedRecipientScript: Uint8Array;
  ownedOriginalChangeScript: Uint8Array;
  freshNonce(): string;
  derive(
    seed: PaymentSuccessorSeed
  ): Promise<Readonly<{ publicKey: string; script: string }>>;
  assertCurrent(): void;
}>;

const payment = (script: Uint8Array) =>
  script.length === 34 && script[0] === 0x52 && script[1] === 0x20;

/** Before UI attestation, rotate an ordinary two-output SYS payment. This
 * returns an unsigned quote only. It cannot enroll a key or authorize signing. */
export async function buildPaymentSuccessorQuote(
  original: Psbt,
  ports: QuotePorts
) {
  ports.assertCurrent();
  if (
    !/^[0-9a-f]{64}$/.test(ports.genesis) ||
    !Number.isSafeInteger(ports.feeRateSatoshis) ||
    ports.feeRateSatoshis < 1 ||
    typeof ports.minimumChangeSatoshis !== 'bigint' ||
    ports.minimumChangeSatoshis <= 0n
  )
    throw new Error('Invalid SYS successor fee policy');
  const snapshot = Buffer.from(original.toBuffer());
  const unsigned = Transaction.fromBuffer(
    original.data.globalMap.unsignedTx.toBuffer()
  );
  const [recipient, change] = unsigned.outs;
  if (
    unsigned.version !== 2 ||
    unsigned.outs.length !== 2 ||
    !recipient ||
    !change ||
    !unsigned.ins.length ||
    unsigned.ins.length > 252 ||
    original.data.inputs.length !== unsigned.ins.length ||
    !Buffer.from(recipient.script).equals(ports.reviewedRecipientScript) ||
    !Buffer.from(change.script).equals(ports.ownedOriginalChangeScript) ||
    Buffer.from(recipient.script).equals(change.script) ||
    !recipient.value ||
    !payment(change.script) ||
    recipient.script[0] === 0x6a ||
    original.data.globalMap.globalXpub?.length ||
    original.data.globalMap.unknownKeyVals?.length ||
    original.data.outputs.some((o, index) => {
      if (Object.keys(o).some((k) => k !== 'unknownKeyVals')) return true;
      const rows = o.unknownKeyVals ?? [];
      if (rows.length > 1) return true;
      if (!rows.length) return false;
      const { key, value } = rows[0]!;
      if (
        !Buffer.from(key).equals(Buffer.from('address')) ||
        value.length > 128
      )
        return true;
      try {
        return !Buffer.from(
          address.toOutputScript(Buffer.from(value).toString(), ports.network)
        ).equals(unsigned.outs[index]!.script);
      } catch {
        return true;
      }
    })
  )
    return undefined; // Multiple recipients, MAX/no change, and other PSBT modes stay untouched.

  const seen = new Set<string>();
  let inputValue = 0n;
  for (const [index, input] of unsigned.ins.entries()) {
    const map = original.data.inputs[index]!;
    if (
      !map.nonWitnessUtxo ||
      map.bip32Derivation?.length ||
      map.tapBip32Derivation?.length ||
      Object.keys(map).some(
        (k) =>
          ![
            'nonWitnessUtxo',
            'witnessUtxo',
            'unknownKeyVals',
            'bip32Derivation',
            'tapBip32Derivation',
          ].includes(k)
      )
    )
      return undefined; // Only admitted unsigned software payment quotes.
    const parent = Transaction.fromBuffer(map.nonWitnessUtxo);
    const outpoint = parent.outs[input.index];
    const id = `${parent.getId()}:${input.index}`;
    if (
      !Buffer.from(parent.getHash()).equals(input.hash) ||
      !outpoint ||
      !payment(outpoint.script) ||
      seen.has(id) ||
      (map.witnessUtxo &&
        (map.witnessUtxo.value !== outpoint.value ||
          !Buffer.from(map.witnessUtxo.script).equals(outpoint.script)))
    )
      throw new Error('Invalid authenticated SYS successor input');
    seen.add(id);
    inputValue += outpoint.value;
  }

  const originalFee = inputValue - recipient.value - change.value;
  if (originalFee < 0n) throw new Error('Invalid original SYS fee');
  // One zero-valued output: 8 bytes amount + 1 byte script length + 26 bytes
  // script. The output count stays a one-byte CompactSize (2 -> 3).
  const markerBytes = 35;
  const extraFee = BigInt(markerBytes) * BigInt(ports.feeRateSatoshis);
  const remaining = change.value - extraFee;
  if (remaining < ports.minimumChangeSatoshis) return undefined;
  const first = unsigned.ins[0]!;
  const seed = Object.freeze({
    genesis: ports.genesis,
    anchorTxid: Buffer.from(first.hash).reverse().toString('hex'),
    anchorVout: first.index,
    changeVout: 1,
    nonce: ports.freshNonce(),
  });
  const marker = paymentSuccessorScript(seed.changeVout, seed.nonce);
  const derived = await ports.derive(seed);
  ports.assertCurrent();
  if (!snapshot.equals(original.toBuffer()))
    throw new Error('Original SYS quote changed');
  if (
    !/^5220[0-9a-f]{64}$/.test(derived.script) ||
    !/^[0-9a-f]{96}$/.test(derived.publicKey)
  )
    throw new Error('Invalid derived SYS payment change');
  const newScript = Buffer.from(derived.script, 'hex');
  if (newScript.equals(recipient.script) || newScript.equals(change.script))
    throw new Error('SYS payment change is not fresh');

  const quote = new Psbt({ network: ports.network });
  quote.setVersion(unsigned.version).setLocktime(unsigned.locktime);
  for (const [index, input] of unsigned.ins.entries()) {
    const map = original.data.inputs[index]!;
    quote.addInput({
      hash: input.hash,
      index: input.index,
      sequence: input.sequence,
      nonWitnessUtxo: map.nonWitnessUtxo,
      ...(map.witnessUtxo && { witnessUtxo: map.witnessUtxo }),
    });
    for (const row of map.unknownKeyVals ?? [])
      quote.addUnknownKeyValToInput(index, row);
  }
  quote.addOutput({ script: recipient.script, value: recipient.value });
  quote.addOutput({ script: newScript, value: remaining });
  quote.addOutput({ script: marker, value: 0n });
  if (original.data.outputs[0]!.unknownKeyVals?.length)
    quote.addUnknownKeyValToOutput(
      0,
      original.data.outputs[0]!.unknownKeyVals[0]!
    );
  if (original.data.outputs[1]!.unknownKeyVals?.length)
    quote.addUnknownKeyValToOutput(1, {
      key: Buffer.from('address'),
      value: Buffer.from(address.fromOutputScript(newScript, ports.network)),
    });
  const finalizedShape = Transaction.fromBuffer(
    quote.data.globalMap.unsignedTx.toBuffer()
  );
  const txid = finalizedShape.getId();
  if (
    !readPaymentSuccessor(
      finalizedShape,
      { txid, vout: seed.changeVout },
      seed.genesis
    )
  )
    throw new Error('Noncanonical SYS successor quote');
  ports.assertCurrent();
  return Object.freeze({
    psbt: quote,
    feeSatoshis: originalFee + extraFee,
    successor: Object.freeze({
      txid,
      vout: seed.changeVout,
      script: derived.script,
      publicKey: derived.publicKey,
      genesisHash: seed.genesis,
    }),
  });
}
