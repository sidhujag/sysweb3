import { sentryP2MRAddress } from './p2mr.js';

export type PaymentChild = { address: string; root: string; index: number };
export type PaymentWindow = {
  descriptor: string;
  receive: PaymentChild[];
  change: PaymentChild[];
};
export type PaymentWindowRequest = {
  receiveStart: number;
  changeStart: number;
  count: number;
};
export function validatePaymentRange(start: number, count: number): void {
  if (
    !Number.isSafeInteger(start) ||
    start < 0 ||
    !Number.isInteger(count) ||
    count < 1 ||
    count > 20 ||
    start + count > 0x80000000
  )
    throw new Error('Invalid P2MR watch window range');
}

export function parsePaymentWindow(
  descriptor: string,
  genesisHash: string,
  hrp: string
): PaymentWindow {
  if (typeof descriptor !== 'string' || descriptor.length > 2700)
    throw new Error('Invalid P2MR watch window');
  const fields = descriptor.split(':');
  if (
    fields.length !== 6 ||
    fields[0] !== 'p2mrw1' ||
    fields[1] !== genesisHash ||
    !/^[0-9a-f]{64}$/.test(genesisHash)
  )
    throw new Error('Invalid P2MR watch window network');
  const seen = new Set<string>();
  function parse(startText: string, roots: string): PaymentChild[] {
    if (
      !/^(0|[1-9][0-9]{0,9})$/.test(startText) ||
      !/^(?:[0-9a-f]{64}){1,20}$/.test(roots)
    )
      throw new Error('Invalid P2MR watch window encoding');
    const start = Number(startText);
    validatePaymentRange(start, roots.length / 64);
    return roots.match(/.{64}/g)!.map((root, i) => {
      if (/^0{64}$/.test(root)) throw new Error('Invalid zero P2MR watch root');
      if (seen.has(root)) throw new Error('Duplicate P2MR watch window root');
      seen.add(root);
      return { index: start + i, root, address: sentryP2MRAddress(root, hrp) };
    });
  }
  return {
    descriptor,
    receive: parse(fields[2]!, fields[4]!),
    change: parse(fields[3]!, fields[5]!),
  };
}
