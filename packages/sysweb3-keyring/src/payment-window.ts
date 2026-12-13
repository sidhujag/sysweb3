import {
  validatePaymentRange,
  type PaymentWindow,
  type PaymentWindowRequest,
} from '@sidhujag/sysweb3-sentry/payment-window';
export {
  parsePaymentWindow,
  validatePaymentRange,
  type PaymentChild,
  type PaymentWindow,
  type PaymentWindowRequest,
} from '@sidhujag/sysweb3-sentry/payment-window';

const childLimit = 0x80000000;

export function nextPaymentDiscoveryPage(start: number, requiredThrough: number): PaymentWindowRequest | undefined {
  if (start >= childLimit || start > requiredThrough) return undefined;
  return { receiveStart: start, changeStart: start, count: Math.min(20, childLimit - start) };
}

/** Gap 20 on each branch. A supplied issued high-water mark also covers reserved but unused addresses. */
export async function discoverPaymentWindows(
  derive: (range: PaymentWindowRequest) => Promise<PaymentWindow>,
  history: (descriptor: string) => Promise<unknown>,
  issued: { receive: number; change: number } = { receive: 0, change: 0 }
) {
  // An exhausted branch retains its one-past-the-end cursor while the other branch remains usable.
  for (const cursor of [issued.receive, issued.change]) {
    if (cursor !== childLimit) validatePaymentRange(cursor, 1);
  }
  // Durable issuance authorizes scanning the whole known range. Limit additional
  // lookahead driven solely by an indexer that can claim every page was used.
  const knownPages = Math.floor(Math.max(issued.receive, issued.change) / 20) + 1;
  const windows: PaymentWindow[] = [];
  const used = [-1, -1];
  let range = nextPaymentDiscoveryPage(0, 0);
  while (range) {
    const start = range.receiveStart;
    const page = await derive(range);
    const tokens = await history(page.descriptor);
    if (!Array.isArray(tokens) || tokens.length > range.count * 2)
      throw new Error('Invalid P2MR history tokens');
    const seen = new Set<string>();
    for (const token of tokens) {
      const match = /^p2mr\/([01])\/(0|[1-9][0-9]{0,9})$/.exec(token?.path);
      if (!match) throw new Error('Invalid P2MR discovery path');
      const branch = Number(match[1]),
        index = Number(match[2]);
      const child = (branch === 0 ? page.receive : page.change)[index - start];
      if (
        !child ||
        child.address !== token.name ||
        seen.has(token.path) ||
        !/^(0|[1-9][0-9]{0,19})$/.test(String(token.transfers))
      )
        throw new Error('Invalid P2MR discovery record');
      seen.add(token.path);
      if (String(token.transfers) !== '0')
        used[branch] = Math.max(used[branch]!, index);
    }
    windows.push(page);
    range = nextPaymentDiscoveryPage(
      start + range.count,
      Math.max(issued.receive, issued.change, used[0]! + 20, used[1]! + 20)
    );
    if (range && windows.length >= knownPages + 128)
      throw new Error('P2MR discovery range exceeded');
  }
  return {
    windows,
    nextReceive: Math.max(1, issued.receive, used[0]! + 1),
    nextChange: Math.max(issued.change, used[1]! + 1),
  };
}
