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

/** Gap 20 on each branch. A supplied issued high-water mark also covers reserved but unused addresses. */
export async function discoverPaymentWindows(
  derive: (range: PaymentWindowRequest) => Promise<PaymentWindow>,
  history: (descriptor: string) => Promise<unknown>,
  issued: { receive: number; change: number } = { receive: 0, change: 0 }
) {
  validatePaymentRange(issued.receive, 1);
  validatePaymentRange(issued.change, 1);
  // Durable issuance authorizes scanning the whole known range. Limit additional
  // lookahead driven solely by an indexer that can claim every page was used.
  const knownPages = Math.floor(Math.max(issued.receive, issued.change) / 20) + 1;
  const windows: PaymentWindow[] = [];
  const used = [-1, -1];
  for (let start = 0; start <= 0x80000000 - 20; start += 20) {
    const page = await derive({
      receiveStart: start,
      changeStart: start,
      count: 20,
    });
    const tokens = await history(page.descriptor);
    if (!Array.isArray(tokens) || tokens.length > 40)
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
    if (
      start + 19 >=
      Math.max(issued.receive, issued.change, used[0]! + 20, used[1]! + 20)
    )
      return {
        windows,
        nextReceive: Math.max(1, issued.receive, used[0]! + 1),
        nextChange: Math.max(issued.change, used[1]! + 1),
      };
    if (windows.length >= knownPages + 128)
      throw new Error('P2MR discovery range exceeded');
  }
  throw new Error('P2MR child range exhausted');
}
