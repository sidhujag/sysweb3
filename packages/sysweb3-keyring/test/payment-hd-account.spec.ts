import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  SoftwareKeyring,
  createKeyringHost,
  KeyringAccountType,
  INetworkType,
} from '../src/software';

const seed = 'abandon '.repeat(11) + 'about';
function make(
  network: any,
  active: { value: boolean },
  secretLifetime: 'session' | 'operation' = 'session'
) {
  const state: any = {
    activeAccount: { type: KeyringAccountType.HDAccount, id: 0 },
    accounts: {
      HDAccount: {},
      Imported: {},
      Ledger: {},
      Trezor: {},
      SmartAccount: {},
    },
    activeNetwork: network,
  };
  const records = new Map();
  const store = {
    get: async (k) => records.get(k),
    set: async (k, v) => {
      records.set(k, v);
    },
    deleteItem: async (k) => {
      records.delete(k);
    },
    createManyIfAbsent: async (obj) => {
      if (Object.keys(obj).some((k) => records.has(k))) return false;
      for (const [k, v] of Object.entries(obj)) records.set(k, v);
      return true;
    },
  };
  const ring = new SoftwareKeyring(createKeyringHost(store), {
    captureEvmSubmission: null,
    secretLifetime,
    requireRegtestShrincsPayment: async () => {
      if (!active.value) throw Error('offline');
    },
    deriveRegtestShrincsPaymentPublicKey: async (key) =>
      createHash('sha384').update(key).digest('hex'),
  });
  ring.setVaultStateGetter(() => state);
  return { ring, state };
}
test('fresh and offline-restored default HD accounts reserve separate receive and change children', async () => {
  const net = {
    kind: INetworkType.Syscoin,
    currency: 'sys',
    label: 'Syscoin Regtest',
    chainId: 31337,
    slip44: 1,
    url: 'http://localhost',
  };
  const active = { value: false },
    { ring, state } = make(net, active);
  const pending = await ring.initializeWalletSecurely(
    seed,
    'synthetic password 12345'
  );
  state.accounts.HDAccount[0] = pending;
  assert.equal(pending.address, '');
  assert.match(pending.paymentIdentity, /^[0-9a-f]{64}$/);
  assert.match(pending.xpub, /^p2mrw1:/);
  active.value = true;
  const account = await ring.activateP2MRPaymentAccount();
  state.accounts.HDAccount[0] = account;
  let counters: any = { receivingIndex: 1, changeIndex: 0 };
  const read = {
    fetch: async () => {
      throw Error('unexpected network');
    },
    signal: new AbortController().signal,
    assertCurrent: () => {},
    allocateUtxoAddress: async (select) => {
      const { issued, state: s } = select(counters);
      counters = s;
      return issued;
    },
  };
  const r = await ring.updateReceivingAddress(read),
    c = await ring.getNewChangeAddress(read),
    c2 = await ring.getNewChangeAddress(read);
  assert.equal(new Set([account.address, r, c, c2]).size, 4);
  assert.deepEqual(counters, { receivingIndex: 2, changeIndex: 2 });
  const restored = await ring.deriveP2MRPaymentWindow({
    accountIndex: 0,
    receiveStart: 0,
    changeStart: 0,
    count: 2,
  });
  assert.equal(restored.receive[0].address, account.address);
  assert.equal(restored.receive[1].address, r);
  assert.equal(restored.change[0].address, c);
  assert.equal(restored.change[1].address, c2);
  assert.equal(account.paymentIdentity, pending.paymentIdentity);
  await ring.destroy();
});

test('recovering used children seeds both durable counters before concurrent issuance', async () => {
  const { ring, state } = make(
    {
      kind: INetworkType.Syscoin,
      currency: 'sys',
      label: 'Syscoin Regtest',
      chainId: 31337,
      slip44: 1,
      url: 'http://localhost',
    },
    { value: true }
  );
  try {
    const account = await ring.initializeWalletSecurely(
      seed,
      'synthetic password 12345'
    );
    state.accounts.HDAccount[0] = account;
    const { parsePaymentWindow } = await import('../src/payment-window');
    const genesis = account.xpub.split(':')[1];
    const backend = require('syscoinjs-lib').utils
      .fetchBackendAccount as jest.Mock;
    backend.mockImplementation(async (_url, descriptor) => {
      const page = parsePaymentWindow(descriptor, genesis, 'bcrt');
      return {
        address: descriptor,
        tokens: page.receive[0].index
          ? []
          : [
              { path: 'p2mr/0/7', name: page.receive[7].address, transfers: 1 },
              { path: 'p2mr/1/3', name: page.change[3].address, transfers: 1 },
            ],
      };
    });
    let saved: any;
    const read = {
      fetch: async () => {
        throw Error('unexpected network');
      },
      signal: new AbortController().signal,
      assertCurrent: () => {},
      allocateUtxoAddress: async (select) => {
        const { issued, state: next } = select(saved);
        saved = next;
        return issued;
      },
    };
    const addresses = await Promise.all([
      ring.updateReceivingAddress(read),
      ring.updateReceivingAddress(read),
      ring.getNewChangeAddress(read),
    ]);
    assert.equal(new Set(addresses).size, 3);
    assert.deepEqual(saved, { receivingIndex: 10, changeIndex: 5 });

    const legacy = {
      ...account,
      isImported: true,
      xpub: account.address,
      paymentProfile: undefined,
    };
    state.accounts.Imported[0] = legacy;
    state.activeAccount = { type: KeyringAccountType.Imported, id: 0 };
    const migrated = await ring.migrateSingleAddressP2MRPaymentAccount();
    assert.equal(migrated.address, legacy.address);
    assert.equal(migrated.xprv, legacy.xprv);
    assert.equal(migrated.xpub, account.xpub);
    const nextChild = await ring.deriveSyscoinHDAccount(1);
    // An older installation imported this mnemonic child and has since rotated the displayed address.
    state.accounts.Imported[1] = {
      ...nextChild,
      id: 1,
      isImported: true,
      address: migrated.address,
    };
    state.activeAccount = { type: KeyringAccountType.HDAccount, id: 0 };
    const next = await ring.addNewAccount();
    assert.equal(next.id, 2);
    assert.notEqual(next.xpub, nextChild.xpub);
  } finally {
    await ring.destroy();
  }
});

test('pending mainnet accounts reserve independent mnemonic indices and support explicit legacy add', async () => {
  const { ring, state } = make(
    {
      kind: INetworkType.Syscoin,
      currency: 'sys',
      label: 'Syscoin',
      chainId: 57,
      slip44: 57,
      url: 'http://localhost',
    },
    { value: false }
  );
  try {
    const first = await ring.initializeWalletSecurely(
      seed,
      'synthetic password 12345'
    );
    state.accounts.HDAccount[0] = first;
    const second = await ring.addNewAccount();
    assert.equal(second.id, 1);
    assert.equal(second.address, '');
    assert.notEqual(second.paymentIdentity, first.paymentIdentity);
    state.accounts.HDAccount[1] = second;
    const legacy = await ring.addNewAccount('Legacy', { legacySyscoin: true });
    assert.equal(legacy.id, 2);
    assert.match(legacy.address, /^sys1q/);
  } finally {
    await ring.destroy();
  }
});

test('mobile can watch, discover and issue an exported page without an open secret lease', async () => {
  const password = 'synthetic password 12345';
  const { ring, state } = make(
    {
      kind: INetworkType.Syscoin,
      currency: 'sys',
      label: 'Syscoin Regtest',
      chainId: 31337,
      slip44: 1,
      url: 'http://localhost',
    },
    { value: true },
    'operation'
  );
  try {
    const account = await ring.initializeWalletSecurely(seed, password);
    state.accounts.HDAccount[0] = account;
    assert.equal(ring.isUnlocked(), false);
    const backend = require('syscoinjs-lib').utils
      .fetchBackendAccount as jest.Mock;
    const granted = new Set();
    backend.mockImplementation(async (_url, id) => {
      assert.equal(ring.isUnlocked(), false);
      assert(granted.has(id));
      return { address: id, tokens: [] };
    });
    const read = {
      fetch: async () => {
        throw Error('unexpected network');
      },
      signal: new AbortController().signal,
      assertCurrent: () => {},
      authorizeP2MRWatchPage: (page: string) => granted.add(page),
      allocateUtxoAddress: async (select) =>
        select({ receivingIndex: 21, changeIndex: 0 }).issued,
    };
    const expected = { receiveStart: 20, changeStart: 20, count: 20 };
    await expect(
      ring.discoverP2MRPaymentAccount(read, { receive: 21, change: 0 })
    ).rejects.toMatchObject({
      code: 'PAYMENTS_WATCH_PAGE_REQUIRED',
      range: expected,
    });
    state.accounts.HDAccount[0] = await ring.withSecretOperation(
      {
        async withSecret(check, consume) {
          check();
          await consume(password);
          check();
        },
      },
      read,
      () => ring.extendP2MRPaymentWatchPages(expected)
    );
    const restored = await ring.discoverP2MRPaymentAccount(read, {
      receive: 21,
      change: 0,
    });
    assert.equal(restored.windows.length, 2);
    assert.equal(
      await ring.updateReceivingAddress(read),
      restored.windows[1].receive[1].address
    );
    assert.equal(ring.isUnlocked(), false);
  } finally {
    await ring.destroy();
  }
});
