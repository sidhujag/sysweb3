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
  secretLifetime: 'session' | 'operation' = 'session',
  records = new Map(),
  readPublicShrincsPaymentStatus?: () => Promise<unknown>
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
    readPublicShrincsPaymentStatus,
    requireRegtestShrincsPayment: async () => {
      if (!active.value) throw Error('offline');
    },
    deriveRegtestShrincsPaymentPublicKey: async (key) =>
      createHash('sha384').update(key).digest('hex'),
  });
  ring.setVaultStateGetter(() => state);
  return { ring, state, records };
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
  assert.equal(account.paymentKeyDerivation, 'slip27-shrincs-v1');
  assert.equal(account.xprv, '');
  const unknownScheme = { paymentKeyDerivation: 'future' } as any;
  await expect(
    ring.deriveSyscoinHDAccount(0, undefined, unknownScheme)
  ).rejects.toThrow('Unsupported');
  await expect(
    ring.deriveP2MRPaymentWindow({
      ...unknownScheme,
      accountIndex: 0,
      receiveStart: 0,
      changeStart: 0,
      count: 1,
    })
  ).rejects.toThrow('Unsupported');
  state.accounts.HDAccount[0] = { ...account, ...unknownScheme };
  await expect(
    ring.deriveP2MRPaymentWindow({ receiveStart: 0, changeStart: 0, count: 1 })
  ).rejects.toThrow('Unsupported');
  state.accounts.HDAccount[0] = account;
  await expect(
    ring.deriveP2MRPaymentWindow({
      paymentKeyDerivation: 'pali-development-v1',
      receiveStart: 0,
      changeStart: 0,
      count: 1,
    })
  ).rejects.toThrow('does not match');
  const portable = await ring.generateRegtestShrincsPaymentBackup();
  const imported = await ring.importAccount(portable.backup);
  const next = await ring.deriveP2MRPaymentWindow({
    accountIndex: portable.paymentDerivationIndex,
    receiveStart: 0,
    changeStart: 0,
    count: 2,
  });
  const { parsePaymentWindow } = await import('../src/payment-window');
  const importedPage = parsePaymentWindow(
    imported.xpub,
    imported.xpub.split(':')[1]!,
    'bcrt'
  );
  assert.equal(imported.paymentKeyDerivation, undefined);
  assert.equal(next.receive[0].address, imported.address);
  assert.notEqual(next.receive[1].address, importedPage.receive[1].address);
  assert.notEqual(next.change[0].address, importedPage.change[0].address);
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

    const old = await ring.deriveSyscoinHDAccount(0, undefined, {
      paymentKeyDerivation: 'pali-development-v1',
    });
    assert.notEqual(old.xpub, account.xpub);
    assert.notEqual(old.paymentIdentity, account.paymentIdentity);
    const legacy = {
      ...old,
      isImported: true,
      xpub: old.address,
      paymentProfile: undefined,
    };
    state.accounts.Imported[0] = legacy;
    state.activeAccount = { type: KeyringAccountType.Imported, id: 0 };
    const migrated = await ring.migrateSingleAddressP2MRPaymentAccount();
    assert.equal(migrated.address, legacy.address);
    assert.equal(migrated.xprv, legacy.xprv);
    assert.equal(migrated.xpub, old.xpub);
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
    const historical = await ring.deriveLegacySyscoinHDAccount(0);
    const recovered = await ring.restoreLegacySyscoinAccount(0, 'Historical');
    assert.equal(recovered.address, historical.address);
    assert.equal(recovered.xpub, historical.xpub);
    assert.equal(recovered.isImported, true);
    assert.equal(recovered.id, 0);
    state.accounts.Imported[0] = recovered;
    assert.equal(state.accounts.HDAccount[0].paymentIdentity, first.paymentIdentity);
    await expect(ring.restoreLegacySyscoinAccount(0)).rejects.toThrow(/already exists/);
    assert.equal(legacy.id, 2);
    assert.match(legacy.address, /^sys1q/);
  } finally {
    await ring.destroy();
  }
});

test('mobile can watch, discover and issue an exported page without an open secret lease', async () => {
  const password = 'synthetic password 12345';
  const { ring, state, records } = make(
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
    let durable = { receivingIndex: 20, changeIndex: 0 };
    const read = {
      fetch: async () => {
        throw Error('unexpected network');
      },
      signal: new AbortController().signal,
      assertCurrent: () => {},
      authorizeP2MRWatchPage: (page: string) => granted.add(page),
      allocateUtxoAddress: async (select) => {
        const reservation = select(durable);
        durable = reservation.state;
        return reservation.issued;
      },
    };
    const expected = { receiveStart: 20, changeStart: 20, count: 20 };
    await expect(
      ring.discoverP2MRPaymentAccount(read, { receive: 21, change: 0 })
    ).rejects.toMatchObject({
      code: 'PAYMENTS_WATCH_PAGE_REQUIRED',
      range: expected,
    });
    const extended = await ring.withSecretOperation(
      {
        async withSecret(check, consume) {
          check();
          await consume(password);
          check();
        },
      },
      read,
      async () => {
        await expect(ring.updateReceivingAddress(read)).rejects.toMatchObject({
          code: 'PAYMENTS_WATCH_PAGE_REQUIRED', range: expected,
        });
        return ring.extendP2MRPaymentWatchPages(expected);
      }
    );
    // A secret operation ended before the host saved its new account record.
    await expect(ring.updateReceivingAddress(read)).rejects.toMatchObject({
      code: 'PAYMENTS_WATCH_PAGE_REQUIRED', range: expected,
    });
    assert.equal(durable.receivingIndex, 20);
    state.accounts.HDAccount[0] = JSON.parse(JSON.stringify(extended));
    const restored = await ring.discoverP2MRPaymentAccount(read, {
      receive: 21,
      change: 0,
    });
    assert.equal(restored.windows.length, 2);
    assert.equal(
      await ring.updateReceivingAddress(read),
      restored.windows[1].receive[0].address
    );
    assert.equal(durable.receivingIndex, 21);
    await ring.destroy();
    const restarted = make(state.activeNetwork, { value: true }, 'operation', records);
    restarted.state.accounts = JSON.parse(JSON.stringify(state.accounts));
    try {
      assert.equal((await restarted.ring.unlock(password)).canLogin, true);
      assert.equal(restarted.ring.isUnlocked(), false);
      const afterRestart = await restarted.ring.discoverP2MRPaymentAccount(read, {
        receive: durable.receivingIndex, change: durable.changeIndex,
      });
      assert.equal(afterRestart.windows[1].receive[0].address, restored.windows[1].receive[0].address);
      assert.equal(await restarted.ring.updateReceivingAddress(read), afterRestart.windows[1].receive[1].address);
    } finally {
      await restarted.ring.destroy();
    }
  } finally {
    await ring.destroy();
  }
});


test('final discovery page covers the remaining children and stops at exhaustion', async () => {
  const { nextPaymentDiscoveryPage } = await import('../src/payment-window');
  const limit = 0x80000000;
  const start = limit - 8;
  assert.equal(nextPaymentDiscoveryPage(start, start - 1), undefined);
  const last = nextPaymentDiscoveryPage(start, limit - 1)!;
  assert.deepEqual(last, { receiveStart: start, changeStart: start, count: 8 });
  assert.equal(last.receiveStart + last.count - 1, limit - 1);
  assert.equal(nextPaymentDiscoveryPage(start + last.count, limit - 1 + 20), undefined);
});


test('public mnemonic activation needs exact release rules and recovers the same addresses', async () => {
  const network = {
    kind: INetworkType.Syscoin,
    currency: 'sys',
    label: 'Syscoin',
    chainId: 57,
    slip44: 57,
    url: 'https://fixture.invalid',
  };
  let status: unknown = {
    chain: 'main',
    blocks: 7,
    p2mr: { preparationActive: true },
  };
  const { ring, state } = make(network, { value: false }, 'session', new Map(), async () => status);
  try {
    const account = await ring.initializeWalletSecurely(seed, 'synthetic password 12345');
    state.accounts.HDAccount[0] = account;
    assert.equal(account.address, '');
    await assert.rejects(ring.activateP2MRPaymentAccount(), /release capability/);
    assert.equal(state.accounts.HDAccount[0], account);
    status = {
      chain: 'main',
      blocks: 7,
      p2mr: {
        genesisHash: '0000022642db0346b6e01c2a397471f4f12e65d4f4251ec96c1f85367a61a7ab',
        nextBlockHeight: 8,
        preparationActive: true,
        shrincsPaymentActive: true,
        paymentSignatureSuite: 'shrincs-sha256-v1',
      },
    };
    const active = await ring.activateP2MRPaymentAccount();
    state.accounts.HDAccount[0] = active;
    assert.equal(active.paymentProfile, 'p2mr-hd-v1');
    assert.match(active.address, /^sys1z/);
    assert.match(active.xpub, /^p2mrw1:/);
    assert.equal(active.xprv, '');
    let previous: { receivingIndex: number; changeIndex: number } = { receivingIndex: 1, changeIndex: 0 };
    const read = {
      fetch: async () => { throw Error('unexpected network'); },
      signal: new AbortController().signal,
      assertCurrent: () => {},
      allocateUtxoAddress: async (select) => {
        const { issued, state: next } = select(previous);
        previous = { receivingIndex: next.receivingIndex, changeIndex: next.changeIndex };
        return issued;
      },
    };
    const page = await ring.deriveP2MRPaymentWindow({ receiveStart: 0, changeStart: 0, count: 20 });
    assert.equal(active.xpub, page.descriptor);
    assert.equal(await ring.updateReceivingAddress(read), page.receive[1]!.address);
    assert.equal(await ring.getNewChangeAddress(read), page.change[0]!.address);
    status = undefined;
    await assert.rejects(ring.getNewChangeAddress(read), /release capability/);
    assert.deepEqual(previous, { receivingIndex: 2, changeIndex: 1 });
  } finally {
    await ring.destroy();
  }
});
