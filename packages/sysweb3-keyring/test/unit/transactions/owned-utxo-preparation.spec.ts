jest.resetModules();
jest.unmock('syscoinjs-lib');
if ((global as any).window)
  (global as any).window.location = { href: 'http://localhost/' };

import { getNetworkConfig } from '@sidhujag/sysweb3-network/cjs/networks.js';
import * as syscoinjs from 'syscoinjs-lib';
import * as BIP84 from 'syscoinjs-lib/bip84-replacement';

import {
  INetworkType,
  KeyringAccountType,
  SoftwareKeyring,
  createKeyringHost,
} from '../../../src/software';
import {
  readPublicSyscoinFee,
  SyscoinTransactionsCore,
} from '../../../src/transactions/syscoin-core';
import { PsbtUtils } from '../../../src/utils/psbt';

import type { KeyringStoragePort } from '../../../src/software';

const mnemonic =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const endpoint = 'https://offline.invalid/wallet/';
const base = endpoint.slice(0, -1);
const feeUrl = `${base}/api/v2/estimatefee/1`;
const network = syscoinjs.utils.syscoinNetworks.testnet;
const bitcoin = syscoinjs.utils.bitcoinjs;
const receive = bitcoin.payments.p2wpkh({
  hash: Buffer.alloc(20, 2),
  network,
}).address;
const request = { amount: '0.0004', receivingAddress: receive };
const hd = KeyringAccountType.HDAccount;
const imported = KeyringAccountType.Imported;
const rings: SoftwareKeyring[] = [];

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

async function fixture() {
  const records = new Map<string, unknown>();
  const storage: KeyringStoragePort = {
    get: async (key) => records.get(key),
    set: async (key, value) => {
      records.set(key, value);
    },
    deleteItem: async (key) => {
      records.delete(key);
    },
    createManyIfAbsent: async (items) => {
      if (Object.keys(items).some((key) => records.has(key))) return false;
      for (const [key, value] of Object.entries(items)) records.set(key, value);
      return true;
    },
  };
  const state = {
    activeAccount: { id: 0, type: hd as KeyringAccountType },
    activeNetwork: {
      kind: INetworkType.Syscoin,
      chainId: 5700,
      slip44: 1,
      label: 'Syscoin Testnet',
      currency: 'tsys',
      url: endpoint,
      utxoBackendChain: 'test',
    },
    accounts: {
      HDAccount: {},
      Imported: {},
      Ledger: {},
      Trezor: {},
      SmartAccount: {},
    },
  };
  const host = createKeyringHost(storage);
  const ring = new SoftwareKeyring(host, { captureEvmSubmission: null });
  rings.push(ring);
  ring.setVaultStateGetter(() => state);
  await ring.initializeWalletSecurely(
    mnemonic,
    'synthetic test password'
  );
  // These archived testnet payments exercise an existing BIP84 account.
  const account = await ring.deriveLegacySyscoinHDAccount(0);
  state.accounts.HDAccount[0] = account;
  return { ring, state, account, host };
}

function owned(
  reply: (url: string) => Promise<Response> | Response,
  assertCurrent = () => undefined
) {
  const control = new AbortController();
  const calls: string[] = [];
  const options = {
    signal: control.signal,
    assertCurrent,
    fetch: jest.fn<
      ReturnType<typeof globalThis.fetch>,
      Parameters<typeof globalThis.fetch>
    >(async (input, init) => {
      expect(init?.method).toBe('GET');
      expect(init?.signal).toBe(control.signal);
      const url = String(input);
      calls.push(url);
      return reply(url);
    }),
  };
  return { control, calls, options };
}

const parent = (value: number) => value.toString(16).padStart(64, '0');
const witness = (address: string, n = 1) => ({
  txid: parent(n),
  vout: 0,
  value: '100000',
  address,
  confirmations: 10,
  path: "m/84'/1'/0'/0/0",
});
const accountRoute = (xpub: string) =>
  `${base}/api/v2/xpub/${xpub}?tokens=used&details=tokens`;
const fundingRoute = (identifier: string) =>
  `${base}/api/v2/utxo/${identifier}`;
const fee = () => Response.json({ result: '0.00001024' });

beforeEach(() => {
  jest
    .spyOn(globalThis, 'fetch')
    .mockClear()
    .mockRejectedValue(new Error('Ambient HTTP is forbidden'));
});

afterEach(async () => {
  await Promise.all(rings.splice(0).map((ring) => ring.destroy()));
  jest.restoreAllMocks();
});

it('ignores backend change-index claims without querying them and refuses failed allocation storage before funding or signing', async () => {
  const { ring, account, state } = await fixture();
  const config = getNetworkConfig(
    state.activeNetwork.slip44,
    state.activeNetwork.currency
  );
  const publicAccount = new BIP84.fromZPub(
    account.xpub,
    config.types.zPubType,
    config.networks
  );
  const token = {
    name: publicAccount.getAddress(1_000_000_000, true, 84),
    transfers: 1,
    path: "m/84'/1'/0'/1/1000000000",
  };
  const read = owned((url) => {
    if (url === accountRoute(account.xpub))
      return Response.json({ tokens: [token] });
    if (url === fundingRoute(account.xpub))
      return Response.json([witness(account.address)]);
    throw new Error('Unexpected route');
  });
  const sign = jest.spyOn(ring.syscoinTransaction, 'signPSBT');
  const change = await ring.getChangeAddress(account.id, read.options);
  expect(change).toBe(publicAccount.getAddress(0, true, 84));
  expect(read.calls).toEqual([]);
  const quote = await ring.syscoinTransaction.getEstimateSysTransactionFee(
    { ...request, feeRate: 0.00000002 },
    read.options
  );
  expect(
    PsbtUtils.fromPali(quote.psbt, state.activeNetwork).txOutputs[1].address
  ).toBe(change);
  expect(read.calls).toEqual([fundingRoute(account.xpub)]);
  const failed = owned(() => Response.json({ tokens: [] }));
  const allocateUtxoAddress = jest.fn(async () => {
    throw new Error('Allocation storage unavailable');
  });
  await expect(
    ring.syscoinTransaction.getEstimateSysTransactionFee(
      { ...request, feeRate: 0.00000002 },
      { ...failed.options, allocateUtxoAddress }
    )
  ).rejects.toMatchObject({ message: 'Allocation storage unavailable' });
  expect(allocateUtxoAddress).toHaveBeenCalledTimes(1);
  expect(failed.calls).toEqual([]);
  expect(sign).not.toHaveBeenCalled();
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

it('keeps the real address, pubkey and canonical path consistent without backend reads', async () => {
  const { ring, account, state } = await fixture();
  const read = owned(() => {
    throw new Error('Address selection must remain local');
  });
  let discovery;
  const options = {
    ...read.options,
    allocateUtxoAddress: async (select) => {
      const selected = select(discovery);
      discovery = selected.state;
      // Host snapshots may put equivalent fields in another insertion order.
      const { script, address, path, index, branch } = selected.issued;
      return { script, address, path, index, branch };
    },
  };
  const config = getNetworkConfig(
    state.activeNetwork.slip44,
    state.activeNetwork.currency
  );
  const publicAccount = new BIP84.fromZPub(
    account.xpub,
    config.types.zPubType,
    config.networks
  );
  expect(await ring.getAddress(account.xpub, false, options)).toBe(
    account.address
  );
  expect(await ring.getPubkey(account.id, false, options)).toBe(
    publicAccount.getPublicKey(0, false)
  );
  expect(await ring.getBip32Path(account.id, false, options)).toBe(
    "m/84'/1'/0'/0/0"
  );
  expect(discovery).toEqual({ receivingIndex: 0, changeIndex: 0 });
  expect(read.calls).toEqual([]);
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

it('requires ownership and routes real legacy PSBT fee, funding and prevout through one scoped GET transport', async () => {
  const { ring, state } = await fixture();
  const signer = bitcoin.ECPair.fromPrivateKey(Buffer.alloc(32, 1), {
    network,
  });
  const legacy = bitcoin.payments.p2pkh({ pubkey: signer.publicKey, network });
  const account = await ring.importAccount(signer.toWIF(), undefined, {
    utxoAddressType: 'p2pkh',
  });
  expect(account.address).toBe(legacy.address);
  expect(account.xpub).toBe(legacy.address);
  state.accounts.Imported[account.id] = account;
  state.activeAccount = { id: account.id, type: imported };
  const previous = new bitcoin.Transaction();
  previous.addInput(Buffer.alloc(32, 7), 0);
  previous.addOutput(legacy.output, 100000n);
  const txid = previous.getId();
  const route = fundingRoute(account.address);
  const rawUrl = `${base}/api/v2/tx/${txid}`;
  let advertised = 100000;
  const reply = (url: string) => {
    if (url === feeUrl) return fee();
    if (url === route)
      return Response.json([
        {
          txid,
          vout: 0,
          value: String(advertised),
          address: account.address,
          confirmations: 10,
        },
      ]);
    if (url === rawUrl) return Response.json({ hex: previous.toHex() });
    throw new Error('Unexpected route');
  };
  const ambient = jest.mocked(globalThis.fetch);
  await expect(
    Reflect.apply(
      ring.syscoinTransaction.getEstimateSysTransactionFee,
      undefined,
      [request]
    )
  ).rejects.toMatchObject({
    code: 'TRANSACTION_CREATION_FAILED',
    message: 'Missing owned UTXO read',
  });
  expect(ambient).not.toHaveBeenCalled();

  const transport = owned(reply);
  const quote = await ring.syscoinTransaction.getEstimateSysTransactionFee(
    request,
    transport.options
  );
  expect(transport.calls).toEqual([feeUrl, route, rawUrl]);
  const psbt = PsbtUtils.fromPali(quote.psbt, state.activeNetwork);
  expect(Buffer.from(psbt.data.inputs[0].nonWitnessUtxo!).toString('hex')).toBe(
    previous.toHex()
  );
  expect(psbt.data.inputs[0].finalScriptSig).toBeUndefined();
  expect(ambient).not.toHaveBeenCalled();

  advertised = 70000;
  const dishonest = owned(reply);
  await expect(
    ring.syscoinTransaction.getEstimateSysTransactionFee(
      { ...request, feeRate: 0.00000002 },
      dishonest.options
    )
  ).rejects.toMatchObject({
    message: 'Mismatched owned legacy previous transaction value',
  });
  expect(dishonest.calls).toEqual([route, rawUrl]);
  expect(ambient).not.toHaveBeenCalled();
});

it('uses the SDK change-address lookup and the originally captured exclusions after a held fee', async () => {
  const { ring, state, account } = await fixture();
  const firstChange = await ring.getChangeAddress(
    account.id,
    owned(() => Response.json({ tokens: [] })).options
  );
  const accountReply = () =>
    Response.json({
      tokens: [{ name: firstChange, transfers: 2, path: "m/84'/1'/0'/1/0" }],
    });
  const ambient = jest.mocked(globalThis.fetch);
  const readChange = owned((url) => {
    expect(String(url)).toBe(accountRoute(account.xpub));
    return accountReply();
  });
  const change = await ring.getAddress(account.xpub, true, readChange.options);
  expect(readChange.calls).toEqual([]);
  expect(ambient).not.toHaveBeenCalled();
  const feeStarted = deferred();
  const release = deferred();
  const excludedOutpoints = [{ txid: parent(1), vout: 0 }];
  const txOptions = {
    memoHeader: Buffer.from('ab', 'hex'),
    memo: Buffer.from('cd', 'hex'),
  };
  const transport = owned(async (url) => {
    if (url === feeUrl) {
      feeStarted.resolve();
      await release.promise;
      return fee();
    }
    if (url === accountRoute(account.xpub)) return accountReply();
    if (url === fundingRoute(account.xpub))
      return Response.json([
        witness(account.address),
        witness(account.address, 2),
      ]);
    throw new Error('Unexpected route');
  });
  const pending = ring.syscoinTransaction.getEstimateSysTransactionFee(
    { ...request, excludedOutpoints, txOptions },
    transport.options
  );
  await Promise.race([feeStarted.promise, pending]);
  excludedOutpoints[0].txid = parent(2);
  txOptions.memo.fill(0xff);
  transport.options.fetch = jest
    .fn()
    .mockRejectedValue(new Error('Replaced transport must not run'));
  release.resolve();
  const quote = await pending;
  const psbt = PsbtUtils.fromPali(quote.psbt, state.activeNetwork);
  expect(transport.calls).toEqual([feeUrl, fundingRoute(account.xpub)]);
  expect(psbt.txInputs).toHaveLength(1);
  expect(Buffer.from(psbt.txInputs[0].hash).reverse().toString('hex')).toBe(
    parent(2)
  );
  expect(psbt.txOutputs.map((output) => output.address)).toContain(change);
  expect(
    psbt.txOutputs.some(
      (output) => Buffer.from(output.script).toString('hex') === '6a02abcd'
    )
  ).toBe(true);
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

it('rejects absent ownership and a nonselected ID or xpub before any address read', async () => {
  const { ring, account } = await fixture();
  const ambient = jest.mocked(globalThis.fetch);
  ambient.mockResolvedValueOnce(Response.json({ tokens: [] }));
  const read = owned(() => Response.json({ tokens: [] }));
  await expect(
    Reflect.apply(ring.getAddress, undefined, [account.xpub, true])
  ).rejects.toThrow('Missing owned UTXO read');
  await expect(ring.getChangeAddress(1, read.options)).rejects.toThrow(
    'UTXO account is not active'
  );
  await expect(
    ring.getAddress('another-xpub', true, read.options)
  ).rejects.toThrow('UTXO account is not active');
  expect(ambient).not.toHaveBeenCalled();
  expect(read.calls).toEqual([]);
});

it('discards address, pubkey and path results if the SDK wallet locks during owned allocation', async () => {
  const { ring, account } = await fixture();
  const parsing = deferred();
  const release = deferred();
  let entered = 0;
  const read = owned(() => Response.json({ tokens: [] }));
  const options = {
    ...read.options,
    allocateUtxoAddress: async (select) => {
      if (++entered === 3) parsing.resolve();
      await release.promise;
      return select(undefined).issued;
    },
  };
  const pending = Promise.allSettled([
    ring.updateReceivingAddress(options),
    ring.getPubkey(account.id, false, options),
    ring.getBip32Path(account.id, true, options),
  ]);
  await Promise.race([parsing.promise, pending]);
  await ring.lockWallet();
  release.resolve();
  for (const result of await pending)
    expect(result).toMatchObject({
      status: 'rejected',
      reason: expect.objectContaining({
        message: 'Wallet signing context changed',
      }),
    });
  expect(read.calls).toEqual([accountRoute(account.xpub)]);
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

it('keeps the original asset funding policy when a Map is changed during a fee read', async () => {
  const { ring, state, account } = await fixture();
  const feeStarted = deferred();
  const release = deferred();
  const assetGuid = '123';
  const assetWhiteList = new Map<string, boolean>();
  const transport = owned(async (url) => {
    if (url === feeUrl) {
      feeStarted.resolve();
      await release.promise;
      return fee();
    }
    if (url === accountRoute(account.xpub))
      return Response.json({ tokens: [] });
    if (url === fundingRoute(account.xpub))
      return Response.json([
        {
          ...witness(account.address),
          assetInfo: { assetGuid, value: '1' },
        },
      ]);
    throw new Error('Unexpected route');
  });
  const params = { ...request, txOptions: { assetWhiteList } };
  const pending = ring.syscoinTransaction.getEstimateSysTransactionFee(
    params,
    transport.options
  );
  await Promise.race([feeStarted.promise, pending]);
  assetWhiteList.set(assetGuid, true);
  release.resolve();
  await expect(pending).rejects.toMatchObject({ error: true });

  // A fresh quote can use the same input when it starts with explicit consent.
  const quote = await ring.syscoinTransaction.getEstimateSysTransactionFee(
    params,
    transport.options
  );
  const psbt = PsbtUtils.fromPali(quote.psbt, state.activeNetwork);
  expect(psbt.txInputs).toHaveLength(1);
  expect(Buffer.from(psbt.txInputs[0].hash).reverse().toString('hex')).toBe(
    parent(1)
  );
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

it('keeps identical funding lookups independently owned and builds MAX from one funding snapshot', async () => {
  const first = await fixture();
  const second = await fixture();
  expect(first.account.xpub).toBe(second.account.xpub);
  const xpub = first.account.xpub;
  const started = deferred();
  const release = deferred();
  const one = owned(async (url) => {
    expect(url).toBe(fundingRoute(xpub));
    started.resolve();
    await release.promise;
    return Response.json([witness(first.account.address)]);
  });
  const two = owned((url) => {
    if (url === accountRoute(xpub)) return Response.json({ tokens: [] });
    if (url === fundingRoute(xpub))
      return Response.json([
        witness(second.account.address),
        witness(second.account.address, 2),
      ]);
    throw new Error('Unexpected route');
  });
  const fixedFee = { ...request, feeRate: 0.00000001 };
  const cancelled = first.ring.syscoinTransaction.getEstimateSysTransactionFee(
    fixedFee,
    one.options
  );
  await Promise.race([started.promise, cancelled]);
  try {
    const max =
      await second.ring.syscoinTransaction.getEstimateSysTransactionFee(
        { ...fixedFee, isMax: true, nativeSweep: true, token: null },
        two.options
      );
    const psbt = PsbtUtils.fromPali(max.psbt, second.state.activeNetwork);
    expect(max.grossAmount).toBe('0.002');
    expect(psbt.txInputs).toHaveLength(2);
    expect(psbt.txOutputs).toHaveLength(1);
    expect(psbt.txOutputs[0].address).toBe(receive);
    expect(two.calls).toEqual([fundingRoute(xpub)]);
  } finally {
    one.control.abort();
    release.resolve();
    await expect(cancelled).rejects.toMatchObject({
      code: 'TRANSACTION_CREATION_FAILED',
    });
  }
  expect(one.calls).toEqual([fundingRoute(xpub)]);
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

it.each(['lock', 'network', 'network ABA', 'response body lock'])(
  'refuses subsequent reads or a PSBT after %s during the first response',
  async (revocation) => {
    const { ring, state } = await fixture();
    let epoch = 0;
    const read = owned(
      async (url) => {
        expect(url).toBe(feeUrl);
        if (revocation === 'lock') await ring.lockWallet();
        if (revocation === 'network') state.activeNetwork.currency = 'btc';
        if (revocation === 'network ABA') {
          const previous = state.activeNetwork.url;
          state.activeNetwork.url = 'https://other.invalid/';
          epoch++;
          state.activeNetwork.url = previous;
          epoch++;
        }
        if (revocation === 'response body lock') {
          const response = fee();
          const json = response.json.bind(response);
          response.json = async () => {
            await ring.lockWallet();
            return json();
          };
          return response;
        }
        return fee();
      },
      () => {
        if (epoch !== 0) throw new Error('Host selection changed');
      }
    );
    await expect(
      ring.syscoinTransaction.getEstimateSysTransactionFee(
        request,
        read.options
      )
    ).rejects.toMatchObject({ code: 'TRANSACTION_CREATION_FAILED' });
    expect(read.calls).toEqual([feeUrl]);
    expect(globalThis.fetch).not.toHaveBeenCalled();
  }
);

it('revokes a held fee after a real software session is transferred away and back', async () => {
  const { ring, state, account, host } = await fixture();
  const sibling = new SoftwareKeyring(host, { captureEvmSubmission: null });
  sibling.setVaultStateGetter(() => state);
  rings.push(sibling);
  const started = deferred();
  const release = deferred();
  const read = owned(async (url) => {
    if (url === feeUrl) {
      started.resolve();
      await release.promise;
      return fee();
    }
    if (url === accountRoute(account.xpub))
      return Response.json({ tokens: [] });
    if (url === fundingRoute(account.xpub))
      return Response.json([witness(account.address)]);
    throw new Error('Unexpected route');
  });
  const pending = ring.syscoinTransaction.getEstimateSysTransactionFee(
    request,
    read.options
  );
  await Promise.race([started.promise, pending]);
  try {
    const session = (ring as any).sessionPassword;
    (await ring.prepareSessionTransfer(sibling, () => undefined)).transfer();
    expect(ring.isUnlocked()).toBe(false);
    expect(sibling.isUnlocked()).toBe(true);
    (await sibling.prepareSessionTransfer(ring, () => undefined)).transfer();
    expect(ring.isUnlocked()).toBe(true);
    expect(sibling.isUnlocked()).toBe(false);
    expect((ring as any).sessionPassword).toBe(session);
  } finally {
    release.resolve();
  }
  await expect(pending).rejects.toMatchObject({
    code: 'TRANSACTION_CREATION_FAILED',
  });
  expect(read.calls).toEqual([feeUrl]);
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

it('requires scoped fee reads, separates public fee, and refuses async guards or wrong endpoints', async () => {
  const { ring } = await fixture();
  const ambient = jest.mocked(globalThis.fetch);
  await expect(
    Reflect.apply(ring.syscoinTransaction.getRecommendedFee, undefined, [
      endpoint,
    ])
  ).rejects.toThrow('Missing owned UTXO read');
  const read = owned(() => Response.json({ result: '0.00002048' }));
  await expect(
    ring.syscoinTransaction.getRecommendedFee(endpoint, read.options)
  ).resolves.toBe(0.00000002);
  expect(read.calls).toEqual([feeUrl]);
  await expect(
    ring.syscoinTransaction.getRecommendedFee(endpoint, {
      ...read.options,
      async assertCurrent() {
        throw new Error('Asynchronous guard');
      },
    })
  ).rejects.toThrow('synchronous guard');
  await expect(
    ring.syscoinTransaction.getRecommendedFee(
      'https://other.invalid/',
      read.options
    )
  ).rejects.toThrow('endpoint changed');
  expect(read.calls).toEqual([feeUrl]);
  await ring.lockWallet();
  const publicRead = owned(() => fee());
  await expect(
    readPublicSyscoinFee(endpoint, publicRead.options)
  ).resolves.toBe(0.00000001);
  expect(publicRead.calls).toEqual([feeUrl]);
  expect(ambient).not.toHaveBeenCalled();
});

it('refuses owned preparation through an unscoped legacy builder', async () => {
  const { state } = await fixture();
  const read = owned(() => fee());
  const legacy = new SyscoinTransactionsCore(
    jest.fn(),
    () => ({ main: new syscoinjs.SyscoinJSLib(null, endpoint, network) }),
    () => ({
      accounts: state.accounts,
      activeAccountId: state.activeAccount.id,
      activeAccountType: state.activeAccount.type,
      activeNetwork: state.activeNetwork,
    }),
    {},
    () => () => undefined,
    'session',
    () => undefined
  );
  const outcome = await legacy
    .getEstimateSysTransactionFee(
      { ...request, feeRate: 0.00000001 },
      read.options
    )
    .catch((error) => error);
  expect(globalThis.fetch).not.toHaveBeenCalled();
  expect(read.calls).toEqual([]);
  expect(outcome).toMatchObject({
    code: 'TRANSACTION_CREATION_FAILED',
    message: 'Owned UTXO read adapter is unavailable',
  });
});

async function missingPathPreparation() {
  const selected = await fixture();
  const { ring, account, state } = selected;
  const accountReply = () =>
    Response.json({
      tokens: [
        { name: account.address, transfers: 2, path: "m/84'/1'/0'/0/0" },
      ],
    });
  const transport = owned((url) => {
    if (url === feeUrl) return fee();
    if (url === accountRoute(account.xpub)) return accountReply();
    if (url === fundingRoute(account.xpub)) {
      return Response.json([{ ...witness(account.address), path: undefined }]);
    }
    throw new Error('Unexpected route');
  });
  const quote = await ring.syscoinTransaction.getEstimateSysTransactionFee(
    request,
    transport.options
  );
  const parsed = PsbtUtils.fromPali(quote.psbt, state.activeNetwork);
  expect(
    parsed.data.inputs[0].unknownKeyVals?.some(
      (pair) => Buffer.from(pair.key).toString() === 'path'
    )
  ).toBe(false);
  return { ...selected, quote, accountReply };
}

it('requires an owner and uses the original software missing-path signer through scoped xpub reads', async () => {
  const { ring, state, account, quote, accountReply } =
    await missingPathPreparation();
  const ambient = jest.mocked(globalThis.fetch);
  await expect(
    Reflect.apply(ring.syscoinTransaction.signPSBT, undefined, [
      { psbt: quote.psbt },
    ])
  ).rejects.toThrow('Missing owned UTXO read');
  expect(ambient).not.toHaveBeenCalled();

  const transport = owned(() => accountReply());
  const signed = await Reflect.apply(
    ring.syscoinTransaction.signPSBT,
    undefined,
    [{ psbt: quote.psbt }, transport.options]
  );
  const psbt = PsbtUtils.fromPali(signed, state.activeNetwork);
  expect(psbt.extractTransaction().ins[0].witness).toHaveLength(2);
  expect(psbt.data.globalMap.unsignedTx.toBuffer()).toEqual(
    PsbtUtils.fromPali(
      quote.psbt,
      state.activeNetwork
    ).data.globalMap.unsignedTx.toBuffer()
  );
  expect(transport.calls).toEqual([accountRoute(account.xpub)]);
  expect(ambient).not.toHaveBeenCalled();
});

it('rejects a failed owned missing-path read without ambient fallback or partial output', async () => {
  const { ring, account, quote } = await missingPathPreparation();
  const failure = new Error('Scoped path unavailable');
  const transport = owned(async () => {
    throw failure;
  });
  await expect(
    Reflect.apply(ring.syscoinTransaction.signPSBT, undefined, [
      { psbt: quote.psbt },
      transport.options,
    ])
  ).rejects.toBe(failure);
  expect(transport.calls).toEqual([accountRoute(account.xpub)]);
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

it('rejects a held owned missing-path signature after actual keyring ownership ABA', async () => {
  const { ring, state, account, host, quote, accountReply } =
    await missingPathPreparation();
  const sibling = new SoftwareKeyring(host, { captureEvmSubmission: null });
  rings.push(sibling);
  sibling.setVaultStateGetter(() => state);
  const started = deferred();
  const release = deferred();
  const transport = owned(async () => {
    started.resolve();
    await release.promise;
    return accountReply();
  });
  const signing = Reflect.apply(ring.syscoinTransaction.signPSBT, undefined, [
    { psbt: quote.psbt },
    transport.options,
  ]);
  const checked = expect(signing).rejects.toThrow(
    'Wallet signing context changed'
  );
  try {
    await Promise.race([started.promise, signing]);
    (await ring.prepareSessionTransfer(sibling, () => undefined)).transfer();
    (await sibling.prepareSessionTransfer(ring, () => undefined)).transfer();
  } finally {
    release.resolve();
    await checked;
  }
  expect(transport.calls).toEqual([accountRoute(account.xpub)]);
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

async function signedOwnedFixture() {
  const { ring, state, quote, accountReply } = await missingPathPreparation();
  const transport = owned(accountReply);
  const signed = await ring.syscoinTransaction.signPSBT(
    { psbt: quote.psbt },
    transport.options
  );
  const transaction = PsbtUtils.fromPali(
    signed,
    state.activeNetwork
  ).extractTransaction();
  return { ring, state, raw: transaction.toHex(), txid: transaction.getId() };
}

const submitUrl = `${base}/api/v2/sendtx/`;

function acknowledgment(txid: string, url = submitUrl): Response {
  const response = Response.json({ result: txid });
  Object.defineProperty(response, 'url', { value: url });
  return response;
}

it('refuses an omitted owner and old PSBT argument before ambient dispatch', async () => {
  const { ring, state, raw } = await signedOwnedFixture();
  const signed = PsbtUtils.toPali(
    PsbtUtils.fromPali(
      {
        psbt: new bitcoin.Psbt().toBase64(),
        assets: '[]',
      },
      state.activeNetwork
    )
  );
  for (const value of [raw, signed]) {
    await expect(
      Reflect.apply(ring.syscoinTransaction.sendTransaction, undefined, [value])
    ).rejects.toMatchObject({
      code: 'UTXO_SUBMISSION_NOT_DISPATCHED',
      transactionNotBroadcast: true,
    });
  }
  const fetch = jest.fn();
  await expect(
    Reflect.apply(ring.syscoinTransaction.sendTransaction, undefined, [
      raw,
      {
        assertCurrent: () => undefined,
        fetch,
        signal: new AbortController().signal,
      },
    ])
  ).rejects.toMatchObject({
    code: 'UTXO_SUBMISSION_NOT_DISPATCHED',
    transactionNotBroadcast: true,
  });
  expect(fetch).not.toHaveBeenCalled();
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

it('dispatches only after the captured descriptor is admitted, and preserves an ACK across a later selection change', async () => {
  const { ring, state, raw, txid } = await signedOwnedFixture();
  const hold = deferred();
  const admitted = deferred();
  const fetch = jest.fn(async () => {
    state.activeNetwork.url = 'https://other.invalid';
    return acknowledgment(txid);
  });
  const signal = new AbortController().signal;
  const pending = ring.syscoinTransaction.sendTransaction(raw, {
    signal,
    fetch,
    assertCurrent: () => undefined,
    async prepare(descriptor) {
      expect(Object.isFrozen(descriptor)).toBe(true);
      expect(descriptor).toEqual({ url: submitUrl, rawTransaction: raw, txid });
      admitted.resolve();
      await hold.promise;
    },
  });
  await Promise.race([admitted.promise, pending]);
  expect(fetch).not.toHaveBeenCalled();
  hold.resolve();
  await expect(pending).resolves.toEqual({ txid });
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(fetch).toHaveBeenCalledWith(
    submitUrl,
    expect.objectContaining({ method: 'POST', body: raw, signal })
  );
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

it('classifies lost authority before POST separately from a lost acknowledgment after dispatch', async () => {
  const { ring, state, raw, txid } = await signedOwnedFixture();
  const fetch = jest.fn().mockRejectedValue(new Error('Response lost'));
  const signal = new AbortController().signal;
  await expect(
    ring.syscoinTransaction.sendTransaction(raw, {
      signal,
      fetch,
      assertCurrent: () => undefined,
      async prepare() {
        state.activeNetwork.url = 'https://other.invalid';
      },
    })
  ).rejects.toMatchObject({
    code: 'UTXO_SUBMISSION_NOT_DISPATCHED',
    transactionNotBroadcast: true,
    txid,
  });
  expect(fetch).not.toHaveBeenCalled();
  state.activeNetwork.url = endpoint;
  await expect(
    ring.syscoinTransaction.sendTransaction(raw, {
      signal,
      fetch,
      assertCurrent: () => undefined,
      async prepare() {
        return undefined;
      },
    })
  ).rejects.toMatchObject({
    code: 'UTXO_SUBMISSION_UNKNOWN',
    transactionNotBroadcast: false,
    txid,
  });
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

const replacementEndpoint = 'https://replacement.invalid/other-wallet';
const testnetGenesis =
  '0000066e1a6b9cfeac8295dce0cc8d9170690a74bc4878cf8a0b412554f5c222';
const statusUrl = `${base}/api/v2/`;
const genesisUrl = `${base}/api/v2/block-index/0`;
const testnetStatus = {
  blockbook: { coin: 'Syscoin Testnet', network: 'tSYS', decimals: 8 },
  backend: { chain: 'test' },
};

async function retainedReplayFixture(originalBase = base) {
  const fixture = await signedOwnedFixture();
  const { ring, state, txid, raw } = fixture;
  state.activeNetwork.url = replacementEndpoint;
  const api = `${originalBase.replace(/\/$/, '')}/api/v2/`;
  const retained = {
    owner: {
      account: { id: 0, type: hd, xpub: state.accounts.HDAccount[0].xpub },
      chainId: 5700,
      slip44: 1,
      genesisHash: testnetGenesis,
    },
    txid,
    rawTransaction: raw,
    url: `${api}sendtx/`,
  };
  const signal = new AbortController().signal;
  const authority = {
    assertCurrent: () => undefined,
    fetch: jest.fn(async () => acknowledgment(txid, retained.url)),
    prepare: jest.fn(async () => undefined),
    readRetained: jest.fn(async () => retained),
    readJson: jest.fn(async (url: string, ownerSignal: AbortSignal) => {
      expect(ownerSignal).toBe(signal);
      if (url === api) return testnetStatus;
      if (url === `${api}block-index/0`) return { blockHash: testnetGenesis };
      throw new Error('Unexpected retained route');
    }),
    signal,
  };
  return {
    ...fixture,
    retained,
    authority,
    replay: ring.syscoinTransaction.replayRetainedTransaction,
  };
}

it('replays authenticated bytes only to their original verified endpoint after durable admission', async () => {
  const { ring, state, raw, txid, retained, authority, replay } =
    await retainedReplayFixture();
  const sign = jest.spyOn(ring.syscoinTransaction, 'signPSBT');
  const hold = deferred();
  const preparing = deferred();
  authority.prepare.mockImplementation(async () => {
    preparing.resolve();
    await hold.promise;
    return undefined;
  });
  const pending = replay(txid, authority);
  await Promise.race([preparing.promise, pending]);
  expect(authority.readRetained).toHaveBeenCalledWith(retained.owner, txid);
  expect(authority.readJson).not.toHaveBeenCalled();
  expect(authority.prepare).toHaveBeenCalledWith({
    url: submitUrl,
    rawTransaction: raw,
    txid,
  });
  expect(authority.fetch).not.toHaveBeenCalled();
  expect(state.activeNetwork.url).toBe(replacementEndpoint);
  hold.resolve();
  await expect(pending).resolves.toEqual({ txid });
  expect(authority.readJson.mock.calls).toEqual([
    [statusUrl, authority.signal],
    [genesisUrl, authority.signal],
  ]);
  expect(authority.fetch).toHaveBeenCalledTimes(1);
  expect(authority.fetch).toHaveBeenCalledWith(
    submitUrl,
    expect.objectContaining({
      method: 'POST',
      body: raw,
      signal: authority.signal,
      credentials: 'omit',
      redirect: 'error',
    })
  );
  expect(state.activeNetwork.url).toBe(replacementEndpoint);
  expect(sign).not.toHaveBeenCalled();
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

it.each(['', '//'])(
  'replays from a maximum-length base with ending %p',
  async (ending) => {
    const prefix = 'https://offline-original.invalid/wallet/';
    const originalBase = prefix.padEnd(2048 - ending.length, 'a') + ending;
    const { txid, retained, authority, replay } = await retainedReplayFixture(
      originalBase
    );
    const api = `${originalBase.replace(/\/$/, '')}/api/v2/`;
    expect(originalBase).toHaveLength(2048);
    expect(retained.url).toBe(`${api}sendtx/`);
    await expect(replay(txid, authority)).resolves.toEqual({ txid });
    expect(authority.readJson.mock.calls.map(([url]) => url)).toEqual([
      api,
      `${api}block-index/0`,
    ]);
    expect(authority.fetch).toHaveBeenCalledTimes(1);
    expect(authority.fetch).toHaveBeenCalledWith(
      retained.url,
      expect.objectContaining({ method: 'POST' })
    );
  }
);

it('rejects an oversized reconstructed base even when the complete route meets its ceiling', async () => {
  const originalBase =
    'https://offline-original.invalid/wallet/'.padEnd(2047, 'a') + '//';
  const { txid, retained, authority, replay } = await retainedReplayFixture(
    originalBase
  );
  expect(originalBase).toHaveLength(2049);
  expect(retained.url).toHaveLength(2048 + '/api/v2/sendtx/'.length);
  await expect(replay(txid, authority)).rejects.toMatchObject({
    code: 'UTXO_SUBMISSION_NOT_DISPATCHED',
    transactionNotBroadcast: true,
  });
  expect(authority.readJson).not.toHaveBeenCalled();
  expect(authority.prepare).not.toHaveBeenCalled();
  expect(authority.fetch).not.toHaveBeenCalled();
});

it.each(['account', 'chain', 'genesis', 'txid', 'route', 'bytes', 'pin'])(
  'refuses a mismatched retained %s before identity reads or POST',
  async (field) => {
    const { retained, state, raw, txid, authority, replay } =
      await retainedReplayFixture();
    if (field === 'account') retained.owner.account.id++;
    if (field === 'chain') retained.owner.slip44++;
    if (field === 'genesis') retained.owner.genesisHash = '0'.repeat(64);
    if (field === 'txid') retained.txid = '0'.repeat(64);
    if (field === 'route')
      retained.url = `${submitUrl}?redirect=${replacementEndpoint}`;
    if (field === 'bytes') {
      const transaction = bitcoin.Transaction.fromHex(raw);
      transaction.locktime++;
      retained.rawTransaction = transaction.toHex();
    }
    if (field === 'pin') state.activeNetwork.utxoBackendChain = '';
    await expect(replay(txid, authority)).rejects.toMatchObject({
      code: 'UTXO_SUBMISSION_NOT_DISPATCHED',
      transactionNotBroadcast: true,
    });
    if (field === 'pin') expect(authority.readRetained).not.toHaveBeenCalled();
    expect(authority.readJson).not.toHaveBeenCalled();
    expect(authority.prepare).not.toHaveBeenCalled();
    expect(authority.fetch).not.toHaveBeenCalled();
  }
);

it('requires the original endpoint genesis and the live wallet owner after admission', async () => {
  const { state, txid, authority, replay } = await retainedReplayFixture();
  const notDispatched = {
    code: 'UTXO_SUBMISSION_NOT_DISPATCHED',
    transactionNotBroadcast: true,
  };
  authority.readJson
    .mockResolvedValueOnce(testnetStatus)
    .mockResolvedValueOnce({ blockHash: '0'.repeat(64) });
  await expect(replay(txid, authority)).rejects.toMatchObject(notDispatched);
  expect(authority.prepare).toHaveBeenCalledTimes(1);
  expect(authority.fetch).not.toHaveBeenCalled();

  const hold = deferred();
  const preparing = deferred();
  authority.prepare.mockImplementation(async () => {
    preparing.resolve();
    await hold.promise;
    return undefined;
  });
  const pending = replay(txid, authority);
  const checked = expect(pending).rejects.toMatchObject(notDispatched);
  await Promise.race([preparing.promise, pending]);
  state.activeNetwork.utxoBackendChain = 'wrong';
  hold.resolve();
  await checked;
  expect(authority.fetch).not.toHaveBeenCalled();
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

it.each(['healthy', 'wrong-genesis', 'cancelled'])(
  'checks retained endpoint identity after held durable admission: %s',
  async (outcome) => {
    const { txid, authority, replay } = await retainedReplayFixture();
    const entered = deferred(),
      release = deferred();
    const controller = new AbortController();
    authority.signal = controller.signal;
    let genesis = testnetGenesis;
    authority.readJson.mockImplementation(async (url) => {
      return url === statusUrl ? testnetStatus : { blockHash: genesis };
    });
    authority.prepare.mockImplementation(async () => {
      entered.resolve();
      await release.promise;
    });
    const pending = replay(txid, authority);
    const result =
      outcome === 'healthy'
        ? expect(pending).resolves.toEqual({ txid })
        : expect(pending).rejects.toMatchObject({
            transactionNotBroadcast: true,
          });
    await entered.promise;
    expect(authority.readJson).not.toHaveBeenCalled();
    if (outcome === 'wrong-genesis') genesis = '0'.repeat(64);
    if (outcome === 'cancelled') controller.abort();
    release.resolve();
    await result;
    expect(authority.fetch).toHaveBeenCalledTimes(
      outcome === 'healthy' ? 1 : 0
    );
    expect(authority.readJson).toHaveBeenCalledTimes(
      outcome === 'cancelled' ? 0 : 2
    );
  }
);

it('requires the retained journal port and preserves a lost ACK after the original POST', async () => {
  const { txid, authority, replay } = await retainedReplayFixture();
  await expect(
    Reflect.apply(replay, undefined, [
      txid,
      { ...authority, readRetained: undefined },
    ])
  ).rejects.toMatchObject({
    code: 'UTXO_SUBMISSION_NOT_DISPATCHED',
    transactionNotBroadcast: true,
  });
  expect(authority.readJson).not.toHaveBeenCalled();
  expect(authority.fetch).not.toHaveBeenCalled();

  authority.fetch.mockRejectedValueOnce(new Error('Response lost'));
  await expect(replay(txid, authority)).rejects.toMatchObject({
    code: 'UTXO_SUBMISSION_UNKNOWN',
    transactionNotBroadcast: false,
    txid,
  });
  expect(authority.fetch).toHaveBeenCalledTimes(1);
  expect(authority.fetch).toHaveBeenCalledWith(
    submitUrl,
    expect.objectContaining({ method: 'POST' })
  );
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

it('passes an explicitly selected 7 sat/vbyte rate unchanged to the shared builder', async () => {
  const { ring, account } = await fixture();
  const read = owned((url) => {
    if (url === accountRoute(account.xpub))
      return Response.json({
        tokens: [
          { name: account.address, transfers: 2, path: "m/84'/1'/0'/0/0" },
        ],
      });
    if (url === fundingRoute(account.xpub))
      return Response.json([witness(account.address)]);
    throw new Error('Unexpected route');
  });
  const builder = jest.spyOn(
    ring.syscoinTransaction as SyscoinTransactionsCore,
    'createUnsignedPSBT'
  );
  await ring.syscoinTransaction.getEstimateSysTransactionFee(
    { ...request, feeRate: 7e-8 },
    read.options
  );
  expect(builder.mock.calls[0][0].feeRateBN.toString()).toBe('7');
  expect(read.calls).not.toContain(feeUrl);
});

it('quotes a regtest payment with an authenticated parent and the selected address as its fee hint', async () => {
  const { ring, state } = await fixture();
  Object.assign(state.activeNetwork, {
    chainId: 31337, label: 'Syscoin Regtest', currency: 'rsys', utxoBackendChain: 'regtest',
  });
  const params = getNetworkConfig(1, 'rsys').networks.testnet;
  const script = Buffer.from('5220' + '21'.repeat(32), 'hex');
  const address = bitcoin.address.fromOutputScript(script, params);
  state.activeAccount.type = imported;
  state.accounts.Imported[0] = {
    id: 0, address, xpub: address, paymentSuite: 'regtest-shrincs',
  };
  const previous = new bitcoin.Transaction();
  previous.addInput(Buffer.alloc(32, 1), 0);
  previous.addOutput(script, 100000n);
  const rawUrl = base + '/api/v2/tx/' + previous.getId();
  const prepare = (
    raw: unknown,
    value = '100000',
    readShrincsPaymentStatus?: () => Promise<unknown>
  ) => {
    const read = owned((url) => {
      if (url === fundingRoute(address)) return Response.json([{
        txid: previous.getId(), vout: 0, address, value, confirmations: 6,
      }]);
      if (url === rawUrl) return Response.json(raw);
      throw new Error('Unexpected route');
    });
    const quote = ring.syscoinTransaction.getEstimateSysTransactionFee({
      amount: '0.0004', receivingAddress: address, feeRate: 1e-8,
      txOptions: {
        regtestShrincsPaymentAddress: receive,
        shrincsPayment: { status: {}, addresses: [receive] },
      },
    }, { ...read.options, readShrincsPaymentStatus });
    return { read, quote };
  };
  const builder = jest.spyOn(ring.syscoinTransaction as SyscoinTransactionsCore, 'createUnsignedPSBT');
  const success = prepare({ hex: previous.toHex() });
  const psbt = PsbtUtils.fromPali((await success.quote).psbt, state.activeNetwork);
  expect(Buffer.from(psbt.data.inputs[0].nonWitnessUtxo)).toEqual(Buffer.from(previous.toBuffer()));
  expect(psbt.data.inputs[0].finalScriptWitness).toBeUndefined();
  expect(builder.mock.calls[0][0].txOptions.regtestShrincsPaymentAddress).toBe(address);
  expect(success.read.calls).toEqual([fundingRoute(address), rawUrl]);
  expect(builder.mock.calls[0][0].txOptions.shrincsPayment).toBeUndefined();

  const status = {
    chain: 'regtest', blocks: 9,
    p2mr: {
      genesisHash: '28a2c2d251f46fac05ade79085cbcb2ae4ec67ea24f1f1c7b40a348c00521194',
      nextBlockHeight: 10, preparationActive: true, shrincsPaymentActive: true,
      paymentSignatureSuite: 'shrincs-sha256-v1',
    },
  };
  const readStatus = jest.fn(async () => status);
  await prepare({ hex: previous.toHex() }, '100000', readStatus).quote;
  expect(readStatus).toHaveBeenCalledTimes(1);
  expect(builder.mock.calls[1][0].txOptions.shrincsPayment).toEqual({
    status, addresses: [address],
  });
  expect(builder.mock.calls[1][0].txOptions.regtestShrincsPaymentAddress).toBeUndefined();
  await expect(prepare({ hex: previous.toHex() }, '100000', async () => ({
    ...status, p2mr: { ...status.p2mr, nextBlockHeight: 11 },
  })).quote).rejects.toMatchObject({
    message: expect.stringMatching(/mismatched SHRINCS payment profile/),
  });


  const other = previous.clone();
  other.locktime = 1;
  await expect(prepare({ hex: other.toHex() }).quote).rejects.toMatchObject({
    message: expect.stringMatching(/conflicts with its parent/),
  });
  await expect(prepare({ hex: previous.toHex() }, '100001').quote).rejects.toMatchObject({
    message: expect.stringMatching(/conflicts with its parent/),
  });
  await expect(prepare({}).quote).rejects.toMatchObject({
    message: expect.stringMatching(/Missing complete P2MR parent/),
  });
  expect(globalThis.fetch).not.toHaveBeenCalled();
});
