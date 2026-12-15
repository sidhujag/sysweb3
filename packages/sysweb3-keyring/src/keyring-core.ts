import ecc from '@bitcoinerlab/secp256k1';
import {
  INetwork,
  INetworkType,
  getNetworkConfig,
} from '@sidhujag/sysweb3-network';
import { encodeRegtestShrincsBackup } from '@sidhujag/sysweb3-sentry/p2mr';
import { BIP32Factory } from 'bip32';
import { Psbt } from 'bitcoinjs-lib';
import bs58check from 'bs58check';
import crypto from 'crypto';
import CryptoJS from 'crypto-js';
import mapValues from 'lodash/mapValues';
import omit from 'lodash/omit';
import * as syscoinjs from 'syscoinjs-lib';
import * as BIP84 from 'syscoinjs-lib/bip84-replacement';

import { currentVaultRefusals } from './current-vault-refusal';
import { isHexString } from './ethers-v6';
import {
  assertHardwareOperationCurrent,
  captureHardwareTransactionAuthority,
} from './hardware-transaction-authority';
import {
  initialActiveImportedAccountState,
  initialActiveLedgerAccountState,
  initialActiveTrezorAccountState,
} from './initial-state';
import { takeKeyringHostBinding } from './keyring-host';
import {
  type PaymentSource,
  type RegtestShrincsPorts,
  derivePaymentWindow,
  verifySavedShrincsWindow,
  signPaymentWindowPsbt,
  deriveRegisteredPaymentSuccessor,
  type ShrincsRegistration,
  discoverPaymentSuccessors,
  regtestPaymentNetwork,
  p2mrPaymentBackupFromSeed,
  paymentAddressForPublicKey,
  paymentP2MRNetwork,
  previewP2MRPaymentBackup,
  signP2MRPaymentPsbt,
  signRegtestShrincsPsbt,
  regtestShrincsDescriptor,
  requireShrincsNetwork,
  requirePublicShrincsPaymentNetwork,
} from './payment-p2mr';
import {
  Slip27PaymentAccount,
  paymentKeyDerivation,
  type PaymentKeyDerivation,
} from './payment-slip27';
import {
  discoverPaymentWindows,
  parsePaymentWindow,
  validatePaymentRange,
  type PaymentWindowRequest,
} from './payment-window';
import {
  decryptPrivateRecordBytes,
  sealPublicRecordCheckpoint,
  restorePublicRecordCheckpoint,
  encryptPrivateRecordBytes,
  privateRecordProfileId,
  createPrivateRecordAccess,
  activePrivateRecordDomainSet,
  privateRecordDomainSet,
  privateRecordAccessCanTransfer,
  PrivateRecordAccessOptions,
  transferPrivateRecordAccess,
  IPrivateRecordAccess,
  IDecryptPrivateRecordParams,
  IEncryptedPrivateRecord,
  IEncryptPrivateRecordParams,
} from './private-records';
import {
  capturePublicSessionRequest,
  capturePublicSessionCheckpoint,
  capturePublicSessionKey,
  publicSessionStateDigest,
  PublicSessionCheckpointRequest,
  PublicSessionCredentialPort,
  PublicSessionRestoreRequest,
} from './public-session';
import { getSyscoinSigners, SyscoinHDSigner } from './signers';
import { snapshotEvmHdIndex } from './software-hd-account';
import { decryptCurrentVault, VaultAuthenticationError } from './storage-core';
import { EthereumTransactions } from './transactions/ethereum';
import {
  deriveEvmAccountFromMnemonic,
  privateKeyToAccount,
} from './transactions/evm-local-signer';
import { preparedEvmGuard } from './transactions/prepared-evm';
import {
  SyscoinTransactionsCore,
  captureOwnedSyscoinRead,
  createHardwareSignerUnavailableError,
  type ISyscoinHardwareSigners,
  type SyscoinUtxoReadContext,
} from './transactions/syscoin-core';
import {
  IKeyringAccountState,
  ICreateSmartAccountParams,
  ISyscoinTransactions,
  KeyringAccountType,
  IEthereumTransactions,
  IEvmReplacementOptions,
  type SyscoinOwnedReadOptions,
} from './types';
import {
  getAddressDerivationPath,
  isEvmCoin,
  convertExtendedKeyVersion,
} from './utils/derivation-paths';
import { fetchOwnedBlockbookAccount } from './utils/owned-blockbook-account';
import { getWalletUtxoNetworkConfig } from './utils/psbt';
import {
  assertPsbtAccountScope,
  createPsbtDerivationGuard,
} from './utils/psbt-account-scope';
import { selectUtxoAddress } from './utils/utxo-address-discovery';
import { deriveDescriptorAddress } from './utils/watch-descriptor';

import type { KeyringHostBinding, SessionOwner } from './keyring-host';
import type { LedgerKeyring } from './ledger';
import type {
  EncryptedEvmHdRuntimeAccount,
  EvmHdRuntimeAccountOptions,
  EvmHdRuntimeAccountRequest,
} from './software-hd-account';
import type { VaultPersistence, VaultStoragePort } from './storage-core';
import type {
  PreparedEvmSigningOptions,
  PreparedSoftwareEvmSigningRequest,
  SignedPreparedEvmTransaction,
} from './transactions/prepared-evm';
import type { TrezorKeyring } from './trezor';
import type {
  UtxoAddressDiscoveryState,
  UtxoIssuedAddress,
} from './utils/utxo-address-discovery';

// Reference embedded bitcoinjs from syscoinjs-lib
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const bjs: any = (syscoinjs.utils as any).bitcoinjs;

const LEGACY_ENCRYPTION_KDF = 'pbkdf2-sha512-20000';
const SLH_DSA_DERIVATION_VERSION = 1;
// Preserve Pali v1 SLH derivation: first 32 bytes of the account-scoped HMAC.
// Pali expands this setup secret into the 48-byte SLH skSeed/skPrf/pkSeed tuple.
const SLH_DSA_SETUP_SECRET_HEX_LENGTH = 64;
const SLH_DSA_PARAMETER_SET = 'SLH-DSA-SHA2-128-24';

function isValidVaultSecret(value: unknown): value is string {
  if (typeof value !== 'string' || !value) return false;
  if (BIP84.validateMnemonic(value)) return true;
  // Imported extended private keys can also be stored as the secret.
  if (!/^(xprv|yprv|zprv|tprv|uprv|vprv)/.test(value)) return false;
  try {
    const decoded = bs58check.decode(value);
    return (
      decoded.length === 78 &&
      decoded[45] === 0 &&
      ecc.isPrivate(decoded.subarray(46))
    );
  } catch {
    return false;
  }
}

/** Explicit asynchronous host storage; no browser or global DI fallback. */
export interface KeyringStoragePort extends VaultStoragePort {
  get(key: string): Promise<any>;
  deleteItem(key: string): Promise<void>;
  /** Atomically read this authority's current encrypted vault and salt. */
  readDeviceUnlockVaultPair?(): Promise<DeviceUnlockVaultPair | null>;
}

export type DeviceUnlockVaultPair = Readonly<{
  vault: string;
  keys: unknown;
  pairFingerprint: string;
}>;

export type DeviceUnlockCredential = Readonly<{
  pairFingerprint: string;
  key: Uint8Array;
}>;

/** Only a trusted software host may supply this protected credential I/O. */
export type DeviceUnlockPort = Readonly<{
  /** Transfer ownership of the returned key bytes to the SDK. */
  readCredential(
    pairFingerprint: string
  ): Promise<DeviceUnlockCredential | null>;
  /**
   * Consume the bytes and check the guard before saving. The SDK clears the
   * bytes on settlement. Publish enrollment only after issue returns true.
   */
  writeCredential(
    credential: DeviceUnlockCredential,
    assertCurrent: () => void
  ): Promise<void>;
}>;

export type DeviceUnlockControls = Readonly<{
  issue(password: string, assertCurrent: () => void): Promise<boolean>;
  resume(assertCurrent: () => void): Promise<boolean>;
}>;

const currentVaultSalt = (keys: unknown): string | undefined => {
  const salt =
    keys && typeof keys === 'object' && Reflect.ownKeys(keys).length === 1
      ? Object.getOwnPropertyDescriptor(keys, 'salt')?.value
      : undefined;
  return typeof salt === 'string' && /^[0-9a-f]{32}$/.test(salt)
    ? salt
    : undefined;
};

const readCurrentVaultPair = async (
  readPair: NonNullable<KeyringStoragePort['readDeviceUnlockVaultPair']>
) => {
  const pair = await readPair();
  if (pair === null) return null;
  const { vault, keys, pairFingerprint } = pair;
  const salt = currentVaultSalt(keys);
  if (
    typeof vault !== 'string' ||
    salt === undefined ||
    typeof pairFingerprint !== 'string' ||
    !/^[0-9a-f]{64}$/.test(pairFingerprint)
  ) {
    throw new Error('Invalid device unlock vault pair');
  }
  return { vault, salt, pairFingerprint };
};

/** Only the device capabilities consumed by the wallet authority. */
export interface KeyringLedgerSigner {
  destroy: LedgerKeyring['destroy'];
  retire: LedgerKeyring['retire'];
  evm: Pick<
    LedgerKeyring['evm'],
    | 'getEvmAddressAndPubKey'
    | 'signTypedData'
    | 'signPersonalMessage'
    | 'signEVMTransaction'
  >;
  utxo: Pick<LedgerKeyring['utxo'], 'getXpub'>;
  verifyUtxoAddress: LedgerKeyring['verifyUtxoAddress'];
}

export type KeyringTrezorSigner = Pick<
  TrezorKeyring,
  | 'destroy'
  | 'retire'
  | 'getAccountInfo'
  | 'getPublicKey'
  | 'signTypedData'
  | 'signMessage'
  | 'signEthTransaction'
  | 'verifyUtxoAddress'
>;

export type PreparedSessionTransfer = Readonly<{ transfer(): void }>;

export interface KeyringHardware<
  TLedger extends KeyringLedgerSigner | undefined,
  TTrezor extends KeyringTrezorSigner | undefined
> {
  ledgerSigner: TLedger;
  trezorSigner: TTrezor;
  syscoinHardwareSigners?: ISyscoinHardwareSigners;
}

export interface ISysAccount {
  address: string;
  label?: string;
  xprv?: string;
  xpub: string;
}

// Dynamic ETH HD path generation - will be computed as needed

/**
 * Secure Buffer implementation for sensitive data
 * Provides explicit memory clearing capability
 */
class SecureBuffer {
  private buffer: Buffer | null;
  private _isCleared = false;

  constructor(data: string | Buffer) {
    if (typeof data === 'string') {
      this.buffer = Buffer.from(data, 'utf8');
    } else {
      this.buffer = Buffer.from(data);
    }
  }

  get(): Buffer {
    if (this._isCleared || !this.buffer) {
      throw new Error('SecureBuffer has been cleared');
    }
    return Buffer.from(this.buffer); // Return copy
  }

  toString(): string {
    if (this._isCleared || !this.buffer) {
      throw new Error('SecureBuffer has been cleared');
    }
    return this.buffer.toString('utf8');
  }

  clear(): void {
    if (!this._isCleared && this.buffer) {
      // Zeroing must not depend on a working platform random source.
      this.buffer.fill(0);
      this.buffer = null;
      this._isCleared = true;
    }
  }

  isCleared(): boolean {
    return this._isCleared;
  }
}

/** A host supplies the existing SDK credential only inside this one-use callback. */
export type SecretOperationCredentialPort = Readonly<{
  withSecret(
    assertCurrent: () => void,
    consume: (secret: string) => Promise<void>
  ): Promise<void>;
}>;
export type SecretOperationOptions = Readonly<{
  signal: AbortSignal;
  assertCurrent: () => void;
}>;
type SecretOperation = {
  active: boolean;
  working: boolean;
  assertCurrent: () => void;
};

export class KeyringCore<
  TLedger extends KeyringLedgerSigner | undefined =
    | KeyringLedgerSigner
    | undefined,
  TTrezor extends KeyringTrezorSigner | undefined =
    | KeyringTrezorSigner
    | undefined
> {
  public trezorSigner: TTrezor;
  public ledgerSigner: TLedger;
  // NOTE: activeChain removed - now derived from vault.activeNetwork.kind
  public initialTrezorAccountState: IKeyringAccountState;
  public initialLedgerAccountState: IKeyringAccountState;
  public utf8Error: boolean;
  //transactions objects
  public ethereumTransaction: IEthereumTransactions;
  public syscoinTransaction: ISyscoinTransactions;
  private readonly authority: object;
  private readonly storage: KeyringStoragePort;
  private readonly vaultPersistence: VaultPersistence;
  private readonly syscoinHardwareSigners: ISyscoinHardwareSigners;

  // Store getter function for accessing Redux state
  private getVaultState: (() => any) | null = null;

  // Method to inject store getter from Pali side
  public setVaultStateGetter = (getter: () => any) => {
    if (typeof getter !== 'function')
      throw new TypeError('Vault state getter must be a function');
    if (this.getVaultState)
      throw new Error('Vault state getter is already bound');
    this.getVaultState = getter;
  };

  // Helper method to get current vault state
  private getVault = () => {
    if (!this.getVaultState) {
      throw new Error(
        'Vault state getter not configured. Call setVaultStateGetter() first.'
      );
    }

    const vault = this.getVaultState();

    // DEFENSIVE CHECK: Ensure vault state is properly structured
    if (!vault) {
      throw new Error(
        'Vault state is undefined. Ensure Redux store is properly initialized with vault state.'
      );
    }

    if (!vault.activeNetwork) {
      throw new Error(
        'Vault state is missing activeNetwork. Ensure vault state is properly initialized before keyring operations.'
      );
    }

    if (!vault.activeAccount) {
      throw new Error(
        'Vault state is missing activeAccount. Ensure vault state is properly initialized before keyring operations.'
      );
    }

    return vault;
  };

  // Helper to get active chain from vault state (replaces this.activeChain)
  private getActiveChain = (): INetworkType => {
    return this.getVault().activeNetwork.kind;
  };

  private accountAddressExists = (
    accounts: Record<string, Record<number, IKeyringAccountState>>,
    address: string,
    caseInsensitive = false
  ): boolean => {
    const expectedAddress = caseInsensitive ? address.toLowerCase() : address;

    return Object.values(accounts || {}).some((accountsByType) =>
      Object.values(accountsByType || {}).some((account) => {
        if (
          account?.paymentSuite === 'regtest-shrincs' &&
          account.xpub?.startsWith('p2mrw1:') &&
          address.startsWith('bcrt1z') &&
          this.getVault().activeNetwork.chainId === 31337 &&
          deriveDescriptorAddress(
            account.xpub,
            this.getVault().activeNetwork
          ) === address
        )
          return true;
        if (!account?.address) return false;

        const accountAddress = caseInsensitive
          ? account.address.toLowerCase()
          : account.address;

        return accountAddress === expectedAddress;
      })
    );
  };

  // Secure session data - using Buffers that can be explicitly cleared
  private sessionPassword: SecureBuffer | null = null;
  private sessionMnemonic: SecureBuffer | null = null; // can be a mnemonic or a zprv, can be changed to a zprv when using an imported wallet
  private privateRecordSessionRevision = 0;
  private readonly shrincsPorts: RegtestShrincsPorts;
  private readonly signP2MRPayment?: import('./payment-p2mr').SignP2MRPayment;
  private sessionLifetime = new AbortController();
  private readonly secretLifetime: 'session' | 'operation';
  private publicSession = false;
  private publicSessionRevision = 0;
  private secretOperation: SecretOperation | undefined;
  readonly #recordAccess = new Set<IPrivateRecordAccess>();
  readonly #recordAccessOwner = Object.freeze({});
  #deviceUnlockRetired = false;
  readonly #sessionOwnership: {
    tracker: SessionOwner;
    token: symbol;
    destroyed?: true;
  };

  constructor(
    binding: KeyringHostBinding,
    hardware: KeyringHardware<TLedger, TTrezor>
  ) {
    const dependencies = takeKeyringHostBinding(binding);
    this.authority = dependencies.authority;
    this.signP2MRPayment = dependencies.signP2MRPayment;
    this.shrincsPorts = {
      requireRegtestShrincsPayment: dependencies.requireRegtestShrincsPayment,
      readPublicShrincsPaymentStatus:
        dependencies.readPublicShrincsPaymentStatus,
      deriveRegtestShrincsPaymentPublicKey:
        dependencies.deriveRegtestShrincsPaymentPublicKey,
      deriveFourShrincsPaymentKeys: dependencies.deriveFourShrincsPaymentKeys,
      signRegtestShrincsPayment: dependencies.signRegtestShrincsPayment,
      signFreshRegtestShrincsPayment:
        dependencies.signFreshRegtestShrincsPayment,
      signReservedPaymentSuccessor: dependencies.signReservedPaymentSuccessor,
      verifyRegtestShrincsPayment: dependencies.verifyRegtestShrincsPayment,
    };
    this.secretLifetime = dependencies.secretLifetime;
    this.#sessionOwnership = {
      tracker: dependencies.sessionOwner,
      token: Symbol(),
    };
    this.storage = dependencies.storage;
    this.vaultPersistence = dependencies.vaultPersistence;
    this.ledgerSigner = hardware.ledgerSigner;
    this.trezorSigner = hardware.trezorSigner;
    this.syscoinHardwareSigners = { ...hardware.syscoinHardwareSigners };
    this.writeUtf8Diagnostic(false);
    this.utf8Error = false;
    this.initialTrezorAccountState = initialActiveTrezorAccountState;
    this.initialLedgerAccountState = initialActiveLedgerAccountState;
    this.syscoinTransaction = this.createSyscoinTransactions();
    this.ethereumTransaction = new EthereumTransactions(
      this.getNetwork,
      this.getDecryptedPrivateKey,
      this.getAccountsState,
      this.ledgerSigner,
      this.trezorSigner,
      this.captureEthereumSigningContext,
      dependencies.captureEvmSubmission
    );
    if (dependencies.deviceUnlock) {
      const { port, receive } = dependencies.deviceUnlock;
      const readVaultPair = this.storage.readDeviceUnlockVaultPair;
      if (typeof readVaultPair !== 'function')
        throw new TypeError(
          'Device unlock requires an atomic vault pair reader'
        );
      receive(
        this.#createDeviceUnlockControls(port, readVaultPair.bind(this.storage))
      );
    }
  }

  private createSyscoinTransactions = () =>
    new SyscoinTransactionsCore(
      this.getSigner,
      this.getReadOnlySigner,
      this.getAccountsState,
      this.syscoinHardwareSigners,
      this.capturePublicWalletContext,
      this.secretLifetime,
      () => {
        if (this.secretLifetime === 'operation' && this.isUnlocked())
          throw new Error('Prepare PSBT before the secret operation');
      }
    );

  #createDeviceUnlockControls(
    port: DeviceUnlockPort,
    readVaultPair: NonNullable<KeyringStoragePort['readDeviceUnlockVaultPair']>
  ): DeviceUnlockControls {
    const readPair = () => readCurrentVaultPair(readVaultPair);

    let pending = false;
    const run = async (
      request: { password: string } | null,
      assertCurrent: () => void
    ): Promise<boolean> => {
      if (pending) throw new Error('Device unlock operation is busy');
      pending = true;
      const assertOwnership = this.#captureSessionGuard(
        'Device unlock session changed'
      );
      const issuing = request !== null;
      const check = () => {
        const result: unknown = assertCurrent();
        if (result !== undefined) {
          // Reject async guards and consume a possible rejected promise.
          if (
            result &&
            (typeof result === 'object' || typeof result === 'function')
          )
            void Promise.resolve(result).catch(() => undefined);
          throw new TypeError(
            'Device unlock guard must return undefined synchronously'
          );
        }
        if (
          this.#deviceUnlockRetired ||
          (!issuing && (this.sessionPassword || this.sessionMnemonic))
        ) {
          throw new Error('Device unlock session changed');
        }
        assertOwnership();
      };
      let key: Uint8Array | undefined;
      try {
        check();
        const pair = await readPair();
        check();
        if (!pair) return false;
        const checkPair = async (requireLiveOwner = true) => {
          const current = await readPair();
          if (requireLiveOwner) check();
          if (
            current?.pairFingerprint !== pair.pairFingerprint ||
            current.vault !== pair.vault ||
            current.salt !== pair.salt
          ) {
            throw new Error('Device unlock vault changed');
          }
        };
        if (request) {
          key = this.hexToBytes(
            await this.deriveStoredSessionKey(request.password, {
              salt: pair.salt,
            })
          );
        } else {
          const credential = await port.readCredential(pair.pairFingerprint);
          key = credential?.key;
          check();
          if (credential?.pairFingerprint !== pair.pairFingerprint)
            return false;
        }
        check();
        if (!(key instanceof Uint8Array) || key.length !== 32) return false;
        const keyHex = Buffer.from(
          key.buffer,
          key.byteOffset,
          key.byteLength
        ).toString('hex');
        let payload: unknown;
        try {
          payload = await decryptCurrentVault(pair.vault, keyHex);
        } catch (error) {
          if (!(error instanceof VaultAuthenticationError)) throw error;
          // Preserve a definitive wrong-password result for host accounting
          // even if enrollment was cancelled. The pair must still match and
          // this branch never installs a session or writes a credential.
          await checkPair(!issuing);
          if (!issuing) check();
          return false;
        }
        check();
        const mnemonic =
          payload && typeof payload === 'object'
            ? Object.getOwnPropertyDescriptor(payload, 'mnemonic')?.value
            : undefined;
        if (typeof mnemonic !== 'string' || !this.isSeedValid(mnemonic)) {
          throw new Error('Invalid device unlock vault payload');
        }
        await checkPair();
        check();
        if (request) {
          const result: unknown = await port.writeCredential(
            Object.freeze({ pairFingerprint: pair.pairFingerprint, key }),
            check
          );
          if (result !== undefined)
            throw new Error(
              'Device unlock credential write was not acknowledged'
            );
          await checkPair();
          check();
        } else {
          if (this.#finishUnlock().needsAccountCreation) return false;
          this.clearRecordAccess();
          this.#installVaultSession(mnemonic, keyHex, check);
          if (this.secretLifetime === 'operation') {
            this.publicSession = true;
            this.publicSessionRevision++;
            this.clearSecretMaterial(true);
          }
        }
        return true;
      } finally {
        if (key instanceof Uint8Array) key.fill(0);
        pending = false;
      }
    };
    return Object.freeze({
      issue: (password, assertCurrent) => {
        if (typeof password !== 'string' || !password)
          return Promise.reject(new TypeError('Wallet password is required'));
        return run({ password }, assertCurrent);
      },
      resume: (assertCurrent) => run(null, assertCurrent),
    });
  }

  private requireLedgerSigner = (): KeyringLedgerSigner => {
    if (!this.ledgerSigner)
      throw createHardwareSignerUnavailableError('Ledger');
    return this.ledgerSigner;
  };

  private requireTrezorSigner = (): KeyringTrezorSigner => {
    if (!this.trezorSigner)
      throw createHardwareSignerUnavailableError('Trezor');
    return this.trezorSigner;
  };

  // Convenience method for complete setup after construction
  public async initialize(
    seed: string,
    password: string,
    network?: INetwork
  ): Promise<IKeyringAccountState> {
    // Set the network if provided (this is crucial for proper address derivation)
    if (network) {
      await this.setSignerNetwork(network);
    }

    // Use the new secure initialization method (eliminates temporary plaintext storage)
    const account = await this.initializeWalletSecurely(seed, password);

    // NOTE: Active account management is now handled by vault state/Redux
    // No need to explicitly set active account - it's managed externally

    return account;
  }

  // ===================================== PUBLIC METHODS - KEYRING MANAGER FOR HD - SYS ALL ===================================== //

  public validateAccountType = (account: IKeyringAccountState) => {
    return account.isImported === true
      ? KeyringAccountType.Imported
      : KeyringAccountType.HDAccount;
  };

  public isUnlocked = () =>
    !!this.sessionPassword &&
    !this.sessionPassword.isCleared() &&
    (this.secretLifetime === 'session' ||
      (!!this.secretOperation?.active && this.secretOperation.working));

  /** Public authenticated account context is independent of decrypted key availability. */
  public hasPublicSession = () => {
    return this.secretLifetime === 'session'
      ? this.isUnlocked()
      : this.publicSession &&
          this.#sessionOwnership.tracker.current ===
            this.#sessionOwnership.token;
  };

  #capturePublicSessionGuard(): () => void {
    const assertOwner = this.#captureSessionGuard();
    const revision = this.publicSessionRevision;
    const check = () => {
      if (this.secretLifetime === 'session') {
        assertOwner();
        if (!this.sessionPassword || this.sessionPassword.isCleared())
          throw new Error('Wallet unlock session changed');
      } else if (
        !this.publicSession ||
        this.publicSessionRevision !== revision ||
        this.#sessionOwnership.tracker.current !== this.#sessionOwnership.token
      ) {
        throw new Error('Wallet public session changed');
      }
    };
    check();
    return check;
  }

  public capturePublicSessionGuard(): () => void {
    return this.#capturePublicSessionGuard();
  }

  private assertSecretAccess(): void {
    if (this.secretLifetime === 'session') return;
    const operation = this.secretOperation;
    if (!operation?.active || !operation.working)
      throw new Error('A secret operation is required');
    operation.assertCurrent();
  }

  private clearSecretMaterial(keepPublicSession: boolean): void {
    this.retireSessionLifetime();
    this.sessionPassword?.clear();
    this.sessionPassword = null;
    this.sessionMnemonic?.clear();
    this.sessionMnemonic = null;
    const ownership = this.#sessionOwnership;
    if (!keepPublicSession && ownership.tracker.current === ownership.token) {
      ownership.tracker.current = undefined;
      ownership.tracker.epoch++;
    }
  }

  /** The SDK returns only the work result, never its credential or secret lease. */
  public async withSecretOperation<T>(
    credential: SecretOperationCredentialPort,
    options: SecretOperationOptions,
    work: (secret: string) => T | Promise<T>
  ): Promise<T> {
    if (this.secretLifetime !== 'operation')
      throw new Error('Operation secret policy is required');
    if (this.secretOperation) throw new Error('Secret operation is busy');
    if (
      !credential ||
      typeof credential.withSecret !== 'function' ||
      typeof work !== 'function' ||
      !options ||
      typeof options.assertCurrent !== 'function' ||
      !options.signal ||
      typeof options.signal.addEventListener !== 'function'
    )
      throw new TypeError('Invalid secret operation');
    let publicGuard = this.hasPublicSession()
      ? this.#capturePublicSessionGuard()
      : undefined;
    const initialGuard = publicGuard ? undefined : this.#captureSessionGuard();
    const authority = captureHardwareTransactionAuthority(options);
    const withSecret = credential.withSecret.bind(credential);
    if (this.secretOperation) throw new Error('Secret operation is busy');
    const operation: SecretOperation = {
      active: true,
      working: false,
      assertCurrent: () => {
        if (
          !operation.active ||
          this.secretOperation !== operation ||
          authority.signal.aborted
        )
          throw new Error('Secret operation cancelled');
        (publicGuard ?? initialGuard)!();
        authority.assertCurrent();
        (publicGuard ?? initialGuard)!();
      },
    };
    this.secretOperation = operation;
    let entered = false,
      completed = false,
      succeeded = false,
      createdPublicRevision: number | undefined,
      result!: T;
    let pending: Promise<void> | undefined;
    const retire = () => {
      operation.active = false;
      if (this.secretOperation === operation)
        this.clearSecretMaterial(this.hasPublicSession());
    };
    authority.signal.addEventListener('abort', retire, { once: true });
    try {
      operation.assertCurrent();
      await withSecret(operation.assertCurrent, (secret) => {
        if (entered) {
          const rejected = Promise.reject(
            new Error('Secret credential was already consumed')
          );
          void rejected.catch(() => undefined);
          return rejected;
        }
        entered = true;
        pending = (async () => {
          try {
            operation.assertCurrent();
            if (typeof secret !== 'string' || !secret)
              throw new TypeError('Invalid secret credential');
            const authenticated = await this.unlockSession(secret);
            if (
              !operation.active ||
              this.secretOperation !== operation ||
              authority.signal.aborted
            )
              throw new Error('Secret operation cancelled');
            authority.assertCurrent();
            if (!authenticated.canLogin)
              throw new Error('Invalid secret credential');
            if (!publicGuard) {
              this.#assertSessionOwner();
              if (!this.sessionPassword || this.sessionPassword.isCleared())
                throw new Error('Secret operation cancelled');
              this.publicSession = true;
              createdPublicRevision = ++this.publicSessionRevision;
              publicGuard = this.capturePublicSessionGuard();
            }
            operation.assertCurrent();
            operation.working = true;
            result = await work(secret);
            operation.assertCurrent();
            completed = true;
          } finally {
            operation.working = false;
            if (this.secretOperation === operation)
              this.clearSecretMaterial(this.hasPublicSession());
          }
        })();
        void pending.catch(() => undefined);
        return pending;
      });
      if (pending) await pending;
      operation.assertCurrent();
      if (!entered || !completed)
        throw new Error('Secret credential was not consumed');
      succeeded = true;
      return result;
    } finally {
      if (
        !succeeded &&
        createdPublicRevision !== undefined &&
        this.publicSessionRevision === createdPublicRevision &&
        this.hasPublicSession()
      ) {
        this.clearRecordAccess();
        this.publicSession = false;
        this.publicSessionRevision++;
      }
      retire();
      authority.signal.removeEventListener('abort', retire);
      if (this.secretOperation === operation) this.secretOperation = undefined;
    }
  }

  /** Seal a host-validated immutable public manifest from a currently authorized secret session. */
  public async createPublicSessionCheckpoint(
    input: PublicSessionCheckpointRequest,
    wrappingKey: Uint8Array,
    assertCurrent: () => void
  ): Promise<IEncryptedPrivateRecord> {
    this.assertSecretAccess();
    const request = capturePublicSessionRequest(input);
    const session = this.privateRecordSession();
    const password = this.sessionPassword;
    const readPair = this.storage.readDeviceUnlockVaultPair;
    if (!password || typeof readPair !== 'function') {
      session.secret.fill(0);
      throw new Error('Public session requires atomic wallet storage');
    }
    const check = () => {
      this.assertSecretAccess();
      session.assertCurrent();
      assertHardwareOperationCurrent(assertCurrent);
      this.assertSecretAccess();
      session.assertCurrent();
    };
    let wrappingSecret: Uint8Array | undefined,
      vaultKey: Uint8Array | undefined,
      passwordKey: Uint8Array | undefined;
    try {
      wrappingSecret = capturePublicSessionKey(wrappingKey);
      check();
      const pair = await readCurrentVaultPair(readPair.bind(this.storage));
      check();
      if (!pair) throw new Error('Public session wallet is unavailable');
      vaultKey = this.hexToBytes(password.toString());
      let difference = vaultKey.length ^ wrappingSecret.length;
      for (let index = 0; index < wrappingSecret.length; index++)
        difference |= wrappingSecret[index] ^ (vaultKey[index] ?? 0);
      if (difference === 0)
        throw new Error(
          'Public session key must be independent of the vault key'
        );
      // Catch direct reuse of a 32-byte UTF-8 wallet password as well. Random
      // wrapping bytes normally fail strict decoding and need no extra KDF.
      // This detects known credential reuse, not arbitrary key provenance.
      let candidatePassword: string | undefined;
      try {
        candidatePassword = new TextDecoder('utf-8', {
          fatal: true,
          ignoreBOM: true,
        }).decode(wrappingSecret);
      } catch {
        // A binary public-view key is expected and does not need decoding.
      }
      if (candidatePassword !== undefined) {
        passwordKey = this.hexToBytes(
          await this.deriveStoredSessionKey(candidatePassword, {
            salt: pair.salt,
          })
        );
        check();
        let passwordDifference = vaultKey.length ^ passwordKey.length;
        for (let index = 0; index < passwordKey.length; index++)
          passwordDifference |= passwordKey[index] ^ (vaultKey[index] ?? 0);
        passwordKey.fill(0);
        passwordKey = undefined;
        if (passwordDifference === 0)
          throw new Error(
            'Public session key must be independent of the vault password'
          );
      }
      vaultKey.fill(0);
      vaultKey = undefined;
      // A checkpoint must never attest a different pair using an old live root.
      const payload = await decryptCurrentVault(
        pair.vault,
        password.toString()
      );
      check();
      if (
        !payload ||
        typeof payload !== 'object' ||
        Object.getOwnPropertyDescriptor(payload, 'mnemonic')?.value?.normalize(
          'NFKD'
        ) !== new TextDecoder().decode(session.secret)
      )
        throw new Error('Public session wallet changed');
      const digest = await publicSessionStateDigest(request.publicState, check);
      const checkpoint = await sealPublicRecordCheckpoint(
        session.secret,
        wrappingSecret,
        {
          walletBindingId: request.walletBindingId,
          pairFingerprint: pair.pairFingerprint,
          stateDigest: digest,
          domains: request.recordDomains,
        },
        check
      );
      const current = await readCurrentVaultPair(readPair.bind(this.storage));
      check();
      if (
        !current ||
        current.vault !== pair.vault ||
        current.salt !== pair.salt ||
        current.pairFingerprint !== pair.pairFingerprint
      )
        throw new Error('Public session wallet changed');
      return checkpoint;
    } finally {
      session.secret.fill(0);
      wrappingSecret?.fill(0);
      vaultKey?.fill(0);
      passwordKey?.fill(0);
      request.publicState.fill(0);
    }
  }

  /** Restore only authenticated public state and record keys. Never decrypts the vault. */
  public async restorePublicSession<T>(
    credential: PublicSessionCredentialPort,
    input: PublicSessionRestoreRequest,
    options: SecretOperationOptions,
    work: (authenticatedPublicState: Uint8Array) => T | Promise<T>
  ): Promise<T> {
    if (this.secretLifetime !== 'operation')
      throw new Error('Operation secret policy is required');
    // Capture cancellation before any caller-controlled property or guard runs.
    const initialGuard = this.#captureSessionGuard();
    initialGuard();
    if (this.secretOperation || this.hasPublicSession() || this.isUnlocked())
      throw new Error('Public session restore requires a locked wallet');
    if (
      !credential ||
      typeof credential.withKey !== 'function' ||
      typeof work !== 'function'
    )
      throw new TypeError('Invalid public session restore');
    const readPair = this.storage.readDeviceUnlockVaultPair;
    if (typeof readPair !== 'function')
      throw new Error('Public session requires atomic wallet storage');
    const withKey = credential.withKey.bind(credential);
    const request = capturePublicSessionRequest(input);
    const checkpoint = capturePublicSessionCheckpoint(input);
    const authority = captureHardwareTransactionAuthority(options);
    initialGuard();
    // A reentrant host guard may have admitted a different operation.
    if (this.secretOperation || this.hasPublicSession() || this.isUnlocked())
      throw new Error('Public session restore requires a locked wallet');
    let publicGuard: (() => void) | undefined;
    const operation: SecretOperation = {
      active: true,
      working: false,
      assertCurrent: () => {
        if (
          !operation.active ||
          this.secretOperation !== operation ||
          authority.signal.aborted
        )
          throw new Error('Public session restore cancelled');
        (publicGuard ?? initialGuard)();
        authority.assertCurrent();
        if (
          !operation.active ||
          this.secretOperation !== operation ||
          authority.signal.aborted
        )
          throw new Error('Public session restore cancelled');
        (publicGuard ?? initialGuard)();
      },
    };
    const check = operation.assertCurrent;
    let restored: IPrivateRecordAccess | undefined;
    let succeeded = false,
      entered = false,
      completed = false;
    let pending: Promise<void> | undefined, result!: T;
    const retire = () => {
      operation.active = false;
      if (this.secretOperation !== operation) return;
      this.clearRecordAccess();
      this.publicSession = false;
      this.publicSessionRevision++;
      this.clearSecretMaterial(false);
    };
    this.secretOperation = operation;
    authority.signal.addEventListener('abort', retire, { once: true });
    try {
      check();
      const pair = await readCurrentVaultPair(readPair.bind(this.storage));
      check();
      if (!pair) throw new Error('Public session wallet is unavailable');
      const checkPair = async () => {
        const current = await readCurrentVaultPair(readPair.bind(this.storage));
        check();
        if (
          !current ||
          current.vault !== pair.vault ||
          current.salt !== pair.salt ||
          current.pairFingerprint !== pair.pairFingerprint
        )
          throw new Error('Public session wallet changed');
      };
      const digest = await publicSessionStateDigest(request.publicState, check);
      await withKey(check, (key) => {
        if (entered) {
          const rejected = Promise.reject(
            new Error('Public session credential was already consumed')
          );
          void rejected.catch(() => undefined);
          return rejected;
        }
        entered = true;
        pending = (async () => {
          let wrappingSecret: Uint8Array | undefined;
          try {
            wrappingSecret = capturePublicSessionKey(key);
            check();
            restored = await restorePublicRecordCheckpoint(
              wrappingSecret,
              checkpoint,
              {
                walletBindingId: request.walletBindingId,
                pairFingerprint: pair.pairFingerprint,
                stateDigest: digest,
                domains: request.recordDomains,
              },
              () => (publicGuard ? publicGuard() : check()),
              this.#recordAccessOwner
            );
            wrappingSecret.fill(0);
            wrappingSecret = undefined;
            await checkPair();
            this.clearRecordAccess();
            this.publicSession = true;
            this.publicSessionRevision++;
            this.#sessionOwnership.tracker.current =
              this.#sessionOwnership.token;
            this.#sessionOwnership.tracker.epoch++;
            publicGuard = this.#capturePublicSessionGuard();
            this.#recordAccess.add(restored);
            check();
            // Recreate only the public transaction wrapper retired by lockWallet.
            this.syscoinTransaction = this.createSyscoinTransactions();
            result = await work(request.publicState);
            check();
            await checkPair();
            completed = true;
          } finally {
            wrappingSecret?.fill(0);
          }
        })();
        void pending.catch(() => undefined);
        return pending;
      });
      if (pending) await pending;
      check();
      if (!entered || !completed)
        throw new Error('Public session credential was not consumed');
      succeeded = true;
      return result;
    } finally {
      authority.signal.removeEventListener('abort', retire);
      request.publicState.fill(0);
      if (!succeeded) {
        restored?.dispose();
        retire();
      } else {
        operation.active = false;
        this.clearSecretMaterial(true);
      }
      if (this.secretOperation === operation) this.secretOperation = undefined;
    }
  }

  public async unlock(
    password: string
  ): Promise<{ canLogin: boolean; needsAccountCreation?: boolean }> {
    if (this.secretLifetime === 'session') return this.unlockSession(password);
    if (this.secretOperation) throw new Error('Secret operation is busy');
    const operation: SecretOperation = {
      active: true,
      working: false,
      assertCurrent: this.#captureSessionGuard(),
    };
    this.secretOperation = operation;
    try {
      const result = await this.unlockSession(password);
      if (result.canLogin) {
        this.clearRecordAccess();
        this.publicSession = true;
        this.publicSessionRevision++;
      }
      return result;
    } finally {
      operation.active = false;
      this.clearSecretMaterial(this.publicSession);
      if (this.secretOperation === operation) this.secretOperation = undefined;
    }
  }

  /** Capture wallet-session authority without binding an account or network. */
  public captureUnlockedSessionGuard(): () => void {
    const assertOwner = this.#captureSessionGuard();
    const assertCurrent = () => {
      assertOwner();
      if (!this.isUnlocked()) throw new Error('Wallet unlock session changed');
    };
    assertCurrent();
    return assertCurrent;
  }

  public lockWallet = async () => {
    this.clearRecordAccess();
    this.publicSession = false;
    this.publicSessionRevision++;
    if (this.secretOperation) this.secretOperation.active = false;
    this.clearSecretMaterial(false);

    // Clear transaction handlers that may hold HD signers
    if (this.syscoinTransaction) {
      // Replace with empty object to clear references
      this.syscoinTransaction = {} as ISyscoinTransactions;
    }
    // NOTE: We intentionally don't clear ethereumTransaction here because
    // polling needs the web3Provider even when the wallet is locked.

    // Clean up hardware wallet connections (await to ensure HID is released)
    if (this.ledgerSigner) {
      try {
        await this.ledgerSigner.destroy();
      } catch (_) {
        // ignore
      }
    }
    if (this.trezorSigner) {
      try {
        await this.trezorSigner.destroy();
      } catch (_) {
        // ignore
      }
    }
  };

  /** Retire hardware before preparing a synchronous, one-use session move. */
  public prepareSessionTransfer = async (
    targetKeyring: KeyringCore,
    assertCurrent: () => void
  ): Promise<PreparedSessionTransfer> => {
    const publicOnly = this.secretLifetime === 'operation';
    if (publicOnly && this.secretOperation)
      throw new Error('Secret operation is busy');
    if (publicOnly ? !this.hasPublicSession() : !this.isUnlocked()) {
      throw new Error('Source keyring must be unlocked to transfer session');
    }

    // Cross-wallet transfers must fail before either keyring's buffers change.
    if (
      !(targetKeyring instanceof KeyringCore) ||
      targetKeyring.authority !== this.authority ||
      targetKeyring.secretLifetime !== this.secretLifetime ||
      targetKeyring.storage !== this.storage ||
      targetKeyring.vaultPersistence !== this.vaultPersistence ||
      targetKeyring.#sessionOwnership.tracker !== this.#sessionOwnership.tracker
    ) {
      throw new Error(
        'Cannot transfer session between different wallet authorities'
      );
    }
    const sourceGuard = publicOnly
      ? this.#capturePublicSessionGuard()
      : this.#captureSessionGuard();
    const targetRevision = targetKeyring.privateRecordSessionRevision;
    const ledger = this.ledgerSigner;
    const trezor = this.trezorSigner;
    const retirementChecks: (() => void)[] = [];
    const checkOwnership = () => {
      sourceGuard();
      if (
        (publicOnly &&
          (this.secretOperation || targetKeyring.secretOperation)) ||
        (publicOnly
          ? !this.hasPublicSession()
          : !this.isUnlocked() || !this.sessionMnemonic) ||
        this.ledgerSigner !== ledger ||
        this.trezorSigner !== trezor ||
        targetKeyring.#sessionOwnership.destroyed ||
        targetKeyring.privateRecordSessionRevision !== targetRevision
      )
        throw new Error('Wallet session changed during transfer preparation');
    };
    const check = () => {
      checkOwnership();
      assertHardwareOperationCurrent(assertCurrent);
      for (const assertRetired of retirementChecks)
        assertHardwareOperationCurrent(assertRetired);
      checkOwnership();
    };
    check();
    if (targetKeyring !== this) {
      const signals = [
        this.sessionLifetime.signal,
        targetKeyring.sessionLifetime.signal,
      ];
      let cancel!: () => void;
      const cancelled = new Promise<never>((_resolve, reject) => {
        cancel = () =>
          reject(
            new Error('Wallet session changed during transfer preparation')
          );
        for (const signal of signals)
          signal.addEventListener('abort', cancel, { once: true });
      });
      const signers = [ledger, trezor].filter(
        (signer): signer is NonNullable<TLedger | TTrezor> =>
          signer !== undefined
      );
      const retirement = Promise.allSettled(
        signers.map((signer) => Promise.resolve().then(() => signer.retire()))
      ).then((results) => {
        for (const result of results) {
          if (result.status === 'rejected') throw result.reason;
          retirementChecks.push(result.value);
        }
      });
      try {
        await Promise.race([retirement, cancelled]);
      } finally {
        for (const signal of signals)
          signal.removeEventListener('abort', cancel);
      }
      check();
    }
    let consumed = false;
    return Object.freeze({
      transfer: () => {
        if (consumed) throw new Error('Session transfer has already been used');
        consumed = true;
        check();
        if (targetKeyring === this) return;
        if (publicOnly) {
          const sourceRecords = [...this.#recordAccess].filter((access) =>
            privateRecordAccessCanTransfer(access, this.#recordAccessOwner)
          );
          const retiringRecords = [...this.#recordAccess].filter(
            (access) => !sourceRecords.includes(access)
          );
          targetKeyring.clearRecordAccess();
          // No facade is delivered until the synchronous authority move is complete.
          const targetOwner: { guard?: () => void } = {};
          const movedRecords = sourceRecords.map((access) =>
            transferPrivateRecordAccess(
              access,
              this.#recordAccessOwner,
              targetKeyring.#recordAccessOwner,
              () => {
                if (!targetOwner.guard)
                  throw new Error('Record access transfer is incomplete');
                targetOwner.guard();
              }
            )
          );
          for (const access of retiringRecords) access.dispose();
          this.#recordAccess.clear();
          this.publicSession = false;
          this.publicSessionRevision++;
          targetKeyring.publicSession = true;
          targetKeyring.publicSessionRevision++;
          this.#sessionOwnership.tracker.current =
            targetKeyring.#sessionOwnership.token;
          this.#sessionOwnership.tracker.epoch++;
          targetOwner.guard = targetKeyring.#capturePublicSessionGuard();
          for (const access of movedRecords)
            targetKeyring.#recordAccess.add(access);
        } else {
          targetKeyring.#acceptSessionFrom(this);
          this.retireSessionLifetime();
          // Move the original SecureBuffers without copying their contents.
          this.sessionPassword = null;
          this.sessionMnemonic = null;
        }
        this.#deviceUnlockRetired = true;
      },
    });
  };

  private retireSessionLifetime(): void {
    this.privateRecordSessionRevision++;
    this.sessionLifetime.abort();
    this.sessionLifetime = new AbortController();
  }

  // The checked transfer path never dispatches through a public host receiver.
  #acceptSessionFrom(source: KeyringCore): void {
    if (
      source.authority !== this.authority ||
      source.storage !== this.storage ||
      source.vaultPersistence !== this.vaultPersistence ||
      source.#sessionOwnership.tracker !== this.#sessionOwnership.tracker
    ) {
      throw new Error(
        'Cannot transfer session between different wallet authorities'
      );
    }
    if (!source.sessionPassword || !source.sessionMnemonic) {
      throw new Error('Session data is missing during transfer');
    }
    this.#replaceSessionBuffers(
      source.sessionPassword,
      source.sessionMnemonic,
      source.#sessionOwnership.token
    );
  }

  #assertSessionOwner(sourceToken?: symbol): void {
    const ownership = this.#sessionOwnership;
    if (ownership.destroyed) throw new Error('Wallet keyring was destroyed');

    const owner = ownership.tracker.current;
    if (
      sourceToken === undefined
        ? owner !== undefined && owner !== ownership.token
        : owner !== sourceToken
    ) {
      throw new Error('Wallet session is owned by another keyring');
    }
  }

  #captureSessionGuard(message = 'Wallet unlock session changed') {
    const ownership = this.#sessionOwnership;
    const revision = this.privateRecordSessionRevision;
    const epoch = ownership.tracker.epoch;
    return () => {
      if (this.privateRecordSessionRevision !== revision)
        throw new Error(message);
      this.#assertSessionOwner();
      if (ownership.tracker.epoch !== epoch) throw new Error(message);
    };
  }

  #replaceSessionBuffers(
    sessionPassword: SecureBuffer,
    sessionMnemonic: SecureBuffer,
    sourceToken?: symbol
  ): void {
    this.#assertSessionOwner(sourceToken);
    this.retireSessionLifetime();
    // Clear any existing data first
    if (this.sessionPassword) {
      this.sessionPassword.clear();
    }
    if (this.sessionMnemonic) {
      this.sessionMnemonic.clear();
    }

    // Take ownership of the actual SecureBuffer objects
    // No copying - these are the original objects
    this.sessionPassword = sessionPassword;
    this.sessionMnemonic = sessionMnemonic;
    const ownership = this.#sessionOwnership;
    ownership.tracker.current = ownership.token;
    ownership.tracker.epoch++;
  }

  public addNewAccount = async (
    label?: string,
    options?: { legacySyscoin?: true }
  ): Promise<IKeyringAccountState> => {
    // Check if wallet is unlocked
    if (!this.isUnlocked()) {
      throw new Error('Wallet must be unlocked to add new accounts');
    }

    // addNewAccount should only create accounts from the main seed
    // For importing accounts (including zprvs), use importAccount
    if (this.getActiveChain() === INetworkType.Syscoin) {
      return await this.addNewAccountToSyscoinChain(
        label,
        options?.legacySyscoin
      );
    } else {
      // EVM chainType
      return await this.addNewAccountToEth(label);
    }
  };

  public createSmartAccount = async ({
    address,
    deriveAccount,
    label,
    metadata,
  }: ICreateSmartAccountParams): Promise<IKeyringAccountState> => {
    const vault = this.getVault();
    const { accounts } = vault;

    const smartAccounts = accounts[KeyringAccountType.SmartAccount] || {};
    const nextId = this.getNextAccountId(smartAccounts);
    const derived = deriveAccount
      ? await deriveAccount(nextId)
      : { address, metadata };
    if (!derived.address) {
      throw new Error('Smart account address is required');
    }

    if (this.accountAddressExists(accounts, derived.address, true)) {
      throw new Error('Account already exists on your Wallet.');
    }

    return {
      address: derived.address,
      balances: {
        [INetworkType.Syscoin]: 0,
        [INetworkType.Ethereum]: 0,
      },
      id: nextId,
      isImported: false,
      isLedgerWallet: false,
      isSmartAccount: true,
      isTrezorWallet: false,
      label: label || `Smart Account ${nextId + 1}`,
      smartAccount: derived.metadata,
      xprv: '',
      xpub: derived.address,
    };
  };

  /**
   * Returns canLogin:false only when the first vault authentication fails.
   * Storage, platform and session restoration failures reject so callers do
   * not charge a failed password attempt for an operational error.
   */
  private async unlockSession(password: string): Promise<{
    canLogin: boolean;
    needsAccountCreation?: boolean;
  }> {
    let assertCurrent = this.#captureSessionGuard();
    let authenticated = false;
    try {
      assertCurrent();
      const vaultKeys = await this.storage.get('vault-keys');

      if (!vaultKeys) {
        assertCurrent();
        throw new Error(
          'Vault keys not found. Reload the wallet and try again.'
        );
      }
      // v4: Validate password by deriving the session key once and decrypting the vault with it.
      // This avoids an extra KDF pass just for a stored verifier.
      const { salt } = vaultKeys;
      const readVaultPair = this.storage.readDeviceUnlockVaultPair;
      const accountingSalt = readVaultPair
        ? currentVaultSalt(vaultKeys)
        : undefined;
      // Permit only an authenticated negative verdict for the same atomic
      // pair after cancellation. Legacy migration and positive results stay guarded.
      if (accountingSalt === undefined) assertCurrent();

      // Derive session encryption key (in-memory only) used to encrypt/decrypt xprv fields
      // IMPORTANT: This MUST NOT be the same value as the stored verifier above.
      let sessionPasswordKey = await this.deriveStoredSessionKey(
        password,
        accountingSalt === undefined ? vaultKeys : { salt: accountingSalt }
      );
      if (accountingSalt === undefined) assertCurrent();
      // Handle migration from old vault format with currentSessionSalt
      if (vaultKeys.currentSessionSalt) {
        console.log(
          '[KeyringManager] Detected old vault format, handling session migration...'
        );

        // The old format used currentSessionSalt for session data encryption
        // We need to use it temporarily to decrypt the mnemonic correctly
        const oldSessionPassword = this.encryptSHA512(
          password,
          vaultKeys.currentSessionSalt
        );

        // v3 CBC vaults use the raw password; migrated GCM vaults use the
        // derived key. Selecting by stored format also permits a safe retry
        // if the vault write succeeded but the metadata write was interrupted.
        const { mnemonic } = await this.vaultPersistence.getDecryptedVault(
          sessionPasswordKey,
          password
        );
        assertCurrent();
        authenticated = true;

        let decryptedMnemonic = mnemonic;
        if (
          !isValidVaultSecret(decryptedMnemonic) &&
          typeof mnemonic === 'string'
        ) {
          for (const legacyKey of [password, oldSessionPassword]) {
            try {
              const candidate = CryptoJS.AES.decrypt(
                mnemonic,
                legacyKey
              ).toString(CryptoJS.enc.Utf8);
              if (isValidVaultSecret(candidate)) {
                decryptedMnemonic = candidate;
                break;
              }
            } catch (error) {
              if (error?.message !== 'Malformed UTF-8 data') throw error;
            }
          }
        }
        if (!isValidVaultSecret(decryptedMnemonic)) {
          throw new Error(
            'Legacy vault secret could not be recovered. Existing vault preserved.'
          );
        }

        // Do not change either stored record until a valid secret is recovered.
        await this.vaultPersistence.setEncryptedVault(
          { mnemonic: decryptedMnemonic },
          sessionPasswordKey,
          undefined,
          assertCurrent
        );
        assertCurrent();
        console.log('[KeyringManager] Vault mnemonic format normalized');

        // Remove currentSessionSalt from vault-keys (v4 keeps only the salt on disk)
        const migratedVaultKeys = {
          salt: vaultKeys.salt,
        };
        assertCurrent();
        await this.storage.set('vault-keys', migratedVaultKeys);
        assertCurrent();
        console.log('[KeyringManager] Old vault format migration completed');
      }

      // v4 vault is encrypted with the derived session password key (PBKDF2 output).
      // If the password is wrong, this will throw and we return canLogin:false below.
      let decryptedVault: any;
      let legacyProfile = vaultKeys.keyDerivation === LEGACY_ENCRYPTION_KDF;
      try {
        decryptedVault = await this.vaultPersistence.getDecryptedVault(
          sessionPasswordKey
        );
      } catch (error) {
        const matchesRefusedVault =
          accountingSalt === undefined
            ? undefined
            : currentVaultRefusals.get(error);
        if (matchesRefusedVault && readVaultPair) {
          const pair = await readCurrentVaultPair(
            readVaultPair.bind(this.storage)
          ).catch((readError: unknown) => {
            // A storage rejection cannot attest to password authentication.
            if (readError instanceof VaultAuthenticationError)
              throw new Error('Wallet unlock vault read failed');
            throw readError;
          });
          if (
            !pair ||
            !matchesRefusedVault(pair.vault) ||
            pair.salt !== accountingSalt
          )
            throw new Error('Wallet unlock vault changed');
          // This exact negative result has no session authority. Keep it
          // available for the host counter even if its owner just retired.
          return { canLogin: false };
        }
        assertCurrent();
        // Only the historical CBC fallback used the 20k key without metadata.
        // Never try it for GCM, malformed records, or platform/storage failures.
        const rawVault =
          error instanceof VaultAuthenticationError &&
          !vaultKeys.keyDerivation &&
          !vaultKeys.currentSessionSalt
            ? await this.storage.get('vault')
            : undefined;
        assertCurrent();
        if (typeof rawVault !== 'string' || rawVault.trim().startsWith('{')) {
          throw error;
        }
        const legacyKey = await this.deriveLegacySessionKey(password, salt);
        assertCurrent();
        decryptedVault = await this.vaultPersistence.getDecryptedVault(
          legacyKey
        );
        assertCurrent();
        authenticated = true;
        sessionPasswordKey = legacyKey;
        // Keep the historical account wrapping key. Persist its profile before
        // GCM rewrapping so either interrupted write remains recoverable.
        const migratedVaultKeys = {
          ...vaultKeys,
          keyDerivation: LEGACY_ENCRYPTION_KDF,
        };
        assertCurrent();
        await this.storage.set('vault-keys', migratedVaultKeys);
        assertCurrent();
        legacyProfile = true;
      }
      assertCurrent();
      authenticated = true;
      if (legacyProfile && this.hasWebCrypto()) {
        const storedVault = await this.storage.get('vault');
        assertCurrent();
        if (
          typeof storedVault === 'string' &&
          !storedVault.trim().startsWith('{')
        ) {
          // A failed earlier rewrap can leave the authenticated profile plus
          // CBC. Retry that write without changing the account wrapping key.
          await this.vaultPersistence.setEncryptedVault(
            decryptedVault,
            sessionPasswordKey,
            undefined,
            assertCurrent
          );
          assertCurrent();
        }
      }

      // If session data missing or corrupted, recreate from vault
      if (!this.sessionMnemonic) {
        assertCurrent = await this.#recreateSessionFromVault(
          sessionPasswordKey,
          assertCurrent
        );
        assertCurrent();
        console.log('[KeyringManager] Session data recreated from vault');
      }

      assertCurrent();
      const result = this.#finishUnlock();
      assertCurrent();
      return result;
    } catch (error) {
      // A superseded attempt must not report authentication or clear its winner.
      assertCurrent();
      if (!authenticated && error instanceof VaultAuthenticationError) {
        return { canLogin: false };
      }
      if (authenticated) {
        // lockWallet clears secret buffers synchronously; hardware cleanup
        // is best effort and must not hide the original operational error.
        void this.lockWallet().catch(() => undefined);
      }
      throw error;
    }
  }

  #finishUnlock(): { canLogin: true; needsAccountCreation?: boolean } {
    // Re-initialize syscoin transaction handler if it was cleared on lock.
    // `lockWallet()` intentionally replaces it with a plain object to drop signer references,
    // so we must restore the real class instance on unlock.
    if (
      !this.syscoinTransaction ||
      typeof (this.syscoinTransaction as any).getRecommendedFee !== 'function'
    ) {
      this.syscoinTransaction = this.createSyscoinTransactions();
    }

    // NOTE: Active account management is now handled by vault state/Redux
    // No need to explicitly set active account after unlock - it's managed externally
    const vault = this.getVault();
    if (vault.activeAccount?.id !== undefined && vault.activeAccount?.type) {
      // Check if the active account actually exists in the accounts map
      const accountType = vault.activeAccount.type;
      const accountId = vault.activeAccount.id;
      const accountExists = vault.accounts?.[accountType]?.[accountId];

      if (!accountExists) {
        console.log(
          `[KeyringManager] Active account ${accountType}:${accountId} not found in accounts map. This may indicate a migration from old vault format.`
        );
        // Signal that accounts need to be created after migration
        return {
          canLogin: true,
          needsAccountCreation: true,
        };
      }

      console.log(
        `[KeyringManager] Active account ${vault.activeAccount.id} available after unlock`
      );
    }

    return {
      canLogin: true,
    };
  }

  private getActiveUtxoAddressAccount = (
    id: number,
    ownedRead: SyscoinOwnedReadOptions
  ) => {
    const captured = captureOwnedSyscoinRead(
      ownedRead,
      this.getAccountsState,
      this.capturePublicWalletContext
    );
    if (id !== captured.accountId)
      throw new Error('UTXO account is not active');
    const account = this.getVault().accounts[captured.accountType]?.[id];
    captured.read.assertCurrent();
    return { account, read: captured.read };
  };

  private deriveOwnedPaymentSuccessor(
    account: IKeyringAccountState,
    read: SyscoinUtxoReadContext,
    profile: ShrincsRegistration,
    seed: Parameters<typeof deriveRegisteredPaymentSuccessor>[2]
  ) {
    const check = read.assertCurrent;
    const work = () => {
      check();
      return this.withPaymentSource(account, async (source) => {
        if (typeof source === 'string')
          throw new Error('Expected a mnemonic payment account');
        return deriveRegisteredPaymentSuccessor(
          source,
          profile,
          seed,
          this.shrincsPorts,
          check
        );
      });
    };
    return read.withPaymentSuccessorDerivation
      ? read.withPaymentSuccessorDerivation(work, check)
      : work();
  }

  /** Derive public change for a replacement using the active mnemonic account. */
  public derivePaymentSuccessor = async (
    ownedRead: SyscoinOwnedReadOptions,
    input: Parameters<typeof deriveRegisteredPaymentSuccessor>[2]
  ) => {
    const seed = Object.freeze({ ...input });
    const { accountId, accountType, read } = captureOwnedSyscoinRead(
      ownedRead,
      this.getAccountsState,
      this.capturePublicWalletContext
    );
    const account = this.getVault().accounts[accountType]?.[accountId];
    if (
      accountType !== KeyringAccountType.HDAccount ||
      account?.xpub !== read.xpub ||
      account?.paymentProfile !== 'p2mr-hd-v1' ||
      account.paymentKeyDerivation !== 'slip27-shrincs-v1'
    )
      throw new Error('Expected the active mnemonic payment account');
    const profile = await requirePublicShrincsPaymentNetwork(
      read.network,
      this.shrincsPorts,
      read.assertCurrent
    );
    read.assertCurrent();
    return this.deriveOwnedPaymentSuccessor(account, read, profile, seed);
  };

  private async discoverOwnedPaymentSuccessors(
    account: IKeyringAccountState,
    read: SyscoinUtxoReadContext
  ) {
    if (
      account.paymentProfile !== 'p2mr-hd-v1' ||
      account.paymentKeyDerivation !== 'slip27-shrincs-v1' ||
      !read.discoverCompactOutputs ||
      ![57, 5700].includes(read.network.chainId)
    )
      return [];
    const registration = await requirePublicShrincsPaymentNetwork(
      read.network,
      this.shrincsPorts,
      read.assertCurrent
    );
    return discoverPaymentSuccessors(
      registration,
      read.discoverCompactOutputs,
      read.assertCurrent,
      (seed) =>
        this.deriveOwnedPaymentSuccessor(account, read, registration, seed)
    );
  }

  public discoverPaymentSuccessorOutputs = async (
    ownedRead: SyscoinOwnedReadOptions,
    target?: Readonly<{
      id: number;
      type: KeyringAccountType;
      expectedXpub: string;
    }>
  ) => {
    const captured = captureOwnedSyscoinRead(
      ownedRead,
      this.getAccountsState,
      this.capturePublicWalletContext
    );
    const id = target?.id ?? captured.accountId;
    const type = target?.type ?? captured.accountType;
    const expected = target?.expectedXpub ?? captured.read.xpub;
    const check = () => {
      captured.read.assertCurrent();
      if (!expected || this.getVault().accounts[type]?.[id]?.xpub !== expected)
        throw new Error('Payment account changed');
    };
    check();
    return this.discoverOwnedPaymentSuccessors(
      this.getVault().accounts[type][id],
      { ...captured.read, assertCurrent: check }
    );
  };

  public getNewChangeAddress = (ownedRead: SyscoinOwnedReadOptions) =>
    this.getChangeAddress(this.getVault().activeAccount.id, ownedRead);

  public getChangeAddress = async (
    id: number,
    ownedRead: SyscoinOwnedReadOptions
  ): Promise<string> => {
    const { account, read } = this.getActiveUtxoAddressAccount(id, ownedRead);
    return this.getAddressForUtxoAccount(account, true, read);
  };

  public getPubkey = async (
    id: number,
    isChangeAddress: boolean,
    ownedRead: SyscoinOwnedReadOptions
  ): Promise<string> => {
    const { account, read } = this.getActiveUtxoAddressAccount(id, ownedRead);
    this.assertUtxoDerivationAvailable(account, 'Public key');
    return this.getAddressPubkey(isChangeAddress, read);
  };

  public getBip32Path = async (
    id: number,
    isChangeAddress: boolean,
    ownedRead: SyscoinOwnedReadOptions
  ): Promise<string> => {
    const { account, read } = this.getActiveUtxoAddressAccount(id, ownedRead);
    this.assertUtxoDerivationAvailable(account, 'BIP32 path');
    return this.getAddressBip32Path(isChangeAddress, read);
  };

  public updateReceivingAddress = async (
    ownedRead: SyscoinOwnedReadOptions
  ): Promise<string> => {
    const { account, read } = this.getActiveUtxoAddressAccount(
      this.getVault().activeAccount.id,
      ownedRead
    );
    return this.getAddressForUtxoAccount(account, false, read, true);
  };

  private getAddressForUtxoAccount = (
    account: IKeyringAccountState,
    change: boolean,
    read: SyscoinUtxoReadContext,
    rotateReceiving = false
  ): Promise<string> => {
    if (account.paymentProfile === 'shrincs-pending')
      return Promise.reject(
        new Error('SHRINCS payments are pending network activation')
      );
    if (account.paymentProfile === 'p2mr-hd-v1')
      return this.issuePaymentChild(account, change, read);
    const { xpub, isImported, address } = account;
    if (
      isImported &&
      xpub === address &&
      !this.isDescriptor(xpub) &&
      !this.isXpubLike(xpub)
    )
      return Promise.resolve(address);
    return this.discoverUtxoAddress(change, read, rotateReceiving);
  };

  private async issuePaymentChild(
    account: IKeyringAccountState,
    change: boolean,
    read: SyscoinUtxoReadContext
  ) {
    if (!read.allocateUtxoAddress)
      throw new Error(
        'Payment address allocation requires durable wallet storage'
      );
    const guard = this.capturePublicWalletContext();
    const current = () => {
      read.assertCurrent();
      guard();
    };
    const { genesisHash, hrp } = await (read.network.chainId === 31337
      ? requireShrincsNetwork(read.network, this.shrincsPorts, current)
      : requirePublicShrincsPaymentNetwork(
          read.network,
          this.shrincsPorts,
          current
        ));
    const branch = change ? 1 : 0;
    let window = parsePaymentWindow(account.xpub, genesisHash, hrp);
    const missing = new Error('Payment window exhausted');
    const discover = new Error('Payment discovery required');
    let restored: { receivingIndex: number; changeIndex: number } | undefined;
    for (;;) {
      let required = 0;
      let selected: UtxoIssuedAddress | undefined;
      try {
        const issued = await read.allocateUtxoAddress((state) => {
          current();
          const counters = state ?? restored;
          if (!counters) throw discover;
          const index = change ? counters.changeIndex : counters.receivingIndex;
          validatePaymentRange(index, 1);
          const child = (change ? window.change : window.receive).find(
            (item) => item.index === index
          );
          if (!child) {
            required = index;
            throw missing;
          }
          selected = {
            branch,
            index,
            address: child.address,
            path: `p2mr/${branch}/${index}`,
            script: '5220' + child.root,
          };
          return {
            issued: selected,
            state: {
              ...counters,
              [change ? 'changeIndex' : 'receivingIndex']: index + 1,
            },
          };
        });
        current();
        if (
          !selected ||
          issued.address !== selected.address ||
          issued.script !== selected.script ||
          issued.index !== selected.index ||
          issued.branch !== branch ||
          issued.path !== selected.path
        )
          throw new Error('Payment address reservation mismatch');
        return issued.address;
      } catch (error) {
        if (error === discover) {
          const result = await this.discoverPaymentAccount(read);
          restored = {
            receivingIndex: result.nextReceive,
            changeIndex: result.nextChange,
          };
          continue;
        }
        if (error !== missing) throw error;
        window = await this.readPaymentPage(
          account,
          read.network,
          {
            receiveStart: required - (required % 20),
            changeStart: required - (required % 20),
            count: Math.min(20, 0x80000000 - (required - (required % 20))),
          },
          current,
          true
        );
      }
    }
  }

  private assertUtxoDerivationAvailable(
    account: IKeyringAccountState,
    field: 'Public key' | 'BIP32 path'
  ) {
    if (account.paymentProfile)
      throw new Error(`${field} is unavailable for SHRINCS payment accounts`);
    if (account.isImported && account.xpub === account.address)
      throw new Error(
        `${field} not available for single-address imported accounts`
      );
    if (this.isWatchOnlyAccount(account))
      throw new Error(`${field} not available for watch-only accounts`);
  }

  public getAccountById = (
    id: number,
    accountType: KeyringAccountType
  ): Omit<IKeyringAccountState, 'xprv'> => {
    const vault = this.getVault();
    const accounts = vault.accounts[accountType];

    const account = accounts[id];

    if (!account) {
      throw new Error('Account not found');
    }

    return omit(account as IKeyringAccountState, 'xprv');
  };

  public getPrivateKeyByAccountId = async (
    id: number,
    accountType: KeyringAccountType,
    pwd: string
  ): Promise<string> => {
    try {
      // Validate password using vault salt (same pattern as getSeed)
      if (!this.sessionPassword) {
        throw new Error('Unlock wallet first');
      }

      // Get vault salt for password validation
      const vaultKeys = await this.storage.get('vault-keys');
      if (!vaultKeys || !vaultKeys.salt) {
        throw new Error('Vault keys not found');
      }

      const genPwd = await this.deriveStoredSessionKey(pwd, vaultKeys);
      if (this.getSessionPasswordString() !== genPwd) {
        throw new Error('Invalid password');
      }

      const vault = this.getVault();
      const account = vault.accounts[accountType][id];
      if (!account) {
        throw new Error('Account not found');
      }

      if (account.paymentKeyDerivation === 'slip27-shrincs-v1')
        throw new Error(
          'Back up the mnemonic to recover this HD payment account'
        );
      // Decrypt the stored private key using secure method
      const decryptedPrivateKey = this.withSecureData((sessionPwd) => {
        const decrypted = CryptoJS.AES.decrypt(
          (account as IKeyringAccountState).xprv,
          sessionPwd
        ).toString(CryptoJS.enc.Utf8);

        if (!decrypted) {
          throw new Error(
            'Failed to decrypt private key. Invalid password or corrupted data.'
          );
        }

        return decrypted;
      });

      // NOTE: Returning decrypted private key as string is necessary for compatibility
      // Callers should handle this sensitive data carefully
      return decryptedPrivateKey;
    } catch (error) {
      this.validateAndHandleErrorByMessage(error.message);
      throw error;
    }
  };

  public getActiveAccount = (): {
    activeAccount: Omit<IKeyringAccountState, 'xprv'>;
    activeAccountType: KeyringAccountType;
  } => {
    const vault = this.getVault();
    const { accounts, activeAccount } = vault;
    const activeAccountId = activeAccount.id;
    const activeAccountType = activeAccount.type;

    return {
      activeAccount: omit(
        accounts[activeAccountType][activeAccountId] as IKeyringAccountState,
        'xprv'
      ),
      activeAccountType,
    };
  };

  private isDescriptor = (s: string): boolean =>
    s?.startsWith('p2mrw1:') ||
    /^(addr|pkh|wpkh|sh|wsh|tr|combo|multi|sortedmulti)\s*\(/i.test(s || '');

  private isXpubLike = (s: string): boolean =>
    /^(xpub|tpub|zpub|vpub)/i.test(s || '');

  private isWatchOnlyAccount(a: IKeyringAccountState): boolean {
    if (
      a.isLedgerWallet ||
      a.isTrezorWallet ||
      (!a.isImported && a.paymentKeyDerivation === 'slip27-shrincs-v1')
    )
      return false;
    if (!a.xprv || a.xprv === '') {
      if (a.xpub === a.address) return true; // single-address imported
      if (this.isXpubLike(a.xpub) || this.isDescriptor(a.xpub)) return true; // xpub/descriptor watch-only
    }
    return false;
  }

  public getEncryptedXprv = (hd: SyscoinHDSigner) => {
    return this.withSecureData((sessionPwd) => {
      return CryptoJS.AES.encrypt(
        this.getSysActivePrivateKey(hd),
        sessionPwd
      ).toString();
    });
  };

  public getSeed = async (pwd: string) => {
    if (!this.sessionPassword) {
      throw new Error('Unlock wallet first');
    }

    // Get vault salt for password validation (consistent with getPrivateKeyByAccountId)
    const vaultKeys = await this.storage.get('vault-keys');
    if (!vaultKeys || !vaultKeys.salt) {
      throw new Error('Vault keys not found');
    }

    const genPwd = await this.deriveStoredSessionKey(pwd, vaultKeys);
    if (this.getSessionPasswordString() !== genPwd) {
      throw new Error('Invalid password');
    }
    // v4 vault is encrypted with the derived session password key (PBKDF2 output)
    const { mnemonic } = await this.vaultPersistence.getDecryptedVault(genPwd);
    if (isValidVaultSecret(mnemonic)) return mnemonic;

    // Historical vaults may wrap the secret with an additional password AES layer.
    if (typeof mnemonic !== 'string' || !mnemonic) {
      throw new Error('Mnemonic not found in vault or is empty');
    }

    let recovered: string;
    try {
      recovered = CryptoJS.AES.decrypt(mnemonic, pwd).toString(
        CryptoJS.enc.Utf8
      );
    } catch {
      throw new Error('Failed to recover a valid vault secret');
    }
    if (!isValidVaultSecret(recovered)) {
      throw new Error('Failed to recover a valid vault secret');
    }
    return recovered;
  };

  public deriveSLHDSASetupSecretForAccount = async ({
    accountIndex,
  }: {
    accountIndex: number;
  }): Promise<{
    derivationLabel: string;
    setupSecretHex: string;
  }> => {
    if (!this.sessionPassword) {
      throw new Error('Unlock wallet first');
    }

    const mnemonic = this.getDecryptedMnemonic();
    const normalizedMnemonic = mnemonic.normalize('NFKD');
    const seed = CryptoJS.PBKDF2(
      normalizedMnemonic,
      `mnemonic`.normalize('NFKD'),
      {
        hasher: CryptoJS.algo.SHA512,
        iterations: 2048,
        keySize: 512 / 32,
      }
    );
    const derivationLabel = `PALI/${SLH_DSA_PARAMETER_SET}/v${SLH_DSA_DERIVATION_VERSION}/account/${accountIndex}`;
    const digest = CryptoJS.HmacSHA512(
      derivationLabel,
      CryptoJS.enc.Hex.parse(seed.toString(CryptoJS.enc.Hex))
    );

    return {
      derivationLabel,
      setupSecretHex: digest
        .toString(CryptoJS.enc.Hex)
        .slice(0, SLH_DSA_SETUP_SECRET_HEX_LENGTH),
    };
  };

  public encryptSLHDSASessionState = (plainText: string): string => {
    return this.withSecureData((sessionPwd) =>
      CryptoJS.AES.encrypt(plainText, sessionPwd).toString()
    );
  };

  public decryptSLHDSASessionState = (cipherText: string): string => {
    return this.withSecureData((sessionPwd) => {
      const plainText = CryptoJS.AES.decrypt(cipherText, sessionPwd).toString(
        CryptoJS.enc.Utf8
      );
      if (!plainText) {
        throw new Error('Failed to decrypt SLH-DSA session state');
      }
      return plainText;
    });
  };

  private privateRecordSession() {
    const password = this.sessionPassword;
    const mnemonic = this.sessionMnemonic;
    const revision = this.privateRecordSessionRevision;
    const assertCurrent = () => {
      if (
        !password ||
        !mnemonic ||
        password.isCleared() ||
        mnemonic.isCleared() ||
        this.sessionPassword !== password ||
        this.sessionMnemonic !== mnemonic ||
        this.privateRecordSessionRevision !== revision
      ) {
        throw new Error('Private record session changed');
      }
    };
    assertCurrent();
    const root = this.getDecryptedMnemonic().normalize('NFKD');
    if (!root || root.length > 4096)
      throw new Error('Invalid private record root');
    return { secret: new TextEncoder().encode(root), assertCurrent };
  }

  private clearRecordAccess(): void {
    for (const access of this.#recordAccess) access.dispose();
    this.#recordAccess.clear();
  }

  /** Public transaction records may outlive a signer without retaining the spending root. */
  public async createPrivateRecordAccess(
    domains: readonly string[],
    options: PrivateRecordAccessOptions
  ): Promise<IPrivateRecordAccess> {
    this.assertSecretAccess();
    const session = this.privateRecordSession();
    const publicGuard = this.#capturePublicSessionGuard();
    for (const previous of this.#recordAccess) {
      if (
        activePrivateRecordDomainSet(previous, this.#recordAccessOwner) === null
      )
        this.#recordAccess.delete(previous);
    }
    let access: IPrivateRecordAccess | undefined;
    try {
      access = await createPrivateRecordAccess(
        session.secret,
        domains,
        options,
        publicGuard,
        this.#recordAccessOwner
      );
      session.assertCurrent();
      publicGuard();
      this.#recordAccess.add(access);
      return access;
    } catch (error) {
      access?.dispose();
      throw error;
    } finally {
      session.secret.fill(0);
    }
  }

  /** Retrieve only an exact domain set already derived under a secret operation. Never unlocks or derives. */
  public getPrivateRecordAccess(
    domains: readonly string[]
  ): IPrivateRecordAccess {
    const guard = this.#capturePublicSessionGuard();
    const domainSet = privateRecordDomainSet(domains);
    guard();
    for (const access of this.#recordAccess) {
      if (
        privateRecordAccessCanTransfer(access, this.#recordAccessOwner) &&
        activePrivateRecordDomainSet(access, this.#recordAccessOwner) ===
          domainSet
      ) {
        guard();
        return access;
      }
    }
    throw new Error('Record access is not initialized for these domains');
  }

  /** Stable local profile identifier; never an account address or a key. */
  public async getPrivateRecordProfileId(): Promise<string> {
    const session = this.privateRecordSession();
    try {
      const profile = await privateRecordProfileId(
        session.secret,
        session.assertCurrent
      );
      session.assertCurrent();
      return profile;
    } finally {
      session.secret.fill(0);
    }
  }

  /** Encrypt caller-owned bytes; persistence and encrypted backup belong to the caller. */
  public async encryptPrivateRecord(
    params: IEncryptPrivateRecordParams
  ): Promise<IEncryptedPrivateRecord> {
    const session = this.privateRecordSession();
    try {
      const envelope = await encryptPrivateRecordBytes(
        session.secret,
        params,
        session.assertCurrent
      );
      session.assertCurrent();
      return envelope;
    } finally {
      session.secret.fill(0);
    }
  }

  public async decryptPrivateRecord(
    params: IDecryptPrivateRecordParams
  ): Promise<Uint8Array> {
    const session = this.privateRecordSession();
    let plaintext: Uint8Array | undefined;
    try {
      plaintext = await decryptPrivateRecordBytes(
        session.secret,
        params,
        session.assertCurrent
      );
      session.assertCurrent();
      return plaintext;
    } catch (error) {
      plaintext?.fill(0);
      throw error;
    } finally {
      session.secret.fill(0);
    }
  }

  public setSignerNetwork = async (
    network: INetwork
  ): Promise<{
    activeChain?: INetworkType;
    success: boolean;
  }> => {
    // With multi-keyring architecture, each keyring is dedicated to specific slip44
    if (
      INetworkType.Ethereum !== network.kind &&
      INetworkType.Syscoin !== network.kind
    ) {
      throw new Error('Unsupported chain');
    }

    // Validate network/chain type compatibility
    if (
      network.kind === INetworkType.Ethereum &&
      this.getActiveChain() === INetworkType.Syscoin
    ) {
      throw new Error('Cannot use Ethereum chain type with Syscoin network');
    }
    if (
      network.kind === INetworkType.Syscoin &&
      this.getActiveChain() === INetworkType.Ethereum
    ) {
      throw new Error('Cannot use Syscoin chain type with Ethereum network');
    }

    // CRITICAL: Prevent UTXO-to-UTXO network switching within same keyring
    // Each UTXO network should have its own KeyringManager instance based on slip44
    const vault = this.getVault();
    if (this.getActiveChain() === INetworkType.Syscoin && vault.activeNetwork) {
      const currentSlip44 = vault.activeNetwork.slip44;
      const newSlip44 = network.slip44;

      if (currentSlip44 !== newSlip44) {
        throw new Error(
          `Cannot switch between different UTXO networks within the same keyring. ` +
            `Current network uses slip44=${currentSlip44}, target network uses slip44=${newSlip44}. ` +
            `Each UTXO network requires a separate KeyringManager instance.`
        );
      }
    }

    try {
      // With multi-keyring architecture:
      // - UTXO: Each keyring is dedicated to one network (slip44), so this is only called during initialization
      // - EVM: All EVM networks share slip44=60, so network can change within the same keyring

      if (network.kind === INetworkType.Syscoin) {
        // For UTXO networks: validate that active account exists (accounts should be created via addNewAccount/initialize)
        const accountId = vault.activeAccount.id || 0;
        const accountType =
          vault.activeAccount.type || KeyringAccountType.HDAccount;
        const accounts = vault.accounts[accountType];

        if (!accounts[accountId] || !accounts[accountId].xpub) {
          throw new Error(
            `Active account ${accountType}:${accountId} does not exist. Create accounts using addNewAccount() or initializeWalletSecurely() first.`
          );
        }

        // No additional setup needed - on-demand signers will be created when needed
      } else if (network.kind === INetworkType.Ethereum) {
        // For EVM networks: we primarily need a correct provider for the active network.
        // Active account validation can be temporarily inconsistent during network switching
        // (e.g., placeholder activeAccount like Trezor:0 before accounts hydrate), and provider
        // setup does not depend on it. So treat missing active account as a warning, not a hard error.
        const accountId = vault.activeAccount.id || 0;
        const accountType =
          vault.activeAccount.type || KeyringAccountType.HDAccount;
        const accounts = vault.accounts[accountType];

        if (!accounts?.[accountId]) {
          console.warn(
            `[KeyringManager] Active account ${accountType}:${accountId} not found while setting EVM network; continuing to set provider`
          );
        }

        // Set up EVM provider for network switching
        await this.setSignerEVM(network);
      }

      return {
        success: true,
      };
    } catch (err) {
      console.log('ERROR setSignerNetwork', {
        err,
      });

      this.validateAndHandleErrorByMessage(err.message);

      //Rollback to previous values
      console.error('Set Signer Network failed with', err);
      return { success: false };
    }
  };

  public forgetMainWallet = async (pwd: string) => {
    const vaultKeys = await this.storage.get('vault-keys');
    if (!vaultKeys || !vaultKeys.salt) {
      throw new Error('Vault keys not found');
    }
    const genPwd = await this.deriveStoredSessionKey(pwd, vaultKeys);
    if (!this.sessionPassword) {
      throw new Error('Unlock wallet first');
    } else if (this.getSessionPasswordString() !== genPwd) {
      throw new Error('Invalid password');
    }

    await this.clearTemporaryLocalKeys();
  };

  public importWeb3Account = (mnemonicOrPrivKey: string) => {
    // Check if it's a hex string (Ethereum private key)
    if (isHexString(mnemonicOrPrivKey)) {
      return privateKeyToAccount(mnemonicOrPrivKey);
    }

    // Check if it's a zprv/tprv (Syscoin private key)
    const zprvPrefixes = ['zprv', 'tprv', 'vprv', 'xprv'];
    if (zprvPrefixes.some((prefix) => mnemonicOrPrivKey.startsWith(prefix))) {
      throw new Error(
        'Syscoin extended private keys (zprv/tprv) should be imported using importAccount, not importWeb3Account'
      );
    }

    // Otherwise, assume it's a mnemonic
    return deriveEvmAccountFromMnemonic(
      mnemonicOrPrivKey,
      getAddressDerivationPath('eth', 60, 0, false, 0)
    );
  };

  public getAccountXpub = (): string => {
    const vault = this.getVault();
    const { activeAccount } = vault;
    const account = vault.accounts[activeAccount.type]?.[activeAccount.id];
    if (!account) {
      throw new Error('Active account not found');
    }
    return account.xpub;
  };

  public isSeedValid = (seedPhrase: string) =>
    BIP84.validateMnemonic(seedPhrase);

  public createNewSeed = (wordCount = 24) => {
    if (![12, 15, 18, 21, 24].includes(wordCount)) {
      throw new RangeError('Unsupported BIP39 word count');
    }
    // BIP39 uses 32 bits of entropy per three words, plus an appended checksum.
    return BIP84.generateMnemonic((wordCount / 3) * 32);
  };

  public getUTXOState = () => {
    const vault = this.getVault();
    if (vault.activeNetwork.kind !== INetworkType.Syscoin) {
      throw new Error('Cannot get state in a ethereum network');
    }

    const utxOAccounts = mapValues(vault.accounts.HDAccount, (value) =>
      omit(value, 'xprv')
    );

    return {
      ...vault,
      accounts: {
        [KeyringAccountType.HDAccount]: utxOAccounts,
        [KeyringAccountType.Imported]: {},
        [KeyringAccountType.Trezor]: {},
        [KeyringAccountType.Ledger]: {},
      },
    };
  };

  public async importTrezorAccount(label?: string) {
    const vault = this.getVault();
    const currency = vault.activeNetwork.currency;
    if (!currency) {
      throw new Error('Active network currency is not defined');
    }

    // Use getNextAccountId to filter out placeholder accounts
    const nextIndex = this.getNextAccountId(
      vault.accounts[KeyringAccountType.Trezor]
    );

    const importedAccount = await this._createTrezorAccount(
      currency,
      vault.activeNetwork.slip44,
      nextIndex
    );
    importedAccount.label = label ? label : `Trezor ${importedAccount.id + 1}`;

    // NOTE: Account creation should be dispatched to Redux store, not updated here
    // The calling code should handle the Redux dispatch
    // Return the created account for Pali to add to store
    return importedAccount;
  }

  public async importLedgerAccount(label?: string) {
    try {
      const vault = this.getVault();
      const currency = vault.activeNetwork.currency;
      if (!currency) {
        throw new Error('Active network currency is not defined');
      }

      // Use getNextAccountId to filter out placeholder accounts
      const nextIndex = this.getNextAccountId(
        vault.accounts[KeyringAccountType.Ledger]
      );

      const importedAccount = await this._createLedgerAccount(
        currency,
        vault.activeNetwork.slip44,
        nextIndex
      );
      importedAccount.label = label
        ? label
        : `Ledger ${importedAccount.id + 1}`;

      // NOTE: Account creation should be dispatched to Redux store, not updated here
      // The calling code should handle the Redux dispatch
      // Return the created account for Pali to add to store
      return importedAccount;
    } catch (error) {
      console.log({ error });
      throw error;
    }
  }

  public getActiveUTXOAccountState = () => {
    const vault = this.getVault();
    const { activeAccount } = vault;
    return {
      ...vault.accounts.HDAccount[activeAccount.id],
      xprv: undefined,
    };
  };

  public getNetwork = () => this.getVault().activeNetwork;

  public createEthAccount = (privateKey: string) =>
    privateKeyToAccount(privateKey);

  private loadBip84AddressAccount(xpub: string, network: INetwork) {
    const { types, networks } = getNetworkConfig(
      network.slip44,
      network.currency
    );
    if (!types?.zPubType)
      throw new Error('Missing zPubType in network configuration');
    return new BIP84.fromZPub(xpub, types.zPubType, networks);
  }

  private deriveFirstUtxoAddress(xpub: string, network: INetwork) {
    if (this.isDescriptor(xpub)) return deriveDescriptorAddress(xpub, network);
    return this.loadBip84AddressAccount(xpub, network).getAddress(
      0,
      false,
      84
    ) as string;
  }

  private fetchCurrentAccountData = async (
    isChangeAddress: boolean,
    read: SyscoinUtxoReadContext,
    rotateReceiving = false
  ) => {
    read.assertCurrent();
    const tokens = rotateReceiving
      ? (
          await fetchOwnedBlockbookAccount(
            read.network.url,
            read.xpub,
            read.transport
          )
        ).tokens
      : undefined;
    read.assertCurrent();
    const currentAccount = this.loadBip84AddressAccount(
      read.xpub,
      read.network
    );
    let selected: UtxoIssuedAddress | undefined;
    const select = (state: UtxoAddressDiscoveryState | undefined) => {
      read.assertCurrent();
      const result = selectUtxoAddress(
        {
          account: { address: read.accountAddress, xpub: read.xpub },
          accountId: read.accountId,
          accountType: read.accountType,
          network: read.network,
        },
        tokens,
        isChangeAddress ? 1 : 0,
        (index, branch) => {
          const address = currentAccount.getAddress(
            index,
            branch === 1,
            84
          ) as string;
          return {
            address,
            script: Buffer.from(
              bjs.address.toOutputScript(address, currentAccount.network)
            ).toString('hex'),
          };
        },
        state,
        rotateReceiving
      );
      selected = result.issued;
      return result;
    };
    const issued = read.allocateUtxoAddress
      ? await read.allocateUtxoAddress(select)
      : select(undefined).issued;
    read.assertCurrent();
    const approved = selected;
    if (
      !approved ||
      (['branch', 'index', 'path', 'address', 'script'] as const).some(
        (field) => issued?.[field] !== approved[field]
      )
    )
      throw new Error('UTXO_ADDRESS_DISCOVERY_UNAVAILABLE');
    return {
      currentAccount,
      addressIndex: issued.index,
      path: issued.path,
    };
  };

  private discoverUtxoAddress = async (
    isChangeAddress: boolean,
    read: SyscoinUtxoReadContext,
    rotateReceiving = false
  ) => {
    read.assertCurrent();
    if (this.isDescriptor(read.xpub))
      throw new Error(
        'Address rotation is not supported for watch-only descriptors'
      );
    const { currentAccount, addressIndex } = await this.fetchCurrentAccountData(
      isChangeAddress,
      read,
      rotateReceiving
    );
    read.assertCurrent();
    return currentAccount.getAddress(
      addressIndex,
      isChangeAddress,
      84
    ) as string;
  };

  public getAddress = async (
    xpub: string,
    isChangeAddress: boolean,
    ownedRead: SyscoinOwnedReadOptions
  ) => {
    const id = this.getVault().activeAccount.id;
    const { account, read } = this.getActiveUtxoAddressAccount(id, ownedRead);
    if (xpub !== read.xpub) throw new Error('UTXO account is not active');
    return this.getAddressForUtxoAccount(account, isChangeAddress, read);
  };

  private getAddressPubkey = async (
    isChangeAddress: boolean,
    read: SyscoinUtxoReadContext
  ): Promise<string> => {
    const { currentAccount, addressIndex } = await this.fetchCurrentAccountData(
      isChangeAddress,
      read
    );
    read.assertCurrent();
    return currentAccount.getPublicKey(addressIndex, isChangeAddress);
  };

  public getCurrentAddressPubkey = async (
    xpub: string,
    isChangeAddress: boolean,
    ownedRead: SyscoinOwnedReadOptions
  ): Promise<string> => {
    const id = this.getVault().activeAccount.id;
    const { account, read } = this.getActiveUtxoAddressAccount(id, ownedRead);
    if (xpub !== read.xpub) throw new Error('UTXO account is not active');
    this.assertUtxoDerivationAvailable(account, 'Public key');
    return this.getAddressPubkey(isChangeAddress, read);
  };

  private getAddressBip32Path = async (
    isChangeAddress: boolean,
    read: SyscoinUtxoReadContext
  ): Promise<string> => {
    const { path } = await this.fetchCurrentAccountData(isChangeAddress, read);
    read.assertCurrent();
    return path;
  };

  public getCurrentAddressBip32Path = async (
    xpub: string,
    isChangeAddress: boolean,
    ownedRead: SyscoinOwnedReadOptions
  ): Promise<string> => {
    const id = this.getVault().activeAccount.id;
    const { account, read } = this.getActiveUtxoAddressAccount(id, ownedRead);
    if (xpub !== read.xpub) throw new Error('UTXO account is not active');
    this.assertUtxoDerivationAvailable(account, 'BIP32 path');
    return this.getAddressBip32Path(isChangeAddress, read);
  };

  public logout = () => {
    this.lockWallet();
  };

  public async importAccount(
    privKey: string,
    label?: string,
    options?: { utxoAddressType?: 'p2wpkh' | 'p2pkh' | 'p2tr' }
  ) {
    // Check if wallet is unlocked
    if (!this.isUnlocked()) {
      throw new Error('Wallet must be unlocked to import accounts');
    }

    const importedAccount = await this._getPrivateKeyAccountInfos(
      privKey,
      label,
      options
    );

    // NOTE: Account creation should be dispatched to Redux store, not updated here
    // The calling code should handle the Redux dispatch
    // Return the created account for Pali to add to store
    return importedAccount;
  }

  /** Preview the selected network's P2MR address without importing the key. */
  public async previewP2MRPaymentBackup(encoded: string) {
    if (!this.isUnlocked()) throw new Error('Wallet must be unlocked');
    const network = this.getVault().activeNetwork;
    return previewP2MRPaymentBackup(encoded, network);
  }

  public async previewRegtestShrincsPaymentBackup(encoded: string) {
    if (!this.isUnlocked()) throw new Error('Wallet must be unlocked');
    const { address, publicKey } = await regtestShrincsDescriptor(
      encoded,
      this.getVault().activeNetwork,
      this.shrincsPorts,
      this.capturePsbtSigningContext()
    );
    return { address, publicKey };
  }

  private async withPaymentSource<T>(
    account: IKeyringAccountState,
    operation: (source: PaymentSource) => Promise<T>
  ): Promise<T> {
    if (
      paymentKeyDerivation(
        account.paymentKeyDerivation,
        'pali-development-v1'
      ) === 'pali-development-v1'
    )
      return operation(this.paymentBackup(account));
    if (account.isImported || account.paymentDerivationIndex !== account.id)
      throw new Error('Invalid mnemonic payment account');
    const source = this.slip27Account(account.id);
    try {
      if (source.identity() !== account.paymentIdentity)
        throw new Error('Payment account does not match the mnemonic');
      return await operation(source);
    } finally {
      source.destroy();
    }
  }

  private slip27Account(accountIndex: number) {
    const network = this.getVault().activeNetwork;
    if (network.chainId === 31337) regtestPaymentNetwork(network);
    else paymentP2MRNetwork(network);
    const mnemonic = this.getDecryptedMnemonic();
    if (!this.isSeedValid(mnemonic))
      throw new Error('Valid wallet phrase required');
    return Slip27PaymentAccount.fromMnemonic(
      mnemonic,
      network.slip44,
      accountIndex
    );
  }

  private paymentBackup(account: IKeyringAccountState): string {
    return this.withSecureData((password) => {
      const backup = CryptoJS.AES.decrypt(account.xprv, password).toString(
        CryptoJS.enc.Utf8
      );
      if (
        !backup.startsWith('sysshrincsdev1:') &&
        !backup.startsWith('syspqkey2:')
      )
        throw new Error('No payment backup for this account');
      return backup;
    });
  }

  public async verifySavedShrincsPaymentWindow(
    descriptor: string,
    accountIndex: number,
    assertCurrent: () => void
  ): Promise<boolean> {
    const guard = this.capturePsbtSigningContext();
    const current = () => {
      guard();
      assertCurrent();
    };
    current();
    const network = this.getVault().activeNetwork;
    paymentP2MRNetwork(network);
    const source = this.slip27Account(accountIndex);
    try {
      return await verifySavedShrincsWindow(
        source,
        network,
        descriptor,
        this.shrincsPorts,
        current
      );
    } finally {
      source.destroy();
    }
  }

  public async deriveP2MRPaymentWindow(
    range: PaymentWindowRequest & {
      accountIndex?: number;
      suite?: 'regtest-shrincs' | 'core-shrincs';
      paymentKeyDerivation?: PaymentKeyDerivation;
    }
  ) {
    const vault = this.getVault();
    const guard = this.capturePsbtSigningContext();
    const scheme = paymentKeyDerivation(
      range.paymentKeyDerivation,
      'slip27-shrincs-v1'
    );
    const derive = (source: PaymentSource) =>
      derivePaymentWindow(
        source,
        vault.activeNetwork,
        range,
        this.shrincsPorts,
        guard
      );
    if (range.accountIndex === undefined) {
      const selected =
        vault.accounts[vault.activeAccount.type][vault.activeAccount.id];
      if (
        range.paymentKeyDerivation !== undefined &&
        scheme !==
          paymentKeyDerivation(
            selected.paymentKeyDerivation,
            'pali-development-v1'
          )
      )
        throw new Error(
          'Payment derivation does not match the selected account'
        );
      return this.withPaymentSource(selected, derive);
    }
    if (
      range.suite === 'core-shrincs' &&
      range.paymentKeyDerivation === 'slip27-shrincs-v1'
    )
      throw new Error('SHRINCS derivation requires the SHRINCS payment suite');
    if (range.suite === 'core-shrincs' || scheme === 'pali-development-v1')
      return derive(
        (
          await this.generatePaymentBackup(
            range.suite ?? 'regtest-shrincs',
            range.accountIndex
          )
        ).backup
      );
    const source = this.slip27Account(range.accountIndex);
    try {
      return await derive(source);
    } finally {
      source.destroy();
    }
  }

  public async discoverP2MRPaymentAccount(
    ownedRead: SyscoinOwnedReadOptions,
    issued?: { receive: number; change: number }
  ) {
    const { read } = this.getActiveUtxoAddressAccount(
      this.getVault().activeAccount.id,
      ownedRead
    );
    return this.discoverPaymentAccount(read, issued);
  }

  public async extendP2MRPaymentWatchPages(
    range: PaymentWindowRequest
  ): Promise<IKeyringAccountState> {
    const vault = this.getVault();
    const account =
      vault.accounts[vault.activeAccount.type][vault.activeAccount.id];
    if (account.paymentProfile !== 'p2mr-hd-v1')
      throw new Error('Select an active HD payment account');
    const page = await this.withPaymentSource(account, (source) =>
      derivePaymentWindow(
        source,
        vault.activeNetwork,
        range,
        this.shrincsPorts,
        this.capturePsbtSigningContext()
      )
    );
    const pages = new Set(account.paymentWatchPages ?? []);
    if (page.descriptor !== account.xpub) pages.add(page.descriptor);
    return { ...account, paymentWatchPages: Array.from(pages) };
  }

  private async readPaymentPage(
    account: IKeyringAccountState,
    network: INetwork,
    range: PaymentWindowRequest,
    current: () => void,
    requirePersisted = false
  ) {
    current();
    const { genesisHash, hrp } =
      network.chainId === 31337
        ? regtestPaymentNetwork(network)
        : paymentP2MRNetwork(network);
    for (const descriptor of [
      account.xpub,
      ...(account.paymentWatchPages ?? []),
    ]) {
      const page = parsePaymentWindow(descriptor, genesisHash, hrp);
      if (
        page.receive[0]!.index === range.receiveStart &&
        page.change[0]!.index === range.changeStart &&
        page.receive.length === range.count &&
        page.change.length === range.count
      )
        return page;
    }
    if (requirePersisted || !this.isUnlocked())
      throw Object.assign(
        new Error('Derive and persist the next payment watch page'),
        { code: 'PAYMENTS_WATCH_PAGE_REQUIRED', range }
      );
    return this.withPaymentSource(account, (source) =>
      derivePaymentWindow(source, network, range, this.shrincsPorts, current)
    );
  }

  private async discoverPaymentAccount(
    read: SyscoinUtxoReadContext,
    issued?: { receive: number; change: number }
  ) {
    const account = this.getVault().accounts[read.accountType][read.accountId];
    const guard = this.capturePublicWalletContext();
    const current = () => {
      guard();
      read.assertCurrent();
    };
    const highWater = issued ?? (await read.getP2MRIssuedState?.());
    current();
    return discoverPaymentWindows(
      (range) => this.readPaymentPage(account, read.network, range, current),
      async (descriptor) => {
        current();
        read.authorizeP2MRWatchPage?.(descriptor);
        const record = await fetchOwnedBlockbookAccount(
          read.network.url,
          descriptor,
          read.transport
        );
        current();
        if (
          !record ||
          typeof record !== 'object' ||
          record.address !== descriptor
        )
          throw new Error('Invalid Blockbook payment descriptor response');
        return record.tokens ?? [];
      },
      highWater
    );
  }

  public generateRegtestShrincsPaymentBackup() {
    return this.generatePaymentBackup('regtest-shrincs');
  }

  public generateP2MRPaymentBackup() {
    return this.generatePaymentBackup('core-shrincs');
  }

  private async generatePaymentBackup(
    suite: 'regtest-shrincs' | 'core-shrincs',
    fixedIndex?: number
  ) {
    if (!this.isUnlocked()) throw new Error('Wallet must be unlocked');
    if (fixedIndex !== undefined) validatePaymentRange(fixedIndex, 1);
    const vault = this.getVault();
    const network = vault.activeNetwork;
    const sessionGuard = this.capturePsbtSigningContext();
    const { genesisHash, hrp } =
      suite === 'regtest-shrincs'
        ? fixedIndex === undefined
          ? await requireShrincsNetwork(
              network,
              this.shrincsPorts,
              sessionGuard
            )
          : regtestPaymentNetwork(network)
        : paymentP2MRNetwork(network);
    const mnemonic = this.getDecryptedMnemonic().normalize('NFKD');
    if (!this.isSeedValid(mnemonic))
      throw new Error(
        'Seed-backed P2MR payments require a valid wallet phrase. You can import a separately backed-up payment key.'
      );
    const imported = Object.values<IKeyringAccountState>(
      vault.accounts[KeyringAccountType.Imported]
    );
    const paymentAccounts = [
      ...imported,
      ...Object.values<IKeyringAccountState>(
        vault.accounts[KeyringAccountType.HDAccount]
      ),
    ];
    const used = new Set(
      paymentAccounts
        .filter(
          (account) =>
            account.paymentSuite ===
            (suite === 'regtest-shrincs' ? 'regtest-shrincs' : undefined)
        )
        .map((account) => account.paymentDerivationIndex)
    );
    const revision = this.privateRecordSessionRevision;
    const assertCurrent = () => {
      sessionGuard();
      const current = this.getVault().activeNetwork;
      if (
        suite === 'core-shrincs' &&
        paymentP2MRNetwork(current).genesisHash !== genesisHash
      )
        throw new Error('Payment account creation network changed');
      if (
        !this.isUnlocked() ||
        revision !== this.privateRecordSessionRevision ||
        current.kind !== network.kind ||
        current.chainId !== network.chainId ||
        current.slip44 !== network.slip44 ||
        current.url !== network.url
      )
        throw new Error('Payment account creation context changed');
    };
    // Portable leaf backups grant no authority over other SLIP-0027 children.
    if (suite === 'regtest-shrincs' && fixedIndex === undefined) {
      for (let index = 0; index <= paymentAccounts.length; index++) {
        if (used.has(index)) continue;
        const source = this.slip27Account(index);
        try {
          const backup = source.childBackup(0, 0);
          const { address, publicKey } = await regtestShrincsDescriptor(
            backup,
            network,
            this.shrincsPorts,
            assertCurrent
          );
          assertCurrent();
          if (!this.accountAddressExists(vault.accounts, address))
            return { backup, publicKey, paymentDerivationIndex: index };
        } finally {
          source.destroy();
        }
      }
      throw new Error('Payment account index unavailable');
    }
    const root = CryptoJS.PBKDF2(mnemonic, 'mnemonic', {
      hasher: CryptoJS.algo.SHA512,
      iterations: 2048,
      keySize: 512 / 32,
    });
    try {
      // Every child requires the secret BIP39 seed. The network and payment-only
      // domain separate this branch from ECDSA, Sentry roles and SLH session keys.
      for (
        let index = fixedIndex ?? 0;
        index <= (fixedIndex ?? paymentAccounts.length);
        index++
      ) {
        if (fixedIndex === undefined && used.has(index)) continue;
        const scheme =
          suite === 'regtest-shrincs'
            ? 'SHRINCS-SHA256-regtest'
            : 'SHRINCS-SHA256';
        const path = `PALI/P2MR/${scheme}/payment/v1/${genesisHash}/account/${index}/receive/0`;
        const child = CryptoJS.HmacSHA512(path, root);
        const seed = new Uint8Array(48);
        try {
          for (let i = 0; i < seed.length; i++)
            seed[i] = child.words[i >>> 2] >>> (24 - 8 * (i % 4));
          if (suite === 'regtest-shrincs') {
            const backup = encodeRegtestShrincsBackup(seed);
            const { publicKey, address } = await regtestShrincsDescriptor(
              backup,
              network,
              this.shrincsPorts,
              assertCurrent
            );
            assertCurrent();
            if (
              fixedIndex !== undefined ||
              !this.accountAddressExists(vault.accounts, address)
            )
              return { backup, publicKey, paymentDerivationIndex: index };
            continue;
          }
          const key = await p2mrPaymentBackupFromSeed(
            seed.subarray(0, 32),
            genesisHash
          );
          assertCurrent();
          const address = paymentAddressForPublicKey(
            genesisHash,
            hrp,
            key.publicKey
          );
          // A separately restored backup may already occupy this deterministic child.
          if (
            fixedIndex !== undefined ||
            !this.accountAddressExists(vault.accounts, address)
          )
            return { ...key, paymentDerivationIndex: index };
        } finally {
          seed.fill(0);
          child.words.fill(0);
        }
      }
      throw new Error('Payment account index unavailable');
    } finally {
      root.words.fill(0);
    }
  }

  // Import a WIF on UTXO networks and force legacy P2PKH address/type.
  // Keeps it as a single-address Imported account, storing the address in both xpub and address.

  public async importWatchOnly(identifier: string, label?: string) {
    // Validate via Blockbook and create a watch-only Imported account
    const vault = this.getVault();
    const { accounts, activeNetwork } = vault;

    if (!identifier || typeof identifier !== 'string') {
      throw new Error('Identifier is required');
    }

    const isXpub = this.isXpubLike(identifier);
    const isDesc = this.isDescriptor(identifier);
    const isAddress = !isXpub && !isDesc;

    // Compute address field
    let addressToStore = identifier;
    if (isDesc) {
      // Keep the descriptor as the history reference, never as a recipient.
      // Backend-provided address metadata must not select the deposit address.
      addressToStore = deriveDescriptorAddress(identifier, activeNetwork);
    } else if (isXpub) {
      // Minimal approach: treat any extended pubkey as BIP84 by converting to zpub/vpub
      const { types } = getNetworkConfig(
        activeNetwork.slip44,
        activeNetwork.currency || 'Syscoin'
      );
      const target =
        activeNetwork.slip44 === 1
          ? (types.zPubType as any).testnet.vpub
          : types.zPubType.mainnet.zpub;
      const bip84Key = convertExtendedKeyVersion(identifier, target);
      addressToStore = this.deriveFirstUtxoAddress(bip84Key, activeNetwork);
    }

    // Validate duplicates across all account buckets, including passkey smart accounts.
    if (
      this.accountAddressExists(accounts, addressToStore) ||
      ((isXpub || isDesc) &&
        Object.values(accounts || {}).some((bucket) =>
          Object.values(bucket || {}).some(
            (account) => account?.xpub === identifier
          )
        ))
    ) {
      throw new Error('Account already exists on your Wallet.');
    }
    // Confirm with Blockbook
    const options = 'details=basic';
    // Validate against Blockbook directly to capture precise error details (e.g., checksum mismatch)
    const baseUrl = activeNetwork.url.replace(/\/$/, '');
    const path = isXpub || isDesc ? '/api/v2/xpub/' : '/api/v2/address/';
    const url = `${baseUrl}${path}${encodeURIComponent(identifier)}?${options}`;
    let res: any = null;
    try {
      const response = await fetch(url);
      if (!response.ok) {
        let errorText = response.statusText || 'Request failed';
        try {
          const bodyText = await response.text();
          if (bodyText) {
            try {
              const json = JSON.parse(bodyText);
              if (json && json.error) {
                errorText = json.error;
              } else {
                errorText = bodyText;
              }
            } catch {
              errorText = bodyText;
            }
          }
        } catch (parseError) {
          // ignore body parse error; fall back to statusText
        }
        throw new Error(errorText);
      }
      res = await response.json();
    } catch (e: any) {
      throw new Error(e?.message || 'Identifier validation failed');
    }
    if (!res) {
      throw new Error('Identifier not found on the active network');
    }

    const id = this.getNextAccountId(accounts[KeyringAccountType.Imported]);
    const defaultLabel = label || `Watch-only ${id + 1}`;

    const balances = { syscoin: 0, ethereum: 0 };

    const watchOnlyAccount = {
      ...initialActiveImportedAccountState,
      address: addressToStore,
      label: defaultLabel,
      id,
      balances,
      isImported: true,
      xprv: '',
      xpub: isAddress ? addressToStore : identifier,
      assets: {
        syscoin: [],
        ethereum: [],
      },
    } as IKeyringAccountState;

    return watchOnlyAccount;
  }

  public validateZprv(zprv: string, targetNetwork?: INetwork) {
    // Use the active network if targetNetwork is not provided
    const networkToValidateAgainst =
      targetNetwork || this.getVault().activeNetwork;

    if (!networkToValidateAgainst) {
      throw new Error('No network available for validation');
    }

    try {
      // Check if it looks like an extended key based on known prefixes
      const knownExtendedKeyPrefixes = [
        'xprv',
        'xpub',
        'yprv',
        'ypub',
        'zprv',
        'zpub',
        'tprv',
        'tpub',
        'uprv',
        'upub',
        'vprv',
        'vpub',
      ];
      const prefix = zprv.substring(0, 4);
      const looksLikeExtendedKey = knownExtendedKeyPrefixes.includes(prefix);

      // Only check prefix validity if it looks like an extended key
      if (looksLikeExtendedKey) {
        const validBip84Prefixes = ['zprv', 'vprv']; // zprv for mainnet, vprv for testnet
        if (!validBip84Prefixes.includes(prefix)) {
          throw new Error(
            `Invalid key prefix '${prefix}'. Only BIP84 keys (zprv/vprv) are supported for UTXO imports. BIP44 keys (xprv/tprv) are not supported.`
          );
        }
      } else {
        // Not an extended key format
        throw new Error('Not an extended private key');
      }

      const bip32 = BIP32Factory(ecc);
      const decoded = bs58check.decode(zprv);

      if (decoded.length !== 78) {
        throw new Error('Invalid length for a BIP-32 key');
      }

      // Get network configuration for the target network
      const { networks, types } = getNetworkConfig(
        networkToValidateAgainst.slip44,
        networkToValidateAgainst.currency || 'Bitcoin'
      );

      // For BIP84 (zprv/zpub), we need to use the correct magic bytes from zPubType
      // Determine key type: zprv = mainnet key, vprv = testnet key
      const keyIsTestnet = prefix === 'vprv';

      // Determine target network type: testnet networks typically have slip44 1
      const targetIsTestnet = networkToValidateAgainst.slip44 === 1;

      // Cross-network validation: reject if key type doesn't match target network
      if (keyIsTestnet && !targetIsTestnet) {
        throw new Error(
          `Extended private key is not compatible with ${networkToValidateAgainst.label}. ` +
            `This appears to be a testnet key (${prefix}) but the target network is mainnet.`
        );
      }

      if (!keyIsTestnet && targetIsTestnet) {
        throw new Error(
          `Extended private key is not compatible with ${networkToValidateAgainst.label}. ` +
            `This appears to be a mainnet key (${prefix}) but the target network is testnet.`
        );
      }

      const pubTypes = keyIsTestnet
        ? (types.zPubType as any).testnet
        : types.zPubType.mainnet;
      const baseNetwork = keyIsTestnet ? networks.testnet : networks.mainnet;

      const network = {
        ...baseNetwork,
        bip32: {
          public: parseInt(pubTypes.vpub || pubTypes.zpub, 16),
          private: parseInt(pubTypes.vprv || pubTypes.zprv, 16),
        },
      };

      // Validate that the key prefix matches the expected network format
      // This ensures the key was generated for a compatible network
      const expectedPrefixes = ['zprv', 'vprv', 'xprv', 'yprv']; // Accept various BIP32/84 formats
      if (!expectedPrefixes.includes(prefix)) {
        throw new Error(
          `Invalid extended private key prefix: ${prefix}. Expected one of: ${expectedPrefixes.join(
            ', '
          )}`
        );
      }

      // Strict network matching - only allow keys that match the target network
      let node;
      try {
        node = bip32.fromBase58(zprv, network);
      } catch (e) {
        throw new Error(
          `Extended private key is not compatible with ${networkToValidateAgainst.label}. Please use a key generated for this specific network.`
        );
      }

      if (!node.privateKey) {
        throw new Error('Private key not found in extended private key');
      }
      if (!ecc.isPrivate(node.privateKey)) {
        throw new Error('Invalid private key for secp256k1 curve');
      }

      return {
        isValid: true,
        node,
        network,
        message: 'The extended private key is valid for this network.',
      };
    } catch (error) {
      return { isValid: false, message: error.message };
    }
  }

  public validateWif(wif: string, targetNetwork?: INetwork) {
    // Use the active network if targetNetwork is not provided
    const networkToValidateAgainst =
      targetNetwork || this.getVault().activeNetwork;

    if (!networkToValidateAgainst) {
      throw new Error('No network available for validation');
    }

    try {
      // Get bitcoinjs network for the target network (Syscoin/BTC etc.)
      const { networks } = getNetworkConfig(
        networkToValidateAgainst.slip44,
        networkToValidateAgainst.currency || 'Bitcoin'
      );

      const isTestnet = networkToValidateAgainst.slip44 === 1;
      const bitcoinNetwork = isTestnet ? networks.testnet : networks.mainnet;

      // Try to parse the WIF for the given network
      const keyPair = (syscoinjs.utils as any).bitcoinjs.ECPair.fromWIF(
        wif,
        bitcoinNetwork
      );
      if (!keyPair || !keyPair.privateKey)
        throw new Error('Invalid WIF private key');

      // Derive an address based on network capability
      // Try different address types to ensure the key can derive addresses
      let address: string | undefined;
      try {
        // Try P2TR (Taproot) first if bech32 is supported
        if ((bitcoinNetwork as any).bech32) {
          try {
            address = bjs.payments.p2wpkh({
              pubkey: keyPair.publicKey,
              network: bitcoinNetwork,
            }).address as string | undefined;
          } catch (e) {
            // P2TR might not be supported, try P2WPKH
          }
        }
        if (!address) {
          address = bjs.payments.p2pkh({
            pubkey: keyPair.publicKey,
            network: bitcoinNetwork,
          }).address as string | undefined;
        }
      } catch (e) {
        // ignore and handle below
      }
      if (!address) throw new Error('Failed to derive address from WIF');

      return { isValid: true };
    } catch (error) {
      return { isValid: false, message: error.message };
    }
  }

  /**
   * PRIVATE METHODS
   */

  // ===================================== AUXILIARY METHOD - FOR TRANSACTIONS CLASSES ===================================== //
  private getDecryptedPrivateKey = (
    targetAccount?: IEvmReplacementOptions['targetAccount']
  ): {
    address: string;
    decryptedPrivateKey: string;
  } => {
    try {
      const vault = this.getVault();
      const { accounts } = vault;
      const activeAccount = targetAccount || vault.activeAccount;
      const activeAccountId = activeAccount.id;
      const activeAccountType = activeAccount.type;
      const isLedger = activeAccountType === KeyringAccountType.Ledger;
      const isTrezor = activeAccountType === KeyringAccountType.Trezor;

      const isHardwareWallet = isTrezor || isLedger;

      const activeAccountData = accounts[activeAccountType][activeAccountId];
      if (!activeAccountData) {
        throw new Error(
          `Active account (${activeAccountType}:${activeAccountId}) not found. Account switching may be in progress.`
        );
      }

      const { xprv, address } = activeAccountData;
      if (isLedger || activeAccountData.isLedgerWallet)
        this.requireLedgerSigner();
      if (isTrezor || activeAccountData.isTrezorWallet)
        this.requireTrezorSigner();

      if (isHardwareWallet) {
        this.#capturePublicSessionGuard()();
        return {
          address,
          decryptedPrivateKey: '',
        };
      }

      if (!this.sessionPassword)
        throw new Error('Wallet is locked cant proceed with transaction');

      if (!xprv) {
        throw new Error(
          `Private key not found for account ${activeAccountType}:${activeAccountId}. Account may not be fully initialized.`
        );
      }

      let decryptedPrivateKey: string;
      try {
        decryptedPrivateKey = this.withSecureData((sessionPwd) => {
          return CryptoJS.AES.decrypt(xprv, sessionPwd).toString(
            CryptoJS.enc.Utf8
          );
        });
      } catch (decryptError) {
        throw new Error(
          `Failed to decrypt private key for account ${activeAccountType}:${activeAccountId}. The wallet may be locked or corrupted.`
        );
      }

      if (!decryptedPrivateKey) {
        throw new Error(
          `Decrypted private key is empty for account ${activeAccountType}:${activeAccountId}. Invalid password or corrupted data.`
        );
      }

      // For EVM accounts, validate that the derived address matches the stored address
      // This helps catch account switching race conditions early
      if (this.getActiveChain() === INetworkType.Ethereum) {
        try {
          const derivedAccount = privateKeyToAccount(decryptedPrivateKey);
          if (derivedAccount.address.toLowerCase() !== address.toLowerCase()) {
            throw new Error(
              `Address mismatch for account ${activeAccountType}:${activeAccountId}. Expected ${address} but derived ${derivedAccount.address}. Account switching may be in progress.`
            );
          }
        } catch (addressError) {
          throw new Error(
            `Failed to validate EVM address for account ${activeAccountType}:${activeAccountId}: ${addressError.message}`
          );
        }
      }

      return {
        address,
        decryptedPrivateKey,
      };
    } catch (error) {
      const vaultForLogging = this.getVault();
      const isTestEnv =
        typeof process !== 'undefined' && process?.env?.NODE_ENV === 'test';
      if (!isTestEnv) {
        console.error('ERROR getDecryptedPrivateKey', {
          error: error.message,
          activeChain: this.getActiveChain(),
          vault: {
            activeAccountId: vaultForLogging?.activeAccount?.id,
            activeAccountType: vaultForLogging?.activeAccount?.type,
          },
        });
      }
      this.validateAndHandleErrorByMessage(error.message);
      throw error;
    }
  };

  private captureEthereumSigningContext = (
    targetAccount?: IEvmReplacementOptions['targetAccount']
  ): (() => void) => {
    const effectiveAccount = targetAccount ?? this.getVault().activeAccount;
    if (
      effectiveAccount.type === KeyringAccountType.Ledger ||
      effectiveAccount.type === KeyringAccountType.Trezor
    )
      return this.capturePublicWalletContext();
    return this.capturePsbtSigningContext();
  };

  private capturePublicWalletContext = (): (() => void) => {
    if (this.secretLifetime === 'session')
      return this.capturePsbtSigningContext();
    const publicGuard = this.#capturePublicSessionGuard();
    const vault = this.getVault();
    const selected = { ...vault.activeAccount };
    const account = vault.accounts[selected.type]?.[selected.id];
    const identity = { address: account?.address, xpub: account?.xpub };
    const network = { ...vault.activeNetwork };
    const check = () => {
      publicGuard();
      const current = this.getVault(),
        currentAccount = current.accounts[selected.type]?.[selected.id];
      if (
        current.activeAccount.id !== selected.id ||
        current.activeAccount.type !== selected.type ||
        currentAccount?.address !== identity.address ||
        currentAccount?.xpub !== identity.xpub ||
        current.activeNetwork.kind !== network.kind ||
        current.activeNetwork.chainId !== network.chainId ||
        current.activeNetwork.slip44 !== network.slip44 ||
        current.activeNetwork.url !== network.url
      )
        throw new Error('Wallet public context changed');
    };
    check();
    return check;
  };

  private capturePsbtSigningContext = (
    bindSessionRevision = true
  ): (() => void) => {
    this.assertSecretAccess();
    const session = this.sessionPassword;
    const revision = this.privateRecordSessionRevision;
    const vault = this.getVault();
    const selected = { ...vault.activeAccount };
    const account = vault.accounts[selected.type]?.[selected.id];
    const identity = { address: account?.address, xpub: account?.xpub };
    const network = { ...vault.activeNetwork };
    const assertCurrent = () => {
      const current = this.getVault();
      const currentAccount = current.accounts[selected.type]?.[selected.id];
      if (
        !session ||
        session.isCleared() ||
        this.sessionPassword !== session ||
        (bindSessionRevision &&
          this.privateRecordSessionRevision !== revision) ||
        current.activeAccount.id !== selected.id ||
        current.activeAccount.type !== selected.type ||
        currentAccount?.address !== identity.address ||
        currentAccount?.xpub !== identity.xpub ||
        current.activeNetwork.kind !== network.kind ||
        current.activeNetwork.chainId !== network.chainId ||
        current.activeNetwork.slip44 !== network.slip44 ||
        current.activeNetwork.url !== network.url
      ) {
        throw new Error('Wallet signing context changed');
      }
    };
    assertCurrent();
    return assertCurrent;
  };

  /** Fixed-path derivation for an authenticated software host; no persistence. */
  protected async deriveSoftwareEvmHdRuntimeAccount(
    input: EvmHdRuntimeAccountRequest,
    options: EvmHdRuntimeAccountOptions
  ): Promise<EncryptedEvmHdRuntimeAccount> {
    // Capture the session and selection before inspecting caller-owned objects.
    // Hydration may have no account records yet; account existence is not a guard.
    const session = this.sessionPassword;
    const mnemonic = this.sessionMnemonic;
    const revision = this.privateRecordSessionRevision;
    const vault = this.getVault();
    const selected = { ...vault.activeAccount };
    const network = { ...vault.activeNetwork };
    const assertCurrent = () => {
      const current = this.getVault();
      if (
        !session ||
        session.isCleared() ||
        this.sessionPassword !== session ||
        !mnemonic ||
        mnemonic.isCleared() ||
        this.sessionMnemonic !== mnemonic ||
        this.privateRecordSessionRevision !== revision ||
        network.kind !== INetworkType.Ethereum ||
        network.slip44 !== 60 ||
        !Number.isSafeInteger(network.chainId) ||
        network.chainId <= 0 ||
        typeof network.url !== 'string' ||
        !network.url ||
        current.activeAccount.id !== selected.id ||
        current.activeAccount.type !== selected.type ||
        current.activeNetwork.kind !== network.kind ||
        current.activeNetwork.chainId !== network.chainId ||
        current.activeNetwork.slip44 !== network.slip44 ||
        current.activeNetwork.url !== network.url
      )
        throw new Error(
          'Ethereum HD derivation context changed or is unsupported'
        );
    };
    assertCurrent();
    const index = snapshotEvmHdIndex(input);
    const hostGuard = preparedEvmGuard(options);
    hostGuard();
    assertCurrent();
    const account = await this.setDerivedWeb3Accounts(
      index,
      `Account ${index + 1}`
    );
    hostGuard();
    assertCurrent();
    return account;
  }

  /** The software facade owns this public capability; no device fallback. */
  protected signPreparedSoftwareEvmTransaction(
    input: PreparedSoftwareEvmSigningRequest,
    options: PreparedEvmSigningOptions
  ): SignedPreparedEvmTransaction {
    return this.ethereumTransaction.signPreparedEvmTransaction(input, options);
  }

  private getSigner = (
    read?: SyscoinUtxoReadContext
  ): {
    hd: any; // SyscoinHDSigner or WIFSigner wrapper with sign(psbt)
    main: any; // syscoinjs-lib Syscoin instance
  } => {
    if (!this.sessionPassword) {
      throw new Error('Wallet is locked cant proceed with transaction');
    }
    if (this.getActiveChain() !== INetworkType.Syscoin) {
      throw new Error('Switch to UTXO chain');
    }

    const vault = this.getVault();
    const { activeAccount } = vault;
    const accountId = activeAccount.id;
    const accountType = activeAccount.type;
    const checkWallet = this.capturePsbtSigningContext();
    const assertCurrent = () => {
      checkWallet();
      read?.assertCurrent();
    };

    // Determine signer type: HD or WIF single-address
    let signerForUse: any;
    const selected = vault.accounts[accountType][accountId];
    if (selected.paymentProfile === 'shrincs-pending')
      throw new Error('SHRINCS payments are pending network activation');
    if (selected.paymentProfile === 'p2mr-hd-v1') {
      signerForUse = {
        sign: (psbt: Psbt) =>
          this.withPaymentSource(selected, (source) =>
            signPaymentWindowPsbt(
              psbt,
              source,
              selected.xpub,
              vault.activeNetwork,
              this.shrincsPorts,
              assertCurrent,
              this.signP2MRPayment,
              accountType === KeyringAccountType.Imported &&
                selected.paymentDerivationIndex === undefined
                ? accountId
                : undefined,
              selected.paymentWatchPages,
              read?.reservePaymentSuccessor &&
                this.shrincsPorts.signReservedPaymentSuccessor
                ? {
                    reserve: read.reservePaymentSuccessor,
                    signReserved:
                      this.shrincsPorts.signReservedPaymentSuccessor,
                  }
                : undefined,
              read?.getPaymentSuccessorOrigin,
              read?.reviewedSysxTransfer
            )
          ),
      };
    } else if (accountType === KeyringAccountType.HDAccount) {
      signerForUse = this.createOnDemandUTXOSigner(accountId);
    } else if (accountType === KeyringAccountType.Imported) {
      // Decrypt stored key material
      const decrypted = this.withSecureData((sessionPwd) => {
        const account = vault.accounts[KeyringAccountType.Imported][accountId];
        const res = CryptoJS.AES.decrypt(account.xprv, sessionPwd).toString(
          CryptoJS.enc.Utf8
        );
        if (!res) throw new Error('Failed to decrypt imported account key');
        return res;
      });

      if (this.isZprv(decrypted)) {
        signerForUse = this.createFreshUTXOSigner(decrypted, accountId);
      } else if (decrypted.startsWith('sysshrincsdev1:')) {
        const account = vault.accounts[KeyringAccountType.Imported][accountId];
        if (account.paymentSuite !== 'regtest-shrincs')
          throw new Error('SHRINCS account metadata mismatch');
        signerForUse = {
          sign: (psbt: Psbt) =>
            signRegtestShrincsPsbt(
              psbt,
              decrypted,
              vault.activeNetwork,
              account.address,
              this.shrincsPorts,
              assertCurrent,
              account.paymentDerivationIndex === undefined
                ? accountId
                : undefined
            ),
        };
      } else if (decrypted.startsWith('syspqkey2:')) {
        const accountAddress =
          vault.accounts[KeyringAccountType.Imported][accountId].address;
        signerForUse = {
          sign: async (psbt: Psbt) => {
            await requirePublicShrincsPaymentNetwork(
              vault.activeNetwork,
              this.shrincsPorts,
              assertCurrent
            );
            return signP2MRPaymentPsbt(
              psbt,
              decrypted,
              vault.activeNetwork,
              accountAddress,
              this.signP2MRPayment,
              assertCurrent,
              read?.reviewedSysxTransfer
            );
          },
        };
      } else {
        // Treat as WIF single-address signer wrapper exposing sign(psbt)
        const network = vault.activeNetwork;
        const { networks } = getWalletUtxoNetworkConfig(network);
        const isTestnet = network.slip44 === 1;
        const bitcoinjsNetwork = isTestnet
          ? networks.testnet
          : networks.mainnet;

        signerForUse = {
          sign: async (psbt: Psbt) => {
            return await (syscoinjs.utils as any).signWithWIF(
              psbt,
              decrypted,
              bitcoinjsNetwork
            );
          },
        };
      }
    } else {
      throw new Error(
        `Unsupported account type for UTXO signing: ${accountType}`
      );
    }

    const scope = {
      account: vault.accounts[accountType][accountId],
      accountId,
      accountType,
      network: vault.activeNetwork,
    };
    if (typeof signerForUse.getRootNode === 'function') {
      const getRootNode = signerForUse.getRootNode.bind(signerForUse);
      const guardPath = createPsbtDerivationGuard(scope);
      signerForUse.getRootNode = () => {
        const root = getRootNode();
        const scopedRoot = Object.create(root);
        scopedRoot.derivePath = (path: string) => {
          guardPath(path);
          return root.derivePath(path);
        };
        return scopedRoot;
      };
    }
    const sign = signerForUse.sign.bind(signerForUse);
    signerForUse.sign = async (psbt: Psbt) => {
      assertCurrent();
      if (selected.paymentProfile !== 'p2mr-hd-v1')
        assertPsbtAccountScope(psbt, scope);
      const result = await sign(psbt);
      assertCurrent();
      return result;
    };

    // Create syscoinjs instance with current network (no need to attach signer for signing flow)
    const network = vault.activeNetwork;
    const networkConfig = getWalletUtxoNetworkConfig(network);
    const isTestnet = network.slip44 === 1;
    const bitcoinjsNetwork = isTestnet
      ? networkConfig?.networks?.testnet
      : networkConfig?.networks?.mainnet;

    const syscoinMainSigner = new syscoinjs.SyscoinJSLib(
      null,
      network.url,
      bitcoinjsNetwork
    );

    return {
      hd: signerForUse,
      main: syscoinMainSigner,
    };
  };

  // Read-only version that works when wallet is locked
  private getReadOnlySigner = (ownedRead?: SyscoinUtxoReadContext) => {
    ownedRead?.assertCurrent();
    if (
      (ownedRead ? ownedRead.network.kind : this.getActiveChain()) !==
      INetworkType.Syscoin
    ) {
      throw new Error('Switch to UTXO chain');
    }

    // Create syscoinjs instance without HD signer for read-only operations
    const network = ownedRead?.network ?? this.getVault().activeNetwork;
    const networkConfig = getWalletUtxoNetworkConfig(network);
    const isTestnet = network.slip44 === 1;
    const bitcoinjsNetwork = isTestnet
      ? networkConfig?.networks?.testnet
      : networkConfig?.networks?.mainnet;
    if (ownedRead && !bitcoinjsNetwork)
      throw new Error('Missing owned UTXO network configuration');

    const syscoinMainSigner = new syscoinjs.SyscoinJSLib(
      null, // No HD signer needed for read-only operations
      network.url,
      bitcoinjsNetwork,
      ...(ownedRead ? [ownedRead.transport] : [])
    );

    if (!ownedRead) return { main: syscoinMainSigner };
    const selected =
      this.getVault().accounts[ownedRead.accountType]?.[ownedRead.accountId];
    const eligible =
      selected?.paymentKeyDerivation === 'slip27-shrincs-v1' &&
      selected.paymentProfile === 'p2mr-hd-v1' &&
      (network.chainId === 57 || network.chainId === 5700);
    return {
      ...(eligible &&
        ownedRead.discoverCompactOutputs && {
          getSuccessorOutputs: () =>
            this.discoverOwnedPaymentSuccessors(selected, ownedRead),
        }),
      ...(eligible &&
        ownedRead.retainPaymentSuccessorPreview && {
          paymentSuccessorQuote: {
            // A 34-byte witness program has a 330-satoshi dust threshold at the default relay rate.
            minimumChangeSatoshis: 330n,
            freshNonce: () => crypto.randomBytes(16).toString('hex'),
            derive: async (
              seed: Parameters<typeof deriveRegisteredPaymentSuccessor>[2]
            ) => {
              const profile = await requirePublicShrincsPaymentNetwork(
                network,
                this.shrincsPorts,
                ownedRead.assertCurrent
              );
              ownedRead.assertCurrent();
              return this.deriveOwnedPaymentSuccessor(
                selected,
                ownedRead,
                profile,
                seed
              );
            },
            retainPreview: ownedRead.retainPaymentSuccessorPreview,
          },
        }),
      main: syscoinMainSigner,
      getPublicPaymentFeeStatus: async () => {
        ownedRead.assertCurrent();
        const profile = await requirePublicShrincsPaymentNetwork(
          network,
          this.shrincsPorts,
          ownedRead.assertCurrent
        );
        return profile.releaseStatus;
      },
      getPaymentWindows: async () =>
        (await this.discoverPaymentAccount(ownedRead)).windows,
      getOwnedAddress: (xpub: string, isChangeAddress: boolean) => {
        if (xpub !== ownedRead.xpub)
          throw new Error('UTXO account is not active');
        const account =
          this.getVault().accounts[ownedRead.accountType][ownedRead.accountId];
        return this.getAddressForUtxoAccount(
          account,
          isChangeAddress,
          ownedRead
        );
      },
    };
  };

  private writeUtf8Diagnostic(hasUtf8Error: boolean): void {
    try {
      void Promise.resolve(
        this.storage.set('utf8Error', { hasUtf8Error })
      ).catch(() => undefined);
    } catch {
      // This diagnostic must not interrupt authentication or become an
      // unhandled rejection when an asynchronous storage client is offline.
    }
  }

  private validateAndHandleErrorByMessage(message: string) {
    const utf8ErrorMessage = 'Malformed UTF-8 data';
    if (
      message.includes(utf8ErrorMessage) ||
      message.toLowerCase().includes(utf8ErrorMessage.toLowerCase())
    ) {
      this.writeUtf8Diagnostic(true);
    }
  }

  private getAccountsState = () => {
    const vault = this.getVault();
    const { accounts, activeAccount, activeNetwork } = vault;
    return {
      activeAccountId: activeAccount.id,
      accounts,
      activeAccountType: activeAccount.type,
      activeNetwork,
    };
  };

  /**
   *
   * @param password
   * @param salt
   * @returns derived key: hex string
   */
  private encryptSHA512 = (password: string, salt: string): string => {
    // Session/encryption key derivation (used to encrypt/decrypt xprv in-memory and persisted state).
    // PBKDF2 with SHA-512, 20,000 iterations (prod default), 256-bit output.
    // NOTE: Tests override iterations to keep CI fast.
    const iterations = this.getEncIterations(20_000);
    const key = CryptoJS.PBKDF2(password, CryptoJS.enc.Hex.parse(salt), {
      keySize: 256 / 32, // 256 bits
      iterations,
      hasher: CryptoJS.algo.SHA512,
    });
    return key.toString();
  };

  private hasWebCrypto = (): boolean => {
    // MV3 service worker & extension pages: globalThis.crypto.subtle exists.
    // Jest tests mock global.crypto without subtle -> fallback to CryptoJS.
    return !!(globalThis as any)?.crypto?.subtle;
  };

  private hexToBytes = (hex: string): Uint8Array => {
    const clean = (hex || '').trim();
    if (!/^[0-9a-fA-F]*$/.test(clean) || clean.length % 2 !== 0) {
      throw new Error('Invalid hex string');
    }
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  };

  private bytesToHex = (bytes: ArrayBuffer): string => {
    const u8 = new Uint8Array(bytes);
    let hex = '';
    for (let i = 0; i < u8.length; i++) {
      hex += u8[i].toString(16).padStart(2, '0');
    }
    return hex;
  };

  private getEncIterations = (productionDefault = 900_000): number => {
    const isTestEnv =
      typeof process !== 'undefined' && process?.env?.NODE_ENV === 'test';
    if (!isTestEnv) return productionDefault;
    const override = Number.parseInt(
      process.env.SYSWEB3_PBKDF2_ENC_ITERS || '',
      10
    );
    return Number.isSafeInteger(override) && override > 0 ? override : 1_000;
  };

  private async pbkdf2WebCryptoHex(params: {
    password: string;
    saltHex: string;
    iterations: number;
    lengthBytes: number;
    hash: 'SHA-256' | 'SHA-512';
  }): Promise<string> {
    const subtle = (globalThis as any).crypto.subtle as SubtleCrypto;
    const enc = new TextEncoder();
    const passBytes = enc.encode(params.password);
    const saltBytes = this.hexToBytes(params.saltHex);

    const keyMaterial = await subtle.importKey(
      'raw',
      passBytes as unknown as BufferSource,
      { name: 'PBKDF2' },
      false,
      ['deriveBits']
    );

    const bits = await subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: saltBytes as unknown as BufferSource,
        iterations: params.iterations,
        hash: params.hash,
      },
      keyMaterial,
      params.lengthBytes * 8
    );

    return this.bytesToHex(bits);
  }

  private async encryptSHA512Async(
    password: string,
    salt: string
  ): Promise<string> {
    if (this.hasWebCrypto()) {
      // Match CryptoJS PBKDF2 output format: hex string
      return await this.pbkdf2WebCryptoHex({
        password,
        saltHex: salt,
        iterations: this.getEncIterations(),
        lengthBytes: 32, // 256-bit
        hash: 'SHA-512',
      });
    }

    throw new Error('WebCrypto is required for vault key derivation');
  }

  private async deriveLegacySessionKey(
    password: string,
    salt: string
  ): Promise<string> {
    if (this.hasWebCrypto()) {
      return this.pbkdf2WebCryptoHex({
        password,
        saltHex: salt,
        iterations: 20_000,
        lengthBytes: 32,
        hash: 'SHA-512',
      });
    }
    // Read compatibility only; new vault writes still require WebCrypto.
    return CryptoJS.PBKDF2(password, CryptoJS.enc.Hex.parse(salt), {
      keySize: 256 / 32,
      iterations: 20_000,
      hasher: CryptoJS.algo.SHA512,
    }).toString();
  }

  private async deriveStoredSessionKey(
    password: string,
    vaultKeys: any
  ): Promise<string> {
    if (vaultKeys.keyDerivation === LEGACY_ENCRYPTION_KDF) {
      return this.deriveLegacySessionKey(password, vaultKeys.salt);
    }
    if (vaultKeys.keyDerivation !== undefined) {
      throw new Error('Unsupported vault key derivation profile');
    }
    return this.encryptSHA512Async(password, vaultKeys.salt);
  }

  private getSysActivePrivateKey = (hd: SyscoinHDSigner) => {
    if (hd === null) throw new Error('No HD Signer');

    const accountIndex = hd.Signer.accountIndex;

    // Verify the account exists now
    if (!hd.Signer.accounts.has(accountIndex)) {
      throw new Error(`Account at index ${accountIndex} could not be created`);
    }

    return hd.Signer.accounts.get(accountIndex).getAccountPrivateKey();
  };

  private getInitialAccountData = ({
    label,
    signer,
    sysAccount,
    xprv,
  }: {
    label?: string;
    signer: any;
    sysAccount: ISysAccount;
    xprv: string;
  }) => {
    const { address, xpub } = sysAccount;

    return {
      id: signer.Signer.accountIndex,
      label: label || `Account ${signer.Signer.accountIndex + 1}`,
      xpub,
      xprv,
      address,
      isTrezorWallet: false,
      isLedgerWallet: false,
      isImported: false,
    };
  };

  private async _createTrezorAccount(
    coin: string,
    slip44: number,
    index: number,
    label?: string
  ) {
    const vault = this.getVault();
    const { accounts } = vault;

    // For EVM networks, Trezor expects 'eth' regardless of the network's currency
    const trezorCoin = slip44 === 60 ? 'eth' : coin;

    const { descriptor, balance: _balance } =
      await this.requireTrezorSigner().getAccountInfo({
        coin: trezorCoin,
        slip44,
        index,
      });
    const xpub = descriptor;
    const balance = _balance;

    let ethPubKey = '';

    const isEVM = isEvmCoin(coin, slip44);

    // For EVM networks, we need to get the actual address from Trezor
    let address: string;
    if (isEVM) {
      // For EVM, the descriptor from getAccountInfo is the address
      address = xpub;

      // Get the public key for EVM
      const response = await this.requireTrezorSigner().getPublicKey({
        coin: trezorCoin,
        slip44,
        index: +index,
      });
      ethPubKey = response.publicKey;
    } else {
      // For UTXO, use the xpub to derive the address
      // Always use first receive address (index 0) for imported account display
      address = this.deriveFirstUtxoAddress(xpub, vault.activeNetwork);
    }

    if (this.accountAddressExists(accounts, address, isEVM))
      throw new Error('Account already exists on your Wallet.');
    if (!xpub || !address)
      throw new Error(
        'Something wrong happened. Please, try again or report it'
      );

    // Use getNextAccountId to properly handle placeholder accounts
    const id = this.getNextAccountId(accounts[KeyringAccountType.Trezor]);

    // Convert balance from satoshis to SYS safely
    // Using string manipulation to avoid precision loss
    let syscoinBalance = 0;
    if (!isEVM && balance) {
      const balanceStr = balance.toString();
      // Handle conversion without division to preserve precision
      if (balanceStr.length > 8) {
        // Has whole SYS part
        const wholePart = balanceStr.slice(0, -8);
        const decimalPart = balanceStr.slice(-8);
        syscoinBalance = parseFloat(`${wholePart}.${decimalPart}`);
      } else {
        // Less than 1 SYS
        const paddedBalance = balanceStr.padStart(8, '0');
        syscoinBalance = parseFloat(`0.${paddedBalance}`);
      }
    }

    const trezorAccount = {
      ...this.initialTrezorAccountState,
      balances: {
        syscoin: isEVM ? 0 : syscoinBalance,
        ethereum: 0,
      },
      address,
      label: label ? label : `Trezor ${id + 1}`,
      id,
      xprv: '',
      xpub: isEVM ? ethPubKey : xpub,
      assets: {
        syscoin: [],
        ethereum: [],
      },
    } as IKeyringAccountState;

    return trezorAccount;
  }

  private async _createLedgerAccount(
    coin: string,
    slip44: number,
    index: number,
    label?: string
  ) {
    const vault = this.getVault();
    const { accounts } = vault;
    let xpub;
    let address = '';
    if (isEvmCoin(coin, slip44)) {
      const { address: ethAddress, publicKey } =
        await this.requireLedgerSigner().evm.getEvmAddressAndPubKey({
          accountIndex: index,
        });
      address = ethAddress;
      xpub = publicKey;
    } else {
      const ledgerXpub = await this.requireLedgerSigner().utxo.getXpub({
        index: index,
        coin,
        slip44,
      });

      // Convert device-returned extended key to BIP84 zpub/vpub for storage/backend usage
      const { types } = getNetworkConfig(slip44, coin);
      const bip84Target =
        slip44 === 1
          ? (types.zPubType as any).testnet.vpub
          : types.zPubType.mainnet.zpub;
      xpub = convertExtendedKeyVersion(ledgerXpub, bip84Target);

      // Always use first receive address (index 0) for imported account display
      address = this.deriveFirstUtxoAddress(xpub, vault.activeNetwork);
    }

    if (this.accountAddressExists(accounts, address, isEvmCoin(coin, slip44)))
      throw new Error('Account already exists on your Wallet.');
    if (!xpub || !address)
      throw new Error(
        'Something wrong happened. Please, try again or report it'
      );

    // Use getNextAccountId to properly handle placeholder accounts
    const id = this.getNextAccountId(accounts[KeyringAccountType.Ledger]);

    const currentBalances = { syscoin: 0, ethereum: 0 };

    const ledgerAccount = {
      ...this.initialLedgerAccountState,
      balances: currentBalances,
      address,
      label: label ? label : `Ledger ${id + 1}`,
      id,
      xprv: '',
      xpub,
      assets: {
        syscoin: [],
        ethereum: [],
      },
    } as IKeyringAccountState;

    return ledgerAccount;
  }

  private getFormattedBackendAccount = async ({
    signer,
  }: {
    signer: SyscoinHDSigner;
  }): Promise<ISysAccount> => {
    // MUCH SIMPLER: Just use the signer directly - no BIP84 needed!
    // Get address directly from the signer (always correct for current network)
    const address = signer.createAddress(0, false, 84) as string;
    const xpub = signer.getAccountXpub();

    return {
      address,
      xpub,
    };
  };
  // Common helper method for UTXO account creation
  public async deriveLegacySyscoinHDAccount(accountId: number, label?: string) {
    validatePaymentRange(accountId, 1);
    if (this.getVault().activeNetwork.kind !== INetworkType.Syscoin)
      throw new Error('Select a Syscoin UTXO network');
    try {
      // Create fresh signer just for this account creation operation
      const freshHDSigner = this.createOnDemandUTXOSigner(accountId);

      const sysAccount = await this.getFormattedBackendAccount({
        signer: freshHDSigner,
      });

      const encryptedXprv = this.getEncryptedXprv(freshHDSigner);

      // Generate network-aware label if none provided
      const vault = this.getVault();
      const network = vault.activeNetwork;
      const defaultLabel = this.generateNetworkAwareLabel(accountId, network);

      return {
        ...this.getInitialAccountData({
          label: label || defaultLabel,
          signer: freshHDSigner,
          sysAccount,
          xprv: encryptedXprv,
        }),
        balances: { syscoin: 0, ethereum: 0 },
      } as IKeyringAccountState;
    } catch (error) {
      console.log('ERROR createUTXOAccountAtIndex', {
        error,
      });
      this.validateAndHandleErrorByMessage(error.message);
      throw error;
    }
  }

  /** Restore a historical BIP84 account alongside the default HD payment account. */
  public async restoreLegacySyscoinAccount(
    accountIndex: number,
    label?: string
  ) {
    validatePaymentRange(accountIndex, 1);
    const network = this.getVault().activeNetwork;
    if (
      network.kind !== INetworkType.Syscoin ||
      ![57, 5700, 31337].includes(network.chainId)
    )
      throw new Error('Select a Syscoin UTXO network');
    const signer = this.createOnDemandUTXOSigner(accountIndex);
    const xpub = signer.getAccountXpub();
    const { HDAccount, Imported } = this.getVault().accounts;
    if (
      [
        ...Object.values<IKeyringAccountState>(HDAccount),
        ...Object.values<IKeyringAccountState>(Imported),
      ].some((account) => account.xpub === xpub && account.xprv)
    )
      throw new Error('Legacy account already exists');
    return this.importAccount(
      this.getSysActivePrivateKey(signer),
      label ?? this.generateNetworkAwareLabel(accountIndex, network)
    );
  }

  private legacyPaymentIdentity(genesis: string, accountId: number): string {
    const mnemonic = this.getDecryptedMnemonic().normalize('NFKD');
    if (!this.isSeedValid(mnemonic))
      throw new Error('Valid wallet phrase required');
    const root = CryptoJS.PBKDF2(mnemonic, 'mnemonic', {
      hasher: CryptoJS.algo.SHA512,
      iterations: 2048,
      keySize: 16,
    });
    const child = CryptoJS.HmacSHA256(
      `PALI/P2MR/watch-identity/v1/${genesis}/account/${accountId}`,
      root
    );
    try {
      return child.toString(CryptoJS.enc.Hex);
    } finally {
      root.words.fill(0);
      child.words.fill(0);
    }
  }

  public async deriveSyscoinHDAccount(
    accountId: number,
    label?: string,
    options?: {
      paymentKeyDerivation: PaymentKeyDerivation;
    }
  ) {
    validatePaymentRange(accountId, 1);
    if (this.getVault().activeNetwork.kind !== INetworkType.Syscoin)
      throw new Error('Select a UTXO network');
    const network = this.getVault().activeNetwork;
    // Other UTXO chains retain their registered HD derivation.
    if (![57, 5700, 31337].includes(network.chainId))
      return this.deriveLegacySyscoinHDAccount(accountId, label);
    const genesis =
      network.chainId === 31337
        ? regtestPaymentNetwork(network).genesisHash
        : paymentP2MRNetwork(network).genesisHash;
    const standard =
      paymentKeyDerivation(
        options?.paymentKeyDerivation,
        'slip27-shrincs-v1'
      ) === 'slip27-shrincs-v1';
    const source = standard ? this.slip27Account(accountId) : undefined;
    try {
      const account = {
        ...(source && { paymentKeyDerivation: 'slip27-shrincs-v1' as const }),
        paymentIdentity: source
          ? source.identity()
          : this.legacyPaymentIdentity(genesis, accountId),
        id: accountId,
        label: label || this.generateNetworkAwareLabel(accountId, network),
        isTrezorWallet: false,
        isLedgerWallet: false,
        isImported: false,
        balances: { syscoin: 0, ethereum: 0 },
        paymentDerivationIndex: accountId,
      };
      if (network.chainId !== 31337) {
        return {
          ...account,
          paymentProfile: 'shrincs-pending' as const,
          address: '',
          xpub: '',
          xprv: '',
        };
      }
      const guard = this.capturePsbtSigningContext();
      let active = false;
      try {
        await requireShrincsNetwork(network, this.shrincsPorts, guard);
        active = true;
      } catch {
        guard();
      }
      const backup =
        source ??
        (await this.generatePaymentBackup('regtest-shrincs', accountId)).backup;
      const window = await derivePaymentWindow(
        backup,
        network,
        { receiveStart: 0, changeStart: 0, count: 20 },
        this.shrincsPorts,
        guard
      );
      guard();
      return {
        ...account,
        paymentProfile: active
          ? ('p2mr-hd-v1' as const)
          : ('shrincs-pending' as const),
        paymentSuite: 'regtest-shrincs' as const,
        address: active ? window.receive[0]!.address : '',
        xpub: window.descriptor,
        xprv:
          typeof backup !== 'string'
            ? ''
            : this.withSecureData((password) =>
                CryptoJS.AES.encrypt(backup, password).toString()
              ),
      };
    } finally {
      source?.destroy();
    }
  }

  public async migrateSingleAddressP2MRPaymentAccount(): Promise<IKeyringAccountState> {
    const vault = this.getVault();
    const account =
      vault.accounts[vault.activeAccount.type][vault.activeAccount.id];
    if (
      vault.activeAccount.type !== KeyringAccountType.Imported ||
      account.paymentSuite !== 'regtest-shrincs' ||
      account.paymentProfile ||
      !account.address ||
      account.xpub !== account.address
    )
      throw new Error('Select a single-address SHRINCS payment account');

    const guard = this.capturePsbtSigningContext();
    await requireShrincsNetwork(vault.activeNetwork, this.shrincsPorts, guard);
    const window = await derivePaymentWindow(
      this.paymentBackup(account),
      vault.activeNetwork,
      { receiveStart: 0, changeStart: 0, count: 20 },
      this.shrincsPorts,
      guard
    );
    guard();
    if (window.receive[0]!.address !== account.address)
      throw new Error('Original payment address does not match the backup');
    return {
      ...account,
      paymentProfile: 'p2mr-hd-v1' as const,
      xpub: window.descriptor,
    };
  }

  public async activateP2MRPaymentAccount(): Promise<IKeyringAccountState> {
    const vault = this.getVault();
    const account =
      vault.accounts[vault.activeAccount.type][vault.activeAccount.id];
    if (account.paymentProfile !== 'shrincs-pending')
      throw new Error('This account is not pending SHRINCS payments');
    const guard = this.capturePsbtSigningContext();
    if (vault.activeNetwork.chainId !== 31337) {
      if (
        vault.activeAccount.type !== KeyringAccountType.HDAccount ||
        account.paymentKeyDerivation !== 'slip27-shrincs-v1' ||
        account.address ||
        account.xpub ||
        account.xprv
      )
        throw new Error(
          'Only a pending mnemonic account can activate public SHRINCS'
        );
      const window = await this.withPaymentSource(account, (source) =>
        derivePaymentWindow(
          source,
          vault.activeNetwork,
          { receiveStart: 0, changeStart: 0, count: 20 },
          this.shrincsPorts,
          guard
        )
      );
      guard();
      return {
        ...account,
        paymentProfile: 'p2mr-hd-v1' as const,
        address: window.receive[0]!.address,
        paymentCommitment: window.paymentCommitment,
        xpub: window.descriptor,
      };
    }
    if (!account.xpub.startsWith('p2mrw1:'))
      throw new Error(
        'This pending account has no assigned SHRINCS payment profile'
      );
    const { genesisHash, hrp } = await requireShrincsNetwork(
      vault.activeNetwork,
      this.shrincsPorts,
      guard
    );
    const window = parsePaymentWindow(account.xpub, genesisHash, hrp);
    const root = await this.withPaymentSource(account, (source) =>
      regtestShrincsDescriptor(
        typeof source === 'string' ? source : source.childBackup(0, 0),
        vault.activeNetwork,
        this.shrincsPorts,
        guard
      )
    );
    if (
      window.receive[0]!.index !== 0 ||
      root.address !== window.receive[0]!.address
    )
      throw new Error('Payment root does not match the wallet');
    guard();
    return {
      ...account,
      paymentProfile: 'p2mr-hd-v1' as const,
      address: root.address,
    };
  }

  private async addNewAccountToSyscoinChain(label?: string, legacy = false) {
    try {
      // Get next available account ID
      const vault = this.getVault();
      const accounts = { ...vault.accounts[KeyringAccountType.HDAccount] };
      if (legacy)
        return this.deriveLegacySyscoinHDAccount(
          this.getNextAccountId(accounts),
          label
        );
      // A backup imported by an older wallet can already own the mnemonic's next child.
      for (;;) {
        const nextId = this.getNextAccountId(accounts);
        const candidate = await this.deriveSyscoinHDAccount(nextId, label);
        if (candidate.paymentSuite !== 'regtest-shrincs') return candidate;
        const original = deriveDescriptorAddress(
          candidate.xpub,
          vault.activeNetwork
        );
        if (!this.accountAddressExists(vault.accounts, original))
          return candidate;
        accounts[nextId] = candidate;
      }
    } catch (error) {
      console.log('ERROR addNewAccountToSyscoinChain', {
        error,
      });
      this.validateAndHandleErrorByMessage(error.message);
      throw error;
    }
  }

  private async addNewAccountToEth(label?: string) {
    try {
      // Get next available account ID
      const vault = this.getVault();
      const accounts = vault.accounts[KeyringAccountType.HDAccount];
      const nextId = this.getNextAccountId(accounts);

      // EVM accounts should use generic labels since they work across all EVM networks
      const defaultLabel = `Account ${nextId + 1}`;

      const newAccount = await this.setDerivedWeb3Accounts(
        nextId,
        label || defaultLabel
      );

      return newAccount;
    } catch (error) {
      console.log('ERROR addNewAccountToEth', {
        error,
      });
      this.validateAndHandleErrorByMessage(error.message);
      throw error;
    }
  }

  // Helper method to get next available account ID - fills gaps when accounts are deleted
  private getNextAccountId(accounts: any): number {
    const existingIds = Object.values(accounts)
      .filter((account: any) => {
        // Only count accounts that have been properly initialized
        // Placeholder accounts have empty addresses/xprv/xpub
        return (
          account &&
          ((account.address && account.xpub) ||
            (account.paymentProfile === 'shrincs-pending' &&
              /^[0-9a-f]{64}$/.test(account.paymentIdentity)))
        );
      })
      .map((account: any) => account.id)
      .filter((id) => !isNaN(id))
      .sort((a, b) => a - b); // Sort to find gaps efficiently

    if (existingIds.length === 0) {
      return 0;
    }

    // Find the first gap in the sequence
    for (let i = 0; i < existingIds.length; i++) {
      if (existingIds[i] !== i) {
        // Found a gap at position i
        return i;
      }
    }

    // No gaps found, return next sequential ID
    return existingIds.length;
  }

  private getBasicWeb3AccountInfo = (id: number, label?: string) => {
    return {
      id,
      isTrezorWallet: false,
      isLedgerWallet: false,
      label: label ? label : `Account ${id + 1}`,
    };
  };

  private setDerivedWeb3Accounts = async (
    id: number,
    label: string
  ): Promise<IKeyringAccountState> => {
    try {
      // For account creation, derive from mnemonic (since account doesn't exist yet)
      const mnemonic = this.getDecryptedMnemonic();
      const derivationPath = getAddressDerivationPath('eth', 60, 0, false, id);
      const derivedAccount = deriveEvmAccountFromMnemonic(
        mnemonic,
        derivationPath
      );

      const basicAccountInfo = this.getBasicWeb3AccountInfo(id, label);

      const createdAccount = {
        address: derivedAccount.address,
        xpub: derivedAccount.publicKey,
        xprv: this.withSecureData((sessionPwd) => {
          return CryptoJS.AES.encrypt(
            derivedAccount.privateKey,
            sessionPwd
          ).toString();
        }),
        isImported: false,
        ...basicAccountInfo,
        balances: { syscoin: 0, ethereum: 0 },
      };

      // NOTE: Account creation should be dispatched to Redux store, not stored here
      // Return the account data for Pali to add to store
      return createdAccount;
    } catch (error) {
      console.log('ERROR setDerivedWeb3Accounts', {
        error,
      });
      this.validateAndHandleErrorByMessage(error.message);
      throw error;
    }
  };

  private setSignerEVM = async (network: INetwork): Promise<void> => {
    const abortController = new AbortController();
    try {
      // With multi-keyring architecture, this is only called on EVM keyrings
      this.ethereumTransaction.setWeb3Provider(network);
      abortController.abort();
    } catch (error) {
      abortController.abort();
      throw new Error(`SetSignerEVM: Failed with ${error}`);
    }
  };

  private clearTemporaryLocalKeys = async () => {
    // Clear the vault completely.
    // For v4, the vault is encrypted with a derived key, so the safest wipe is to delete the stored blob.
    await this.storage.deleteItem('vault');

    // Remove vault-keys from storage so no vault exists at all
    await this.storage.deleteItem('vault-keys');

    console.log('[KeyringManager] Temporary local keys cleared');
    this.logout();
  };

  #installVaultSession(
    mnemonic: string,
    key: string,
    assertCurrent?: () => void
  ): void {
    const ciphertext = CryptoJS.AES.encrypt(mnemonic, key).toString();
    const password = new SecureBuffer(key);
    const encryptedMnemonic = new SecureBuffer(ciphertext);
    try {
      assertCurrent?.();
      this.#replaceSessionBuffers(password, encryptedMnemonic);
    } catch (error) {
      password.clear();
      encryptedMnemonic.clear();
      throw error;
    }
  }

  async #recreateSessionFromVault(
    saltedHashPassword: string,
    assertCurrent: () => void
  ): Promise<() => void> {
    try {
      // v4 vault is encrypted with the derived session password key (PBKDF2 output)
      // `saltedHashPassword` is the derived session password key passed by caller.
      const { mnemonic } = await this.vaultPersistence.getDecryptedVault(
        saltedHashPassword
      );
      assertCurrent();

      if (!mnemonic) {
        throw new Error('Mnemonic not found in vault');
      }

      this.#installVaultSession(mnemonic, saltedHashPassword, assertCurrent);
      // Capture the installed revision before returning to the async caller.
      return this.#captureSessionGuard();
    } catch (error) {
      console.error('ERROR recreateSessionFromVault', { error });
      throw error;
    }
  }

  private async _getPrivateKeyAccountInfos(
    privKey: string,
    label?: string,
    options?: { utxoAddressType?: 'p2wpkh' | 'p2pkh' | 'p2tr' }
  ) {
    const vault = this.getVault();
    const { accounts } = vault;
    if (
      privKey.startsWith('syspqkey2:') ||
      privKey.startsWith('sysshrincsdev1:')
    ) {
      if (options?.utxoAddressType)
        throw new Error('A P2MR payment backup already fixes its address type');
      const regtest = privKey.startsWith('sysshrincsdev1:');
      const descriptor = regtest
        ? await this.previewRegtestShrincsPaymentBackup(privKey)
        : await previewP2MRPaymentBackup(privKey, vault.activeNetwork);
      const { address } = descriptor;
      const paymentWindow = regtest
        ? await derivePaymentWindow(
            privKey,
            vault.activeNetwork,
            { receiveStart: 0, changeStart: 0, count: 20 },
            this.shrincsPorts,
            this.capturePsbtSigningContext()
          )
        : undefined;
      if (this.accountAddressExists(accounts, address))
        throw new Error('Account already exists on your Wallet.');
      const id = this.getNextAccountId(accounts[KeyringAccountType.Imported]);
      const imported = {
        ...initialActiveImportedAccountState,
        address,
        ...('paymentCommitment' in descriptor &&
        typeof descriptor.paymentCommitment === 'string'
          ? { paymentCommitment: descriptor.paymentCommitment }
          : { paymentSuite: 'regtest-shrincs' as const }),
        label: label || `Imported ${id + 1}`,
        id,
        balances: { syscoin: 0, ethereum: 0 },
        isImported: true,
        xprv: this.withSecureData((sessionPwd) =>
          CryptoJS.AES.encrypt(privKey, sessionPwd).toString()
        ),
        ...(paymentWindow && { paymentProfile: 'p2mr-hd-v1' as const }),
        xpub: paymentWindow?.descriptor ?? address,
        assets: { syscoin: [], ethereum: [] },
      };
      return imported satisfies IKeyringAccountState;
    }
    let p2pkhCompressed = false;
    let importedAccountValue: {
      address: string;
      privateKey: string;
      publicKey: string;
    } | null = null;

    const balances = {
      syscoin: 0,
      ethereum: 0,
    };

    // Try to validate as extended private key first
    const networkToUse = vault.activeNetwork;
    const zprvValidation = this.validateZprv(privKey, networkToUse);

    // Check if we're on an EVM network (slip44 = 60) or UTXO network
    const isEvmNetwork = networkToUse.slip44 === 60;

    if (zprvValidation.isValid) {
      // This is a valid UTXO extended private key
      if (isEvmNetwork) {
        throw new Error(
          'Cannot import UTXO private key on EVM network. Please switch to a UTXO network (Bitcoin/Syscoin) first.'
        );
      }
      const { node, network } = zprvValidation;

      if (!node || !network) {
        throw new Error('Failed to validate extended private key');
      }

      // Always use index 0 for consistency
      const nodeChild = node.derivePath(`0/0`);
      if (!nodeChild) {
        throw new Error('Failed to derive child node');
      }

      // Choose address type based on options or default to p2wpkh
      let addrObj;
      if (options?.utxoAddressType === 'p2pkh') {
        addrObj = bjs.payments.p2pkh({
          pubkey: nodeChild.publicKey,
          network,
        });
      } else if (options?.utxoAddressType === 'p2tr') {
        // For taproot, use x-only public key (32 bytes instead of 33)
        const xOnly =
          nodeChild.publicKey.length === 33
            ? nodeChild.publicKey.slice(1, 33)
            : nodeChild.publicKey;
        addrObj = bjs.payments.p2tr({
          internalPubkey: xOnly,
          network,
        });
      } else {
        // Default to SegWit (p2wpkh)
        addrObj = bjs.payments.p2wpkh({
          pubkey: nodeChild.publicKey,
          network,
        });
      }

      const { address } = addrObj;
      if (!address) {
        throw new Error('Failed to generate address');
      }

      importedAccountValue = {
        address,
        // IMPORTANT: Store BIP84 extended *public* key (zpub/vpub), not device-style xpub/tpub.
        // Blockbook derives different address branches depending on version bytes.
        // Using zpub/vpub ensures UTXO discovery and `input.path` match BIP84 (m/84'/slip44'/...),
        // which is required for HD signing.
        publicKey: (() => {
          try {
            const { types } = getNetworkConfig(
              networkToUse.slip44,
              networkToUse.currency || 'Bitcoin'
            );
            const target =
              networkToUse.slip44 === 1
                ? (types.zPubType as any).testnet.vpub
                : types.zPubType.mainnet.zpub;
            return convertExtendedKeyVersion(
              node.neutered().toBase58(),
              target
            );
          } catch (_e) {
            // Fall back to the default neutered key if conversion fails.
            return node.neutered().toBase58();
          }
        })(),
        privateKey: privKey,
      };

      balances.syscoin = 0;
    } else {
      // If not a valid zprv/vprv, on UTXO networks try WIF
      const isEvmNetwork = networkToUse.slip44 === 60;
      let handledAsUtxo = false;
      if (!isEvmNetwork) {
        const wifValidation = this.validateWif(privKey, networkToUse);
        if (wifValidation.isValid) {
          // Create address from WIF and treat as single-address imported account
          const { networks } = getNetworkConfig(
            networkToUse.slip44,
            networkToUse.currency || 'Bitcoin'
          );
          const isTestnet = networkToUse.slip44 === 1;
          const bitcoinNetwork = isTestnet
            ? networks.testnet
            : networks.mainnet;

          const keyPair = (syscoinjs.utils as any).bitcoinjs.ECPair.fromWIF(
            privKey,
            bitcoinNetwork
          );
          // Choose address type based on options or default behavior
          let addrObj;
          if (options?.utxoAddressType === 'p2pkh') {
            p2pkhCompressed = keyPair.compressed;
            addrObj = bjs.payments.p2pkh({
              pubkey: keyPair.publicKey,
              network: bitcoinNetwork,
            });
          } else if (options?.utxoAddressType === 'p2tr') {
            // For taproot, use x-only public key (32 bytes instead of 33)
            const xOnly =
              keyPair.publicKey.length === 33
                ? keyPair.publicKey.slice(1, 33)
                : keyPair.publicKey;
            addrObj = bjs.payments.p2tr({
              internalPubkey: xOnly,
              network: bitcoinNetwork,
            });
          } else {
            // Default to SegWit (p2wpkh)
            addrObj = bjs.payments.p2wpkh({
              pubkey: keyPair.publicKey,
              network: bitcoinNetwork,
            });
          }
          const address = addrObj.address;
          if (!address) {
            throw new Error('Failed to generate address from WIF');
          }

          importedAccountValue = {
            address,
            // For single-address WIF accounts, store xpub as the address marker
            publicKey: address,
            privateKey: privKey,
          };

          // Set UTXO balance bucket
          balances.syscoin = 0;
          handledAsUtxo = true;

          // Proceed to account creation below
        } else if (!isEvmNetwork && wifValidation.message) {
          // Provide useful feedback on UTXO network if WIF was attempted and failed
          // Continue to EVM handling only if actually EVM network
        }
      }

      // Check if the validation failed due to network mismatch
      if (
        zprvValidation.message &&
        zprvValidation.message.includes('Network mismatch')
      ) {
        throw new Error(zprvValidation.message);
      }

      // Check if the validation failed due to invalid key prefix (only for known extended key formats)
      if (
        zprvValidation.message &&
        zprvValidation.message.includes('Invalid key prefix')
      ) {
        throw new Error(zprvValidation.message);
      }

      // Check if it failed parsing as an extended key
      if (
        zprvValidation.message &&
        zprvValidation.message.includes('Failed to parse extended private key')
      ) {
        throw new Error(zprvValidation.message);
      }

      // Check if it looks like an extended key that failed validation
      const knownExtendedKeyPrefixes = [
        'xprv',
        'xpub',
        'yprv',
        'ypub',
        'zprv',
        'zpub',
        'tprv',
        'tpub',
        'uprv',
        'upub',
        'vprv',
        'vpub',
      ];
      const prefix = privKey.substring(0, 4);
      const looksLikeExtendedKey = knownExtendedKeyPrefixes.includes(prefix);

      if (looksLikeExtendedKey) {
        // This looks like a UTXO extended key, but it failed validation
        // Don't try to import it as an EVM key
        if (isEvmNetwork) {
          throw new Error(
            'Cannot import UTXO private key on EVM network. Please switch to a UTXO network (Bitcoin/Syscoin) first.'
          );
        }
        // For UTXO networks, throw the original validation error
        throw new Error(
          zprvValidation.message || 'Invalid extended private key'
        );
      }

      // If it's not an extended key and not a valid WIF, treat it as an Ethereum private key
      // But first check if we're on an EVM network
      if (!isEvmNetwork && !handledAsUtxo) {
        throw new Error(
          'Cannot import EVM private key on UTXO network. Please switch to an EVM network first.'
        );
      }

      if (!handledAsUtxo) {
        const hexPrivateKey =
          privKey.slice(0, 2) === '0x' ? privKey : `0x${privKey}`;

        // Validate it's a valid hex string (32 bytes = 64 hex chars)
        if (
          !/^0x[0-9a-fA-F]{64}$/.test(hexPrivateKey) &&
          !/^[0-9a-fA-F]{64}$/.test(privKey)
        ) {
          throw new Error(
            'Invalid private key format. Expected 32-byte hex string or extended private key.'
          );
        }

        importedAccountValue =
          this.ethereumTransaction.importAccount(hexPrivateKey);

        balances.ethereum = 0;
      }
    }

    if (!importedAccountValue) {
      throw new Error(
        'Invalid private key format. Expected WIF, extended private key, or 32-byte hex.'
      );
    }

    const { address, publicKey, privateKey } = importedAccountValue;

    // Validate duplicates across all account buckets, including passkey smart accounts.
    if (this.accountAddressExists(accounts, address, isEvmNetwork))
      throw new Error(
        'Account already exists, try again with another Private Key.'
      );

    const id = this.getNextAccountId(accounts[KeyringAccountType.Imported]);
    const defaultLabel: string = label || `Imported ${id + 1}`;
    return {
      ...initialActiveImportedAccountState,
      address,
      label: defaultLabel,
      id,
      balances,
      isImported: true,
      xprv: this.withSecureData((sessionPwd) => {
        return CryptoJS.AES.encrypt(privateKey, sessionPwd).toString();
      }),
      xpub: publicKey,
      ...(p2pkhCompressed && { p2pkhCompressed }),
      assets: {
        syscoin: [],
        ethereum: [],
      },
    } as IKeyringAccountState;
  }

  // NEW: On-demand signer creation methods

  /**
   * Common method to decrypt mnemonic from session
   * Eliminates code duplication across multiple methods
   */
  private getDecryptedMnemonic(): string {
    if (!this.sessionMnemonic || !this.sessionPassword) {
      throw new Error('Session information not available');
    }

    const mnemonic = this.withSecureData((sessionPwd, sessionMnemonic) => {
      const decrypted = CryptoJS.AES.decrypt(
        sessionMnemonic,
        sessionPwd
      ).toString(CryptoJS.enc.Utf8);

      if (!decrypted) {
        throw new Error('Failed to decrypt mnemonic');
      }

      return decrypted;
    });

    return mnemonic;
  }

  /**
   * Creates network RPC config from current active network without making RPC calls
   * Common utility for all on-demand signer creation
   */
  private createNetworkRpcConfig() {
    const network = this.getVault().activeNetwork;

    return {
      formattedNetwork: network,
      networkConfig: getWalletUtxoNetworkConfig(network),
    };
  }

  /**
   * Common signer creation logic - takes decrypted mnemonic/zprv and creates fresh signer
   * OPTIMIZED: No RPC call needed - uses network config directly
   */
  private createFreshUTXOSigner(
    mnemonicOrZprv: string,
    accountId: number
  ): SyscoinHDSigner {
    // Create signer using network config directly (no RPC call)
    const rpcConfig = this.createNetworkRpcConfig();
    // Type assertion to match getSyscoinSigners expected interface
    const { hd } = getSyscoinSigners({
      mnemonic: mnemonicOrZprv,
      rpc: rpcConfig as any,
    });

    // Create account at the specified index and set it as active
    // Note: createAccountAtIndex is synchronous despite TypeScript types
    hd.createAccountAtIndex(accountId, 84);

    // Verify the account was created correctly
    if (!hd.Signer.accounts.has(accountId)) {
      throw new Error(`Failed to create account at index ${accountId}`);
    }

    // Verify the correct account is active
    if (hd.Signer.accountIndex !== accountId) {
      throw new Error(
        `Account index mismatch: expected ${accountId}, got ${hd.Signer.accountIndex}`
      );
    }

    return hd;
  }

  /**
   * Creates a fresh UTXO signer for HD accounts derived from the main seed
   * OPTIMIZED: No RPC call needed - uses network config directly
   */
  private createOnDemandUTXOSigner(accountId: number): SyscoinHDSigner {
    // Use common method to avoid code duplication
    const mnemonic = this.getDecryptedMnemonic();
    return this.createFreshUTXOSigner(mnemonic, accountId);
  }

  // NEW: Helper methods for HD signer management
  private isZprv(key: string): boolean {
    const zprvPrefixes = ['zprv', 'tprv', 'vprv', 'xprv'];
    return zprvPrefixes.some((prefix) => key.startsWith(prefix));
  }
  // NEW: Separate session initialization from account creation
  public initializeSession = async (
    seedPhrase: string,
    password: string
  ): Promise<void> => {
    this.assertSecretAccess();
    // Validate inputs first
    if (!BIP84.validateMnemonic(seedPhrase)) {
      throw new Error('Invalid Seed');
    }

    const assertCurrent = this.#captureSessionGuard();
    assertCurrent();
    const [vault, vaultKeys] = await Promise.all([
      this.storage.get('vault'),
      this.storage.get('vault-keys'),
    ]);
    assertCurrent();
    const hasVault = vault !== undefined && vault !== null;
    const hasVaultKeys = vaultKeys !== undefined && vaultKeys !== null;
    const livePassword = this.sessionPassword;
    const liveMnemonic = this.sessionMnemonic;

    // Only an already-unlocked, matching session may repeat initialization.
    // Restoring any existing wallet must use unlock(), never rewrite its vault.
    if (
      livePassword &&
      liveMnemonic &&
      !livePassword.isCleared() &&
      !liveMnemonic.isCleared()
    ) {
      if (!hasVault || !hasVaultKeys || !vaultKeys.salt) {
        throw new Error(
          'Cannot initialize a new vault over existing wallet storage'
        );
      }
      const sessionPasswordSaltedHash = await this.deriveStoredSessionKey(
        password,
        vaultKeys
      );
      assertCurrent();
      if (
        livePassword === this.sessionPassword &&
        liveMnemonic === this.sessionMnemonic &&
        sessionPasswordSaltedHash === this.getSessionPasswordString()
      ) {
        // Same password - check if it's the same mnemonic to ensure full idempotency
        let currentMnemonic: string | undefined;
        try {
          currentMnemonic = this.withSecureData(
            (sessionPwd, sessionMnemonic) => {
              return CryptoJS.AES.decrypt(sessionMnemonic, sessionPwd).toString(
                CryptoJS.enc.Utf8
              );
            }
          );
        } catch (error) {
          // If we can't decrypt, fall through to error
        }
        if (currentMnemonic === seedPhrase) {
          const storedVault = await this.vaultPersistence.getDecryptedVault(
            sessionPasswordSaltedHash
          );
          assertCurrent();
          if (
            livePassword === this.sessionPassword &&
            liveMnemonic === this.sessionMnemonic &&
            !livePassword.isCleared() &&
            !liveMnemonic.isCleared() &&
            storedVault?.mnemonic === seedPhrase
          ) {
            // This is a read-only identity check, not a second vault write.
            return;
          }
        }
      }

      // Different password or mnemonic - this is not a simple re-initialization
      throw new Error(
        'Wallet already initialized with different parameters. Unlock the existing wallet or explicitly remove it before starting setup.'
      );
    }

    if (hasVault || hasVaultKeys) {
      throw new Error(
        'Cannot initialize a new vault over existing wallet storage'
      );
    }

    const salt = crypto.randomBytes(16).toString('hex');
    // v4 stores only the salt on disk. A genuinely fresh initialization always
    // commits its own salt and ciphertext together under the vault mutex.
    const sessionPasswordSaltedHash = await this.deriveStoredSessionKey(
      password,
      { salt }
    );

    // Encrypt and store vault (mnemonic storage) - now uses single vault for all networks
    await this.vaultPersistence.setEncryptedVault(
      {
        mnemonic: seedPhrase, // Store plain mnemonic - setEncryptedVault will encrypt the entire vault
      },
      // v4 vault is encrypted with the derived session password key (PBKDF2 output)
      sessionPasswordSaltedHash,
      { salt },
      assertCurrent
    );

    assertCurrent();
    const assertInstalled = await this.#recreateSessionFromVault(
      sessionPasswordSaltedHash,
      assertCurrent
    );
    assertInstalled();
  };

  // NEW: Create first account without signer setup
  public createFirstAccount = async (
    label?: string
  ): Promise<IKeyringAccountState> => {
    if (!this.sessionPassword || !this.sessionMnemonic) {
      throw new Error(
        'Session must be initialized first. Call initializeSession.'
      );
    }

    const vault = this.getVault();
    const network = vault.activeNetwork;

    if (network.kind === INetworkType.Syscoin) {
      return this.deriveSyscoinHDAccount(0, label);
    } else {
      // EVM accounts get generic labels since they work across all EVM networks
      const defaultLabel = label || 'Account 1';
      return await this.setDerivedWeb3Accounts(0, defaultLabel);
    }
  };

  public initializeWalletSecurely = async (
    seedPhrase: string,
    password: string
  ): Promise<IKeyringAccountState> => {
    if (this.secretLifetime === 'session') {
      await this.initializeSession(seedPhrase, password);
      return await this.createFirstAccount();
    }
    if (this.secretOperation) throw new Error('Secret operation is busy');
    const operation: SecretOperation = {
      active: true,
      working: true,
      assertCurrent: () => {
        if (!operation.active || this.secretOperation !== operation)
          throw new Error('Secret operation cancelled');
        this.#assertSessionOwner();
      },
    };
    this.secretOperation = operation;
    try {
      await this.initializeSession(seedPhrase, password);
      operation.assertCurrent();
      const result = await this.createFirstAccount();
      operation.assertCurrent();
      this.publicSession = true;
      this.publicSessionRevision++;
      return result;
    } finally {
      operation.active = false;
      this.clearSecretMaterial(this.publicSession);
      if (this.secretOperation === operation) this.secretOperation = undefined;
    }
  };
  // Helper methods for secure buffer operations
  private getSessionPasswordString(): string {
    this.assertSecretAccess();
    if (!this.sessionPassword || this.sessionPassword.isCleared()) {
      throw new Error('Session password not available');
    }
    // WARNING: This exposes sensitive data as a string
    // Use only for CryptoJS operations that require string input
    return this.sessionPassword.toString();
  }

  private getSessionMnemonicString(): string {
    this.assertSecretAccess();
    if (!this.sessionMnemonic || this.sessionMnemonic.isCleared()) {
      throw new Error('Session mnemonic not available');
    }
    // WARNING: This exposes sensitive data as a string
    // Use only for CryptoJS operations that require string input
    return this.sessionMnemonic.toString();
  }

  // Secure method to perform cryptographic operations without exposing strings
  private withSecureData<T>(
    operation: (password: string, mnemonic: string) => T
  ): T {
    if (!this.sessionPassword || !this.sessionMnemonic) {
      throw new Error('Session data not available');
    }

    // Perform operation with minimal exposure
    const result = operation(
      this.getSessionPasswordString(),
      this.getSessionMnemonicString()
    );

    // Clear any temporary variables if needed
    return result;
  }

  private generateNetworkAwareLabel(
    accountId: number,
    network: INetwork
  ): string {
    // Generate concise network-specific labels using actual network config
    const { label, chainId, kind, currency } = network;

    // Create a shortened network identifier based on actual network configurations
    let networkPrefix = '';

    if (kind === INetworkType.Syscoin) {
      // UTXO networks (slip44 = 57 for mainnet, 1 for testnet)
      if (chainId === 57) {
        networkPrefix = 'SYS'; // Syscoin UTXO Mainnet
      } else if (chainId === 5700) {
        networkPrefix = 'SYS-T'; // Syscoin UTXO Testnet (slip44=1)
      } else {
        // Other UTXO networks - use currency shortcut (e.g., "btc" -> "BTC")
        if (currency) {
          networkPrefix = currency.toUpperCase();
        } else {
          // Fallback to first word from label if no currency
          const firstWord = label.split(' ')[0];
          networkPrefix =
            firstWord.length > 6 ? firstWord.substring(0, 6) : firstWord;
        }
      }
    } else {
      // EVM networks (all use slip44=60)
      if (chainId === 1) {
        networkPrefix = 'ETH'; // Ethereum Mainnet
      } else if (chainId === 11155111) {
        networkPrefix = 'ETH-T'; // Ethereum Sepolia Testnet
      } else if (chainId === 137) {
        networkPrefix = 'POLY'; // Polygon Mainnet
      } else if (chainId === 80001) {
        networkPrefix = 'POLY-T'; // Polygon Mumbai Testnet
      } else if (chainId === 57) {
        networkPrefix = 'NEVM'; // Syscoin NEVM Mainnet
      } else if (chainId === 5700) {
        networkPrefix = 'NEVM-T'; // Syscoin NEVM Testnet
      } else if (chainId === 570) {
        networkPrefix = 'ROLLUX'; // Rollux Mainnet
      } else if (chainId === 57000) {
        networkPrefix = 'ROLLUX-T'; // Rollux Testnet
      } else {
        // Other EVM networks - use currency shortcut if available
        if (currency) {
          // Check if it's a testnet network
          if (
            label.toLowerCase().includes('testnet') ||
            label.toLowerCase().includes('test')
          ) {
            networkPrefix = `${currency.toUpperCase()}-T`;
          } else {
            networkPrefix = currency.toUpperCase();
          }
        } else {
          // Fallback to extracting meaningful prefix from label
          const firstWord = label.split(' ')[0];
          if (
            firstWord.toLowerCase().includes('testnet') ||
            firstWord.toLowerCase().includes('test')
          ) {
            const baseWord = label.split(' ')[0];
            networkPrefix = `${baseWord.substring(0, 4).toUpperCase()}-T`;
          } else {
            networkPrefix =
              firstWord.length > 6
                ? firstWord.substring(0, 6).toUpperCase()
                : firstWord.toUpperCase();
          }
        }
      }
    }

    return `${networkPrefix} ${accountId + 1}`;
  }

  /**
   * Clean up all resources
   */
  public async destroy(): Promise<void> {
    this.#deviceUnlockRetired = true;
    this.#sessionOwnership.destroyed = true;
    await this.lockWallet();

    // Clear any remaining references
    this.ethereumTransaction = {} as EthereumTransactions;
    this.syscoinTransaction = {} as ISyscoinTransactions;
  }
}
