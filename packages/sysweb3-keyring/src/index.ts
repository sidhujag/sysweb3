export * from './transactions';
export * from './types';
export { VaultAuthenticationError } from './storage-core';
export * from './signers';
export * from './initial-state';
export * from './keyring-manager';
export { createKeyringHost } from './keyring-host';
export type { KeyringHost, KeyringOptions } from './keyring-host';
export {
  MAX_PRIVATE_RECORD_BYTES,
  MAX_PRIVATE_RECORD_LABEL_BYTES,
} from './private-records';
export type {
  IPrivateRecordAccess,
  PrivateRecordAccessOptions,
  IDecryptPrivateRecordParams,
  IEncryptedPrivateRecord,
  IEncryptPrivateRecordParams,
} from './private-records';
export * from './providers';
export {
  JsonRpcReadClient,
  RpcReadCapabilities,
  RpcReadError,
} from './rpc-read-client';
export type {
  RpcReadRequest,
  RpcReadOptions,
  RpcReadClientOptions,
} from './rpc-read-client';
export * from './utils/derivation-paths';
export * from './network-utils';
export * from './hardware-wallet-manager';
export * from './hardware-wallet-types';
export { PsbtUtils } from './utils/psbt';
export {
  deriveDescriptorAddress,
  descriptorChecksum,
} from './utils/watch-descriptor';

export type {
  PublicSessionCheckpointRequest,
  PublicSessionCredentialPort,
  PublicSessionRestoreRequest,
} from './public-session';
export { MAX_PUBLIC_SESSION_STATE_BYTES } from './public-session';

export { syscoinWalletSeed, deriveSyscoinV2PaymentKey, deriveSyscoinV2Authorization } from './payment-profile-v2';
export type { PQWatchWindow, SyscoinPQNetwork, SyscoinPQPaymentNetwork, SyscoinPQAuthorizationNetwork } from './payment-profile-v2';
