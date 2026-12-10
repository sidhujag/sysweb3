import type { ShrincsOwnerReleaseProfile } from './p2mr.js';
import type {
  SentryChain,
  SentryNodeState,
  SentryPQRecord,
  SentryScheme,
  SentryTxInput,
  SentryTxOutput,
} from './types.js';

export type SentryAuthorityRole =
  | 'collateral'
  | 'owner'
  | 'operator'
  | 'voting';
export type SentryAuthorityScheme = SentryScheme | 'secp256k1' | 'shrincs-sha256';
export interface SentryShrincsOwnerCrypto {
  derivePublicKey(seed: Uint8Array): Promise<Uint8Array>;
  sign(seed: Uint8Array, digest: Uint8Array, context: string): Promise<Uint8Array>;
  verify(publicKey: Uint8Array, digest: Uint8Array, context: string, signature: Uint8Array): Promise<boolean>;
}
export interface SentryAuthorityKey {
  role: SentryAuthorityRole;
  scheme: SentryAuthorityScheme;
  publicKey: string;
  secretKey: string;
}
export interface SentryNetworkEncoding {
  bech32Hrp: string;
  pubKeyHash: number;
  scriptHash: number;
}
export interface SentryManagementNode extends SentryNodeState {
  ownerKeyId: string;
  votingKeyId: string;
  payoutScript: string;
  /** Omitted for a never-enrolled voter. Zero denotes a previously revoked voter. */
  pqVotingCommitment?: string;
  operatorRevoked?: boolean;
}
export interface SentryManagementRequest {
  version: 1;
  operation:
    | 'register'
    | 'updateRegistrar'
    | 'revoke'
    | 'registerOperator'
    | 'rotateOperator';
  chain: SentryChain;
  transactionHex: string;
  /** Descriptor hint for a blinded external registration, authenticated against its collateral output. */
  bootstrapOwnerRoot?: string;
  /** Cold collateral commitment in Core RPC display order, authenticated against the funded output. */
  fundingCollateralKeyCommitment?: string;
  /** Explicit PAYMENT input selected for an internal funded registration. */
  fundingOutpoint?: { txid: string; vout: number };
}
export interface SentryManagementContext {
  chain: SentryChain;
  network: SentryNetworkEncoding;
  node?: SentryManagementNode;
  previousTransactions: string[];
  /** Raw collateral transaction when it is not also a funding transaction. */
  registeredCollateralTransactionHex?: string;
  maxFeeSatoshis: string;
  /** Independently resolved Core preparation-phase capability, never a dapp toggle. */
  allowOperatorPreparation?: boolean;
  allowOwnerPreparation?: boolean;
  /** Core regtest capability. Public chains require a verified release profile. */
  allowShrincsOwner?: boolean;
  /** Resolved from the wallet's own chain status by readShrincsOwnerReleaseProfile. */
  shrincsOwnerReleaseProfile?: ShrincsOwnerReleaseProfile;
  /** Locally selected replacement or funded collateral script. */
  approvedCollateralScript?: string;
  registration?: {
    collateralTransactionHex?: string;
    collateralVout: number;
    requiredCollateralSatoshis: string;
  };
}
export interface SentryRequiredAuthorization {
  id: 'collateral' | 'owner' | 'operator' | 'newOperator';
  role: SentryAuthorityRole;
  scheme: SentryAuthorityScheme;
  /** Hash160 for secp256k1, complete public key for BLS/SLH. */
  keyIdentity: string;
  digest: string;
  context?: string;
  signed: boolean;
}
export interface SentryManagementReview {
  operation: SentryManagementRequest['operation'];
  chain: SentryChain;
  proTxHash?: string;
  feeSatoshis: string;
  outputs: Array<SentryTxOutput & { isPayload: boolean }>;
  fields: Record<string, string>;
  authorizations: SentryRequiredAuthorization[];
}
export type SentryManagementResponse = {
  version: 1;
  operation: SentryManagementRequest['operation'];
  transactionHex: string;
} & (
  | { signedAuthorization: SentryRequiredAuthorization['id']; complete: boolean }
  | { operation: 'register'; signedAuthorization: null; complete: true }
);
export interface SentryOwnerOpening {
  /** Omission selects the original 0xc2 owner suite. */
  nextOwnerLeafVersion?: number;
  pqOwnerOpening?: string;
  pqOwnerCommitment?: string;
  /** RPC uint256 display order. Zero selects an explicit recipient. */
  pqOwnerDerivationNonce?: string;
}
interface Funding {
  chain: SentryChain;
  inputs: SentryTxInput[];
  outputs: SentryTxOutput[];
  lockTime?: number;
}
export interface BuildSentryRegistration extends Funding {
  ownerLeafVersion?: number;
  boundCollateral?: { coldKeyCommitment: string; bootstrapOwnerRoot: string };
  fundingCollateralKeyCommitment?: string;
  fundingOutpoint?: { txid: string; vout: number };
  collateralOutpoint: { txid: string; vout: number };
  service: string;
  ownerKeyId?: string;
  votingKeyId?: string;
  operatorPublicKey?: string;
  pqOwnerCommitment?: string;
  pqVotingCommitment?: string;
  operatorRewardBasisPoints: number;
  payoutScript: string;
}
export interface BuildSentryRegistrarUpdate
  extends Funding,
    SentryOwnerOpening {
  node: SentryManagementNode;
  operatorPublicKey?: string;
  votingKeyId?: string;
  payoutScript?: string;
  pqVotingCommitment?: string;
  ownerPreparation?: boolean;
  collateralRollover?: { outputIndex: number; keyCommitment: string };
}
export interface BuildSentryRevocation extends Funding {
  node: SentryManagementNode;
  reason: 0 | 1 | 2 | 3;
}
export interface BuildSentryOperatorUpdate extends Funding, SentryOwnerOpening {
  node: SentryManagementNode;
  mode: 'initial' | 'rotate';
  candidate: SentryPQRecord;
}
