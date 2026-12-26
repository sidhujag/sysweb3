# Sentry transaction SDK interface (v1)

Package: `@sidhujag/sysweb3-sentry`. Operator secrets remain local to Pali and
never appear in a dapp request/response. There is no arbitrary-hash signing API.

```ts
type SentryScheme = 'bls-basic' | 'shrincs-sha256';
type SentryEra = 'legacy-v3' | 'pq-v4';
interface SentryChain {
  genesisHash: string; // 32-byte display-order hex, trusted configured chain
  era: SentryEra;      // resolved by wallet from activation state, NOT the dapp
}
interface SentryNodeState {
  proTxHash: string; // 32-byte display-order hex
  operatorPublicKey: string; // 48-byte BLS or SHRINCS public key hex
  service: string; // IPv4:port or [IPv6]:port
  operatorPayoutScript: string; // exact script hex, empty means unset
  nevmAddress: string; // 0x + 20 bytes, or '' (explicitly unregistered)
  globalKeyVersion?: number; // required positive uint32 for pq-v4
  pqRecord?: SentryPQRecord; // REQUIRED full trusted Core record for pq-v4
  collateralOutpoint?: {txid: string; vout: number}; // wallet requires/protects it
}
interface SentryPQRecord {
  version: number; // 2
  profile: number; // 1 (SHRINCS-SHA256)
  keyVersion: number;
  publicKey: string;
  childKeyCommitmentHex: string; // 80 bytes, version 1, profile 2, use cap 235, depth 16
  activatedHeight: number;
}
interface SentryOperationRequest {
  version: 1;
  operation: 'updateService';
  chain: SentryChain;
  transactionHex: string; // complete funded raw tx, empty input scripts/witness
}
interface SentryReviewContext {
  chain: SentryChain; // wallet's independent chain/era observation
  node: SentryNodeState; // wallet's independent registered node observation
  previousTransactions: string[]; // exact raw funding prevtxs, fetched or hash checked
  maxFeeSatoshis: string; // wallet/user fee safety bound, decimal integer
}
interface SentryOperationReview {
  operation: 'updateService';
  scheme: SentryScheme;
  chain: SentryChain;
  proTxHash: string;
  changes: {
    service: { previous: string; next: string };
    operatorPayoutScript: { previous: string; next: string };
    nevmAddress: { previous: string; next: string };
  };
  feeSatoshis: string;
  inputCount: number;
  outputs: { valueSatoshis: string; scriptHex: string; isPayload: boolean }[];
  authorizationHash: string; // digest bytes hex, NOT reversed display hash
}
interface SentryOperationResponse {
  version: 1;
  operation: 'updateService';
  transactionHex: string; // operator-authorized; fee-input signer still signs afterwards
  operatorPublicKey: string;
  authorizationHash: string;
}
```

Exports (synchronous codec/review, asynchronous crypto to allow lazy loading):

* `getSentryCapabilities()` returns supported operations/eras/key schemes.
* `validateSentryOperationRequest(unknown): SentryOperationRequest` strictly validates
  the public envelope and rejects extra fields (especially secret-key fields).
* `reviewSentryOperation(request, context): SentryOperationReview` independently
  decodes actual transaction bytes, validates OP_RETURN payload and ordered
  input hash, binds configured genesis/era/registered operator, verifies funding
  txids/output amounts, enforces fee bound. UI should show changes plus fee payer
  and all non-payload outputs. Empty next NEVM address explicitly means removal.
  It accepts already fee-signed transactions for final backend verification;
  `signSentryOperation` rejects signed inputs so authorization order is enforced.
* `inspectSentryOperation(request)` returns syntactic `{proTxHash,inputTxids,
  globalKeyVersion?}` only for choosing wallet-owned chain queries. It is not a
  trusted review or authorization result.
* `matchesSentryTransactionIntent(prepared, signed)` checks all original bytes
  except the inserted operator signature and fee-input script/witness. Relays
  MUST use this (or an equivalent comparison) in addition to signature checks:
  Core's operator authorization intentionally does not commit fee outputs.
* `importSentryOperatorKey(scheme, secretKeyHex, genesisHash?)` accepts a
  32-byte BLS key or a 48-byte SHRINCS operator credential. Supply the trusted
  genesis hash for SHRINCS. Keep returned secrets in local encrypted storage.
* `deriveSentryOperatorKey(scheme, seedHex, genesisHash?)` derives the BLS
  secret using Core's BasicSchemeMPL key generation from a 32-byte seed.
  For SHRINCS it takes the same credential and genesis as import.
* `signSentryOperation(request, context, importedKey): Promise<SentryOperationResponse>`
  repeats review, verifies key matches registration, locally signs the decoded
  protocol authorization and inserts the signature without changing other bytes.
* `verifySentryOperation(request, context): Promise<boolean>` verifies the on-chain
  operator authorization in an already-authorized transaction.
* `buildSentryServiceUpdate({chain,node,service?,operatorPayoutScript?,nevmAddress?,inputs,outputs,lockTime?})`
  constructs a deterministic unsigned funded transaction. Omitted fields preserve
  independently observed state; `nevmAddress: ''` is explicit unregister.
  Inputs are `{txid,vout,sequence?}`; outputs `{valueSatoshis,scriptHex}` exclude
  the payload, which is appended with zero value. Funding is caller's responsibility.
* `decodeSentryTransaction(rawHex)` returns exact inputs, outputs, lockTime,
  txid, weight and virtualSize for public fee-signing integration.
* `estimateSentrySignedVBytes(request)` returns conservative P2PKH/P2WPKH
  funding size. Allzero operator signature placeholders already occupy the
  exact final 96/5777 bytes. Arbitrary multisig needs its own estimator.

The package uses ESM for the current noble libraries. Import it statically in a
bundler/ESM app or with `await import('@sidhujag/sysweb3-sentry')` in CommonJS.

The public methods recommended for Pali are `sys_getSentryCapabilities` and
`sys_signSentryOperation`; the latter accepts only the public request above.
The wallet obtains `context` independently, then obtains local key material from
its vault. A provider may be the fee payer; do not represent the returned operator
authorization as a fully UTXO-signed/broadcastable transaction.

The service API supports current legacy update-service payload v3 and PQ PR
#609 payload v4. Historical service payloads v1/v2 fail closed. Other management
operations use the separate role-aware API below, never a service signature.

The separate `./p2mr` export has local payment helpers:
`generateP2MRPaymentBackup`, `decodeP2MRPaymentBackup`, `paymentP2MRRoot`, `paymentP2MRLeafHash`, and
`signP2MRPaymentDigest`. Both the `syspqkey2:` payment backup and the
P2MR root depend on the selected network's genesis hash. Pass that hash when
creating or decoding a backup. Keep the original record intact. A different
prefix cannot convert a backup to a different network or key role.

The wallet must compute the BIP341 script-path `SIGHASH_DEFAULT` digest from
all verified prevouts and the approved payment before calling the signer.
It must not expose this signing method to a dapp or sign a caller-provided
digest without that transaction check.

## Role-aware management API

Separate `SentryManagementRequest` keeps the public envelope shape above but
supports `register`, `updateRegistrar`, `revoke`, `registerOperator` and
`rotateOperator`. Exact exported TypeScript contracts are in
`src/management-types.ts`; these are additive and do not change the service API.

* Builders: `buildSentryRegistration`, `buildSentryRegistrarUpdate`,
  `buildSentryRevocation`, `buildSentryOperatorUpdate`.
* Discovery/validation: `validateSentryManagementRequest`,
  `inspectSentryManagementOperation` (syntactic only),
  `getSentryManagementCapabilities`.
* Review/verification: `reviewSentryManagementOperation`,
  `verifySentryManagementOperation`, `matchesSentryManagementIntent`.
* Local-only keys: `importSentryAuthorityKey(role, scheme, secretKeyHex, ownerCrypto?, genesisHash?)`;
  `role` is owner/operator/collateral/voting, `scheme` adds secp256k1.
* Local signing: `signSentryManagementOperation(request, context, key,
  authorizationId?, ownerCrypto?)`. It fills exactly one required authorization slot. Its
  response has `complete: false` until all role-specific signatures verify.
  The fee-payer signs inputs only after `complete: true`.

Review returns all public fields and an `authorizations` list with ID, role,
scheme, key identity, digest, signature context and whether signature bytes are
present. `signed` is a presence marker, not a substitute for verification.
Wallet UI chooses local keys by role and must not offer an operator key as an
owner/collateral key. Never forward the key object into a dapp message.

An enrolled owner's `pqOwnerRecord.commitment` is the raw 32-byte root.
`keyVersion` tracks rotations and `derivationNonce` uses Core RPC display
order. The update provides `pqOwnerOpening`, `pqOwnerCommitment` (the
successor), and `pqOwnerDerivationNonce`. An automatic successor must match
the locally derived key for that nonce and the next owner version. TX82 and TX86 use owner suite `0xc6` before the 48-byte opening. Spendable P2MR leaves use `0xc4`. On mainnet and testnet, pass the result of `readShrincsOwnerReleaseProfile(chainId, trustedCoreStatus)` as `context.shrincsOwnerReleaseProfile`. Resolve a fresh next-block status through the wallet before review and signing. The profile checks the release payment suite and owner activation for the same network. Initial enrollment records a root without an opening. A zero
nonce is an explicit transfer. The voting state stores `pqVotingCommitment`.
Funding a new collateral output or rolling one over requires the caller's
independent `approvedCollateralScript` in trusted wallet context. When inspection returns
`requiresRegisteredCollateral`, resolve the node’s registered collateral outpoint
independently and supply its raw transaction in `registeredCollateralTransactionHex`.
The SDK can reuse the same raw transaction from the fee inputs. Review checks the
transaction ID and output index before releasing an owner opening. A newly selected
P2MR payout, P2MR funding input or P2MR change output requires the locally
verified `allowOwnerPreparation` flag. Core reports this next-block status in
`protx_capabilities` as `preparationActive`. An update may keep the identical registered payee.
`readSentryCollateralOutput(raw, outpoint)` verifies the transaction ID and
returns the selected output. For bounded transport, `stripSentryCollateralWitness(raw, outpoint)`
performs the same check and returns the witness-stripped transaction with the same ID.

An unsigned TX82 or TX86 draft for an enrolled owner can omit its opening.
`isSentryOwnerDraft`, `inspectSentryOwnerDraft` and `reviewSentryOwnerDraft`
handle that form. The owner slot identifies the registered root and leaves the
digest empty until binding. A zero successor and zero nonce request automatic
rotation. A nonzero successor and zero nonce request transfer to that exact
address. Both require zero signature bytes and unsigned fee inputs.

After approval the wallet calls `bindSentryOwnerDraft(request, context,
{pqOwnerOpening, pqOwnerCommitment, pqOwnerDerivationNonce})` with the local
key and its independently derived or explicitly approved successor. The result
passes ordinary review and signing. `matchesSentryManagementIntent` permits
only the requested owner fields and signatures to be filled. Verify signatures
and signer identity with the wallet's active chain context before submission.

The context additionally supplies trusted network address prefixes for the
Core collateral signing message, a complete node owner/voting state, or the
exact external collateral transaction and chain's required collateral value.
Only trusted Core preparation capabilities may set `allowOwnerPreparation` or
`allowOperatorPreparation`; these are not public request fields.

After PQ activation, service updates, revocation and operator setup or rotation
require the confirmed parent's `node.pqOwnerRecord`. A sentry with a legacy
owner can authorize its first PQ owner with a registrar update. Preparation and
this first enrollment preserve the registered payout and legacy voter. Supply
`node.pqVotingCommitment` for every previously enrolled voter, including a
32-byte zero commitment for a revoked voter. Omit the field for a never-enrolled
voter, who may receive its first commitment in the owner update.

PQ operator `candidate` includes the exact canonical child-tree commitment and
must have activation height zero. The node's separate setup process generates
the scheduled SHRINCS tree. TX86 version 3 rotation requires separate
`operator` and `newOperator` authorizations in addition to the owner proof.
The 140-byte global record begins with `02000100` and the child commitment
begins with `01000200eb001000`. Reject the older 124-byte record.

## Legacy governance funding votes

`SentryGovernanceVoteRequest` is a separate typed protocol, not a transaction or
an arbitrary hash-signing method. Its exact fields are:

```ts
{
  version: 1,
  chain: { genesisHash, era: 'legacy-v3' },
  proposalHash,
  signal: 'funding',
  outcome: 'yes' | 'no' | 'abstain',
  timestamp, // safe integer Unix seconds
  nodes: [{ proTxHash, collateralOutpoint: { txid, vout } }] // 1–20 unique nodes
}
```

Hashes are nonzero lowercase 32-byte hex. The collateral index is a nonnegative
signed-32-bit integer, matching `voteraw`'s RPC parser. Unknown fields, duplicate
node IDs/outpoints and unsupported schemes/eras/signals fail closed.

`reviewSentryGovernanceVote(request, context)` requires independently resolved
`chain`, `now`, `proposalHash` and exactly matching `nodes`, each with the current
`votingKeyId` and `valid: true`. Optional `proposal: {name, url?}` is display
metadata only. New wallet approvals require the timestamp within one hour of
`now` in either direction. This is stricter than Core, which only checks the
future bound.

`signSentryGovernanceVote(request, context, proTxHash, key)` returns one
`SentryGovernanceVoteResponse`: `{proTxHash, collateralOutpoint, voteSig,
signatureHash, voteHash}`. The local key must have role `voting`, scheme
`secp256k1` and match the verified registration. `voteSig` is canonical base64 of
the 65-byte recoverable signature. `signatureHash` and `voteHash` use Core's
display byte order; `governanceVoteDigest(fields)` returns raw signing-digest
hex. `governanceVoteHash(fields)` returns the display-order identity hash.
`verifySentryGovernanceVote(request, context, response)` checks the same binding
and rejects high-S/noncanonical signatures.

`await governanceVotingKeyIds(compressedPublicKey)` returns `{compressed,
uncompressed}` Hash160 identities for legacy voting registration discovery.
The stored key's public representation remains compressed. Signing chooses the
Core compact header for the actual registered encoding (27–30 uncompressed,
31–34 compressed); this does not alter transaction-management key semantics.

Core's signature hashes the serialized collateral outpoint, proposal hash,
outcome, signal and timestamp. **It does not include network/genesis or
proTxHash.** Wallets must independently enforce the trusted envelope and verify
fresh registration context; the signature itself cannot provide those bindings.
`GetHash` orders signal before outcome, unlike `GetSignatureHash`. Native Core
golden vectors cover both orders, all three outcomes and both key encodings.
They exercise signature verification, not live governance-object acceptance.

## PQ governance funding votes

Set the chain era to `pq-v4`. The wallet resolves the signing block and
checks its hash and height against its own chain source. Each trusted node
supplies the raw voting P2MR root as `votingKeyId`, the registered
`votingKeyVersion`, `votingKeyActivatedHeight` and `ownerEnrolledHeight` from
Core's `pqOwnerKeyEnrollmentHeight`. Each PQ node also supplies `ownerCommitment`,
its current owner witness program as 64 lowercase hexadecimal digits in script
byte order. Signing and verification reject a voting key that opens this owner
commitment. The owner's first enrollment must be at or
before the signing block. Later owner rotations retain that first height.
The signed digest includes
the genesis, anchor, sentry, delegate version, P2MR leaf version, delegate
root, activation height and vote.
`voteSig` encodes the 5,900-byte funding-voter envelope. Format 2 and funding-voter
authority 1 occupy the first two bytes. Byte 74 is `0xc4`, followed by the
48-byte voting public key and 5,777-byte stateless signature.
`importSentryVotingBackup(backup, genesisHash)` checks the Core purpose-1
backup and derives only the role-specific voting key. A legacy response uses a 65-byte compact signature.


### Registering previously funded PQ collateral

For mode 3 the cold custodian generates a bound collateral address in Core and supplies the public cold key commitment and bootstrap owner root. The bootstrap wallet reviews the confirmed output, signs the exact registration transaction and installs a fresh live owner key. It keeps its owner master for later management. Registration leaves the collateral unspent. Only the cold wallet can spend it. The SDK exposes `boundCollateralDescriptorFromBackup` and `signBoundCollateralSpendDigest` for a custodian implementing the cold spending path. Pali uses its owner master and ordinary P2MR payment account for registration approvals and fees.

For every internally funded P2MR registration, pass the new destination’s `fundingCollateralKeyCommitment` to `buildSentryRegistration`. Core mode 4 carries the commitment in the transaction and the SDK checks it against the designated collateral output and chain genesis. Include `fundingOutpoint` to select a specific PAYMENT coin. Omit it for ordinary coin selection. Cold commitments use Core RPC display order. Owner roots use raw 32-byte witness-program order.

## Pre-activation P2MR v1

Payment commitments use `Syscoin/P2MR/SHRINCS/PaymentKey/v1` with serialized
genesis and public key. Signatures use `SYS_P2MR_SHRINCS_PAYMENT_SPEND_V1`.
Update clients and rederive payment addresses together before funding this
profile. Never reset signing reservations when an address changes.

`importSentryCollateralBackup` checks the Core v2 role, genesis, checksum and
derived public key. Preserve the optional `bootstrapOwnerRoot` under the
same authenticated encryption as the key. The original registration root
remains necessary after an owner rotation. `shrincsCollateralOpening` builds
the 67-byte or 101-byte leaf. `signSentryCollateralSpendDigest` signs only
the matching funding address with a stateless collateral signature. Wallets
must verify the parent, amount, destination and fee before passing a digest.
