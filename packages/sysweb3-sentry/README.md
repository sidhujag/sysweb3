# sysweb3-sentry

Strict transaction review and local operator signing for Syscoin Sentry nodes.
The package implements service/NEVM updates for active BLS payload v3
and the PQ payload v4 in Core PR #609, plus external-collateral registration,
owner/registrar updates, revocation and PQ global-operator enrollment/rotation.
It is not an Ethereum signer, a smart-account
SLH signer, a node-hosting client, or a dapp-facing arbitrary-hash signer.

See [INTERFACE.md](./INTERFACE.md) for the frozen public envelope. Secrets are
accepted only by local key-import/signing functions, never by request validation.
The wallet must fetch the registered node, funding transactions, genesis and
activation state through its own configured RPC. It must not trust a dapp's
replacement RPC, registered key record, fee claim or human-readable review text.

## Flow

1. The dapp builds an unsigned funded `updateService` request. All payload changes
   are represented by transaction bytes. Omitted builder fields preserve current
   state; an empty NEVM address explicitly unregisters it.
2. The wallet runs `reviewSentryOperation` against independently fetched context,
   displays changed fields and **all** fee outputs, and selects its local operator
   key. Registered collateral must be excluded from funding and supplied to the
   context guard.
3. After user approval, the wallet calls `signSentryOperation`. It refuses signed
   fee inputs and existing operator signatures; it changes only the reserved
   operator-signature bytes. It returns no secrets.
4. The separate fee payer signs the resulting transaction inputs. That signature
   must come last because the operator signature lives in an OP_RETURN output.
5. The relay verifies the operator signature again, checks the current chain/key
   state and broadcasts the exact fully authorized bytes. After confirmation it
   rereads the node's registered NEVM address.

`verifySentryOperation` and `reviewSentryOperation` accept the final fee-signed
transaction. They authenticate funding contents by matching exact previous
transaction hashes, but cannot decide whether an input is currently spent or
whether a node is banned/unconfirmed. Those are fresh RPC/mempool checks.

## Protocol boundaries

* Current non-PQ Core: `dd1457d89a5906288d0c0813a157413e79f75f6d`.
* PQ candidate: `fa24600369c7afbe338afc09d07c840d21c2e205` (PR #609).
* The current BLS v3 digest is Core's SHA256d payload serialization with the
  signature omitted. Inputs hash is SHA256d of **ordered serialized prevouts**.
  BLS uses BasicSchemeMPL's exact `..._NUL_` DST, not POP/AUG or historical v1.
* PQ service signing uses the exact raw `SYS_PQ_PROVIDER_SERVICE_V1` transcript,
  full registered `GlobalKeyRecord` hash, chain genesis and fixed network endpoint.
  The same domain is the FIPS-205 context. Its scheme is **SHAKE-128s**, not the
  Pali smart-account SHA2 scheme.
* Both eras encode the provider payload as a zero-value canonical OP_RETURN
  output on transaction version 81; there is no Dash-style appended extraPayload.
* Current Core policy requires IPv4 service addresses. The internal endpoint
  codec understands IPv6/CJDNS for transcript portability, but service requests
  using those families are rejected until Core policy supports them.
  Core's reset current-state values `0.0.0.0:0` and `[::]:0` are recognized after
  operator rotation; restoring service requires an explicit valid replacement endpoint.
  The reset value is never accepted as a proposed service address.
* Genesis is cryptographically in the PQ transcript. BLS consensus has no genesis
  field; wallet network binding does not retroactively alter that legacy digest.
* PQ is a pinned candidate adapter, not evidence that an unactivated chain accepts
  PQ transactions. A wallet must resolve era from activation and not a user toggle.

The ESM package uses pinned noble cryptography modules. BLS and SLH code load only
inside asynchronous signing/import operations. SLH import recomputes its public
root just like Core; it can be CPU-intensive, so wallets should invoke it in an
isolated worker without blocking the approval UI.

## Build and tests

Repository development and CI use Node.js 26.12.1, pinned in the root `.nvmrc`.
The package's Node consumer requirement remains the range in its `engines` field.

`npm ci && npm test` inside this package. Tests use synthetic funding fixtures and
public test keys; no live wallet, RPC, secret or broadcast is involved.

## Other management operations

`getSentryManagementCapabilities` advertises separate management APIs. The
builders `buildSentryRegistration`, `buildSentryRegistrarUpdate`,
`buildSentryRevocation` and `buildSentryOperatorUpdate` return strict public
requests consumed by `reviewSentryManagementOperation` and
`signSentryManagementOperation`. These are not operator-service signatures:

* External registration uses the existing P2PKH or P2WPKH collateral owner's
  compact ECDSA signature. PQ registration commits to the owner and delegate's
  P2MR addresses. To fund new P2MR collateral in the registration, the wallet
  independently supplies its approved script and signs the funding inputs.
* An enrolled owner's registrar update signs its current opening, the successor
  root and derivation nonce. An explicit transfer to another owner's address
  uses a zero nonce. A rollover also spends the old collateral and replaces it
  with the same value in the wallet-approved P2MR script.
* Revocation uses the registered operator. Installing or recovering a global
  operator key requires the new operator's proof. Rotation requires the
  current operator's signature. An enrolled PQ owner also approves and rotates
  its owner root in each of these global-key transactions.

`sentryP2MRRoot` derives a network- and role-bound policy from the SLH public
key. `sentryP2MRAddress` and `sentryP2MRRootFromAddress` encode and decode
external Bech32m addresses. `deriveSentryOwnerKey` derives the serving key
from the backed-up owner master. Wallets must independently derive and check
the next root for every automatic rotation before approving. An explicit
transfer requires approval of the destination address.

The operator supplies the 80-byte child-tree commitment for profile 2. Its
key-setup process must retain the corresponding WOTS secrets.

Pre-activation owner/operator enrollment is accepted only when the wallet's
independently resolved Core context enables the corresponding preparation
capability. A dapp cannot activate this policy with a request flag. Pure voting
messages, governance actions and private node operation are separate protocols.

## Governance voting

Governance helpers support batches of up to 20 proposal-funding votes. Wallets
review the proposal, registered delegate and collateral independently. Legacy
voting supports compressed and uncompressed secp256k1 identities. PQ voting
checks the delegated P2MR root, active key generation and the owner’s initial
enrollment at the signing block. It
returns the Core funding-voter envelope containing the opening and SLH signature.

See `INTERFACE.md` for exact request/response contracts and the distinction
between Core's signed fields and the wallet-enforced network/node envelope.

## Ordinary P2MR payments

The `./p2mr` export also supports Core's separate payment key role. A local
wallet can create a fresh payment backup with `generateP2MRPaymentBackup`,
using the platform's secure random generator, or parse an existing
`syspqkey1:` payment backup with
`decodeP2MRPaymentBackup`, derive its network-specific root with
`paymentP2MRRoot`, and encode it with `sentryP2MRAddress`. The backup itself
does not name a network; the wallet must obtain the genesis hash and address
prefix from its own selected chain.

`signP2MRPaymentDigest` returns Core's four-item payment witness for a
BIP341 script-path `SIGHASH_DEFAULT` digest. The wallet must first derive that
digest from the approved transaction and the exact raw previous transactions
for **all** inputs. It must verify each previous transaction ID and amount,
and must never pass in a digest supplied by a dapp or remote peer. Its caller
must also budget the full 7,856-byte SLH signature when choosing the fee.
