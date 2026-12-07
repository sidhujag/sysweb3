# Syscoin SHA-256 SHRINCS payment derivation

## Syscoin-Wallet-v2

New mnemonic Syscoin payment accounts record `slip27-shrincs-v2`. The keyring
derives their leaves from a validated BIP39 phrase and its NFKD-normalized
passphrase. `syscoinWalletSeed(mnemonic, passphrase)` yields the 64-byte
BIP39 seed. The pure payment and authorization APIs accept that seed directly.
The owner of returned private bytes should clear them after use. Hosts obtain a
payment passphrase through `getPaymentBip39Passphrase` inside an authorized
secret operation. A host holding a nonempty passphrase must fail if its lease
is unavailable. Never write the passphrase or derived seed to public state.

Each slash below separates ASCII labels for SLIP-0021 child derivation. Integers
are canonical decimal strings. The genesis hash uses 64 lowercase hex digits in
RPC display order without a prefix. Each registered network supplies the coin,
realm, genesis and chain ID exactly as listed in the fixtures.

```text
m / Syscoin-Wallet-v2 / coin / realm / genesis / chain_id / account / role / policy / SHRINCS-SHA256-UXMSS-8-v1 / branch / index / rotation / input
```

UTXO uses realm `utxo`, chain ID `0`, role `payment`, policy
`p2mr-shrincs-v1`, branches `0` (receive) and `1` (change), and rotation
`0`. The account and index each range from 0 to 2147483647. Native NEVM
uses realm `evm`, its registered chain ID, role `authorization`, policy
`native-pq-v1`, branch and index `0`, and a uint64 revision. The independent
blind uses role `commitment-blind`, the final input `blind`, and the full
32-byte application key. It is private opening material. The account address
remains bound to the immutable birth descriptor across revisions. Derivation
alone implements neither native registration nor an authorization transition.
The SDK includes NEVM 57/5700 using the pinned genesis constants in
[Syscoin Geth](https://github.com/syscoin/go-ethereum/blob/73b431a9e695948ab6b2c483641e0b350a13972c/params/config.go#L33).
zkSYS has no production entry in this registry.

For both realms the three independently derived inputs are the first 16 bytes
of the application keys for `sk_seed`, `sk_prf`, `pk_seed`, in that order.
The SHA256 UXMSS depth-eight structure is encoded as `0008`. Key generation follows [AppliedPQC/shrincs-rs](https://github.com/AppliedPQC/shrincs-rs/blob/0ba917d9f0a9989d033d9fc2a31b97de9e1de35f/src/lib.rs#L143-L187). The Pali signer uses the corrected H_grind construction. The 48-byte public
key is the concatenation of pk_seed, stateless root, and stateful root. The
scheme is a Syscoin convention under draft SLIP-0027. The payment policy uses the existing private-regtest opening: serialize genesis
in wire order, compute the `Syscoin/P2MR/SHRINCS/PaymentKey/dev` tagged hash of
genesis and the full public key, then build the `OP_3 <genesis> <commitment>
OP_CHECKSIG` leaf with leaf version `0xc4`. The fixed sibling and sorted
TapBranch hash yield the 32-byte witness-v2 program. The concrete script and
control-block construction live in
[regtestShrincsPaymentOpening](../../sysweb3-sentry/src/p2mr.ts).
The fixture lists the resulting scripts and addresses even for networks where
issuance is pending. Activated payment issuance remains private-regtest only.
[Public interoperability fixtures](../test/fixtures/slip27-shrincs-v2.json)

`derivePQWatchWindow` returns a finite public window, its network origin and
ordered roots. The stored `p2mrw1` descriptor remains the Blockbook transport.
The wallet’s account identity is SHA-256 of the scheme node’s application key.
Restoring an existing v1 or development account requires its historical scheme.
Mnemonic-derived keys always use stateless signatures on recovery or uncertain
custody. Exclusive fresh enrollment and one-time slot accounting are separate.

## Previously issued Syscoin-Wallet-v1 accounts


Pali uses the P2MR path layout in draft SLIP-0027 and the SLIP-0021 private
derivation tree. Syscoin defines the application label, the SHRINCS scheme label
and its key-generation input mapping. SHRINCS is currently absent from the
SLIP-0027 scheme registry.

```text
m / "Syscoin-Wallet-v1" / coin / account / "p2mr" / "SHRINCS-SHA256-UXMSS-8-v1" / branch / index / input
```

Each component is a separate UTF-8 label. Encode integers as the shortest
decimal ASCII string. Coin type is the SLIP-44 value 57 for Syscoin mainnet or
1 for both testnet and regtest. Branch 0 receives funds and branch 1 receives
change. Account and index range from 0 through 2147483647.

Derive the BIP39 seed from the NFKD-normalized mnemonic and the supported empty
passphrase. The master node is HMAC-SHA512 keyed by ASCII `Symmetric key seed`
over that seed. To descend, key HMAC-SHA512 with the first 32 bytes of the parent
node and hash a zero byte followed by the label. The secret key of a node is its
last 32 bytes.

For each address, derive the three input nodes labeled `sk_seed`, `sk_prf`,
and `pk_seed`. Concatenate the first 16 bytes of each node's secret key in
that order for the SHRINCS 48-byte key-generation API. Genesis binds the
watch descriptor and script opening to the network. Testnet and regtest share
entropy for identical paths. Actual scripts and issuance have been qualified
on private regtest. Mainnet and Tanenbaum issuance remain pending.

Wallet identity is the hex SHA-256 of the scheme node's 32-byte secret key.
The wallet keeps that hash locally. Public watch descriptors contain script
roots and offsets. Select `slip27-shrincs-v1` explicitly to reproduce this hierarchy. Restoring
previously issued development addresses requires the old scheme, selected
explicitly or identified by the authenticated wallet record. A portable leaf
backup can spend its original output and retains its development import
convention. It cannot derive other SLIP-0027 leaves.

Deterministic mnemonic leaves always sign in stateless mode. Restoring the same
mnemonic on multiple devices is safe for that signing mode. Short mode requires
a separately enrolled, exclusively held live signer. Its counter lives in
WASM memory and consumes the one-time leaf before signing. Loss of that
instance, wallet lock, or import disables short signing for that key.

New records carry `paymentKeyDerivation: slip27-shrincs-v1`. Existing
unmarked development HD payment records retain their historical derivation.
To validate a retained development account and its pages, pass
`paymentKeyDerivation: pali-development-v1` to the indexed account and page
derivation APIs.

The public BIP39 test mnemonic of eleven instances of “abandon” followed by “about”
gives private regtest receive address
`bcrt1z706jl09m5t54tzvmu8p2vyuvr7yhsmumvycpfprc64qwja300f0q3j9xn2`
at coin 1, account 0, branch 0, index 0.

[Syscoin vectors](../test/fixtures/slip27-shrincs.json) · [SLIP-0027 and its P2MR example](https://github.com/satoshilabs/slips/blob/5daa374367ef57ba9a880ff2b3819720fdbab9ab/slip-0027.md) · [SLIP-0021](https://github.com/satoshilabs/slips/blob/5daa374367ef57ba9a880ff2b3819720fdbab9ab/slip-0021.md) · [SLIP-0044](https://github.com/satoshilabs/slips/blob/5daa374367ef57ba9a880ff2b3819720fdbab9ab/slip-0044.md)
