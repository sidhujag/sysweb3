# Syscoin SHA-256 SHRINCS payment derivation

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
roots and offsets. Fresh phrase recovery defaults to SLIP-0027. Restoring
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
