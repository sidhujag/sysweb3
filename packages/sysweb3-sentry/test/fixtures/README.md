# Core compatibility vectors

`generate-core-vectors.cpp` and `generate-management-vectors.cpp` reproduce
the classical fields in `core-vectors.json` and `management-core-vectors.json`
with the legacy Dash BLS library. The BLS private scalar is one.

For the SHA-256 profile, compile `generate-shrincs-vectors.cpp` against
the coordinated Core libraries. Its `pq` object belongs in `core-vectors.json`
and its other fields in `management-core-vectors.json`. The operator
credential is the synthetic byte sequence `00 01 ... 2f` on Tanenbaum.
The fixtures pin the full 140-byte record, digests, owner derivation and
both operator proofs on rotation. SDK tests compare SHA256d of long
signatures to keep the vectors small.

`generate-pq-funding-vector.cpp` generates the voter's signature digest,
vote hash and Base64 vote envelope. `bound-registration-core.json` records
a mined mode-3 transaction from a disposable Core regtest. The SDK checks its
compact owner signature and keeps regtest signing disabled in the wallet.

The management funding transaction is a synthetic coinbase with a correctly
computed transaction ID, enabling full SDK fee review in those vector tests.
Its external registration collateral hash is intentionally fictitious: that
part of the vector tests the protocol encoding/message only, never an on-chain
registration claim. Complete collateral validation is covered separately by the
management integration tests.

`bls-keygen-vectors.cpp` and `bls-keygen-vectors.json` cover the separate BLS
seed-generation contract. They were generated with the same Core
`BasicSchemeMPL::KeyGen` / `HDKeys::KeyGen` implementation (unchanged at legacy
merge `d738769e5b3d1320127670a3dc1a028c9ecbaeed`). Inputs are synthetic 32-byte
all-zero, all-one, all-FF and ascending-byte seeds. These compare the exact
private scalar and compressed public key, not just sign/verify self-consistency.
The all-zero seed vector also matches the bundled Dash BLS Chia test vector.
