"""Verify public Syscoin-Wallet-v2 seed vectors with Python’s standard library."""
import hashlib
import hmac
import json
import unicodedata
from pathlib import Path


def application_key(seed, labels):
    node = hmac.digest(b"Symmetric key seed", seed, "sha512")
    for label in labels:
        node = hmac.digest(node[:32], b"\x00" + label.encode("ascii"), "sha512")
    return node[32:]


def verify(fixture):
    for row in fixture["vectors"]:
        coin, realm, genesis, chain = fixture["networks"][row["network"]]
        phrase = unicodedata.normalize("NFKD", fixture["mnemonic"])
        salt = "mnemonic" + unicodedata.normalize("NFKD", row["passphrase"])
        seed = hashlib.pbkdf2_hmac("sha512", phrase.encode(), salt.encode(), 2048)
        assert seed.hex() == row["seed64"]
        prefix = ["Syscoin-Wallet-v2", coin, realm, genesis, chain, row["account"]]
        payment = realm == "utxo"
        role = "payment" if payment else "authorization"
        suffix = [
            "p2mr-shrincs-v1" if payment else "native-pq-v1",
            "SHRINCS-SHA256-UXMSS-8-v1", row["branch"], row["index"], row["rotation"],
        ]
        signing = b"".join(
            application_key(seed, prefix + [role] + suffix + [label])[:16]
            for label in ("sk_seed", "sk_prf", "pk_seed")
        )
        assert signing.hex() == row["seed48"]
        if not payment:
            blind = application_key(seed, prefix + ["commitment-blind"] + suffix + ["blind"])
            assert blind.hex() == row["blind"]


if __name__ == "__main__":
    verify(json.loads(Path(__file__).with_name("slip27-shrincs-v2.json").read_text()))
