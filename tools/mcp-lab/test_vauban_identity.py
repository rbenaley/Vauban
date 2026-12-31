#!/usr/bin/env python3
"""Tests of vauban_identity.py: the vector of RFC 10073, a token signed by
Vauban, and every way of forging one.

    python3 tools/mcp-lab/test_vauban_identity.py
"""
from __future__ import annotations

import base64
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vauban_identity as vi  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
RFC = json.loads((REPO / "shared/tests/data/rfc10073_mldsa65_ed25519.json").read_text("utf-8"))
SHARED = json.loads((REPO / "vauban-proxy-mcp/tests/data/identity_token.json").read_text("utf-8"))
KEY, TOKEN, ASSET = SHARED["public_key"], SHARED["token"], SHARED["asset"]


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def sign(claims: object, alg: str = vi.ALG, seed: int = 7) -> str:
    """A token of the test asset, signed here, independently of Vauban."""
    header = json.dumps({"alg": alg, "typ": "JWT"}).encode()
    text = f"{b64url(header)}.{b64url(json.dumps(claims).encode())}"
    signed = vi.PREFIX + vi.LABEL + b"\0" + vi.hashlib.sha512(text.encode()).digest()
    sig = MLDSA65PrivateKey.from_seed_bytes(bytes([seed]) * 32).sign(signed, vi.LABEL)
    sig += Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32).sign(signed)
    return f"{text}.{b64url(sig)}"


def with_signature(token: str, change) -> str:
    text, sig = token.rsplit(".", 1)
    return f"{text}.{b64url(change(vi._b64url(sig)))}"


class VerifierTest(unittest.TestCase):
    CLAIMS = json.loads(SHARED["claims"])

    def refused(self, token: str, why: str, *, key: str = KEY, asset: str = ASSET,
                now: float = 1010) -> None:
        with self.assertRaises(vi.IdentityRefused) as e:
            vi.verify_identity(token, key, asset=asset, now=now)
        self.assertIn(why, str(e.exception))

    def test_the_rfc_vector(self) -> None:
        vi.self_test(RFC)

    def test_a_token_signed_by_vauban(self) -> None:
        who = vi.verify_identity(TOKEN, KEY, asset=ASSET, now=1010)
        self.assertEqual(who, self.CLAIMS)
        self.assertEqual(who["name"], "jos\u00e9")

    def test_forged_one_valid_half_is_not_enough(self) -> None:
        cut = vi.ML_DSA_SIG
        other = vi._b64url(sign(self.CLAIMS, seed=8).rsplit(".", 1)[1])
        for change in (
            lambda s: other[:cut] + s[cut:],     # Ed25519 only
            lambda s: s[:cut] + other[cut:],     # ML-DSA only
            lambda s: s[cut:] + s[:cut],         # swapped
            lambda s: s[cut:],
            lambda s: s[:cut],
            lambda s: b"",
        ):
            self.refused(with_signature(TOKEN, change), "does not verify")

    def test_attack_any_changed_byte_of_the_signature(self) -> None:
        for at in range(0, vi.SIG_BYTES, 97):
            def flip(sig: bytes, at: int = at) -> bytes:
                return sig[:at] + bytes([sig[at] ^ 1]) + sig[at + 1:]
            self.refused(with_signature(TOKEN, flip), "does not verify")

    def test_attack_another_algorithm(self) -> None:
        for alg in ("EdDSA", "none", "ML-DSA-65", "HS256", vi.ALG.lower()):
            self.refused(sign(self.CLAIMS, alg=alg), "alg is not")

    def test_attack_a_former_ed25519_key_or_token(self) -> None:
        pair = Ed25519PrivateKey.from_private_bytes(b"\7" * 32)
        text = b64url(b'{"alg":"EdDSA","typ":"JWT"}') + "." + TOKEN.split(".")[1]
        former = f"{text}.{b64url(pair.sign(text.encode()))}"
        self.refused(former, "alg is not")
        self.refused(TOKEN, "not a composite key", key=b64url(pair.public_key().public_bytes_raw()))

    def test_attack_changed_claims_or_another_asset(self) -> None:
        head, _, sig = TOKEN.split(".")
        admin = b64url(json.dumps({**self.CLAIMS, "sub": "admin"}).encode())
        self.refused(f"{head}.{admin}.{sig}", "does not verify")
        self.refused(TOKEN, "another asset", asset="a-2")
        self.refused(sign(self.CLAIMS, seed=8), "does not verify")
        self.refused(sign({**self.CLAIMS, "iss": "someone-else"}), "wrong issuer")

    def test_attack_a_replay_or_a_long_life(self) -> None:
        vi.verify_identity(TOKEN, KEY, asset=ASSET, now=1059)
        for now in (1065, 1061 + 60, 10**9):
            self.refused(TOKEN, "expired", now=now)
        self.refused(TOKEN, "not yet valid", now=900)
        self.refused(sign({**self.CLAIMS, "exp": 1000 + 86400}), "longer")
        for exp in (None, "1060", 1060.5, True):
            self.refused(sign({**self.CLAIMS, "exp": exp}), "no lifetime")

    def test_attack_malformed_input_is_refused_not_an_error(self) -> None:
        head, payload, sig = TOKEN.split(".")
        for token, why in (
            ("", "compact"), ("a.b", "compact"), (TOKEN + ".x", "compact"),
            (f"{head}.\udcff.{sig}", "compact"), (f"{head}.{payload}\u00e9.{sig}", "compact"),
            (f"{b64url(b'[' * 200_000)}.{payload}.{sig}", "JSON"),
            (f"!!.{payload}.{sig}", "base64url"), (f"{head}.{payload}.{sig}=", "base64url"),
            (f"{b64url(b'nope')}.{payload}.{sig}", "JSON"),
            (f"{b64url(b'[1]')}.{payload}.{sig}", "JSON object"),
            (sign([1, 2]), "JSON object"),
            (sign({**self.CLAIMS, "sub": ""}), "no sub"),
            (sign({**self.CLAIMS, "jti": 5}), "no jti"),
        ):
            self.refused(token, why)


if __name__ == "__main__":
    unittest.main()
