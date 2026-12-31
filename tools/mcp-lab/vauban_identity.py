#!/usr/bin/env python3
"""Verify `X-Vauban-Identity`: who calls an MCP server behind Vauban.

The reference verifier of ADR 015. A server may copy this file: it needs
Python 3.9 and the `cryptography` package, 47 or later (ML-DSA-65).

    from vauban_identity import IdentityRefused, verify_identity

    try:
        who = verify_identity(request.headers["X-Vauban-Identity"],
                              PUBLIC_KEY, asset=ASSET_UUID)
    except (KeyError, IdentityRefused):
        ...                      # answer 401, do not run the tool
    who["sub"], who["name"]      # the Vauban user

PUBLIC_KEY and ASSET_UUID come from the asset page of Vauban, never from
the request. The `X-Vauban-User-*` headers are not signed: logs only.

The token is a compact JWT whose signature is the composite ML-DSA-65 and
Ed25519 of RFC 10073 (id-MLDSA65-Ed25519-SHA512). JOSE has no name for it,
hence the private `alg`, which JWT libraries refuse. Both halves must
verify: a server that checks one of them is not protected.

A `jti` names one request. To refuse a token sent twice, keep the `jti`
seen in the last minute; do not compare signatures (RFC 10073 does not make
them unique).

`python3 vauban_identity.py --self-test` checks this file against the test
vector of the RFC.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import sys
import time

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

ALG = "VAUBAN-ML-DSA-65-Ed25519"
ISSUER = "vauban"
MAX_LIFE_SECS = 60
CLOCK_SKEW_SECS = 5

PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"
ML_DSA_KEY, ML_DSA_SIG = 1952, 3309
KEY_BYTES, SIG_BYTES = ML_DSA_KEY + 32, ML_DSA_SIG + 64


class IdentityRefused(Exception):
    """The header must not be trusted; the message says why."""


def _b64url(text: str) -> bytes:
    """Strict base64url without padding: one spelling for given bytes."""
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as e:
        raise IdentityRefused("not base64url") from e
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != text:
        raise IdentityRefused("not base64url")
    return raw


def verify_composite(public_key: bytes, message: bytes, signature: bytes,
                     context: bytes = b"") -> None:
    """Both halves of an id-MLDSA65-Ed25519-SHA512 signature (RFC 10073,
    3.3). Raises IdentityRefused unless both verify."""
    if len(public_key) != KEY_BYTES:
        raise IdentityRefused("the public key is not a composite key")
    if len(signature) != SIG_BYTES or len(context) > 255:
        raise IdentityRefused("the signature does not verify")
    signed = (PREFIX + LABEL + bytes([len(context)]) + context
              + hashlib.sha512(message).digest())
    try:
        MLDSA65PublicKey.from_public_bytes(public_key[:ML_DSA_KEY]).verify(
            signature[:ML_DSA_SIG], signed, LABEL)
        Ed25519PublicKey.from_public_bytes(public_key[ML_DSA_KEY:]).verify(
            signature[ML_DSA_SIG:], signed)
    except UnsupportedAlgorithm as e:
        raise IdentityRefused("this server cannot check ML-DSA-65: update cryptography") from e
    except (InvalidSignature, ValueError) as e:
        raise IdentityRefused("the signature does not verify") from e


def _json_object(raw: bytes) -> dict:
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError) as e:
        raise IdentityRefused("not JSON") from e
    if not isinstance(value, dict):
        raise IdentityRefused("not a JSON object")
    return value


def verify_identity(token: str, public_key: str, *, asset: str,
                    now: float | None = None) -> dict:
    """The claims of `token`, once everything in it is checked: algorithm,
    both signatures, issuer, audience and time. Raises IdentityRefused.

    `public_key` and `asset` (its UUID) are copied from the asset page."""
    now = time.time() if now is None else now
    parts = token.split(".")
    if len(parts) != 3 or not token.isascii():
        raise IdentityRefused("not a compact JWT")
    head, payload, signature = parts
    if _json_object(_b64url(head)).get("alg") != ALG:
        raise IdentityRefused(f"alg is not {ALG}")
    verify_composite(_b64url(public_key.strip()), f"{head}.{payload}".encode(),
                     _b64url(signature))
    # Nothing above this line may be trusted before it.
    claims = _json_object(_b64url(payload))
    if claims.get("iss") != ISSUER:
        raise IdentityRefused("wrong issuer")
    if claims.get("aud") != asset:
        raise IdentityRefused("meant for another asset")
    issued, expires = claims.get("iat"), claims.get("exp")
    if type(issued) is not int or type(expires) is not int:
        raise IdentityRefused("no lifetime")
    if expires - issued > MAX_LIFE_SECS:
        raise IdentityRefused("lives longer than Vauban allows")
    if now >= expires + CLOCK_SKEW_SECS or issued > now + CLOCK_SKEW_SECS:
        raise IdentityRefused("expired or not yet valid")
    for name in ("sub", "name", "sid", "jti"):
        if not isinstance(claims.get(name), str) or not claims[name]:
            raise IdentityRefused(f"no {name}")
    return claims


def self_test(vector: dict) -> None:
    """RFC 10073, appendix E: both signatures verify; each half counts."""
    raw = {k: base64.b64decode(vector[k]) for k in ("m", "ctx", "pk", "s", "sWithContext")}
    verify_composite(raw["pk"], raw["m"], raw["s"])
    verify_composite(raw["pk"], raw["m"], raw["sWithContext"], raw["ctx"])
    for at in (0, ML_DSA_SIG - 1, ML_DSA_SIG, SIG_BYTES - 1):
        bad = bytearray(raw["s"])
        bad[at] ^= 1
        try:
            verify_composite(raw["pk"], raw["m"], bytes(bad))
        except IdentityRefused:
            continue
        raise AssertionError(f"byte {at} of the signature is not checked")


if __name__ == "__main__":
    if sys.argv[1:2] != ["--self-test"]:
        sys.exit(__doc__)
    from pathlib import Path

    path = Path(sys.argv[2]) if len(sys.argv) > 2 else (
        Path(__file__).resolve().parents[2]
        / "shared/tests/data/rfc10073_mldsa65_ed25519.json")
    self_test(json.loads(path.read_text(encoding="utf-8")))
    print("ok: RFC 10073 id-MLDSA65-Ed25519-SHA512")
