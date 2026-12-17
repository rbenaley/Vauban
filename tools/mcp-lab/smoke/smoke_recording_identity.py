#!/usr/bin/env python3
"""Lab smoke: what the server can verify of who calls (runbook section T).

Needs the environment of smoke_common.py, with `list_tasks` approved and
granted on the asset, Forward identity on (section T fails, never skips,
otherwise), and:
  VAUBAN_SEED_USER  the user name of the key's owner (run_smoke.sh finds it)
Optional:
  SMOKE_SLOW=1      also the T.3 replay after 61 s (otherwise the verifier
                    is asked one second past exp)

The T.3 refusals and the changed signature only run the script's own
verifier on inputs it chose: they are printed as self-checks and counted
apart from the checks of what Vauban did.
"""
from __future__ import annotations

import base64
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from smoke_common import (  # noqa: E402
    ASSET,
    Visit,
    check,
    finish,
    lab_mode,
    post,
    require_env,
    seen,
    self_check,
    OPS,
)
from vauban_client import psql  # noqa: E402

SEED_USER = os.environ.get("VAUBAN_SEED_USER", "")


# ---- T: the server can verify who calls ----

def b64url(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def verify_identity(token: str, public_key: str, asset: str | None = None,
                    now: float | None = None) -> dict | None:
    """What an upstream server must do before it trusts who calls: the
    recipe of the architecture doc, "Signed identity". Returns the claims,
    or None when the header must be refused (bad algorithm or signature,
    wrong issuer or audience, expired). `asset`/`now` None skip those two
    checks (signature-only, used on a tampered header)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        head, payload, sig = token.split(".")
        header = json.loads(b64url(head))
        if header.get("alg") != "EdDSA":
            return None
        Ed25519PublicKey.from_public_bytes(b64url(public_key)).verify(
            b64url(sig), f"{head}.{payload}".encode()
        )
        claims = json.loads(b64url(payload))
    except (ValueError, InvalidSignature):
        return None
    if asset is not None and (claims.get("iss") != "vauban" or claims.get("aud") != asset):
        return None
    if now is not None and not (isinstance(claims.get("exp"), int) and now < claims["exp"]):
        return None
    return claims


def section_t(slow: bool) -> None:
    row = psql(
        "SELECT coalesce(connection_config->>'forward_identity_headers','') || '|' || "
        "coalesce(connection_config->>'identity_public_key','') "
        f"FROM assets WHERE uuid = '{ASSET}'"
    )
    forward, _, public_key = row.partition("|")
    # Not a skip: section T is part of the run. Turn Forward identity on
    # for the lab asset (runbook T.1, a web step) and run again.
    check(forward == "true", "T.1: Forward identity is on for the lab asset",
          "off: turn it on in the asset edit page (runbook T.1)")
    check(bool(public_key), "T.1: the asset has an identity public key",
          "none: save the asset with vauban-vault running (runbook T.1)")
    if forward != "true" or not public_key:
        return
    check(bool(SEED_USER), "T.2: VAUBAN_SEED_USER names the key's owner",
          "unset: run ../run_smoke.sh, or export it")
    user_uuid = psql(
        "SELECT uuid FROM users WHERE username = '" + SEED_USER.replace("'", "''") + "'"
    ) if SEED_USER else ""
    post(f"{OPS}/lab/seen/reset", {})
    v = Visit("T signed identity")
    v.call("list_tasks", {})
    v.call("list_tasks", {})
    tokens = [s.get("identity") for s in seen()
              if (s.get("body") or {}).get("method") == "tools/call" and s.get("identity")]
    check(len(tokens) == 2, "T.2: each call carries X-Vauban-Identity", f"{len(tokens)} headers")
    claims = [verify_identity(t, public_key, ASSET, time.time()) for t in tokens[-2:]]
    check(len(claims) == 2 and all(claims),
          "T.2: the verifier accepts the header (signature, iss, aud, exp)")
    if len(claims) == 2 and all(claims):
        c = claims[0]
        check(c.get("aud") == ASSET, "T.2: aud is the asset UUID", str(c.get("aud")))
        check(bool(SEED_USER) and c.get("name") == SEED_USER,
              "T.2: name is the caller's user name", f"{c.get('name')!r} != {SEED_USER!r}")
        check(bool(user_uuid) and c.get("sub") == user_uuid,
              "T.2: sub is the caller's user UUID", f"{c.get('sub')!r} != {user_uuid!r}")
        check(c.get("sid") == v.session_id, "T.2: sid is the visit", f"{c.get('sid')!r}")
        check(c.get("exp", 0) - c.get("iat", 0) == 60, "T.2: exp - iat is 60",
              str(c.get("exp", 0) - c.get("iat", 0)))
        check(claims[0].get("jti") != claims[1].get("jti"), "T.2: two calls carry two jti")
        # T.3 is the server's side: these run the script's own verifier on
        # inputs the script chose (another audience, a clock past exp, a
        # signature it altered). They show the recipe refuses them; they
        # prove nothing about Vauban, so they are counted apart.
        self_check(verify_identity(tokens[-1], public_key, "another-asset", time.time()) is None,
                   "T.3: the verifier refuses the header for another asset")
        # The verifier's clock check, without waiting: the same header one
        # second past its exp is refused.
        self_check(verify_identity(tokens[-2], public_key, ASSET, c["exp"] + 1) is None,
                   "T.3: the verifier refuses the header past its exp")
        if slow:
            print("     T.3: waiting 61 s, then replaying the captured header")
            time.sleep(61)  # the replay itself is the test: the clock must pass exp
            self_check(verify_identity(tokens[-2], public_key, ASSET, time.time()) is None,
                       "T.3: a header replayed after 61 s is refused as expired")
    tampered = tokens[-1][:-2] + ("AA" if not tokens[-1].endswith("AA") else "BB") if tokens else ""
    self_check(bool(tampered) and verify_identity(tampered, public_key) is None,
               "T.2: a changed signature does not verify")
    v.close()


def main() -> None:
    require_env()
    lab_mode(None)
    section_t(os.environ.get("SMOKE_SLOW") == "1")
    finish()


if __name__ == "__main__":
    main()
