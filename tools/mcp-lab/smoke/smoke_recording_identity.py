#!/usr/bin/env python3
"""Lab smoke: what the server can verify of who calls (runbook section T).

Needs the environment of smoke_common.py, with `list_tasks` approved and
granted on the asset, Forward identity on (section T fails, never skips,
otherwise), and:
  VAUBAN_SEED_USER  the user name of the key's owner (run_smoke.sh finds it)
Optional:
  SMOKE_SLOW=1      also the T.3 replay after 66 s (otherwise the verifier
                    is asked past exp and the 5 s of clock skew it allows)

The verifier is ../vauban_identity.py. The T.3 refusals and the changed
signature only run it on inputs this script chose: they are printed as self-checks and counted
apart from the checks of what Vauban did.
"""
from __future__ import annotations

import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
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
from vauban_identity import (  # noqa: E402
    CLOCK_SKEW_SECS,
    KEY_BYTES,
    MAX_LIFE_SECS as IDENTITY_LIFE_SECS,
    IdentityRefused,
    verify_identity,
)

SEED_USER = os.environ.get("VAUBAN_SEED_USER", "")


# ---- T: the server can verify who calls ----

def accepted(token: str, public_key: str, asset: str = ASSET,
             now: float | None = None) -> dict | None:
    """The claims, or None when ../vauban_identity.py (the verifier a server
    copies, ADR 015) refuses the header."""
    try:
        return verify_identity(token, public_key, asset=asset, now=now)
    except IdentityRefused:
        return None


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
    # base64url without padding: a former Ed25519-only key has 43 characters.
    check(len(public_key) == (KEY_BYTES * 4 + 2) // 3,
          "T.1: the public key is a composite one (ML-DSA-65 and Ed25519)",
          f"{len(public_key)} characters: save the asset again (runbook T.1)")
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
    claims = [accepted(t, public_key) for t in tokens[-2:]]
    check(len(claims) == 2 and all(claims),
          "T.2: the verifier accepts the header (both signatures, iss, aud, exp)")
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
        self_check(accepted(tokens[-1], public_key, "another-asset") is None,
                   "T.3: the verifier refuses the header for another asset")
        # The verifier's clock check, without waiting: the same header one
        # second past its exp and the clock skew allowed is refused.
        self_check(accepted(tokens[-2], public_key, now=c["exp"] + CLOCK_SKEW_SECS + 1) is None,
                   "T.3: the verifier refuses the header past its exp")
        if slow:
            print("     T.3: waiting 66 s, then replaying the captured header")
            # The replay itself is the test: the clock must pass exp.
            time.sleep(IDENTITY_LIFE_SECS + CLOCK_SKEW_SECS + 1)
            self_check(accepted(tokens[-2], public_key) is None,
                       "T.3: a header replayed after 66 s is refused as expired")
    # A character inside the ML-DSA half, whatever it was.
    at = -200
    tampered = (tokens[-1][:at] + ("A" if tokens[-1][at] != "A" else "B")
                + tokens[-1][at + 1:]) if tokens else ""
    self_check(bool(tampered) and accepted(tampered, public_key) is None,
               "T.2: a changed signature does not verify")
    v.close()


def main() -> None:
    require_env()
    lab_mode(None)
    section_t(os.environ.get("SMOKE_SLOW") == "1")
    finish()


if __name__ == "__main__":
    main()
