#!/usr/bin/env python3
"""Lab smoke: hop 2 edges (runbook step J.3).

Needs the environment of smoke_common.py.
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from smoke_common import (  # noqa: E402
    KEY,
    check,
    finish,
    lab_mode,
    open_visit,
    require_env,
    send,
    stats,
)
from vauban_client import terminate_session  # noqa: E402


def section_j3() -> None:
    sid, mcp = open_visit("J.3 initialize first")
    # Vauban serves tools/list itself, so a counter of the server's
    # tools/list would prove nothing: a tools/call, which Vauban would
    # relay, shows the refusal comes before the server.
    before = stats()
    out = send(mcp, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    err = out.get("error") or {}
    check(out["_http"] == 400 and err.get("code") == -32600
          and err.get("message") == "initialize_required",
          "J.3: tools/list before initialize gets HTTP 400, -32600 initialize_required",
          json.dumps(out)[:200])
    out = send(mcp, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                     "params": {"name": "list_tasks", "arguments": {}}})
    err = out.get("error") or {}
    check(out["_http"] == 400 and err.get("code") == -32600
          and err.get("message") == "initialize_required",
          "J.3: tools/call before initialize gets HTTP 400, -32600 initialize_required",
          json.dumps(out)[:200])
    after = stats()

    def asked(s: dict, method: str) -> int:
        return int(s.get("methods", {}).get(method, 0))

    check(
        asked(after, "tools/call") == asked(before, "tools/call")
        and asked(after, "initialize") == asked(before, "initialize")
        and after.get("total", 0) == before.get("total", 0),
        "J.3: the server got neither request (its tools/call and initialize counters unchanged)",
        f"tools/call {asked(before, 'tools/call')} -> {asked(after, 'tools/call')},"
        f" initialize {asked(before, 'initialize')} -> {asked(after, 'initialize')}",
    )
    terminate_session(KEY, sid)


def main() -> None:
    require_env()
    lab_mode(None)
    section_j3()
    finish()


if __name__ == "__main__":
    main()
