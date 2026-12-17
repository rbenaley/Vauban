#!/usr/bin/env python3
"""Lab smoke: what Vauban refuses before the server (runbook sections O.2,
Q.1 to Q.4 and V).

Needs the environment of smoke_common.py, with `create_task` and
`list_tasks` approved and granted on the asset. Each refusal is proved
to come from Vauban: its own error shape, and the lab
server's counters unchanged (V.1 the other way round: the server did get
the call, and Vauban refused its empty answer).
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from smoke_common import (  # noqa: E402
    Visit,
    check,
    events,
    finish,
    jsonl,
    lab_mode,
    post,
    require_env,
    seen,
    stats,
    tool_calls,
    upstream_method,
    OPS,
)


# ---- O.2: arguments outside the approved schema ----

def section_o2() -> None:
    v = Visit("O.2 arguments")
    before = tool_calls("create_task")
    _, out = v.call("create_task", {"unexpected": 1})
    err = out.get("error") or {}
    check(
        err == {"code": -32602, "message": "invalid_params",
                "data": {"tool": "create_task", "reason": "missing required argument: title"}},
        "O.2: create_task without its required title gets Vauban's -32602 invalid_params,"
        " data.reason naming the argument and the rule",
        json.dumps(out)[:240],
    )
    after = tool_calls("create_task")
    check(after == before, "O.2: the server got no create_task call",
          f"create_task calls {before} -> {after}")
    v.close()


# ---- Q: the server gets only what Vauban checked ----

def section_q() -> None:
    v = Visit("Q unknown keys")
    before = stats().get("total", 0)
    out = v.send({
        "jsonrpc": "2.0", "id": 101, "method": "tools/call",
        "params": {"name": "list_tasks", "arguments": {}},
        "paramſ": {"name": "delete_task", "arguments": {}},
    })
    err = out.get("error") or {}
    check(
        out["_http"] == 400 and err.get("code") == -32600 and err.get("message") == "unknown_key"
        and err.get("data") == {
            "reason": "unknown_key", "key": "paramſ",
            "message": "Vauban refused this request: the key `paramſ` is not part of a JSON-RPC request.",
        },
        "Q.1: a root key paramſ gets HTTP 400, -32600 unknown_key, data.key paramſ and its sentence",
        json.dumps(out, ensure_ascii=False)[:240],
    )
    out = v.send({
        "jsonrpc": "2.0", "id": 102, "method": "tools/call",
        "params": {"name": "list_tasks", "arguments": {"status": "open", "STATUS": "x"}},
    })
    err = out.get("error") or {}
    data = err.get("data") or {}
    check(
        out["_http"] == 400 and err.get("code") == -32600
        and data.get("reason") == "unknown_key" and data.get("key") in ("status", "STATUS")
        and data.get("message") == "Vauban refused this request: the keys `STATUS` and `status`"
        " differ only by case, which some servers read as one key.",
        "Q.2: keys that differ only by case get HTTP 400, -32600 unknown_key, both named",
        json.dumps(out)[:240],
    )
    after = stats().get("total", 0)
    check(after == before, "Q.1/Q.2: no call reached the server", f"{before} -> {after}")
    post(f"{OPS}/lab/seen/reset", {})
    out = v.send({
        "jsonrpc": "2.0", "id": 103, "method": "tools/call",
        "params": {"name": "list_tasks", "arguments": {}, "_meta": {"progressToken": 1}},
    })
    check("result" in out, "Q.3: a call with _meta.progressToken is answered", json.dumps(out)[:200])
    calls = [s["body"] for s in seen() if (s.get("body") or {}).get("method") == "tools/call"]
    body = calls[-1] if calls else {}
    check(
        set(body) <= {"jsonrpc", "id", "method", "params"}
        and (body.get("params") or {}).get("_meta") == {"progressToken": 1},
        "Q.3: the server got only jsonrpc, id, method, params, with _meta.progressToken",
        json.dumps(body)[:240],
    )
    before = stats().get("total", 0)
    out = v.send({
        "jsonrpc": "2.0", "id": 104, "method": "tools/call",
        "params": {"name": "list_tasks", "arguments": {}, "_meta": {"traceparent": "00-x"}},
    })
    err = out.get("error") or {}
    data = err.get("data") or {}
    after = stats().get("total", 0)
    check(
        out["_http"] == 400 and err.get("code") == -32600
        and data.get("reason") == "unknown_key" and data.get("key") == "_meta.traceparent"
        and after == before,
        "Q.4: another _meta key gets HTTP 400, -32600 unknown_key, and reaches nothing",
        json.dumps(out)[:240],
    )
    v.close()

    def refusals(ls: list[dict]) -> int:
        return sum(1 for e in ls if e.get("reason_code") == "unknown_key")

    lines = jsonl(v.session_id, lambda ls: bool(events(ls, "session_end")))
    denies = [e for e in lines if e.get("reason_code") == "unknown_key"]
    check(
        refusals(lines) == 3 and all(e.get("decision") == "deny" for e in denies),
        "Q: the visit JSONL has the three unknown_key refusals, each a deny",
        str([(e.get("decision"), e.get("reason_code")) for e in lines if e.get("reason_code")]),
    )


# ---- V: an empty answer is not a result ----

def section_v() -> None:
    v = Visit("V empty answer")
    lab_mode({"empty_answer": True})
    try:
        calls_before = upstream_method("tools/call")
        out = v.send({"jsonrpc": "2.0", "id": 301, "method": "tools/call",
                      "params": {"name": "list_tasks", "arguments": {}}})
        calls_after = upstream_method("tools/call")
    finally:
        lab_mode(None)
    # The error must be Vauban reading the server's empty answer, not a
    # refusal before the server: the server got exactly this one call.
    check(calls_after == calls_before + 1,
          "V.1: the server got the call (and answered it with an empty body)",
          f"server tools/call {calls_before} -> {calls_after}")
    err = out.get("error") or {}
    check(
        out["_http"] == 502 and err.get("code") == -32010
        and err.get("message") == "upstream_protocol_error"
        and bool((err.get("data") or {}).get("detail")) and "result" not in out,
        "V.1: an empty upstream answer is HTTP 502, -32010 upstream_protocol_error with"
        " data.detail, never a result",
        json.dumps(out)[:240],
    )
    v.close()

    def result_lines(ls: list[dict]) -> list[dict]:
        return [e for e in ls if e.get("event") == "tools/call" and e.get("phase") == "result"]

    lines = jsonl(v.session_id, lambda ls: bool(result_lines(ls)))
    results = result_lines(lines)
    check(
        len(results) == 1 and results[0].get("outcome") == "upstream_error"
        and results[0].get("reason_code") == "upstream_protocol_error",
        "V.1: the JSONL phase:\"result\" line has outcome upstream_error"
        " (reason_code upstream_protocol_error)",
        json.dumps(results)[:240],
    )


def main() -> None:
    require_env()
    lab_mode(None)
    section_o2()
    section_q()
    section_v()
    finish()


if __name__ == "__main__":
    main()
