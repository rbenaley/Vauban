#!/usr/bin/env python3
"""Lab smoke: what Vauban refuses before the server (runbook sections O.2,
Q.1 to Q.8, V, W2.1 to W2.3 and W3.1 to W3.2).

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
import threading
import time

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
    wait_until,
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
        "params": {"name": "list_tasks", "arguments": {}, "_meta": {
            "claudecode/toolUseId": "toolu_x", "traceparent": "00-x"}},
    })
    calls = [s["body"] for s in seen() if (s.get("body") or {}).get("method") == "tools/call"]
    sent = json.dumps(calls[-1]) if calls else ""
    check(
        "result" in out and calls and "claudecode" not in sent and "traceparent" not in sent,
        "Q.4: a client's own _meta keys are answered and left out of the server's body",
        json.dumps(out)[:200] + " / " + sent[:200],
    )
    before = stats().get("total", 0)
    out = v.send({
        "jsonrpc": "2.0", "id": 105, "method": "tools/call",
        "params": {"name": "list_tasks", "arguments": {}, "_meta": {"progresstoken": 1}},
    })
    err = out.get("error") or {}
    data = err.get("data") or {}
    after = stats().get("total", 0)
    check(
        out["_http"] == 400 and err.get("code") == -32600
        and data.get("reason") == "unknown_key" and data.get("key") == "_meta.progresstoken"
        and after == before,
        "Q.4: progressToken in another spelling gets HTTP 400, -32600 unknown_key, and reaches nothing",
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


# ---- Q.5 to Q.8: bounds on what the server would receive ----

ID_SENTENCE = ("Vauban refused this request: `id` must be a string of at most 128 bytes"
               " or an integer.")
MISSING_ID_SENTENCE = ("Vauban refused this request: `tools/call` needs an `id` (a string of"
                       " at most 128 bytes or an integer).")


def section_q_bounds() -> None:
    v = Visit("Q bounds")
    try:
        calls_before = upstream_method("tools/call")
        init_before = upstream_method("initialize")
        for label, bad_id in (("an array", [1]), ("a 129-byte string", "i" * 129),
                              ("null", None)):
            out = v.send({"jsonrpc": "2.0", "id": bad_id, "method": "tools/call",
                          "params": {"name": "list_tasks", "arguments": {}}})
            http = out.pop("_http")
            check(
                http == 400 and out == {
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600, "message": "invalid_id",
                              "data": {"reason": "invalid_id", "key": "id",
                                       "message": ID_SENTENCE}}},
                f"Q.5: an id that is {label} gets HTTP 400, -32600 invalid_id, id null,"
                " data.key id and its sentence",
                f"HTTP {http} {json.dumps(out)[:240]}",
            )
        out = v.send({"jsonrpc": "2.0", "id": 501, "method": "initialize", "params": {
            "protocolVersion": "2025-03-26", "clientInfo": {"name": "a", "version": "1"},
            "capabilities": {"pad": "p" * 4097}}})
        http = out.pop("_http")
        check(
            http == 400 and out == {
                "jsonrpc": "2.0", "id": 501,
                "error": {"code": -32600, "message": "param_too_large",
                          "data": {"reason": "param_too_large", "key": "params.capabilities",
                                   "message": "Vauban refused this request:"
                                   " `params.capabilities` is over 4096 bytes."}}},
            "Q.6: initialize with capabilities over 4096 bytes gets HTTP 400, -32600"
            " param_too_large, data.key params.capabilities and its sentence",
            f"HTTP {http} {json.dumps(out)[:240]}",
        )
        out = v.send({"jsonrpc": "2.0", "id": 502, "method": "initialize", "params": {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "n" * 1100, "version": "1"}}})
        http = out.pop("_http")
        check(
            http == 400 and (out.get("error") or {}).get("data") == {
                "reason": "param_too_large", "key": "params.clientInfo",
                "message": "Vauban refused this request: `params.clientInfo` is over 1024 bytes."},
            "Q.6: initialize with clientInfo over 1024 bytes gets param_too_large,"
            " data.key params.clientInfo",
            f"HTTP {http} {json.dumps(out)[:240]}",
        )
        pings_before = upstream_method("ping")
        out = v.send({"jsonrpc": "2.0", "id": 504, "method": "ping"})
        http = out.pop("_http")
        check(
            http == 200 and out == {"jsonrpc": "2.0", "id": 504, "result": {}}
            and upstream_method("ping") == pings_before,
            "W4.1: ping is answered by Vauban with an empty result, the server sees none",
            f"HTTP {http} {json.dumps(out)[:240]}",
        )
        unknown_before = upstream_method("bogus/method")
        out = v.send({"jsonrpc": "2.0", "id": 503, "method": "bogus/method", "params": {}})
        http = out.pop("_http")
        check(
            out == {"jsonrpc": "2.0", "id": 503,
                    "error": {"code": -32601, "message": "method_not_found",
                              "data": {"method": "bogus/method"}}},
            "Q.7: an unknown method gets -32601 method_not_found, data.method naming it",
            f"HTTP {http} {json.dumps(out)[:240]}",
        )
        out = v.send({"jsonrpc": "2.0", "method": "tools/call",
                      "params": {"name": "list_tasks", "arguments": {}}})
        http = out.pop("_http")
        check(
            http == 400 and out == {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "missing_id",
                          "data": {"reason": "missing_id", "key": "id",
                                   "message": MISSING_ID_SENTENCE}}},
            "Q.8: a tools/call without an id gets HTTP 400, -32600 missing_id, id null,"
            " data.key id and its sentence",
            f"HTTP {http} {json.dumps(out)[:240]}",
        )
        calls_after = upstream_method("tools/call")
        init_after = upstream_method("initialize")
        unknown_after = upstream_method("bogus/method")
        check(
            calls_after == calls_before and init_after == init_before
            and unknown_after == unknown_before,
            "Q.5 to Q.8: the server got none of these requests",
            f"tools/call {calls_before} -> {calls_after}, initialize {init_before} -> {init_after},"
            f" bogus/method {unknown_before} -> {unknown_after}",
        )
    finally:
        v.close()

    lines = jsonl(v.session_id, lambda ls: bool(events(ls, "session_end")))
    ids = [e for e in lines if e.get("event") == "tools/call" and e.get("reason_code") == "invalid_id"]
    check(len(ids) == 3 and all(e.get("decision") == "deny" for e in ids),
          "Q.5: the JSONL has the three invalid_id refusals, each a deny",
          json.dumps(ids)[:240])
    too_large = [e for e in events(lines, "initialize") if e.get("reason") == "param_too_large"]
    check(len(too_large) == 2 and all(e.get("decision") == "deny" for e in too_large),
          "Q.6: the JSONL has the two initialize param_too_large refusals, each a deny",
          json.dumps(too_large)[:240])
    unknown = events(lines, "unknown_method")
    check(
        len(unknown) == 1 and unknown[0].get("method") == "bogus/method"
        and unknown[0].get("decision") == "deny"
        and unknown[0].get("reason") == "method_not_found",
        "Q.7: the JSONL has one unknown_method line, method bogus/method, deny method_not_found",
        json.dumps(unknown)[:240],
    )
    missing = [e for e in lines if e.get("event") == "tools/call"
               and e.get("reason_code") == "missing_id"]
    check(len(missing) == 1 and missing[0].get("decision") == "deny",
          "Q.8: the JSONL has the missing_id refusal, a deny",
          json.dumps(missing)[:240])
    inits = [e for e in events(lines, "initialize") if e.get("phase") == "intent"]
    results = [e for e in events(lines, "initialize") if e.get("phase") == "result"]
    check(
        bool(inits) and all(isinstance(e.get("rpc_id"), (int, str))
                            and "decision" not in e
                            and set((e.get("params_digest") or {})) == {"bytes", "blake3"}
                            and e.get("protocol_version") for e in inits),
        "Q.5: the visit's initialize intent line records rpc_id, protocol_version and"
        " params_digest, and claims no decision",
        json.dumps(inits)[:240],
    )
    check(
        bool(results) and all(e.get("decision") == "allow" and e.get("outcome") == "ok"
                              and e.get("rpc_id") in [i.get("rpc_id") for i in inits]
                              for e in results),
        "Q.5: each accepted initialize has its result line, decision allow, outcome ok",
        json.dumps(results)[:240],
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


# ---- W2: an agent probing refusals is ended ----

FLOOD_SENTENCE = ("Session closed because too many of its calls were refused."
                  " Open a new session to continue.")


def section_w2() -> None:
    v = Visit("W2 refusal flood")
    before = tool_calls("list_tasks")
    codes = [v.call("vauban_smoke_not_a_tool", {"i": i})[1].get("error", {}).get("code")
             for i in range(100)]
    check(codes == [-32001] * 100,
          "W2.1: a hundred calls of a tool not granted each get -32001",
          str(sorted(set(map(str, codes)))))
    status, out = v.call("list_tasks", {})
    check(status == 200 and "result" in out,
          "W2.1: after a hundred refusals a granted call is still answered", json.dumps(out)[:200])
    _, out = v.call("vauban_smoke_not_a_tool", {"i": 100})
    check((out.get("error") or {}).get("code") == -32001,
          "W2.2: the hundred and first refusal gets its own -32001", json.dumps(out)[:200])
    status, out = v.call("list_tasks", {})
    err = out.get("error") or {}
    check(
        status == 401 and err.get("code") == -32004 and err.get("message") == FLOOD_SENTENCE
        and (err.get("data") or {}).get("reason") == "refusal_flood",
        "W2.2: the next request gets HTTP 401, -32004, data.reason refusal_flood and the sentence",
        json.dumps(out)[:240],
    )
    after = tool_calls("list_tasks")
    check(after == before + 1, "W2.2: the server got only the one list_tasks call",
          f"list_tasks calls {before} -> {after}")
    lines = jsonl(v.session_id, lambda ls: bool(events(ls, "session_end")))
    denies = [e for e in lines if e.get("event") == "tools/call" and e.get("decision") == "deny"]
    end = events(lines, "session_end")
    check(
        len(denies) == 101 and all(e.get("reason_code") == "tool_not_allowed" for e in denies)
        and len(end) == 1 and end[0].get("reason") == "refusal_flood"
        and end[0].get("partial") is False,
        "W2.3: the JSONL has the 101 tool_not_allowed denies, then session_end"
        " reason refusal_flood, partial false",
        json.dumps(end)[:240],
    )
    v.close()


# ---- W3: one visit cannot hold the relay ----

VISIT_BUSY_SENTENCE = ("Too many requests of this session are in flight; retry once one of them"
                       " has been answered.")
SLOW_SECONDS = 3


def section_w3() -> None:
    v = Visit("W3 busy visit")
    lab_mode({"slow_seconds": SLOW_SECONDS})
    answers: list[dict] = []
    lock = threading.Lock()

    def slow(i: int) -> None:
        try:
            out = v.send({"jsonrpc": "2.0", "id": 600 + i, "method": "tools/call",
                          "params": {"name": "slow_echo", "arguments": {"msg": f"w{i}"}}})
        except Exception as exc:  # a transport error is an answer the check reports
            out = {"_error": str(exc)}
        with lock:
            answers.append(out)

    try:
        slow_before = tool_calls("slow_echo")
        calls_before = upstream_method("tools/call")
        listed_before = tool_calls("list_tasks")
        workers = [threading.Thread(target=slow, args=(i,)) for i in range(8)]
        for w in workers:
            w.start()
        # The first slow call is at the server: the eight hold their slots
        # (a visit's calls go to the server one after the other, the others
        # wait in Vauban). A little more, for the last requests to land.
        started = wait_until(lambda: upstream_method("tools/call") > calls_before, 20, step=0.2)
        time.sleep(1.5)
        asked = time.monotonic()
        out = v.send({"jsonrpc": "2.0", "id": 699, "method": "tools/call",
                      "params": {"name": "list_tasks", "arguments": {}}})
        took = time.monotonic() - asked
        http = out.pop("_http")
        for w in workers:
            w.join(timeout=8 * SLOW_SECONDS + 30)
    finally:
        lab_mode(None)
    check(bool(started), "W3: the first of the eight slow_echo calls reached the server")
    err = out.get("error") or {}
    # Tunnel: the proxy answers, under the request's id. Direct: vauban-web
    # caps one ticket before the proxy sees the ninth; it never reads the id.
    want_id = 699 if v.mcp.transport == "tunnel" else None
    step = "W3.1" if v.mcp.transport == "tunnel" else "W3.2"
    check(
        http == 503 and out.get("id") == want_id and err.get("code") == -32029
        and err.get("message") == "rate_limited"
        and err.get("data") == {"reason": "relay_busy", "message": VISIT_BUSY_SENTENCE}
        and took < SLOW_SECONDS,
        f"{step}: with eight calls in flight, a ninth gets HTTP 503, -32029 rate_limited,"
        " data.reason relay_busy and its sentence, at once",
        f"HTTP {http} in {took:.1f}s {json.dumps(out)[:240]}",
    )
    ok = [a for a in answers if "result" in a]
    check(len(ok) == 8, f"{step}: the eight slow_echo calls are answered",
          json.dumps([a for a in answers if "result" not in a])[:240])
    check(
        tool_calls("slow_echo") == slow_before + 8 and tool_calls("list_tasks") == listed_before,
        f"{step}: the server got the eight slow_echo calls and not the ninth call",
        f"slow_echo {slow_before} -> {tool_calls('slow_echo')},"
        f" list_tasks {listed_before} -> {tool_calls('list_tasks')}",
    )
    status, out = v.call("list_tasks", {})
    check(status == 200 and "result" in out,
          f"{step}: once they are answered the visit is open and its next call answered",
          json.dumps(out)[:200])
    v.close()
    if v.mcp.transport == "tunnel":
        lines = jsonl(v.session_id, lambda ls: bool(events(ls, "session_end")))
        busy = [e for e in lines if e.get("event") == "tools/call"
                and e.get("reason_code") == "relay_busy"]
        check(len(busy) == 1 and busy[0].get("decision") == "throttle"
              and busy[0].get("tool_name") == "list_tasks",
              "W3.1: the JSONL has the ninth call as a throttle, reason_code relay_busy",
              json.dumps(busy)[:240])


def main() -> None:
    require_env()
    lab_mode(None)
    section_o2()
    section_q()
    section_q_bounds()
    section_v()
    section_w2()
    section_w3()
    finish()


if __name__ == "__main__":
    main()
