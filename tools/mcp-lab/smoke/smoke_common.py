#!/usr/bin/env python3
"""Shared helpers of the lab smoke scripts (not a smoke script itself).

Every script needs Vauban running (VAUBAN_URL), the mcp-ops server of
this folder (run_smoke.sh starts it; it logs what it gets: GET /lab/seen,
GET /stats) and:
  VAUBAN_VBN_KEY   a vbn_ API key of a user granted the MCP asset
                   (never printed)
  VAUBAN_MCP_ASSET the UUID of the "mcp ops" asset
Optional:
  VAUBAN_URL         default https://localhost:8443
  MCP_OPS_URL        default https://127.0.0.1:19002
  VAUBAN_RECORDINGS  the lab's recording tree (default <repo>/recordings)

Each script prints one line per check: "ok" or "FAIL", then the count.
A check proves what Vauban did. A self-check (`self_check`) only
exercises the script's own code on inputs the script chose (for example
the identity verifier on a header it altered itself): it is printed
"self" and counted apart, never as a Vauban check.
"""
from __future__ import annotations

import glob
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
BASE = os.environ.get("VAUBAN_URL", "https://localhost:8443").rstrip("/")
OPS = os.environ.get("MCP_OPS_URL", "https://127.0.0.1:19002").rstrip("/")
KEY = os.environ.get("VAUBAN_VBN_KEY", "")
ASSET = os.environ.get("VAUBAN_MCP_ASSET", "")
RECORDINGS = os.environ.get("VAUBAN_RECORDINGS", os.path.join(REPO, "recordings"))
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE  # lab certificates

RESULTS: list[bool] = []
SELF_RESULTS: list[bool] = []

sys.path.insert(0, os.path.join(HERE, "..", "agent"))
from vauban_client import (  # noqa: E402
    McpClient,
    choose_transport,
    open_session,
    terminate_session,
)


def check(ok: bool, label: str, detail: str = "") -> None:
    RESULTS.append(ok)
    print(f"{'ok  ' if ok else 'FAIL'} {label}" + ("" if ok else f" -- {detail}"))


def self_check(ok: bool, label: str, detail: str = "") -> None:
    """A check of the script's own code, not of Vauban: counted apart."""
    SELF_RESULTS.append(ok)
    print(f"{'self' if ok else 'FAIL'} {label} (self-check, not a Vauban check)"
          + ("" if ok else f" -- {detail}"))


def require_env() -> None:
    if not KEY.startswith("vbn_") or not ASSET:
        sys.exit("set VAUBAN_VBN_KEY (vbn_...) and VAUBAN_MCP_ASSET (asset UUID)")
    try:
        seen()
    except Exception:
        sys.exit("the mcp-ops server is not the one of tools/mcp-lab (no /lab/seen): run ../run_smoke.sh")


def finish() -> None:
    failed = RESULTS.count(False)
    print(f"\n{len(RESULTS) - failed} ok, {failed} failed")
    self_failed = SELF_RESULTS.count(False)
    if SELF_RESULTS:
        print(f"self-checks (the script's own code, not Vauban): "
              f"{len(SELF_RESULTS) - self_failed} ok, {self_failed} failed")
    sys.exit(1 if failed or self_failed else 0)


def post(url: str, body: object, bearer: str | None = None) -> tuple[int, object]:
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json, text/event-stream")
    if bearer:
        req.add_header("Authorization", f"Bearer {bearer}")
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=60) as resp:
            raw = resp.read()
            status = resp.status
    except urllib.error.HTTPError as err:
        raw = err.read()
        status = err.code
    try:
        return status, json.loads(raw) if raw else None
    except json.JSONDecodeError:
        return status, raw.decode(errors="replace")


def get(url: str) -> object:
    with urllib.request.urlopen(url, context=CTX, timeout=30) as resp:
        return json.loads(resp.read())


def stats() -> dict:
    """The lab server's counters: tool calls (`calls`, `total`) and every
    JSON-RPC method it was asked (`methods`)."""
    return get(f"{OPS}/stats")  # type: ignore[return-value]


def tools_list_count() -> int:
    return int(stats().get("methods", {}).get("tools/list", 0))


def tool_calls(name: str) -> int:
    return int(stats().get("calls", {}).get(name, 0))


def seen() -> list:
    return get(f"{OPS}/lab/seen")  # type: ignore[return-value]


def lab_mode(changes: dict | None) -> None:
    if changes is None:
        post(f"{OPS}/lab/mode/reset", {})
    else:
        status, body = post(f"{OPS}/lab/mode", changes)
        if status != 200:
            sys.exit(f"mcp-ops refused the lab switch {changes}: {body}")


def wait_until(cond, limit: float, step: float = 1.0):
    """Poll `cond()` until it returns something truthy or `limit` seconds
    pass. Returns the last value."""
    deadline = time.time() + limit
    while True:
        value = cond()
        if value or time.time() > deadline:
            return value
        time.sleep(step)


def jsonl(session_id: str, wait_for=None, limit: float = 30) -> list[dict]:
    """The visit's JSONL lines; with wait_for, poll until it holds."""
    deadline = time.time() + limit
    while True:
        lines: list[dict] = []
        for path in glob.glob(os.path.join(RECORDINGS, "*", "*", session_id, "session.mcp.jsonl")):
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    try:
                        lines.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
        if wait_for is None or wait_for(lines) or time.time() > deadline:
            return lines
        time.sleep(1)


def events(lines: list[dict], name: str) -> list[dict]:
    return [line for line in lines if line.get("event") == name]


def signals(lines: list[dict]) -> list[str]:
    return [str(e.get("signal")) for e in events(lines, "mcp_server_signal")]


def names(out: dict) -> list[str]:
    return [t.get("name") for t in (out.get("result") or {}).get("tools") or []]


def listed(status: int, out: dict) -> list[str] | None:
    """The tool names of a tools/list Vauban answered: HTTP 200, a
    `result` whose `tools` is a list. None for anything else (an error, a
    401 on a closed visit, a malformed answer), so a check that a tool is
    absent never passes on a reply that lists nothing at all."""
    tools = (out.get("result") or {}).get("tools") if isinstance(out.get("result"), dict) else None
    if status != 200 or "error" in out or not isinstance(tools, list):
        return None
    return [t.get("name") for t in tools if isinstance(t, dict)]


def upstream_method(name: str) -> int:
    """How many requests of JSON-RPC method `name` the lab server got."""
    return int(stats().get("methods", {}).get(name, 0))


def open_visit(purpose: str) -> tuple[str, McpClient]:
    """Hop 1 only, through the lab agent's own client (direct or tunnel, as
    the asset asks): no initialize yet."""
    opened = open_session(KEY, f"lab smoke check: {purpose}", asset_uuid=ASSET)
    if not opened.get("ok"):
        sys.exit(f"hop 1 refused ({opened.get('http')}): {opened.get('response')}")
    mode = choose_transport("auto", str(opened.get("asset_transport") or "direct"))
    mcp = McpClient(
        str(opened["url"]),
        str(opened["bearer"]),
        transport=mode,
        tunnel_pin=str(opened.get("tunnel_spki") or "") if mode == "tunnel" else "",
    )
    return str(opened.get("session_id") or ""), mcp


def send(mcp: McpClient, body: dict) -> dict:
    """Send a JSON-RPC body exactly as written (keys the client would never
    add). The HTTP status Vauban answered is in `_http`."""
    status, content = mcp._post(body, 60)
    try:
        out = json.loads(content) if content else {}
    except json.JSONDecodeError:
        out = {"_raw": content.decode(errors="replace")}
    if not isinstance(out, dict):
        out = {"_raw": out}
    out["_http"] = status
    return out


class Visit:
    """Hop 1, hop 2 and initialize, without the agent's tools/list step."""

    def __init__(self, purpose: str) -> None:
        self.session_id, self.mcp = open_visit(purpose)
        init = self.mcp.initialize()
        self.init = init
        if "error" in init:
            sys.exit(f"initialize refused: {init['error']}")

    def rpc(self, method: str, params: dict) -> tuple[int, dict]:
        """One request; returns the HTTP status Vauban answered and the body."""
        self.mcp._id += 1
        out = send(self.mcp, {"jsonrpc": "2.0", "id": self.mcp._id, "method": method,
                              "params": params})
        return int(out.pop("_http")), out

    def call(self, tool: str, arguments: dict) -> tuple[int, dict]:
        return self.rpc("tools/call", {"name": tool, "arguments": arguments})

    def send(self, body: dict) -> dict:
        return send(self.mcp, body)

    def close(self) -> None:
        try:
            terminate_session(KEY, self.session_id)
        except Exception:
            pass
