#!/usr/bin/env python3
"""Hop 1 (vbn_ → vauban-web) + hop 2 (vbw_ → proxy-mcp). Never call :19001 /mcp."""

from __future__ import annotations

import json
import os
import subprocess
from typing import Any, Callable, Optional, Tuple
from urllib.parse import urlparse

import requests
import urllib3

import tunnel

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WEB_URL = os.environ.get("VAUBAN_WEB_URL", "https://localhost:8443").rstrip("/")
DB_URL = os.environ.get(
    "VAUBAN_DATABASE_URL", "postgresql://vauban:vauban@localhost/vauban"
)
_LAB_SCHEME = "http" if os.environ.get("MCP_LAB_TLS", "1") == "0" else "https"
UPSTREAM = os.environ.get("MCP_UPSTREAM_URL", f"{_LAB_SCHEME}://127.0.0.1:19001").rstrip("/")
OPS_UPSTREAM = os.environ.get("MCP_OPS_URL", f"{_LAB_SCHEME}://127.0.0.1:19002").rstrip("/")
SEED_USER = os.environ.get("VAUBAN_SEED_USER", "admin")
ASSET_UUID_ENV = os.environ.get("VAUBAN_MCP_ASSET_UUID", "").strip()
ASSET_NAME = os.environ.get("VAUBAN_MCP_ASSET_NAME", "local mcp ops")
CLIENT_NAME = os.environ.get("VAUBAN_MCP_CLIENT_NAME", "vauban-ollama-agent")
CLIENT_VERSION = os.environ.get("VAUBAN_MCP_CLIENT_VERSION", "1.0.0")
HITL_POLL_SEC = float(os.environ.get("VAUBAN_HITL_POLL_SEC", "1.5"))
HITL_MAX_ATTEMPTS = int(os.environ.get("VAUBAN_HITL_MAX_ATTEMPTS", "120"))


def tls_verify() -> bool:
    """Dev lab cert is self-signed; hop 1 uses curl -k. Set VAUBAN_TLS_VERIFY=1 to enforce."""
    return os.environ.get("VAUBAN_TLS_VERIFY", "0").strip().lower() in (
        "1",
        "true",
        "yes",
    )


EventFn = Callable[[str, dict[str, Any]], None]


def _env_db() -> dict:
    return {**os.environ, "DATABASE_URL": DB_URL}


def psql(sql: str) -> str:
    r = subprocess.run(
        ["psql", DB_URL, "-v", "ON_ERROR_STOP=1", "-q", "-tAc", sql],
        capture_output=True,
        text=True,
        env=_env_db(),
    )
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or r.stdout.strip() or "psql failed")
    return (r.stdout or "").strip()


def _esc(s: str) -> str:
    return s.replace("'", "''")


def list_mcp_assets() -> list[dict[str, Any]]:
    raw = psql(
        "SELECT uuid::text || '|' || name || '|' || hostname || '|' || port::text "
        "FROM assets WHERE asset_type='mcp' AND is_deleted=false "
        "ORDER BY port, lower(name)"
    )
    out: list[dict[str, Any]] = []
    for line in (raw or "").splitlines():
        parts = line.split("|", 3)
        if len(parts) != 4:
            continue
        uuid, name, host, port = parts
        out.append(
            {
                "uuid": uuid,
                "name": name,
                "hostname": host,
                "port": int(port),
                "label": f"{name} ({host}:{port})",
            }
        )
    return out


def curl_json(
    method: str,
    url: str,
    *,
    headers: Optional[dict] = None,
    payload: Optional[dict] = None,
    timeout: int = 30,
) -> Tuple[int, Any]:
    cmd = [
        "curl",
        "-sk",
        "--max-time",
        str(timeout),
        "-X",
        method,
        "-o",
        "-",
        "-w",
        "\n%{http_code}",
        url,
    ]
    for k, v in (headers or {}).items():
        cmd += ["-H", f"{k}: {v}"]
    if payload is not None:
        cmd += ["-d", json.dumps(payload)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    out = r.stdout or ""
    if "\n" not in out:
        return 0, {"_raw": out}
    *lines, code_s = out.rsplit("\n", 1)
    try:
        code = int(code_s.strip())
    except ValueError:
        code = 0
    text = "\n".join(lines)
    if not text.strip():
        return code, {}
    try:
        return code, json.loads(text)
    except Exception:
        return code, {"_raw": text[:500]}


def rpc_error_code(payload: Any) -> Optional[int]:
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        c = payload["error"].get("code")
        if isinstance(c, int):
            return c
    return None


def rpc_error_message(payload: Any) -> str:
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        err = payload["error"]
        msg = err.get("message") or ""
        data = err.get("data")
        if data is not None:
            return f"{msg} {json.dumps(data, ensure_ascii=False)}"
        return str(msg)
    return ""


# Bare machine tokens. A human sentence (access-rule close, mandate drift)
# always contains a space; those tokens must not replace the generic banner.
_TOKEN_MESSAGES = frozenset({"session_terminated", "session_expired_or_unknown"})


def session_close_sentence(payload: Any) -> str:
    """Sentence from a terminal JSON-RPC error, or empty for a token."""
    if not isinstance(payload, dict):
        return ""
    err = payload.get("error")
    if not isinstance(err, dict):
        return ""
    msg = str(err.get("message") or "").strip()
    if not msg or msg in _TOKEN_MESSAGES or " " not in msg:
        return ""
    return msg


def rpc_close_reason(payload: Any) -> str:
    if not isinstance(payload, dict):
        return ""
    err = payload.get("error")
    if not isinstance(err, dict):
        return ""
    data = err.get("data")
    if not isinstance(data, dict):
        return ""
    return str(data.get("reason") or "").strip()


def assert_not_upstream(url: str) -> None:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if port in {19001, 19002} or ":19001" in url or ":19002" in url:
        raise RuntimeError("Never the upstream (:19001 / :19002): only the Vauban proxy (:19443).")
    if host in {"127.0.0.1", "localhost", "::1"} and parsed.path.rstrip("/").endswith(
        ""
    ):
        pass


class Bind:
    def __init__(self) -> None:
        self.user_id = 0
        self.user_uuid = ""
        self.asset_uuid = ""
        self.asset_name = ""
        self.rule_uuid = ""
        self.rule_user_group_id = 0
        self.require_plan_tools: list[str] = []

    def load(
        self,
        api_key: str,
        *,
        asset_uuid: str = "",
        asset_name: str = "",
    ) -> None:
        if not api_key.startswith("vbn_"):
            raise RuntimeError("The key must start with vbn_")
        row = psql(
            "SELECT id::text || '|' || uuid::text FROM users "
            f"WHERE username='{_esc(SEED_USER)}' "
            "AND is_deleted=false AND is_active=true LIMIT 1"
        )
        if "|" not in row:
            raise RuntimeError(f"user '{SEED_USER}' not found")
        uid_s, self.user_uuid = row.split("|", 1)
        self.user_id = int(uid_s)

        want_uuid = (asset_uuid or ASSET_UUID_ENV).strip()
        want_name = (asset_name or ASSET_NAME).strip()
        if want_uuid:
            asset = psql(
                f"SELECT uuid FROM assets WHERE uuid='{_esc(want_uuid)}' "
                "AND asset_type='mcp' AND is_deleted=false LIMIT 1"
            )
            if not asset:
                raise RuntimeError(f"MCP asset not found: {want_uuid}")
        else:
            asset = psql(
                "SELECT uuid FROM assets WHERE asset_type='mcp' AND is_deleted=false "
                f"AND lower(name)=lower('{_esc(want_name)}') LIMIT 1"
            )
            if not asset:
                known = psql(
                    "SELECT string_agg(name || ' (' || uuid::text || ')', ', ') "
                    "FROM assets WHERE asset_type='mcp' AND is_deleted=false"
                )
                raise RuntimeError(
                    f"No asset named \"{want_name}\". "
                    f"Pick an asset in the UI, or set VAUBAN_MCP_ASSET_NAME / "
                    f"VAUBAN_MCP_ASSET_UUID. Known: {known or '(none)'}"
                )
        self.asset_uuid = asset
        self.asset_name = psql(
            f"SELECT name FROM assets WHERE uuid='{_esc(asset)}' LIMIT 1"
        )

        rule_row = psql(
            f"""
SELECT ar.uuid::text || '|' || ar.user_group_id::text || '|' ||
       COALESCE(array_to_string(ar.mcp_require_plan_tools, ','), '')
FROM access_rules ar
JOIN asset_groups ag ON ag.id = ar.asset_group_id
JOIN asset_asset_groups aag ON aag.asset_group_id = ag.id
JOIN assets a ON a.id = aag.asset_id
JOIN user_groups ug ON ug.group_id = ar.user_group_id AND ug.user_id = {self.user_id}
WHERE a.uuid = '{self.asset_uuid}'
  AND ar.is_active
  AND 'mcp' = ANY(ar.allowed_protocols)
ORDER BY ar.priority DESC, ar.id
LIMIT 1
"""
        )
        if not rule_row or "|" not in rule_row:
            rule_row = psql(
                f"""
SELECT ar.uuid::text || '|' || ar.user_group_id::text || '|' ||
       COALESCE(array_to_string(ar.mcp_require_plan_tools, ','), '')
FROM access_rules ar
JOIN asset_groups ag ON ag.id = ar.asset_group_id
JOIN asset_asset_groups aag ON aag.asset_group_id = ag.id
JOIN assets a ON a.id = aag.asset_id
WHERE a.uuid = '{self.asset_uuid}'
  AND ar.is_active
  AND 'mcp' = ANY(ar.allowed_protocols)
ORDER BY ar.priority DESC, ar.id
LIMIT 1
"""
            )
        if rule_row and rule_row.count("|") >= 2:
            ruuid, gid, tools = rule_row.split("|", 2)
            self.rule_uuid = ruuid
            self.rule_user_group_id = int(gid)
            self.require_plan_tools = [t for t in tools.split(",") if t]
        else:
            self.rule_uuid = ""
            self.rule_user_group_id = 0
            self.require_plan_tools = []

    def kick_recheck(self, api_key: str) -> None:
        if not self.rule_uuid:
            return
        curl_json(
            "PUT",
            f"{WEB_URL}/api/v1/access-rules/{self.rule_uuid}",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            payload={"is_active": True},
        )


def open_session(
    api_key: str,
    justification: str,
    *,
    fake_key: bool = False,
    duration_seconds: Optional[int] = None,
    asset_uuid: str = "",
    asset_name: str = "",
) -> dict[str, Any]:
    justification = (justification or "").strip()
    if len(justification) < 10 or len(justification) > 1000:
        raise RuntimeError("Justification must be 10..1000 characters (after trim).")
    bind = Bind()
    key = api_key.strip()
    if fake_key:
        key = "vbn_" + "0" * 64
    else:
        bind.load(key, asset_uuid=asset_uuid, asset_name=asset_name)
    payload: dict[str, Any] = {
        "asset_id": bind.asset_uuid or "00000000-0000-0000-0000-000000000000",
        "credential_id": "mcp",
        "session_type": "mcp",
        "justification": justification,
    }
    if duration_seconds is not None:
        payload["requested_duration_seconds"] = duration_seconds
    code, data = curl_json(
        "POST",
        f"{WEB_URL}/api/v1/mcp/sessions",
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        },
        payload=payload,
    )
    ok = 200 <= code < 300 and isinstance(data, dict) and "bearer" in data
    out: dict[str, Any] = {
        "ok": ok,
        "http": code,
        "response": data,
        "hop": 1,
        "asset_uuid": bind.asset_uuid,
        "asset_name": bind.asset_name,
        "require_plan_tools": bind.require_plan_tools,
        "session_url": "",
    }
    if ok and isinstance(data, dict):
        sid = data.get("session_id")
        url = data.get("url")
        bearer = data.get("bearer")
        if sid and url and bearer:
            assert_not_upstream(str(url))
            out["session_id"] = sid
            out["url"] = url
            out["bearer"] = bearer
            out["expires_at"] = data.get("expires_at")
            out["session_url"] = f"{WEB_URL}/sessions/{sid}"
            out["asset_transport"] = str(data.get("transport") or "direct")
            out["tunnel_spki"] = str(data.get("tunnel_spki") or "")
    return out


def terminate_session(api_key: str, session_id: str) -> Tuple[int, Any]:
    """Owner-side cut of the visit (vauban-web terminates it on proxy-mcp)."""
    if not session_id:
        raise RuntimeError("No session to terminate")
    return curl_json(
        "POST",
        f"{WEB_URL}/api/v1/sessions/{session_id}/terminate",
        headers={
            "Authorization": f"Bearer {api_key.strip()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        payload={},
    )


def classify_tool(tool: dict[str, Any]) -> dict[str, Any]:
    schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    required = schema.get("required") if isinstance(schema.get("required"), list) else []
    desc = str(tool.get("description") or "")
    has_vauban = "vauban" in props
    vauban_required = has_vauban and "vauban" in required
    if has_vauban:
        mode = "require_plan"
    elif "HITL" in desc or "human Approve" in desc:
        mode = "hitl"
    else:
        mode = "allow"
    return {
        "name": tool.get("name"),
        "description": desc,
        "inputSchema": schema,
        "mode": mode,
        "vauban_required": vauban_required,
    }


def upstream_base_for(classified: Optional[list[dict[str, Any]]] = None) -> str:
    names = {str(t.get("name") or "") for t in (classified or [])}
    if names & {"list_tasks", "purge_tasks", "get_task", "delete_task"}:
        return OPS_UPSTREAM
    return UPSTREAM


def upstream_stats(
    classified: Optional[list[dict[str, Any]]] = None,
) -> Optional[dict[str, Any]]:
    base = upstream_base_for(classified)
    try:
        r = requests.get(f"{base}/stats", timeout=2, verify=False)
        r.raise_for_status()
        data = r.json()
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def stack_health() -> dict[str, Any]:
    checks: dict[str, Any] = {}

    def mark(name: str, ok: bool, detail: str = "") -> None:
        checks[name] = {"ok": ok, "detail": detail}

    try:
        r = requests.get(
            os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
            + "/api/tags",
            timeout=3,
        )
        models = []
        if r.status_code == 200:
            body = r.json()
            models = [m.get("name") for m in (body.get("models") or []) if m.get("name")]
        mark("ollama", r.status_code == 200, f"{len(models)} model(s)")
        checks["ollama"]["models"] = models
    except Exception as exc:
        mark("ollama", False, str(exc))

    try:
        code, _ = curl_json("GET", f"{WEB_URL}/", timeout=5)
        mark("vauban", code > 0, f"HTTP {code}")
    except Exception as exc:
        mark("vauban", False, str(exc))

    try:
        r = requests.get(f"{UPSTREAM}/health", timeout=2, verify=False)
        mark("upstream", r.status_code == 200, f"HTTP {r.status_code} (health only)")
    except Exception as exc:
        mark("upstream", False, str(exc))

    try:
        r = requests.get(f"{OPS_UPSTREAM}/health", timeout=2, verify=False)
        mark("mcp_ops", r.status_code == 200, f"HTTP {r.status_code} :19002")
    except Exception as exc:
        mark("mcp_ops", False, str(exc))

    core = {k: v for k, v in checks.items() if k != "mcp_ops"}
    return {
        "ok": all(v.get("ok") for v in core.values()),
        "checks": checks,
    }


TRANSPORTS = ("auto", "direct", "tunnel")


def choose_transport(wanted: str, asset_transport: str) -> str:
    """`auto` follows the asset; an explicit choice is kept as asked."""
    wanted = (wanted or "auto").strip().lower()
    if wanted not in TRANSPORTS:
        raise RuntimeError(f"Unknown transport: {wanted!r} (auto, direct or tunnel)")
    if wanted == "auto":
        return "tunnel" if asset_transport == "tunnel" else "direct"
    return wanted


class McpClient:
    def __init__(
        self,
        url: str,
        bearer: str,
        *,
        transport: str = "direct",
        tunnel_pin: str = "",
    ) -> None:
        if transport not in ("direct", "tunnel"):
            raise RuntimeError(f"Unknown hop 2 transport: {transport!r}")
        self.transport = transport
        self.tunnel_pin = (tunnel_pin or "").strip()
        self.url = (url or "").strip().rstrip("/")
        if self.url.endswith(":19443"):
            self.url += "/mcp"
        assert_not_upstream(self.url)
        if not (bearer or "").startswith("vbw_"):
            raise RuntimeError("The hop 2 bearer must start with vbw_")
        self.bearer = bearer.strip()
        self._id = 0
        self.instructions = ""
        self.tools: list[dict[str, Any]] = []
        self.classified: list[dict[str, Any]] = []
        self.session_dead = False
        self.close_message = ""
        self.close_reason = ""

    def note_terminal_error(self, payload: Any) -> None:
        """Remember -32004 / -32033 and the sentence the proxy attached."""
        code = rpc_error_code(payload)
        if code not in (-32004, -32033):
            return
        self.session_dead = True
        sentence = session_close_sentence(payload)
        if sentence:
            self.close_message = sentence
        reason = rpc_close_reason(payload)
        if reason:
            self.close_reason = reason

    def _post(self, body: dict[str, Any], timeout: float) -> Tuple[int, bytes]:
        """One hop-2 request: straight to `/mcp`, or inside the tunnel."""
        if self.transport == "tunnel":
            return tunnel.post(
                self.url,
                self.bearer,
                json.dumps(body).encode("utf-8"),
                self.tunnel_pin,
                timeout=timeout,
                verify_outer=tls_verify(),
            )
        r = requests.post(
            self.url,
            json=body,
            headers={
                "Authorization": f"Bearer {self.bearer}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            timeout=timeout,
            verify=tls_verify(),
        )
        return r.status_code, r.content

    def call(self, method: str, params: Optional[dict] = None) -> dict[str, Any]:
        if ":19001" in self.url or ":19002" in self.url:
            raise RuntimeError("Never the upstream (:19001 / :19002): only the Vauban proxy (:19443).")
        self._id += 1
        body: dict[str, Any] = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            body["params"] = params
        status, content = self._post(body, getattr(self, "timeout", 60))
        if status == 204 or not content:
            return {}
        try:
            data = json.loads(content)
        except Exception as exc:
            text = content.decode("utf-8", "replace")
            raise RuntimeError(f"non-JSON response ({status}): {text[:400]}") from exc
        if isinstance(data, dict):
            self.note_terminal_error(data)
        return data if isinstance(data, dict) else {"_raw": data}

    def notify(self, method: str, params: Optional[dict] = None) -> None:
        body: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        self._post(body, 30)

    def initialize(self) -> dict[str, Any]:
        resp = self.call(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": CLIENT_NAME, "version": CLIENT_VERSION},
            },
        )
        if "error" in resp:
            return resp
        result = resp.get("result") if isinstance(resp.get("result"), dict) else {}
        self.instructions = str(result.get("instructions") or "")
        try:
            self.notify("notifications/initialized")
        except Exception:
            pass
        return resp

    def list_tools(self) -> list[dict[str, Any]]:
        resp = self.call("tools/list", {})
        if "error" in resp:
            raise RuntimeError(f"tools/list failed: {resp['error']}")
        tools = list((resp.get("result") or {}).get("tools") or [])
        self.tools = tools
        self.classified = [classify_tool(t) if isinstance(t, dict) else t for t in tools]
        return self.classified

    def call_tool(
        self,
        name: str,
        arguments: Optional[dict] = None,
        *,
        pending_id: Optional[str] = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"name": name, "arguments": arguments or {}}
        if pending_id:
            params["_meta"] = {"vauban": {"pending_id": pending_id}}
        return self.call("tools/call", params)

    def call_tool_wait_hitl(
        self,
        name: str,
        arguments: Optional[dict] = None,
        *,
        emit: Optional[EventFn] = None,
    ) -> dict[str, Any]:
        import time

        args = arguments or {}
        last: dict[str, Any] = {}
        pending_id: Optional[str] = None
        for attempt in range(1, HITL_MAX_ATTEMPTS + 1):
            before = upstream_stats()
            last = self.call_tool(name, args, pending_id=pending_id)
            after = upstream_stats()
            code = rpc_error_code(last)
            if emit:
                emit(
                    "journal",
                    {
                        "level": "rpc",
                        "title": f"tools/call {name}",
                        "detail": f"attempt {attempt} rpc={code}",
                        "rpc_error": code,
                        "tool": name,
                        "arguments": args,
                        "response": last,
                        "upstream_before": before,
                        "upstream_after": after,
                    },
                )
            if code == -32030:
                err = last.get("error") if isinstance(last.get("error"), dict) else {}
                data = err.get("data") if isinstance(err.get("data"), dict) else {}
                pid = data.get("pending_id")
                if isinstance(pid, str) and pid:
                    pending_id = pid
                if emit:
                    emit(
                        "hitl",
                        {
                            "pending": True,
                            "attempt": attempt,
                            "tool": name,
                            "pending_id": pending_id,
                            "error": last.get("error"),
                            "approve_url": f"{WEB_URL}/sessions/mcp",
                        },
                    )
                time.sleep(HITL_POLL_SEC)
                continue
            if code == -32033:
                self.session_dead = True
            if code == -32004:
                self.session_dead = True
            return last
        raise RuntimeError(f"HITL timeout after {HITL_MAX_ATTEMPTS} retries ({name})")


def handshake(
    url: str,
    bearer: str,
    emit: Optional[EventFn] = None,
    *,
    transport: str = "direct",
    tunnel_pin: str = "",
) -> McpClient:
    mcp = McpClient(url, bearer, transport=transport, tunnel_pin=tunnel_pin)
    init = mcp.initialize()
    if emit:
        emit(
            "journal",
            {
                "level": "info",
                "title": "initialize",
                "detail": mcp.instructions or "(no banner)",
                "response": init,
            },
        )
    if "error" in init:
        err = init["error"]
        if isinstance(err, dict) and err.get("message") == "tunnel_required":
            raise RuntimeError(
                "This asset requires Tunnel mode: in Settings, set Transport "
                "to Tunnel or Auto."
            )
        raise RuntimeError(f"initialize failed: {err}")
    classified = mcp.list_tools()
    if emit:
        emit(
            "journal",
            {
                "level": "info",
                "title": "tools/list",
                "detail": ", ".join(
                    f"{t.get('name')} ({t.get('mode')})" for t in classified
                ),
                "tools": classified,
            },
        )
    return mcp
