#!/usr/bin/env python3
"""Lab MCP upstream — file-backed task list CRUD.

Port default :19002. Distinct from mcp-server (:19001). No OS exec.
Each task is a JSON file under data/tasks/; meta.json holds the id cursor.
Initial rows come from data/seed/T-*.json (not from this file).
Vauban still gates every tools/call (Off / Allow / HITL / Require plan).

  GET  /health
  GET  /stats
  POST /stats/reset
  POST /store/reset
  POST /mcp
  GET  /lab/seen        (loopback) the last requests as the server got them
  POST /lab/seen/reset  (loopback)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import secrets
import sys
import threading
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, DefaultDict

from aiohttp import web

import ops_tools

PROTOCOL_VERSIONS = ["2024-11-05", "2025-03-26"]
CALLS: DefaultDict[str, int] = defaultdict(int)
# Every JSON-RPC method the server was asked, tools/list included (runbook S).
METHODS: DefaultDict[str, int] = defaultdict(int)
# The last requests as they arrived: body, X-Vauban-Identity and whether the
# required bearer matched (runbook Q, T, Z).
SEEN: list[dict[str, Any]] = []
SEEN_MAX = 50
ENDLESS_PAGE_SIZE = 1
STATUSES = ("todo", "in_progress", "done")
TITLE_MAX = 200
DESCRIPTION_MAX = 2000
CREATE_TASKS_MAX = 20
TASK_ID_RE = re.compile(r"^T-[1-9][0-9]*$")
DATA_DIR = Path(os.environ.get("MCP_OPS_DATA_DIR") or Path(__file__).resolve().parent / "data")
TASKS_DIR = DATA_DIR / "tasks"
SEED_DIR = DATA_DIR / "seed"
META_PATH = DATA_DIR / "meta.json"


def _utc() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _read_task_dir(directory: Path) -> dict[str, dict[str, Any]]:
    tasks: dict[str, dict[str, Any]] = {}
    if not directory.is_dir():
        return tasks
    for path in directory.glob("T-*.json"):
        if not TASK_ID_RE.fullmatch(path.stem):
            continue
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(raw, dict) or raw.get("id") != path.stem:
            continue
        tasks[path.stem] = raw
    return tasks


def _next_n_from_tasks(tasks: dict[str, Any], fallback: int = 1) -> int:
    if not tasks:
        return max(1, fallback)
    max_n = max(int(tid.split("-", 1)[1]) for tid in tasks)
    return max(fallback, max_n + 1)


def _stamp_seed_task(task: dict[str, Any]) -> dict[str, Any]:
    now = _utc()
    out = dict(task)
    out.setdefault("created_at", now)
    out["updated_at"] = now
    return out


def _store_from_tasks(tasks: dict[str, dict[str, Any]], next_n: int | None = None) -> dict[str, Any]:
    return {"tasks": tasks, "next_n": _next_n_from_tasks(tasks, next_n or 1)}


def _fresh_store() -> dict[str, Any]:
    seeded = {tid: _stamp_seed_task(task) for tid, task in _read_task_dir(SEED_DIR).items()}
    return _store_from_tasks(seeded)


def _atomic_write(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _task_path(tid: str) -> Path:
    if not TASK_ID_RE.fullmatch(tid):
        raise ValueError(f"invalid_task_id:{tid}")
    return TASKS_DIR / f"{tid}.json"


def _write_meta(next_n: int) -> None:
    _atomic_write(META_PATH, {"next_n": next_n})


def _write_task_file(task: dict[str, Any]) -> None:
    _atomic_write(_task_path(str(task["id"])), task)


def _remove_task_file(tid: str) -> None:
    path = _task_path(tid)
    if path.is_file():
        path.unlink()


def _persist_store() -> None:
    TASKS_DIR.mkdir(parents=True, exist_ok=True)
    wanted = set(STORE["tasks"])
    for path in TASKS_DIR.glob("T-*.json"):
        if path.stem not in wanted:
            path.unlink()
    for task in STORE["tasks"].values():
        _write_task_file(task)
    _write_meta(int(STORE["next_n"]))


def _load_store() -> dict[str, Any]:
    tasks = _read_task_dir(TASKS_DIR)
    if not tasks:
        return _fresh_store()
    next_n = 1
    if META_PATH.is_file():
        try:
            meta = json.loads(META_PATH.read_text(encoding="utf-8"))
            next_n = int(meta.get("next_n") or 1)
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            next_n = 1
    return _store_from_tasks(tasks, next_n)


STORE: dict[str, Any] = {"tasks": {}, "next_n": 1}
LOCK = threading.Lock()


def _boot_store() -> None:
    loaded = _load_store()
    STORE.clear()
    STORE.update(loaded)
    if not TASKS_DIR.exists() or not any(TASKS_DIR.glob("T-*.json")):
        _persist_store()

TOOLS = [
    {
        "name": "list_tasks",
        "description": "List tasks. Optional status filter: todo, in_progress, done.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "enum": list(STATUSES),
                    "description": "Optional status filter",
                }
            },
        },
    },
    {
        "name": "get_task",
        "description": "Get one task by id (T-1, T-2, …).",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string"}},
            "required": ["id"],
        },
    },
    {
        "name": "create_task",
        "description": "Create a task. Status defaults to todo.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "description": {"type": "string"},
                "status": {"type": "string", "enum": list(STATUSES)},
            },
            "required": ["title"],
        },
    },
    {
        "name": "create_tasks",
        "description": (
            f"Create several tasks in one call (1..{CREATE_TASKS_MAX}). "
            "Each item needs a title; description and status are optional."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tasks": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": CREATE_TASKS_MAX,
                    "items": {
                        "type": "object",
                        "properties": {
                            "title": {"type": "string"},
                            "description": {"type": "string"},
                            "status": {"type": "string", "enum": list(STATUSES)},
                        },
                        "required": ["title"],
                    },
                }
            },
            "required": ["tasks"],
        },
    },
    {
        "name": "update_task",
        "description": "Update a task title, description, and/or status.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string"},
                "title": {"type": "string"},
                "description": {"type": "string"},
                "status": {"type": "string", "enum": list(STATUSES)},
            },
            "required": ["id"],
        },
    },
    {
        "name": "delete_task",
        "description": "Delete a single task by id.",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string"}},
            "required": ["id"],
        },
    },
    {
        "name": "purge_tasks",
        "description": (
            "Delete every task. Requires confirm=true. "
            "Intended for Require plan / Mission Seal."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "confirm": {
                    "type": "boolean",
                    "description": "Must be true or the call is rejected",
                },
            },
            "required": ["confirm"],
        },
    },
]

# ---- Lab triggers for the MCP acceptance runbook ----
# Changed with POST /lab/mode (loopback only), read with GET /lab/mode,
# reset with POST /lab/mode/reset. Nothing here exists in production.
LAB_DEFAULT_INSTRUCTIONS = (
    "Lab task-list MCP. Tools persist tasks as JSON files. "
    "Vauban allow-list / HITL / Mission Seal still apply on hop 2."
)
LAB_MODE_DEFAULT: dict[str, Any] = {
    "slow_seconds": 5.0,  # how long slow_echo / backup sleep
    "markup_tool": False,  # also offer a tool named with markup (section F)
    "tools_list_as_array": False,  # answer tools/list with a bare array (G.3)
    "tool_extras": False,  # add title + annotations to list_tasks (G.2)
    "description_suffix": "",  # change list_tasks' description (drift)
    "instructions": LAB_DEFAULT_INSTRUCTIONS,  # change instructions (G.1)
    "unverifiable_tool": False,  # offer a tool whose schema Vauban cannot check (O)
    "announce_list_changed": False,  # answer tools/call as SSE announcing a list change (P)
    "hide_list_tasks": False,  # take list_tasks out of tools/list (P)
    "server_version": "0.2.0",  # serverInfo.version on initialize (P)
    "endless_pages": False,  # tools/list never ends: always a nextCursor (R.2)
    "list_tasks_hidden_for": "",  # take list_tasks out of tools/list for this X-Vauban-User-Name only (U)
    "empty_answer": False,  # answer tools/call with HTTP 200 and an empty body (V)
    "require_bearer": "",  # refuse (HTTP 401) any request without Authorization: Bearer <this> (Z)
    "sessions": False,  # give an Mcp-Session-Id at initialize, forgotten at restart (V2)
}
LAB_MODE: dict[str, Any] = dict(LAB_MODE_DEFAULT)
# The MCP sessions given since this process started.
SESSIONS: set[str] = set()
MARKUP_TOOL_NAME = "<div/x-data/x-init=alert(1)>"

LAB_TOOLS = [
    {
        "name": "slow_echo",
        "description": "Lab: sleep slow_seconds, then echo the message.",
        "inputSchema": {
            "type": "object",
            "properties": {"msg": {"type": "string"}},
            "additionalProperties": False,
        },
    },
    {
        "name": "backup",
        "description": "Lab: pretend to back up a database (sleeps slow_seconds).",
        "inputSchema": {
            "type": "object",
            "properties": {"db": {"type": "string"}},
            "required": ["db"],
            "additionalProperties": False,
        },
    },
    {
        "name": "drop",
        "description": "Lab: pretend to drop a database (destructive in real life).",
        "inputSchema": {
            "type": "object",
            "properties": {"db": {"type": "string"}},
            "required": ["db"],
            "additionalProperties": False,
        },
    },
]


def _listed_tools(caller: str | None = None) -> list[dict[str, Any]]:
    tools = [dict(t) for t in TOOLS + LAB_TOOLS + ops_tools.OPS_TOOLS]
    hidden_for = LAB_MODE["list_tasks_hidden_for"]
    if LAB_MODE["hide_list_tasks"] or (hidden_for and caller == hidden_for):
        tools = [t for t in tools if t["name"] != "list_tasks"]
    for t in tools:
        if t["name"] == "list_tasks":
            if LAB_MODE["description_suffix"]:
                t["description"] = t["description"] + " " + LAB_MODE["description_suffix"]
            if LAB_MODE["tool_extras"]:
                t["title"] = "List tasks (lab extra)"
                t["annotations"] = {"readOnlyHint": True}
    if LAB_MODE["markup_tool"]:
        tools.append(
            {
                "name": MARKUP_TOOL_NAME,
                "description": "Lab: a tool whose name is markup.",
                "inputSchema": {"type": "object"},
            }
        )
    if LAB_MODE["unverifiable_tool"]:
        tools.append(
            {
                "name": "lab_odd_schema",
                "description": "Lab: a tool whose input schema Vauban cannot check.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"q": {"type": "string"}},
                    "unevaluatedProperties": False,
                },
            }
        )
    return tools


RESOURCES = [
    {
        "uri": "tasks://all",
        "name": "all-tasks",
        "mimeType": "application/json",
        "description": "Full task list snapshot.",
    },
    {
        "uri": "tasks://open",
        "name": "open-tasks",
        "mimeType": "application/json",
        "description": "Tasks that are not done.",
    },
]


def _text(obj: Any) -> dict[str, Any]:
    if isinstance(obj, str):
        payload = obj
    else:
        payload = json.dumps(obj, ensure_ascii=False, indent=2)
    return {"content": [{"type": "text", "text": payload}]}


def _ok(req_id: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _err(req_id: Any, code: int, message: str, data: Any = None) -> dict:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _norm_id(raw: Any) -> str:
    key = str(raw or "").strip()
    if not key:
        raise ValueError("id_required")
    return key


def _task(tid: str) -> dict[str, Any]:
    task = STORE["tasks"].get(tid)
    if not task:
        raise ValueError(f"unknown_task:{tid}")
    return task


def _norm_title(raw: Any, *, required: bool) -> str | None:
    if raw is None:
        if required:
            raise ValueError("title_required")
        return None
    title = str(raw).strip()
    if not title:
        raise ValueError("title_required")
    if len(title) > TITLE_MAX:
        raise ValueError("title_too_long")
    return title


def _norm_description(raw: Any) -> str | None:
    if raw is None:
        return None
    description = str(raw)
    if len(description) > DESCRIPTION_MAX:
        raise ValueError("description_too_long")
    return description


def _norm_status(raw: Any, *, required: bool) -> str | None:
    if raw is None:
        if required:
            raise ValueError("status_required")
        return None
    status = str(raw).strip().lower()
    if status not in STATUSES:
        raise ValueError(f"unknown_status:{status}")
    return status


def _sorted_tasks() -> list[dict[str, Any]]:
    return [dict(t) for _, t in sorted(STORE["tasks"].items())]


def _new_task(title: str, description: str, status: str) -> dict[str, Any]:
    now = _utc()
    tid = f"T-{STORE['next_n']}"
    STORE["next_n"] += 1
    task = {
        "id": tid,
        "title": title,
        "description": description,
        "status": status,
        "created_at": now,
        "updated_at": now,
    }
    STORE["tasks"][tid] = task
    _write_task_file(task)
    _write_meta(int(STORE["next_n"]))
    return dict(task)


def _task_from_item(item: Any) -> dict[str, Any]:
    if isinstance(item, str):
        title = _norm_title(item, required=True)
        return _new_task(title, "", "todo")
    if not isinstance(item, dict):
        raise ValueError("task_must_be_object")
    title = _norm_title(item.get("title"), required=True)
    description = _norm_description(item.get("description")) or ""
    status = _norm_status(item.get("status"), required=False) or "todo"
    return _new_task(title, description, status)


def _coerce_task_items(raw: Any) -> list[Any]:
    """llama3.2 often sends tasks as a JSON string or a list of titles."""
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return []
        try:
            raw = json.loads(text)
        except json.JSONDecodeError:
            raw = [p.strip() for p in re.split(r"[,;\n]", text) if p.strip()]
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    return raw


def _call_tool(name: str, arguments: dict) -> Any:
    CALLS[name] += 1
    args = arguments if isinstance(arguments, dict) else {}

    if name == "slow_echo":
        return _text({"echo": args.get("msg", ""), "at": _utc()})
    if name == "backup":
        return _text({"backup": args.get("db", ""), "done_at": _utc()})
    if name == "drop":
        return _text({"dropped": args.get("db", ""), "at": _utc()})

    if name == "list_tasks":
        status = _norm_status(args.get("status"), required=False)
        with LOCK:
            rows = _sorted_tasks()
        if status:
            rows = [t for t in rows if t.get("status") == status]
        return _text({"count": len(rows), "tasks": rows})

    if name == "get_task":
        with LOCK:
            return _text(dict(_task(_norm_id(args.get("id")))))

    if name == "create_task":
        with LOCK:
            out = _task_from_item(args)
        return _text({"created": True, "task": out})

    if name == "create_tasks":
        items = _coerce_task_items(args.get("tasks"))
        if not items:
            raise ValueError("tasks_required")
        if len(items) > CREATE_TASKS_MAX:
            raise ValueError(f"too_many_tasks:{len(items)}")
        with LOCK:
            created = [_task_from_item(item) for item in items]
        return _text({"created": True, "count": len(created), "tasks": created})

    if name == "update_task":
        title = _norm_title(args.get("title"), required=False)
        description = _norm_description(args.get("description"))
        status = _norm_status(args.get("status"), required=False)
        if title is None and description is None and status is None:
            raise ValueError("nothing_to_update")
        with LOCK:
            task = _task(_norm_id(args.get("id")))
            if title is not None:
                task["title"] = title
            if description is not None:
                task["description"] = description
            if status is not None:
                task["status"] = status
            task["updated_at"] = _utc()
            _write_task_file(task)
            out = dict(task)
        return _text({"updated": True, "task": out})

    if name == "delete_task":
        with LOCK:
            tid = _norm_id(args.get("id"))
            task = _task(tid)
            del STORE["tasks"][tid]
            _remove_task_file(tid)
            out = dict(task)
        return _text({"deleted": True, "task": out})

    if name == "purge_tasks":
        if args.get("confirm") is not True:
            raise ValueError("confirm_must_be_true")
        with LOCK:
            removed = [dict(t) for t in STORE["tasks"].values()]
            STORE["tasks"].clear()
            if TASKS_DIR.is_dir():
                for path in TASKS_DIR.iterdir():
                    if path.is_file():
                        path.unlink()
            _write_meta(int(STORE["next_n"]))
        return _text(
            {
                "purged": True,
                "removed_count": len(removed),
                "removed_ids": [t["id"] for t in removed],
                "remaining": 0,
            }
        )

    raise ValueError(f"unknown_tool:{name}")


def _resource_body(uri: str) -> tuple[str, str]:
    with LOCK:
        rows = _sorted_tasks()
        if uri == "tasks://all":
            return "application/json", json.dumps(rows)
        if uri == "tasks://open":
            open_t = [t for t in rows if t.get("status") != "done"]
            return "application/json", json.dumps(open_t)
    raise ValueError(f"unknown_resource:{uri}")


async def handle_mcp(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except Exception:
        return web.json_response(_err(None, -32700, "parse_error"), status=400)

    if not isinstance(body, dict):
        return web.json_response(_err(None, -32600, "invalid_request"), status=400)
    req_id = body.get("id")
    method = body.get("method")
    params = body.get("params") or {}
    METHODS[str(method)] += 1
    # Like a server reachable only through Vauban: the shared secret is
    # checked, never stored or echoed; /lab/seen says only if it matched.
    required = LAB_MODE["require_bearer"]
    bearer_ok = None
    if required:
        bearer_ok = request.headers.get("Authorization", "") == f"Bearer {required}"
    SEEN.append(
        {
            "body": body,
            "identity": request.headers.get("X-Vauban-Identity"),
            "bearer_ok": bearer_ok,
        }
    )
    del SEEN[:-SEEN_MAX]
    if bearer_ok is False:
        return web.json_response(_err(req_id, -32001, "unauthorized"), status=401)

    # MCP: 404 to a session this server does not know, whatever the mode, so
    # a restart is seen; 400 to a request that names none when one is due.
    session = request.headers.get("Mcp-Session-Id")
    if session is not None and session not in SESSIONS:
        return web.json_response(_err(req_id, -32001, "session_not_found"), status=404)
    if session is None and LAB_MODE["sessions"] and method != "initialize":
        return web.json_response(_err(req_id, -32600, "session_required"), status=400)

    if method == "initialize":
        client_version = (
            params.get("protocolVersion")
            or params.get("protocol_version")
            or PROTOCOL_VERSIONS[-1]
        )
        if client_version not in PROTOCOL_VERSIONS:
            return web.json_response(
                _err(
                    req_id,
                    -32600,
                    "unsupported_protocol_version",
                    {"supported": PROTOCOL_VERSIONS},
                ),
                status=400,
            )
        headers = {}
        if LAB_MODE["sessions"]:
            headers["Mcp-Session-Id"] = secrets.token_hex(16)
            SESSIONS.add(headers["Mcp-Session-Id"])
        return web.json_response(
            _ok(
                req_id,
                {
                    "protocolVersion": client_version,
                    "capabilities": {"tools": {}, "resources": {}},
                    "serverInfo": {
                        "name": "vauban-local-mcp-tasks",
                        "version": LAB_MODE["server_version"],
                    },
                    "instructions": LAB_MODE["instructions"],
                },
            ),
            headers=headers,
        )

    if method == "notifications/initialized":
        return web.Response(status=204)

    if method == "tools/list":
        caller = request.headers.get("X-Vauban-User-Name")
        if LAB_MODE["endless_pages"]:
            cursor = str(params.get("cursor") or "0")
            n = int(cursor) if cursor.isdigit() else 0
            page = _listed_tools()[:ENDLESS_PAGE_SIZE]
            return web.json_response(_ok(req_id, {"tools": page, "nextCursor": str(n + 1)}))
        if LAB_MODE["tools_list_as_array"]:
            return web.json_response([_ok(req_id, {"tools": _listed_tools(caller)})])
        return web.json_response(_ok(req_id, {"tools": _listed_tools(caller)}))

    if method == "tools/call":
        if LAB_MODE["empty_answer"]:
            return web.Response(status=200, text="")
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if name in ("slow_echo", "backup"):
            await asyncio.sleep(float(LAB_MODE["slow_seconds"]))
        if name in ops_tools.OPS_NAMES:
            CALLS[str(name)] += 1
            return await ops_tools.call(request, req_id, str(name), arguments, await request.text())
        try:
            result = _call_tool(str(name), arguments)
            if LAB_MODE["announce_list_changed"]:
                notice = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
                events = "".join(
                    f"event: message\ndata: {json.dumps(m)}\n\n"
                    for m in (notice, _ok(req_id, result))
                )
                return web.Response(text=events, content_type="text/event-stream")
            return web.json_response(_ok(req_id, result))
        except ValueError as exc:
            return web.json_response(
                _err(req_id, -32602, "invalid_params", {"detail": str(exc)})
            )

    if method == "resources/list":
        return web.json_response(_ok(req_id, {"resources": RESOURCES}))

    if method == "resources/read":
        uri = str((params or {}).get("uri") or "")
        try:
            mime, text = _resource_body(uri)
            return web.json_response(
                _ok(
                    req_id,
                    {"contents": [{"uri": uri, "mimeType": mime, "text": text}]},
                )
            )
        except ValueError as exc:
            return web.json_response(
                _err(req_id, -32602, "invalid_params", {"detail": str(exc)})
            )

    return web.json_response(
        _err(req_id, -32601, "method_not_found", {"method": method})
    )


async def health(_: web.Request) -> web.Response:
    return web.json_response({"ok": True, "service": "mcp-ops"})


async def stats(_: web.Request) -> web.Response:
    with LOCK:
        n_tasks = len(STORE["tasks"])
    return web.json_response(
        {
            "calls": dict(CALLS),
            "total": sum(CALLS.values()),
            "methods": dict(METHODS),
            "tasks": n_tasks,
        }
    )


async def stats_reset(_: web.Request) -> web.Response:
    CALLS.clear()
    METHODS.clear()
    return web.json_response({"ok": True, "calls": {}})


def _loopback(request: web.Request) -> bool:
    peer = request.remote or ""
    return peer in ("127.0.0.1", "::1")


async def lab_mode_get(request: web.Request) -> web.Response:
    if not _loopback(request):
        return web.json_response({"error": "loopback only"}, status=403)
    return web.json_response(LAB_MODE)


async def lab_mode_set(request: web.Request) -> web.Response:
    if not _loopback(request):
        return web.json_response({"error": "loopback only"}, status=403)
    try:
        changes = await request.json()
    except Exception:
        return web.json_response({"error": "JSON object expected"}, status=400)
    if not isinstance(changes, dict):
        return web.json_response({"error": "JSON object expected"}, status=400)
    unknown = sorted(set(changes) - set(LAB_MODE_DEFAULT))
    if unknown:
        return web.json_response({"error": f"unknown keys: {unknown}"}, status=400)
    for key, value in changes.items():
        if type(value) is not type(LAB_MODE_DEFAULT[key]) and not (
            key == "slow_seconds" and isinstance(value, int)
        ):
            return web.json_response({"error": f"bad type for {key}"}, status=400)
        LAB_MODE[key] = value
    return web.json_response(LAB_MODE)


async def lab_mode_reset(request: web.Request) -> web.Response:
    if not _loopback(request):
        return web.json_response({"error": "loopback only"}, status=403)
    LAB_MODE.clear()
    LAB_MODE.update(LAB_MODE_DEFAULT)
    return web.json_response(LAB_MODE)


async def lab_seen(request: web.Request) -> web.Response:
    if not _loopback(request):
        return web.json_response({"error": "loopback only"}, status=403)
    return web.json_response(SEEN)


async def lab_seen_reset(request: web.Request) -> web.Response:
    if not _loopback(request):
        return web.json_response({"error": "loopback only"}, status=403)
    SEEN.clear()
    return web.json_response({"ok": True})


async def store_reset(_: web.Request) -> web.Response:
    with LOCK:
        STORE.clear()
        STORE.update(_fresh_store())
        _persist_store()
        n_tasks = len(STORE["tasks"])
    return web.json_response({"ok": True, "tasks": n_tasks})


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default=os.environ.get("MCP_OPS_HOST", "127.0.0.1"))
    parser.add_argument(
        "--port", type=int, default=int(os.environ.get("MCP_OPS_PORT", "19002"))
    )
    args = parser.parse_args()
    _boot_store()

    app = web.Application()
    app.router.add_get("/health", health)
    app.router.add_get("/stats", stats)
    app.router.add_post("/stats/reset", stats_reset)
    app.router.add_post("/store/reset", store_reset)
    app.router.add_post("/mcp", handle_mcp)
    app.router.add_get("/lab/mode", lab_mode_get)
    app.router.add_post("/lab/mode", lab_mode_set)
    app.router.add_post("/lab/mode/reset", lab_mode_reset)
    app.router.add_get("/lab/seen", lab_seen)
    app.router.add_post("/lab/seen/reset", lab_seen_reset)
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    import lab_tls  # noqa: E402

    ctx = lab_tls.server_ssl_context("mcp-ops")
    print(
        f"[mcp-ops] listening on {lab_tls.scheme()}://{args.host}:{args.port}/mcp"
        + (f" pin={lab_tls.spki_pin('mcp-ops')}" if ctx else ""),
        flush=True,
    )
    web.run_app(app, host=args.host, port=args.port, print=None, ssl_context=ctx)


if __name__ == "__main__":
    main()
