#!/usr/bin/env python3
"""Hop 2 in tunnel mode.

One request = one WebSocket to ``wss://<bastion>/mcp/tunnel`` carrying a
TLS 1.3 session that ends in vauban-proxy-mcp, then an ordinary
``POST /mcp`` with the ``vbw_`` ticket inside it. vauban-web relays the
frames and cannot read them. Same wire as the ``vauban-mcp`` shim
(vauban-mcp/src/session.rs and inner.rs).

The proxy's certificate is not checked against a CA: its public key is
hashed and compared with the pin, before the ticket is sent.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ssl
from typing import Optional, Tuple
from urllib.parse import urlparse

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import serialization

PIN_PREFIX = "SHA256:"
# vauban-web refuses a WebSocket frame above 192 KiB.
MAX_FRAME = 64 * 1024
MAX_RESPONSE = 8 * 1024 * 1024


class TunnelError(RuntimeError):
    """The tunnel could not carry the request."""


class TunnelPinMismatch(TunnelError):
    """The proxy presented a key that is not the pinned one."""


def normalize_pin(pin: str) -> str:
    """``SHA256:<base64>`` or an empty string when ``pin`` is not one."""
    pin = (pin or "").strip()
    if not pin.startswith(PIN_PREFIX):
        return ""
    body = pin[len(PIN_PREFIX):]
    try:
        raw = base64.b64decode(body, validate=True)
    except ValueError:
        return ""
    return pin if len(raw) == 32 else ""


def spki_pin_of_der(cert_der: bytes) -> str:
    """Pin of a DER certificate: SHA-256 of its SubjectPublicKeyInfo."""
    cert = x509.load_der_x509_certificate(cert_der)
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return PIN_PREFIX + base64.b64encode(hashlib.sha256(spki).digest()).decode()


def pins_match(expected: str, live: str) -> bool:
    expected, live = normalize_pin(expected), normalize_pin(live)
    return bool(expected) and bool(live) and hmac.compare_digest(expected, live)


def tunnel_ws_url(mcp_url: str) -> Tuple[str, str]:
    """``(wss://host[:port]/mcp/tunnel, host)`` for a hop-2 ``https://`` URL."""
    parsed = urlparse((mcp_url or "").strip())
    if parsed.scheme != "https" or not parsed.hostname:
        raise TunnelError(f"hop 2 must use https://, got {mcp_url!r}")
    return f"wss://{parsed.netloc}/mcp/tunnel", parsed.hostname


def _decode_chunked(data: bytes) -> Optional[bytes]:
    """Body of a chunked message, or None while the last chunk is missing."""
    out = bytearray()
    pos = 0
    while True:
        eol = data.find(b"\r\n", pos)
        if eol < 0:
            return None
        try:
            size = int(data[pos:eol].split(b";", 1)[0].strip() or b"0", 16)
        except ValueError as exc:
            raise TunnelError("badly chunked HTTP response") from exc
        start = eol + 2
        if size == 0:
            return bytes(out) if data.find(b"\r\n", start) >= 0 else None
        end = start + size
        if len(data) < end + 2:
            return None
        out += data[start:end]
        pos = end + 2


def parse_response(buf: bytes, eof: bool) -> Optional[Tuple[int, bytes]]:
    """``(status, body)`` once ``buf`` holds a whole HTTP/1.1 response."""
    head_end = buf.find(b"\r\n\r\n")
    if head_end < 0:
        return None
    lines = buf[:head_end].decode("latin-1").split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not parts[1].isdigit():
        raise TunnelError(f"unreadable HTTP response: {lines[0][:80]!r}")
    status = int(parts[1])
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    body = buf[head_end + 4:]
    if status in (204, 304) or 100 <= status < 200:
        return status, b""
    if "chunked" in headers.get("transfer-encoding", "").lower():
        decoded = _decode_chunked(body)
        return None if decoded is None else (status, decoded)
    if "content-length" in headers:
        try:
            length = int(headers["content-length"])
        except ValueError as exc:
            raise TunnelError("unreadable Content-Length") from exc
        return (status, body[:length]) if len(body) >= length else None
    return (status, body) if eof else None


class _InnerTls:
    """The TLS session inside one tunnel WebSocket, ending in the proxy."""

    def __init__(self, ws: aiohttp.ClientWebSocketResponse, host: str) -> None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        # No CA says who the proxy is: the pin compare in handshake() does.
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ws = ws
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.incoming, self.outgoing, server_hostname=host)
        self.closed = False
        self.buf = bytearray()

    async def flush(self) -> None:
        data = self.outgoing.read()
        for start in range(0, len(data), MAX_FRAME):
            await self.ws.send_bytes(data[start:start + MAX_FRAME])

    async def feed(self) -> None:
        msg = await self.ws.receive()
        if msg.type == aiohttp.WSMsgType.BINARY:
            self.incoming.write(msg.data)
        elif msg.type in (
            aiohttp.WSMsgType.CLOSE,
            aiohttp.WSMsgType.CLOSING,
            aiohttp.WSMsgType.CLOSED,
        ):
            self.closed = True
            self.incoming.write_eof()
        elif msg.type == aiohttp.WSMsgType.ERROR:
            raise TunnelError(f"tunnel websocket: {self.ws.exception()}")

    async def handshake(self, pin: str) -> None:
        while True:
            try:
                self.tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                await self.flush()
                if self.closed:
                    raise TunnelError("tunnel closed during the TLS handshake") from None
                await self.feed()
            except ssl.SSLError as exc:
                raise TunnelError(f"inner TLS: {exc}") from exc
        await self.flush()
        cert = self.tls.getpeercert(binary_form=True)
        if not cert:
            raise TunnelError("the proxy presented no certificate")
        live = spki_pin_of_der(cert)
        if not pins_match(pin, live):
            raise TunnelPinMismatch(
                f"tunnel pin mismatch: expected {pin or '(none)'}, got {live}"
            )

    async def send(self, raw: bytes) -> None:
        pending = memoryview(raw)
        while pending:
            pending = pending[self.tls.write(pending):]
        await self.flush()

    async def response(self) -> Tuple[int, bytes]:
        """The next whole HTTP response; raises TunnelError once closed."""
        eof = False
        while True:
            parsed = parse_response(bytes(self.buf), eof)
            if parsed is not None:
                self.buf.clear()
                return parsed
            if eof:
                raise TunnelError("tunnel closed before the end of the response")
            try:
                chunk = self.tls.read(65536)
                if chunk:
                    self.buf += chunk
                else:
                    eof = True
            except ssl.SSLWantReadError:
                await self.flush()
                if self.closed:
                    eof = True
                else:
                    await self.feed()
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                eof = True
            except ssl.SSLError as exc:
                raise TunnelError(f"inner TLS: {exc}") from exc
            if len(self.buf) > MAX_RESPONSE:
                raise TunnelError("response too large in the tunnel")


def request_bytes(host: str, bearer: str, body: bytes) -> bytes:
    # Keep-alive, like the shim: the response is complete at its declared
    # length and this side then closes the tunnel. Asking the proxy to close
    # ("Connection: close") lets its close overtake the last response bytes.
    head = (
        "POST /mcp HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Authorization: Bearer {bearer}\r\n"
        "Content-Type: application/json\r\n"
        "Accept: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "\r\n"
    ).encode("ascii")
    return head + body


async def _exchange(
    ws: aiohttp.ClientWebSocketResponse,
    host: str,
    bearer: str,
    body: bytes,
    pin: str,
) -> Tuple[int, bytes]:
    inner = _InnerTls(ws, host)
    await inner.handshake(pin)
    await inner.send(request_bytes(host, bearer, body))
    return await inner.response()


async def _post(
    mcp_url: str,
    bearer: str,
    body: bytes,
    pin: str,
    timeout: float,
    verify_outer: bool,
) -> Tuple[int, bytes]:
    ws_url, host = tunnel_ws_url(mcp_url)
    if not normalize_pin(pin):
        raise TunnelError("tunnel pin missing or malformed (SHA256:<base64>)")

    async def run() -> Tuple[int, bytes]:
        async with aiohttp.ClientSession() as http:
            async with http.ws_connect(
                ws_url,
                ssl=bool(verify_outer),
                max_msg_size=4 * 1024 * 1024,
            ) as ws:
                return await _exchange(ws, host, bearer, body, pin)

    try:
        return await asyncio.wait_for(run(), timeout)
    except asyncio.TimeoutError as exc:
        raise TunnelError(f"tunnel: no response within {timeout:.0f} s") from exc
    except aiohttp.WSServerHandshakeError as exc:
        raise TunnelError(f"tunnel refused by vauban-web: HTTP {exc.status}") from exc
    except aiohttp.ClientError as exc:
        raise TunnelError(f"tunnel: {exc}") from exc


def post(
    mcp_url: str,
    bearer: str,
    body: bytes,
    pin: str,
    *,
    timeout: float = 60,
    verify_outer: bool = False,
) -> Tuple[int, bytes]:
    """Send one JSON-RPC body through the tunnel. Blocking: call it from a
    worker thread, never from a running event loop."""
    return asyncio.run(_post(mcp_url, bearer, body, pin, timeout, verify_outer))
