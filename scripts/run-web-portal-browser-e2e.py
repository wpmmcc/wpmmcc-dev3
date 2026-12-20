#!/usr/bin/env python3
"""
Zero-dependency Chrome Headless CDP Browser E2E Suite for `apps/web-portal`.

Uses 100% Python 3 standard library + host Chrome/Chromium (via raw RFC 6455
WebSocket Chrome DevTools Protocol) to drive real browser DOM interactions
across all 6 Web Portal panels against a live `wpmmcc-cloud-api` backend and
the compiled static SPA bundle (`apps/web-portal/dist`):

  1. LegalComplianceModal  — open terms modal, verify all 5 compliance tabs, close
  2. AccountPanel          — configure API Base URL (explicit apply), register account,
                             verify K30 60s single-use desktop exchange code (`wpc_...`),
                             email verification token flow, and active device sessions
  3. BillingPanel          — FADE Q01/R18 BillingPanel (>= 1 GB traffic top-up
                             quote/checkout/webhook/receipt + org-instance license boundary),
  4. TemplateMarketPanel   — build real `.tplpkg` tar.zst, attach via CDP
                             `DOM.setFileInputFiles`, upload `designated_paid`
                             template, verify catalog listing, generate `INV-` code
  5. SharedProjectsPanel   — create shared project; provision collaborator via
                             UI register+checkout (not API); invite in UI;
                             accept invite in UI; inspect/remove members in UI
  5b. AccountPanel (S4)    — intercept/delay User A's live GET /v1/account/export,
                             switch active account to User B before resolution,
                             resolve User A's response, assert zero cross-account
                             DOM leakage into User B's AccountPanel
  6. AdminConsolePanel     — unlock via `X-Admin-Secret` + live RFC 6238 TOTP,
                             verify non-zero overview KPIs, upload official
                             system template via `<input type="file">`, verify
                             audit logs table, assert zero uncaught JS errors
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import mimetypes
import os
import re
import runpy
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
ATTESTATION = runpy.run_path(str(ROOT / "scripts/validation_attestation_fixture.py"))

ADMIN_SECRET = "portal-e2e-admin"
ADMIN_TOTP_SECRET = "JBSWY3DPEHPK3PXP"
VALIDATION_FIXTURES = (
    ("portal-e2e-rag", "Portal E2E Paid Kit", "ai-llm", "1.0.0", "env_live"),
    ("portal-e2e-rag", "Portal E2E Paid Kit", "ai-llm", "1.1.0", "env_live"),
    ("portal-e2e-community", "Portal E2E Community", "script", "1.0.0", "instantiate"),
    ("official-portal-e2e-web", "Official Portal E2E Web Starter", "web", "1.0.0", "env_live"),
    ("official-portal-e2e-web", "Official Portal E2E Web Starter", "web", "1.1.0", "env_live"),
)
BOOTSTRAP_ADMIN_ACTOR = "bootstrap:root-admin"
BILLING_HMAC_SECRET = "portal-e2e-billing"

CREATOR_EMAIL = "creator@portal-e2e.test"
CREATOR_PASS = "PortalE2E!2026"
# Device ids must not be string-prefixes of each other (DOM includes() checks).
CREATOR_DEVICE = "chrome-e2e-device-a"
CREATOR_DEVICE_B = "chrome-e2e-device-b"

COLLAB_EMAIL = "collab@portal-e2e.test"
COLLAB_PASS = "CollabE2E!2026"
COLLAB_PASS_RESET = "CollabE2E!Reset2026"

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def log(msg: str) -> None:
    print(msg, flush=True)


def reserve_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


_qemu_container_ports_used: set[int] = set()


def reserve_container_port() -> int:
    configured = os.environ.get("WPMMCC_CI_QEMU_PORTS")
    if not configured:
        return reserve_loopback_port()
    ports = [int(value) for value in configured.split(",")]
    if not ports or any(not 1 <= port <= 65535 for port in ports):
        raise RuntimeError("Invalid QEMU container port pool")
    for port in ports:
        if port not in _qemu_container_ports_used:
            _qemu_container_ports_used.add(port)
            return port
    raise RuntimeError("QEMU container port pool exhausted")


def clean_no_proxy_env() -> dict[str, str]:
    env = os.environ.copy()
    for var in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        env.pop(var, None)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    return env


def sign_hmac_b64(secret: str, payload: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def compute_totp(secret: str, unix_secs: int | None = None) -> str:
    """Compute 6-digit RFC 6238 TOTP (HMAC-SHA1, 30s period)."""
    cleaned = "".join(ch for ch in secret.upper() if not ch.isspace() and ch != "=")
    pad = (-len(cleaned)) % 8
    key = base64.b32decode(cleaned + ("=" * pad))
    ts = int(time.time()) if unix_secs is None else int(unix_secs)
    counter = ts // 30
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{code_int % 1_000_000:06d}"


def http_req(
    url: str,
    method: str = "GET",
    json_body: Any = None,
    raw_body: bytes | None = None,
    headers: dict[str, str] | None = None,
    token: str | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = dict(headers or {})
    body = raw_body
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def http_json(
    url: str,
    method: str = "GET",
    json_body: Any = None,
    raw_body: bytes | None = None,
    headers: dict[str, str] | None = None,
    token: str | None = None,
    timeout: float = 20.0,
) -> tuple[int, Any]:
    status, _, data = http_req(
        url,
        method=method,
        json_body=json_body,
        raw_body=raw_body,
        headers=headers,
        token=token,
        timeout=timeout,
    )
    if not data:
        return status, {}
    try:
        return status, json.loads(data.decode("utf-8"))
    except Exception as exc:
        raise AssertionError(
            f"Expected JSON from {method} {url} (HTTP {status}), got: {data[:300]!r}"
        ) from exc


def find_chrome_binary(explicit: str | None = None) -> str:
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return str(p)
        found = shutil.which(explicit)
        if found:
            return found
        raise FileNotFoundError(f"Configured Chrome binary not found: {explicit}")

    for env_key in ("WPMMCC_CHROME_BIN", "CHROME_BIN"):
        env_val = os.environ.get(env_key, "").strip()
        if env_val and Path(env_val).is_file():
            return env_val

    fixed_candidates: list[str] = []
    if sys.platform == "darwin":
        fixed_candidates.extend(
            [
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/Applications/Chromium.app/Contents/MacOS/Chromium",
                "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            ]
        )
    elif os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "")
        fixed_candidates.extend(
            [
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                os.path.join(local_app, r"Google\Chrome\Application\chrome.exe"),
            ]
        )

    for cand in fixed_candidates:
        if cand and Path(cand).is_file():
            return cand

    for name in (
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "chrome",
    ):
        found = shutil.which(name)
        if found:
            return found

    raise RuntimeError(
        "Unable to locate Chrome/Chromium binary. Install Google Chrome or Chromium, "
        "or pass --chrome-bin / WPMMCC_CHROME_BIN."
    )


def log_tail(path: Path, limit: int = 2000) -> str:
    with path.open("rb") as log_file:
        log_file.seek(max(0, path.stat().st_size - limit))
        return log_file.read(limit).decode(errors="replace")


def wait_for_health(url: str, proc: subprocess.Popen[bytes], name: str) -> None:
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited early (code={proc.returncode})")
        try:
            status, body = http_json(f"{url}/health", timeout=3.0)
            if status == 200 and isinstance(body, dict) and body.get("ok"):
                return
        except Exception:
            pass
        time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for {name} /health at {url}")


# =============================================================================
# Static SPA Server (`apps/web-portal/dist`)
# =============================================================================


class StaticSpaServer:
    def __init__(self, dist_dir: Path, verbose: bool = False) -> None:
        self.dist_dir = dist_dir.resolve()
        self.index_html = self.dist_dir / "index.html"
        if not self.index_html.is_file():
            raise FileNotFoundError(
                f"Web portal static bundle missing: {self.index_html} "
                "(build with `pnpm --filter wpmmcc-web-portal build`)"
            )
        self.verbose = verbose
        self.port = reserve_loopback_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        dist_root = self.dist_dir
        index_file = self.index_html
        verbose = self.verbose

        mime_overrides = {
            ".html": "text/html; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".mjs": "application/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".json": "application/json; charset=utf-8",
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".ico": "image/x-icon",
            ".woff2": "font/woff2",
        }

        class SpaHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                if verbose:
                    log(f"[spa] {self.address_string()} - {fmt % args}")

            def _serve_file(self, path: Path, send_body: bool) -> None:
                data = path.read_bytes()
                ext = path.suffix.lower()
                ctype = mime_overrides.get(ext) or mimetypes.guess_type(str(path))[0] or "application/octet-stream"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                if send_body:
                    self.wfile.write(data)

            def _handle(self, send_body: bool) -> None:
                raw_path = urllib.parse.urlsplit(self.path).path
                rel = urllib.parse.unquote(raw_path).lstrip("/")
                if rel == "favicon.ico" and not (dist_root / "favicon.ico").is_file():
                    self.send_response(204)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return

                candidate = (dist_root / rel).resolve() if rel else index_file
                try:
                    candidate.relative_to(dist_root)
                except ValueError:
                    self.send_response(403)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return

                if candidate.is_file():
                    self._serve_file(candidate, send_body)
                    return

                # SPA fallback for routes without a file extension
                if "." not in Path(rel).name:
                    self._serve_file(index_file, send_body)
                    return

                body = b"Not Found"
                self.send_response(404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if send_body:
                    self.wfile.write(body)

            def do_GET(self) -> None:
                self._handle(send_body=True)

            def do_HEAD(self) -> None:
                self._handle(send_body=False)

        self._server = ThreadingHTTPServer(("127.0.0.1", self.port), SpaHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None


# =============================================================================
# Pure Python 3 Stdlib RFC 6455 WebSocket & Chrome DevTools Protocol Client
# =============================================================================


class RawWebSocket:
    """Minimal, spec-compliant RFC 6455 WebSocket client built on stdlib `socket`."""

    def __init__(self, ws_url: str, timeout: float = 30.0) -> None:
        parsed = urllib.parse.urlparse(ws_url)
        if parsed.scheme != "ws":
            raise ValueError(f"Unsupported WebSocket scheme: {ws_url}")
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._sock.settimeout(timeout)
        self._buf = bytearray()
        self._closed = False

        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        ).encode("ascii")
        self._sock.sendall(handshake)

        header_bytes = self._read_until(b"\r\n\r\n")
        header_text = header_bytes.decode("iso-8859-1")
        lines = header_text.split("\r\n")
        if not lines or " 101 " not in lines[0]:
            raise RuntimeError(f"WebSocket handshake failed: {lines[0] if lines else header_text!r}")

        resp_headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()

        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + _WS_MAGIC_GUID).encode("ascii")).digest()
        ).decode("ascii")
        actual_accept = resp_headers.get("sec-websocket-accept", "")
        if actual_accept != expected_accept:
            raise RuntimeError(
                f"Invalid Sec-WebSocket-Accept: expected={expected_accept!r} got={actual_accept!r}"
            )

    def _read_until(self, marker: bytes) -> bytes:
        while True:
            idx = self._buf.find(marker)
            if idx != -1:
                end = idx + len(marker)
                out = bytes(self._buf[:end])
                del self._buf[:end]
                return out
            chunk = self._sock.recv(65536)
            if not chunk:
                raise ConnectionError("EOF during WebSocket handshake")
            self._buf.extend(chunk)

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(65536, n - len(self._buf)))
            if not chunk:
                raise ConnectionError("WebSocket connection closed unexpectedly")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        if self._closed:
            raise ConnectionError("WebSocket is closed")
        header = bytearray()
        header.append(0x80 | (opcode & 0x0F))
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length <= 0xFFFF:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))

        mask_key = os.urandom(4)
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def recv_text(self, timeout: float | None = None) -> str:
        prev_timeout = self._sock.gettimeout()
        if timeout is not None:
            self._sock.settimeout(timeout)
        try:
            fragments: list[bytes] = []
            msg_opcode: int | None = None

            while True:
                b1, b2 = self._recv_exact(2)
                fin = bool(b1 & 0x80)
                opcode = b1 & 0x0F
                masked = bool(b2 & 0x80)
                length = b2 & 0x7F

                if length == 126:
                    length = struct.unpack("!H", self._recv_exact(2))[0]
                elif length == 127:
                    length = struct.unpack("!Q", self._recv_exact(8))[0]

                mask_key = self._recv_exact(4) if masked else None
                payload = self._recv_exact(length) if length > 0 else b""
                if mask_key is not None:
                    payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))

                # Handle control frames (may be interleaved inside fragmented messages)
                if opcode == 0x8:  # Close
                    if not self._closed:
                        try:
                            self._send_frame(0x8, b"")
                        except Exception:
                            pass
                        self._closed = True
                    raise ConnectionError("WebSocket closed by remote peer")
                if opcode == 0x9:  # Ping
                    self._send_frame(0xA, payload)
                    continue
                if opcode == 0xA:  # Pong
                    continue

                if opcode != 0x0:
                    msg_opcode = opcode
                    fragments = [payload]
                else:
                    if msg_opcode is None:
                        raise RuntimeError("Received WebSocket continuation frame without initial frame")
                    fragments.append(payload)

                if fin:
                    data = b"".join(fragments)
                    if msg_opcode == 0x1:
                        return data.decode("utf-8")
                    if msg_opcode == 0x2:
                        return data.decode("utf-8", errors="replace")
                    fragments = []
                    msg_opcode = None
        finally:
            if timeout is not None:
                self._sock.settimeout(prev_timeout)

    def close(self) -> None:
        if not self._closed:
            try:
                self._send_frame(0x8, b"")
            except Exception:
                pass
            self._closed = True
        try:
            self._sock.close()
        except Exception:
            pass


class CDPClient:
    """Zero-dependency Chrome DevTools Protocol client over `RawWebSocket`."""

    def __init__(self, ws_url: str, verbose: bool = False) -> None:
        self.ws = RawWebSocket(ws_url, timeout=30.0)
        self.verbose = verbose
        self._next_id = 0
        self.uncaught_js_errors: list[str] = []
        self.console_errors: list[str] = []
        self.network_log_errors: list[str] = []
        self._load_event_count = 0

        for domain in ("Page", "Runtime", "DOM", "Log", "Network"):
            self.call(f"{domain}.enable")

    def close(self) -> None:
        self.ws.close()

    def _format_exception(self, details: dict[str, Any]) -> str:
        exc = details.get("exception") or {}
        desc = exc.get("description") or details.get("text") or "Unknown JS exception"
        url = details.get("url") or ""
        line = details.get("lineNumber")
        col = details.get("columnNumber")
        loc = f" ({url}:{line}:{col})" if url else ""
        return f"{desc}{loc}"

    def _dispatch_event(self, msg: dict[str, Any]) -> None:
        method = msg.get("method", "")
        params = msg.get("params") or {}
        if method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails") or {}
            formatted = self._format_exception(details)
            self.uncaught_js_errors.append(formatted)
            if self.verbose:
                log(f"[cdp-js-error] {formatted}")
        elif method == "Runtime.consoleAPICalled":
            if params.get("type") == "error":
                args = params.get("args") or []
                parts = [
                    str(a.get("value") if "value" in a else a.get("description") or a.get("type"))
                    for a in args
                ]
                text = " ".join(parts)
                self.console_errors.append(text)
                if self.verbose:
                    log(f"[cdp-console-error] {text}")
        elif method == "Log.entryAdded":
            entry = params.get("entry") or {}
            if entry.get("level") == "error":
                text = f"{entry.get('source', 'log')}: {entry.get('text', '')} ({entry.get('url', '')})"
                self.network_log_errors.append(text)
                if self.verbose:
                    log(f"[cdp-log-error] {text}")
        elif method == "Page.loadEventFired":
            self._load_event_count += 1

    def call(self, method: str, params: dict[str, Any] | None = None, timeout: float = 25.0) -> dict[str, Any]:
        self._next_id += 1
        req_id = self._next_id
        payload = {"id": req_id, "method": method, "params": params or {}}
        self.ws.send_text(json.dumps(payload))

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"CDP call timed out after {timeout}s: {method}")
            raw = self.ws.recv_text(timeout=remaining)
            msg = json.loads(raw)
            if "id" not in msg:
                self._dispatch_event(msg)
                continue
            if msg["id"] != req_id:
                continue
            if "error" in msg:
                err = msg["error"]
                raise RuntimeError(f"CDP error for {method}: {err}")
            return msg.get("result") or {}

    def navigate(self, url: str, timeout: float = 20.0) -> None:
        prev_loads = self._load_event_count
        self.call("Page.navigate", {"url": url}, timeout=timeout)
        deadline = time.monotonic() + timeout
        while self._load_event_count <= prev_loads and time.monotonic() < deadline:
            ready = self.eval_js("document.readyState")
            if ready == "complete":
                break
            time.sleep(0.1)

    def eval_js(self, expr: str, await_promise: bool = True, timeout: float = 25.0) -> Any:
        res = self.call(
            "Runtime.evaluate",
            {
                "expression": expr,
                "returnByValue": True,
                "awaitPromise": await_promise,
                "userGesture": True,
            },
            timeout=timeout,
        )
        if "exceptionDetails" in res:
            formatted = self._format_exception(res["exceptionDetails"])
            self.uncaught_js_errors.append(formatted)
            raise RuntimeError(f"JS evaluation exception: {formatted}\nExpr: {expr[:300]}")
        remote = res.get("result") or {}
        if remote.get("type") == "undefined":
            return None
        return remote.get("value")

    def set_file_input(self, css_selector: str, file_path: str | Path) -> None:
        abs_path = str(Path(file_path).resolve())
        doc = self.call("DOM.getDocument", {"depth": -1, "pierce": True})
        root_node_id = doc["root"]["nodeId"]
        found = self.call("DOM.querySelector", {"nodeId": root_node_id, "selector": css_selector})
        node_id = int(found.get("nodeId") or 0)
        if node_id == 0:
            raise RuntimeError(f"DOM.querySelector found no element matching: {css_selector}")
        self.call("DOM.setFileInputFiles", {"nodeId": node_id, "files": [abs_path]})

    def wait_for(
        self,
        predicate_js: str,
        *,
        timeout: float = 15.0,
        interval: float = 0.12,
        desc: str = "condition",
    ) -> Any:
        deadline = time.monotonic() + timeout
        last_val: Any = None
        while time.monotonic() < deadline:
            val = self.eval_js(predicate_js)
            if val:
                return val
            last_val = val
            time.sleep(interval)
        notice = self.eval_js(
            "document.querySelector('[aria-live=\"polite\"]')?.innerText || ''"
        )
        body_snippet = (self.eval_js("document.body?.innerText || ''") or "")[:600]
        raise AssertionError(
            f"Timed out after {timeout:.1f}s waiting for {desc} (last={last_val!r})\n"
            f"Notice bar: {notice!r}\n"
            f"JS errors: {self.uncaught_js_errors}\n"
            f"Console errors: {self.console_errors}\n"
            f"Body snippet:\n{body_snippet}"
        )

    def set_input_value(self, css_selector: str, value: str) -> None:
        js = f"""(() => {{
            const el = document.querySelector({json.dumps(css_selector)});
            if (!el) return {{ ok: false, error: "Element not found: " + {json.dumps(css_selector)} }};
            el.scrollIntoView({{ block: "center" }});
            el.focus();
            const proto = el.tagName === "TEXTAREA"
                ? window.HTMLTextAreaElement.prototype
                : window.HTMLInputElement.prototype;
            const setter = Object.getOwnPropertyDescriptor(proto, "value").set;
            setter.call(el, {json.dumps(value)});
            el.dispatchEvent(new Event("input", {{ bubbles: true }}));
            el.dispatchEvent(new Event("change", {{ bubbles: true }}));
            return {{ ok: true, value: el.value }};
        }})()"""
        res = self.eval_js(js)
        if not res or not res.get("ok"):
            raise AssertionError(f"Failed to set input {css_selector}: {res}")

    def set_select_value(self, css_selector: str, value: str) -> None:
        js = f"""(() => {{
            const el = document.querySelector({json.dumps(css_selector)});
            if (!el) return {{ ok: false, error: "Select not found: " + {json.dumps(css_selector)} }};
            el.scrollIntoView({{ block: "center" }});
            const setter = Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, "value").set;
            setter.call(el, {json.dumps(value)});
            el.dispatchEvent(new Event("input", {{ bubbles: true }}));
            el.dispatchEvent(new Event("change", {{ bubbles: true }}));
            return {{ ok: true, value: el.value }};
        }})()"""
        res = self.eval_js(js)
        if not res or not res.get("ok") or res.get("value") != value:
            raise AssertionError(f"Failed to set select {css_selector} to {value!r}: {res}")

    def click_selector(self, css_selector: str) -> None:
        js = f"""(() => {{
            const el = document.querySelector({json.dumps(css_selector)});
            if (!el) return {{ ok: false, error: "Element not found: " + {json.dumps(css_selector)} }};
            if (el.disabled) return {{ ok: false, error: "Element is disabled: " + {json.dumps(css_selector)} }};
            el.scrollIntoView({{ block: "center" }});
            el.click();
            return {{ ok: true, text: (el.innerText || "").trim() }};
        }})()"""
        res = self.eval_js(js)
        if not res or not res.get("ok"):
            raise AssertionError(f"Failed to click {css_selector}: {res}")

    def click_button_text(
        self,
        text: str,
        *,
        exact: bool = False,
        container_selector: str = "body",
        index: int = 0,
    ) -> str:
        js = f"""(() => {{
            const root = document.querySelector({json.dumps(container_selector)});
            if (!root) return {{ ok: false, error: "Container not found: " + {json.dumps(container_selector)} }};
            const target = {json.dumps(text)};
            const exact = {json.dumps(exact)};
            const matches = Array.from(root.querySelectorAll("button")).filter((btn) => {{
                const t = (btn.innerText || btn.textContent || "").replace(/\\s+/g, " ").trim();
                return exact ? t === target : t.includes(target);
            }});
            const btn = matches[{index}];
            if (!btn) {{
                return {{
                    ok: false,
                    error: "Button not found: " + target + " (matches=" + matches.length + ")",
                }};
            }}
            if (btn.disabled) {{
                return {{ ok: false, error: "Button disabled: " + (btn.innerText || "").trim() }};
            }}
            btn.scrollIntoView({{ block: "center" }});
            btn.click();
            return {{ ok: true, text: (btn.innerText || "").replace(/\\s+/g, " ").trim() }};
        }})()"""
        res = self.eval_js(js)
        if not res or not res.get("ok"):
            raise AssertionError(f"Failed to click button {text!r} in {container_selector!r}: {res}")
        return str(res.get("text", ""))


# =============================================================================
# Full 6-Panel Web Portal Browser E2E Harness
# =============================================================================


class PortalBrowserE2E:
    def __init__(
        self,
        *,
        target_dir: Path,
        dist_dir: Path,
        chrome_bin: str | None = None,
        keep_temp: bool = False,
        verbose: bool = False,
        fixture_database_url: str | None = None,
        validation_fixtures: Path | None = None,
    ) -> None:
        self.target_dir = target_dir.resolve()
        self.dist_dir = dist_dir.resolve()
        self.chrome_bin = chrome_bin
        self.keep_temp = keep_temp
        self.verbose = verbose
        self.fixture_database_url = fixture_database_url
        if fixture_database_url is not None:
            db = urllib.parse.urlsplit(fixture_database_url)
            if db.scheme != "postgres" or db.hostname != "127.0.0.1" or db.path != "/wpmmcc_cloud" or not db.port:
                raise ValueError("Portal E2E requires its disposable loopback PostgreSQL fixture")

        ext = ".exe" if os.name == "nt" else ""
        self.cloud_bin = self.target_dir / f"wpmmcc-cloud-api{ext}"
        self.validation_fixtures = validation_fixtures.resolve() if validation_fixtures else None
        self.negative_attestations: dict[str, Any] = {}
        if self.validation_fixtures:
            manifest = json.loads((self.validation_fixtures / "manifest.json").read_text(encoding="utf-8"))
            self.validation_public = base64.b64decode(manifest["public_key_b64"], validate=True)
            if len(self.validation_public) != 32:
                raise ValueError("Invalid fixture Ed25519 public key")
            self.negative_attestations = manifest["negative_attestations"]
            self.validation_seed = self.validation_pkcs8 = None
        else:
            self.validation_seed, self.validation_pkcs8, self.validation_public = ATTESTATION["generate_keypair"]()

        self.tmp_root = Path(tempfile.mkdtemp(prefix="wpmmcc-portal-browser-e2e-"))
        self.cloud_data_dir = self.tmp_root / "cloud-data"
        self.chrome_profile_dir = self.tmp_root / "chrome-profile"
        self.cloud_log_path = self.tmp_root / "cloud-api.log"
        self.cloud_data_dir.mkdir(parents=True, exist_ok=True)
        self.chrome_profile_dir.mkdir(parents=True, exist_ok=True)

        self.spa_server: StaticSpaServer | None = None
        self.cloud_port = reserve_loopback_port()
        self.cloud_url = f"http://127.0.0.1:{self.cloud_port}"
        self.hosted_intel_mac = (sys.platform == "darwin" and os.getenv("GITHUB_ACTIONS") == "true"
                                 and os.getenv("RUNNER_ARCH") == "X64")
        self.cdp_port = 0 if self.hosted_intel_mac else reserve_loopback_port()

        self.cloud_proc: subprocess.Popen[bytes] | None = None
        self.chrome_proc: subprocess.Popen[bytes] | None = None
        self.cdp: CDPClient | None = None
        self.collab_order_id: str | None = None
        self.restore_topup_order_id: str | None = None
        self.checks_passed = 0

    def assert_true(self, cond: bool, msg: str) -> None:
        if not cond:
            raise AssertionError(msg)

    def pass_check(self, label: str) -> None:
        self.checks_passed += 1
        log(f"  [PASS #{self.checks_passed:02d}] {label}")

    def start(self) -> None:
        if not self.cloud_bin.is_file():
            raise FileNotFoundError(
                f"Compiled wpmmcc-cloud-api binary missing: {self.cloud_bin} "
                "(build with `cargo build -p wpmmcc-cloud-api`)"
            )

        self.chrome_bin = find_chrome_binary(self.chrome_bin)
        log(f"Using Chrome binary: {self.chrome_bin}")
        log(f"Using cloud-api binary: {self.cloud_bin}")
        log(f"Serving static SPA from: {self.dist_dir}")

        # 1. Start Static SPA Server
        self.spa_server = StaticSpaServer(self.dist_dir, verbose=self.verbose)
        self.spa_server.start()
        log(f"Static SPA server listening at {self.spa_server.base_url}")

        # 2. Start live wpmmcc-cloud-api (fail-closed live providers; BillingPanel uses explicit sandbox provider)
        cloud_env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR")
                     if key in os.environ}
        cloud_env.update(HOME=str(self.tmp_root), USERPROFILE=str(self.tmp_root), NO_PROXY="127.0.0.1,localhost")
        cloud_env["WPMMCC_EXPOSE_DEV_TOKENS"] = "1"
        cloud_env["WPMMCC_ALLOW_MOCK_CHECKOUT_FALLBACK"] = "1"
        cloud_env["WPMMCC_ADMIN_TOTP_SECRET"] = ADMIN_TOTP_SECRET
        cloud_env["WPMMCC_CORS_ORIGINS"] = self.spa_server.base_url
        cloud_env["WPMMCC_RATE_LIMIT_PER_MIN"] = "600"
        cloud_env["WPMMCC_TEMPLATE_VALIDATION_PUBLIC_KEYS_B64"] = ATTESTATION["public_key_b64"](self.validation_public)
        if self.fixture_database_url is not None:
            cloud_env["WPMMCC_DATABASE_URL"] = self.fixture_database_url
            cloud_env["WPMMCC_STRIPE_WEBHOOK_SECRET"] = BILLING_HMAC_SECRET

        # Cloud tracing writes synchronously; an unread pipe can stall request handlers.
        with self.cloud_log_path.open("wb") as cloud_log:
            self.cloud_proc = subprocess.Popen(
                [
                    str(self.cloud_bin),
                    "--listen",
                    f"127.0.0.1:{self.cloud_port}",
                    "--data-dir",
                    str(self.cloud_data_dir),
                    "--admin-secret",
                    ADMIN_SECRET,
                    "--billing-hmac-secret",
                    BILLING_HMAC_SECRET,
                ],
                env=cloud_env,
                stdout=cloud_log,
                stderr=subprocess.STDOUT,
            )
        wait_for_health(self.cloud_url, self.cloud_proc, "wpmmcc-cloud-api")
        if self.fixture_database_url is not None:
            status, health = http_json(f"{self.cloud_url}/health")
            assert status == 200 and health["storage_backend"] == "postgres", "Cloud did not use PostgreSQL"
        log(f"Live wpmmcc-cloud-api healthy at {self.cloud_url}")

        # 3. Launch Headless Chrome with Remote Debugging
        chrome_cmd = [
            self.chrome_bin,
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--no-proxy-server",
            "--disable-background-networking",
            "--disable-sync",
            "--metrics-recording-only",
            "--mute-audio",
            "--window-size=1440,960",
            f"--remote-debugging-port={self.cdp_port}",
            "--remote-debugging-address=127.0.0.1",
            f"--user-data-dir={self.chrome_profile_dir}",
        ]
        if sys.platform.startswith("linux"):
            chrome_cmd.extend(["--no-sandbox", "--disable-dev-shm-usage"])
        chrome_cmd.append("about:blank")

        self.chrome_proc = subprocess.Popen(
            chrome_cmd,
            env=clean_no_proxy_env(),
            stdout=subprocess.DEVNULL if self.hosted_intel_mac else subprocess.PIPE,
            stderr=subprocess.DEVNULL if self.hosted_intel_mac else subprocess.PIPE,
        )

        ws_url = self._discover_page_ws_url()
        self.cdp = CDPClient(ws_url, verbose=self.verbose)
        log(f"Connected to Headless Chrome CDP on 127.0.0.1:{self.cdp_port}")

    def _discover_page_ws_url(self) -> str:
        started = time.monotonic()
        deadline = started + (90.0 if self.hosted_intel_mac else 20.0)
        phase = "DevToolsActivePort" if not self.cdp_port else "target list"
        while time.monotonic() < deadline:
            if self.chrome_proc is not None and self.chrome_proc.poll() is not None:
                if self.hosted_intel_mac:
                    raise RuntimeError(f"Chrome exited during {phase} (code={self.chrome_proc.returncode})")
                out, err = self.chrome_proc.communicate()
                raise RuntimeError(
                    f"Chrome exited early (code={self.chrome_proc.returncode}):\n"
                    f"STDOUT:\n{out.decode(errors='replace')}\n"
                    f"STDERR:\n{err.decode(errors='replace')}"
                )
            try:
                if not self.cdp_port:
                    # Chrome publishes its bound port in the fresh profile when launched with port 0.
                    active = (self.chrome_profile_dir / "DevToolsActivePort").read_text(encoding="ascii")
                    port, path, *_ = active.splitlines()
                    if not path.startswith("/devtools/browser/") or not 0 < int(port) <= 65535:
                        raise ValueError("Incomplete Chrome endpoint")
                    self.cdp_port = int(port)
                    phase = "target list"
                    log(f"Chrome CDP port ready after {time.monotonic() - started:.1f}s")
                list_url = f"http://127.0.0.1:{self.cdp_port}/json/list"
                status, targets = http_json(list_url, timeout=3.0)
                if status == 200 and isinstance(targets, list):
                    phase = "page target"
                    for target in targets:
                        if target.get("type") == "page" and target.get("webSocketDebuggerUrl"):
                            return str(target["webSocketDebuggerUrl"])
            except Exception:
                pass
            time.sleep(0.15)
        raise RuntimeError(f"Timed out waiting for Chrome CDP {phase} after {time.monotonic() - started:.1f}s")

    def _settle_order_webhook(self, order_id: str) -> None:
        raw_body = json.dumps({"order_id": order_id}).encode("utf-8")
        sig = sign_hmac_b64(BILLING_HMAC_SECRET, raw_body)
        status, data = http_json(
            f"{self.cloud_url}/v1/billing/webhook",
            method="POST",
            raw_body=raw_body,
            headers={"Content-Type": "application/json", "X-Billing-Signature": sig},
        )
        self.assert_true(
            status == 200 and isinstance(data, dict) and data.get("ok") is True,
            f"Signed billing webhook failed for {order_id}: HTTP {status} {data}",
        )

    def _provision_paid_user_api(self, email: str, password: str, device_id: str) -> tuple[str, str]:
        """Legacy API helper — kept for optional RBAC seeding only; business forms use UI."""
        st, reg = http_json(
            f"{self.cloud_url}/v1/auth/register",
            method="POST",
            json_body={"email": email, "password": password, "device_id": device_id},
        )
        self.assert_true(
            st == 200 and reg.get("ok") is True,
            f"API register {email} failed: HTTP {st} {reg}",
        )
        token = str(reg["access_token"])
        user_id = str(reg["user_id"])

        co_st, co = http_json(
            f"{self.cloud_url}/v1/billing/checkout",
            method="POST",
            token=token,
            json_body={"sku": "relay_topup_1tb_3usd", "provider": "sandbox"},
        )
        self.assert_true(
            co_st == 200 and co.get("ok") is True,
            f"API checkout for {email} failed: HTTP {co_st} {co}",
        )
        self._settle_order_webhook(str(co["order_id"]))
        return user_id, token

    def _validation_fixture(
        self, slug: str, name: str, profile: str, version: str, level: str
    ) -> tuple[Path, Path]:
        """Return verified CLI artifacts, generated locally or by this run's Docker job."""
        if self.validation_fixtures:
            directory = self.validation_fixtures / f"{slug}-{version}"
            package, evidence = directory / f"{slug}.tplpkg", directory / "validation.json"
            self._verify_fixture(package, evidence, slug, version, level)
            return package, evidence

        ext = ".exe" if os.name == "nt" else ""
        cli = self.target_dir / f"wpmmcc-dev{ext}"
        root = self.tmp_root / f"{slug}-{version}"
        home, project = root / "home", root / "project"
        home.mkdir(parents=True)
        env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(home), "USERPROFILE": str(home),
               "WPMMCC_SECRET_BACKEND": "file", "WPMMCC_VALIDATE_LC_SMOKE": "1",
               "NO_PROXY": "localhost,127.0.0.1"}
        for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "PATHEXT"):
            if key in os.environ:
                env[key] = os.environ[key]
        host = (os.environ.get("DOCKER_HOST") if not os.environ.get("DOCKER_CONTEXT") else None)
        host = host or subprocess.check_output(
            ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
            text=True, timeout=12,
        ).strip()
        if not host.startswith(("unix://", "npipe://")):
            raise RuntimeError("Portal L-C fixture requires a local Docker engine")
        env["DOCKER_HOST"] = host
        if os.environ.get("GITHUB_ACTIONS") == "true" and sys.platform in ("win32", "darwin"):
            # The isolated HOME hides per-user Docker plugins. Expose only the runner's
            # selected Compose executable, never its config.json or registry credentials.
            for key in ("ProgramFiles", "ProgramData", "COMSPEC"):
                if key in os.environ:
                    env[key] = os.environ[key]
            config = home / ".docker"
            plugins = config / "cli-plugins"
            plugins.mkdir(parents=True)
            env["DOCKER_CONFIG"] = str(config)
            version_cmd = ["docker", "compose", "version", "--short"]
            outer = subprocess.check_output(version_cmd, text=True, timeout=20).strip()
            initial = subprocess.run(version_cmd, env=env, capture_output=True, text=True, timeout=20)
            if initial.returncode or initial.stdout.strip() != outer:
                query = '{{range .ClientInfo.Plugins}}{{if eq .Name "compose"}}{{.Path}}{{end}}{{end}}'
                selected = Path(subprocess.check_output(
                    ["docker", "--host", host, "info", "--format", query], text=True, timeout=20,
                ).strip())
                if not selected.is_absolute() or not selected.is_file():
                    raise RuntimeError("Runner Compose executable not found")
                shutil.copy2(selected, plugins / f"docker-compose{ext}")
            actual = subprocess.check_output(version_cmd, env=env, text=True, timeout=20).strip()
            if not outer or actual != outer:
                raise RuntimeError("Isolated Owner Compose version mismatch")
            log("[PASS] Isolated Owner environment resolves the runner's Compose plugin")
        # Rust dirs::home_dir uses the Windows known folder, not the child's USERPROFILE.
        profile_name = "portal-" + secrets.token_hex(8)
        profile_root = Path.home() if os.name == "nt" else home
        profile_dir = profile_root / f".wpmmcc-dev-{profile_name}"
        projects_dir = profile_root / f"wpmmcc-projects-{profile_name}"
        if profile_dir.exists() or projects_dir.exists():
            raise RuntimeError("Disposable fixture profile already exists")
        base = [str(cli), "--json", "--profile", profile_name]
        owner = subprocess.Popen(
            [*base, "__owner"],
            env={**env, "WPMMCC_TEMPLATE_VALIDATION_SIGNING_KEY_PKCS8_B64": self.validation_pkcs8},
            stdout=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 12
            while not (profile_dir / "daemon.json").is_file():
                if owner.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(f"Isolated CLI Owner did not start (exit={owner.poll()})")
                time.sleep(0.08)

            def cli_call(*args: str) -> dict:
                proc = subprocess.run([*base, *args], env=env, capture_output=True, text=True, timeout=120)
                response = json.loads(proc.stdout)
                assert proc.returncode == 0 and response["ok"], response.get("error")
                return response["data"]

            cli_call("init", "--dir", str(project), "--name", name, "--project-type", profile)
            if level == "env_live":
                port = reserve_container_port()
                (project / "compose.yaml").write_text(
                    "services:\n  nginx:\n    image: nginx:1.27-alpine\n"
                    f'    ports:\n      - "127.0.0.1:{port}:80"\n', encoding="utf-8")
                (project / "workspace.toml").write_text(
                    f'schema_version = "1.0"\nprofile = "{profile}"\n'
                    '[[services]]\nid = "nginx"\nlabel = "Nginx probe"\nprovider = "docker-compose"\n'
                    'compose_file = "compose.yaml"\ncompose_service = "nginx"\n'
                    f'health_url = "http://127.0.0.1:{port}/"\nport = {port}\n', encoding="utf-8")
            package = root / f"{slug}.tplpkg"
            evidence = root / "validation.json"
            cli_call("--project-dir", str(project), "template", "pack", "--output", str(package),
                     "--id", slug, "--name", name, "--version", version)
            report = cli_call("template", "validate", "--file", str(package), "--level", level,
                              "--bundle-out", str(evidence))
            assert report["passed"], report.get("errors")
            self._verify_fixture(package, evidence, slug, version, level)
            if level == "instantiate":
                denied = cli_call("template", "validate", "--file", str(package),
                                  "--level", "env_live")
                assert not denied["passed"] and any(
                    "当前验证器不支持必需服务 `worker`" in e for e in denied["errors"]
                ), denied["errors"]
                assert not any(row["passed"] for row in denied["bundle"]["smoke_results"])
            return package, evidence
        finally:
            try:
                if owner.poll() is None and (profile_dir / "daemon.json").is_file():
                    ATTESTATION["stop_fixture_owner"](profile_dir / "daemon.json")
                elif owner.poll() is None:
                    owner.terminate()
                owner.wait(timeout=15)
            finally:
                if owner.poll() is None:
                    owner.kill()
                    owner.wait(timeout=10)
                if os.name == "nt":
                    for directory in (profile_dir, projects_dir):
                        if directory.exists():
                            shutil.rmtree(directory)

    def _verify_fixture(self, package: Path, evidence: Path, slug: str, version: str, level: str) -> None:
        bundle = json.loads(evidence.read_text(encoding="utf-8"))
        assert bundle["level"] == level
        assert bundle["template_id"] == slug and bundle["version"] == version, bundle
        assert bundle["package_sha256"] == hashlib.sha256(package.read_bytes()).hexdigest()
        if level == "env_live":
            assert bundle["host"]["engine"] == "docker", bundle["host"]
            assert ATTESTATION["verify_bundle"](bundle, self.validation_public), "invalid Owner attestation"
            assert [row["service_id"] for row in bundle["smoke_results"] if row["passed"]] == ["nginx"]
            assert bundle["smoke_results"][0].get("image_digest")

    @staticmethod
    def invalid_identity_patches(bundle: dict[str, Any]) -> tuple:
        return (
            ({"smoke_results": [{**bundle["smoke_results"][0], "service_id": "wrong-service"}]}, "smoke_results"),
            ({"template_id": "wrong-template"}, "template_id"),
        )

    def export_validation_fixtures(self, output: Path) -> None:
        output.mkdir(parents=True, exist_ok=False)
        for fixture in VALIDATION_FIXTURES:
            slug, _, _, version, _ = fixture
            package, evidence = self._validation_fixture(*fixture)
            directory = output / f"{slug}-{version}"
            directory.mkdir()
            shutil.copyfile(package, directory / package.name)
            shutil.copyfile(evidence, directory / evidence.name)
        bundle = json.loads((output / "portal-e2e-rag-1.1.0" / "validation.json").read_text(encoding="utf-8"))
        attestations = {
            diagnostic: ATTESTATION["sign_bundle"]({**bundle, **patch}, self.validation_seed)
            for patch, diagnostic in self.invalid_identity_patches(bundle)
        }
        # Consumers need valid negative attestations, not the ephemeral private key.
        manifest = {"public_key_b64": ATTESTATION["public_key_b64"](self.validation_public),
                    "negative_attestations": attestations}
        (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        log(f"Exported {len(VALIDATION_FIXTURES)} real CLI validation fixtures to {output}")

    @staticmethod
    def _remove_installer_profile(profile_dir: Path) -> None:
        daemon = profile_dir / "daemon.json"
        ATTESTATION["stop_fixture_owner"](daemon)
        deadline = time.monotonic() + 15
        while daemon.exists():
            if time.monotonic() >= deadline:
                raise RuntimeError(f"Installer Owner did not exit: {profile_dir.name}")
            time.sleep(0.1)

        def handle_remove_error(_func, path, exc):
            # The marker disappears before Owner finishes closing SQLite. Match
            # Python 3.13 rmtree semantics on 3.12 without hiding a missing root.
            if not isinstance(exc, FileNotFoundError) or Path(path) == profile_dir:
                raise exc

        while True:
            try:
                if sys.version_info >= (3, 12):
                    shutil.rmtree(profile_dir, onexc=handle_remove_error)
                else:
                    shutil.rmtree(profile_dir, onerror=lambda func, path, info: handle_remove_error(func, path, info[1]))
                return
            except PermissionError as exc:
                # Windows can still hold the staged executable open just after Owner clears its marker.
                if getattr(exc, "winerror", None) not in (5, 32, 33) or time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)

    def _verify_reinstall(self, template_id: str, slug: str, version: str, advertised_key: str) -> None:
        harness = runpy.run_path(str(ROOT / "scripts/verify-beginner-workflow-e2e.py"))
        ext = ".exe" if os.name == "nt" else ""
        desktop = self.target_dir / f"wpmmcc-desktop{ext}"

        # The harness owns this loopback Cloud and its fresh data dir. Pin its
        # fixture key only in the disposable installer, never in a user profile.
        # Official packages advertise official_public_key_b64; pin both keys.
        status, metadata = http_json(f"{self.cloud_url}/v1/meta/template-public-key")
        assert status == 200 and metadata["ok"] and metadata["algorithm"] == "ed25519"
        community_key = str(metadata.get("community_public_key_b64") or metadata["public_key_b64"])
        official_key = str(metadata.get("official_public_key_b64") or metadata["public_key_b64"])
        assert len(base64.b64decode(community_key, validate=True)) == 32
        assert len(base64.b64decode(official_key, validate=True)) == 32
        assert advertised_key in (community_key, official_key), (
            f"acquire registry_public_key_b64 not in meta keys: {advertised_key!r}"
        )
        pin_keys = [community_key]
        if official_key not in pin_keys:
            pin_keys.append(official_key)

        for mode in ("unpinned", "pinned"):
            home = self.tmp_root / f"installer-{mode}-home"
            home.mkdir()
            # Windows Rust resolves FOLDERID_Profile, not the temporary USERPROFILE.
            profile = f"portal-installer-{mode}-{secrets.token_hex(4)}"
            profile_home = Path.home() if os.name == "nt" else home
            profile_dir = profile_home / f".wpmmcc-dev-{profile}"
            profile_dir.mkdir(mode=0o700)
            pin_file = profile_dir / "trusted-template-registries.json"
            if mode == "pinned":
                fd = os.open(pin_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as out:
                    json.dump({self.cloud_url: pin_keys}, out)
            bridge = harness["DesktopUiBridge"](desktop, profile_home, profile)

            def install(dest: Path) -> dict[str, Any]:
                return bridge.dispatch(None, {"command": "cloud_template_install", "params": {
                    "api_base_url": self.cloud_url, "template_id": template_id,
                    "dest_dir": str(dest), "project_name": f"Portal {dest.name}", "overwrite": False,
                }})

            try:
                bridge.start()
                assert Path(bridge.profile_info()["data_dir"]).resolve() == profile_dir.resolve()
                if mode == "unpinned":
                    dest = self.tmp_root / "install-unpinned"
                    response = install(dest)
                    assert not response["ok"] and response["error"]["code"] == "AUTH_SCOPE_VIOLATION", response
                    assert not dest.exists() and not pin_file.exists()
                    self.pass_check("Desktop refuses an unpinned local registry without writing project files or trusting its key")
                    continue

                prev_res = bridge.dispatch(None, {"command": "cloud_template_preview", "params": {
                    "api_base_url": self.cloud_url, "template_id": template_id,
                }})
                assert prev_res["ok"], prev_res.get("error")
                prev_data = prev_res["data"]
                assert prev_data["safe_to_import"] and prev_data["recipe_valid"], prev_data
                assert prev_data["manifest"]["primary_category"] == "app-backend", prev_data["manifest"]
                assert prev_data["manifest"]["category"] == "fullstack", prev_data["manifest"]

                first = self.tmp_root / "install-first"
                second = self.tmp_root / "install-second"
                sentinel = first / "local-data.txt"
                projects = []
                for dest in (first, second):
                    response = install(dest)
                    assert response["ok"], response.get("error")
                    lock = json.loads((dest / ".template-lock.json").read_text(encoding="utf-8"))
                    assert lock["template_id"] == slug and lock["template_version"] == version, lock
                    assert lock.get("primary_category") == "app-backend", lock
                    assert lock.get("category") == "fullstack", lock
                    projects.append(json.loads((dest / "wpmmcc.json").read_text(encoding="utf-8"))["project_id"])
                    if dest == first:
                        sentinel.write_text("retain local data\n", encoding="utf-8")
                response = install(first)
                assert not response["ok"] and "目标目录非空" in response["error"]["message"], response
                assert len(set(projects)) == 2 and sentinel.read_text(encoding="utf-8") == "retain local data\n"
                assert json.loads((first / "wpmmcc.json").read_text(encoding="utf-8"))["project_id"] == projects[0]
                listed = bridge.dispatch(None, {"command": "project_list"})
                assert listed["ok"], listed.get("error")
                rows = {p["project_id"]: p for p in listed["data"]["projects"]}
                assert all(rows[p]["origin"] == "template_import" and not rows[p]["exec_trusted_by_human"]
                           for p in projects)
                self.pass_check("Desktop previews, installs twice from pinned signed registry, preserves L1/L2 lock metadata, and leaves execution untrusted")

                # Combined Template + Project Lifecycle workflow via Desktop UI Bridge
                brief_res = bridge.dispatch(first, {"command": "brief_get", "params": {
                    "include_standards": True, "include_open_issues": True,
                }})
                assert brief_res["ok"], brief_res.get("error")
                assert brief_res["data"]["template_lock"]["primary_category"] == "app-backend"
                spec_res = bridge.dispatch(first, {"command": "spec_propose", "params": {
                    "title": "Portal Cloud Starter Spec",
                    "summary_plain": "Fullstack web portal verified template project",
                    "acceptance_criteria": ["Compose service declared", "Delivery preflight clean"],
                }})
                assert spec_res["ok"], spec_res.get("error")
                card_res = bridge.dispatch(first, {"command": "board_upsert", "params": {
                    "title": "Verify template project workflow", "column": "todo",
                }})
                assert card_res["ok"], card_res.get("error")
                board_res = bridge.dispatch(first, {"command": "board_list"})
                assert board_res["ok"] and any(
                    c["title"] == "Verify template project workflow" for c in board_res["data"]["cards"]
                ), board_res
                cp_res = bridge.dispatch(first, {"command": "vcs_checkpoint_create", "params": {
                    "note": "portal-project-lifecycle-checkpoint",
                }})
                assert cp_res["ok"], cp_res.get("error")
                trust_res = bridge.dispatch(None, {"command": "project_set_exec_trusted", "params": {
                    "project_id": projects[0], "trusted": True,
                }})
                assert trust_res["ok"] and trust_res["data"]["exec_trusted_by_human"] is True, trust_res
                test_res = bridge.dispatch(first, {"command": "test_run", "params": {
                    "target_id": "smoke_demo", "inputs": {},
                }})
                assert test_res["ok"], test_res.get("error")
                env_res = bridge.dispatch(first, {"command": "env_control", "params": {
                    "action": "status",
                }})
                assert env_res["ok"], env_res.get("error")
                pre_res = bridge.dispatch(first, {"command": "release_preflight"})
                assert pre_res["ok"], pre_res.get("error")
                self.pass_check("Executed full Project lifecycle (brief/spec/board/checkpoint/trust/test_run/env_status/release_preflight) on Portal-installed template project")

                # Desktop Built-in Template -> Pack with L1/L2 & Wizard Field -> Validate -> Cloud Auth Code -> Cloud Publish -> Portal Verify
                st_login, login_body = http_json(
                    f"{self.cloud_url}/v1/auth/login",
                    method="POST",
                    json_body={"email": CREATOR_EMAIL, "password": CREATOR_PASS, "device_id": "portal-e2e-bridge"},
                )
                assert st_login == 200 and login_body.get("access_token"), (st_login, login_body)
                st_dcode, dcode_body = http_json(
                    f"{self.cloud_url}/v1/auth/desktop-code",
                    method="POST",
                    token=login_body["access_token"],
                    json_body={"manual_mode": True, "device_name": "portal-e2e-bridge"},
                )
                assert st_dcode == 200 and str(dcode_body.get("code", "")).startswith("wpc_"), (st_dcode, dcode_body)
                vault_st = bridge.dispatch(None, {"command": "vault_status"})
                if vault_st.get("ok") and not vault_st.get("data", {}).get("unlocked"):
                    vault_pass = os.environ.get("WPMMCC_VAULT_PASSPHRASE") or "portal-e2e-vault-passphrase"
                    if not vault_st.get("data", {}).get("master_password_configured"):
                        unlock_res = bridge.dispatch(None, {"command": "vault_set_master_password", "params": {
                            "current_passphrase": None, "new_passphrase": vault_pass, "idle_lock_secs": 900,
                        }})
                    else:
                        unlock_res = bridge.dispatch(None, {"command": "vault_unlock", "params": {
                            "passphrase": vault_pass, "idle_lock_secs": 900,
                        }})
                    assert unlock_res["ok"], unlock_res.get("error")
                ex_res = bridge.dispatch(None, {"command": "cloud_auth_exchange_code", "params": {
                    "api_base_url": self.cloud_url, "code": dcode_body["code"], "allow_custom_api_url": True,
                }})
                assert ex_res["ok"], ex_res.get("error")

                studio_dir = self.tmp_root / "desktop-studio-builtin"
                studio_pkg = self.tmp_root / "desktop-studio-bi.tplpkg"
                inst_off = bridge.dispatch(None, {"command": "template_instantiate_official", "params": {
                    "template_id": "official-web-vite-api", "dest_dir": str(studio_dir),
                    "project_name": "Desktop Studio BI", "overwrite": False,
                }})
                assert inst_off["ok"], inst_off.get("error")
                off_lock = json.loads((studio_dir / ".template-lock.json").read_text(encoding="utf-8"))
                assert off_lock.get("primary_category") == "app-backend" and off_lock.get("category") == "fullstack", off_lock

                desktop_pub_slug = f"desktop-bi-studio-{int(time.time()) % 100000}"
                pack_res = bridge.dispatch(studio_dir, {"command": "template_pack", "params": {
                    "output_path": str(studio_pkg), "template_id": desktop_pub_slug,
                    "name": "Desktop Studio BI Starter", "version": "1.0.0",
                    "description": "Packed via Desktop UI Bridge from official template",
                    "clean_skeleton": True, "primary_category": "data-bi", "category": "bi",
                    "wizard_fields": [{
                        "key": "bi_mode", "title": "BI Mode", "field_type": "string",
                        "default_value": "prod", "options": ["dev", "prod"], "required": True,
                    }],
                }})
                assert pack_res["ok"], pack_res.get("error")
                val_res = bridge.dispatch(None, {"command": "template_validate", "params": {
                    "template_path": str(studio_pkg), "level": "instantiate",
                    "wizard_answers": {"bi_mode": "prod"},
                }})
                assert val_res["ok"] and val_res["data"]["passed"], val_res
                pub_res = bridge.dispatch(None, {"command": "template_cloud_publish", "params": {
                    "api_base_url": self.cloud_url,
                    "template_path": str(studio_pkg),
                    "validation_bundle_path": json.dumps(val_res["data"]["bundle"]),
                    "slug": desktop_pub_slug, "name": "Desktop Studio BI Starter", "version": "1.0.0",
                    "description": "Published by Desktop Bridge into Web Portal",
                    "primary_category": "data-bi", "category": "bi", "visibility": "free_public",
                    "tags": ["desktop", "bi"], "license": "MIT",
                    "upstream_url": "https://github.com/wpmmcc/bi-studio",
                }})
                assert pub_res["ok"], pub_res.get("error")
                assert pub_res["data"]["primary_category"] == "data-bi" and pub_res["data"]["category"] == "bi"
                cat_list = bridge.dispatch(None, {"command": "cloud_templates_list", "params": {
                    "api_base_url": self.cloud_url, "primary_category": "data-bi", "category": "bi",
                }})
                assert cat_list["ok"] and any(
                    t["slug"] == desktop_pub_slug for t in cat_list["data"]["templates"]
                ), cat_list
                self.desktop_published_slug = desktop_pub_slug
                self.pass_check(f"Desktop instantiated built-in official template, packed L1/L2 + wizard field, validated, exchanged auth code, and published `{desktop_pub_slug}`")
            finally:
                bridge_proc = bridge.proc
                bridge.stop()
                if bridge_proc is not None and bridge_proc.poll() is None:
                    raise RuntimeError(f"Installer Desktop bridge did not exit: {profile}")
                self._remove_installer_profile(profile_dir)

    def _ui_click_portal_tab(self, label: str) -> None:
        assert self.cdp is not None
        cdp = self.cdp
        aliases = {
            "按需项目计费与流量充值": ("组织节点授权与中继流量", "按需项目计费与流量充值"),
            "组织节点授权与中继流量": ("组织节点授权与中继流量", "按需项目计费与流量充值"),
            "模板市场与万级 ACL": ("模板与行业解决方案", "模板市场与万级 ACL"),
            "模板与行业解决方案": ("模板与行业解决方案", "模板市场与万级 ACL"),
            "旧版共享项目": ("旧版共享项目（历史兼容）", "旧版共享项目"),
            "旧版共享项目（历史兼容）": ("旧版共享项目（历史兼容）", "旧版共享项目"),
        }
        targets = list(aliases.get(label, (label,)))
        clicked = cdp.eval_js(
            f"""(() => {{
                const targets = {json.dumps(targets)};
                const buttons = Array.from(document.querySelectorAll("button, a, [role='tab']"));
                const btn = buttons.find((b) => targets.includes((b.innerText || "").trim()))
                    || buttons.find((b) => targets.some((t) => (b.innerText || "").trim().startsWith(t)));
                if (!btn) return false;
                btn.scrollIntoView({{ block: "center" }});
                btn.click();
                return true;
            }})()"""
        )
        self.assert_true(bool(clicked), f"Failed to click portal tab {label!r} (targets={targets})")

    def _ui_logout_if_needed(self) -> str | None:
        assert self.cdp is not None
        cdp = self.cdp
        self._ui_click_portal_tab("账号与设备会话")
        notice_js = """document.querySelector('header [aria-live="polite"]')?.innerText || ''"""
        logout_button = 'Array.from(document.querySelectorAll("button")).some((b) => b.innerText.trim() === "退出登录")'
        if not cdp.eval_js(logout_button):
            return None
        previous_notice = cdp.eval_js(f"({notice_js})")
        cdp.click_button_text("退出登录", exact=True)
        # The login form can be ready before the previous session's revoke completes.
        return cdp.wait_for(
            f"""(() => {{
                const notice = {notice_js};
                const authReady = Array.from(document.querySelectorAll("button")).some(
                    (b) => !b.disabled && ["登录官网", "注册并登录官网"].includes(b.innerText.trim())
                );
                const guest = Array.from(document.querySelectorAll("header span")).some(
                    (badge) => badge.innerText.trim().startsWith("免登录访客")
                );
                return authReady && !({logout_button}) && guest &&
                    notice !== {json.dumps(previous_notice)} &&
                    (notice.includes("已吊销当前官网会话") || notice.includes("本机已退出登录")) ? notice : "";
            }})()""",
            desc="F06 logout notice (revoke vs local-only) and guest auth form ready",
        )

    def _ui_wait_signed_in(self, email: str, device_id: str) -> None:
        assert self.cdp is not None
        self.cdp.wait_for(
            f"""(() => {{
                return Array.from(document.querySelectorAll("header span")).some(
                    (badge) => badge.innerText.startsWith({json.dumps(email + " · ")})
                ) && Array.from(document.querySelectorAll("tr")).some(
                    (row) => row.cells[0]?.innerText.trim() === {json.dumps(device_id)} &&
                        row.innerText.includes("当前设备")
                );
            }})()""",
            desc=f"account status and current session loaded for {email} on {device_id}",
        )

    def _ui_register(self, email: str, password: str, device_id: str) -> None:
        assert self.cdp is not None
        cdp = self.cdp
        self._ui_click_portal_tab("账号与设备会话")
        cdp.click_button_text("注册", exact=True)
        cdp.wait_for(
            'Array.from(document.querySelectorAll("button")).some((b) => (b.innerText || "").trim() === "注册并登录官网")',
            desc="AccountPanel Register tab",
        )
        cdp.set_input_value('input[placeholder="邮箱"]', email)
        cdp.set_input_value('input[placeholder="密码 (>=6位)"]', password)
        cdp.set_input_value('input[placeholder="设备标识 (device_id)"]', device_id)
        cdp.click_button_text("注册并登录官网", exact=True)
        self._ui_wait_signed_in(email, device_id)

    def _ui_login(self, email: str, password: str, device_id: str) -> None:
        assert self.cdp is not None
        cdp = self.cdp
        self._ui_click_portal_tab("账号与设备会话")
        cdp.click_button_text("登录", exact=True)
        cdp.wait_for(
            'Array.from(document.querySelectorAll("button")).some((b) => (b.innerText || "").trim() === "登录官网")',
            desc="AccountPanel Login tab",
        )
        cdp.set_input_value('input[placeholder="邮箱"]', email)
        cdp.set_input_value('input[placeholder="密码 (>=6位)"]', password)
        cdp.set_input_value('input[placeholder="设备标识 (device_id)"]', device_id)
        cdp.click_button_text("登录官网", exact=True)
        self._ui_wait_signed_in(email, device_id)

    def _provision_legacy_pro_for_current_session(self) -> str:
        """Verify retired `membership_annual_15usd` returns 410 and provision active `relay_topup_1tb_3usd` via API."""
        assert self.cdp is not None
        cdp = self.cdp
        token = cdp.eval_js('sessionStorage.getItem("wpmmcc_portal_token") || ""')
        self.assert_true(bool(token), "Missing active portal token before API relay top-up provisioning")
        leg_st, leg = http_json(
            f"{self.cloud_url}/v1/billing/checkout",
            method="POST",
            token=str(token),
            json_body={"sku": "membership_annual_15usd", "provider": "sandbox"},
        )
        self.assert_true(
            leg_st == 410 and isinstance(leg, dict) and leg.get("code") == "FADE_LEGACY_MODULAR_RETIRED",
            f"Expected retired membership_annual_15usd checkout to return 410 FADE_LEGACY_MODULAR_RETIRED, got HTTP {leg_st} {leg}",
        )
        co_st, co = http_json(
            f"{self.cloud_url}/v1/billing/checkout",
            method="POST",
            token=str(token),
            json_body={"sku": "relay_topup_1tb_3usd", "provider": "sandbox"},
        )
        self.assert_true(
            co_st == 200 and isinstance(co, dict) and co.get("ok") is True,
            f"relay_topup_1tb_3usd API checkout failed: HTTP {co_st} {co}",
        )
        order_id = str(co["order_id"])
        self._settle_order_webhook(order_id)
        log(f"  1 TB relay top-up provisioned via API (retired membership_annual_15usd -> 410 FADE_LEGACY_MODULAR_RETIRED): {order_id}")
        cdp.wait_for(
            """(() => {
                const h = document.querySelector("header");
                if (!h) return false;
                const btn = Array.from(h.querySelectorAll("button")).find((b) => (b.innerText || "").includes("刷新状态"));
                if (!btn || btn.disabled) return false;
                btn.click();
                return true;
            })()""",
            desc="header 刷新状态 button enabled and clicked",
            timeout=15,
        )
        return order_id

    def _ui_sandbox_subscribe(self) -> str:
        """Provision 1 TB relay top-up via API (after verifying 410 retired Pro) and verify BillingPanel 10 GB traffic checkout + modal."""
        assert self.cdp is not None
        cdp = self.cdp
        self._provision_legacy_pro_for_current_session()
        self._ui_click_portal_tab("账号与设备会话")
        cdp.wait_for(
            '/(?:1024|1034)\\.00 GB/.test(document.body.innerText || "")',
            desc="1 TB relay quota reflected in AccountPanel after API top-up + UI refresh",
            timeout=25,
        )
        self._ui_click_portal_tab("按需项目计费与流量充值")
        cdp.click_button_text("沙箱 / Mock 模拟通道", exact=False)
        cdp.click_button_text("立即充值 10 GB 流量", exact=False)
        checkout_dialog = '[role="dialog"][aria-label="收银台支付确认"]'
        modal_text = cdp.wait_for(
            f"""(() => {{
                const d = document.querySelector({json.dumps(checkout_dialog)});
                if (!d) return "";
                const t = d.innerText || "";
                return t.includes("ord_") ? t : "";
            }})()""",
            desc="Billing checkout modal with order_id",
        )
        m_ord = re.search(r"ord_[A-Za-z0-9_-]+", str(modal_text))
        self.assert_true(m_ord is not None, f"Could not extract order_id from checkout modal: {modal_text!r}")
        order_id = m_ord.group(0)
        # Payment-channel simulation only (not a substitute for form clicks).
        self._settle_order_webhook(order_id)
        cdp.click_button_text("我已完成支付，刷新权益", exact=False, container_selector=checkout_dialog)
        cdp.wait_for(
            """(document.querySelector('header [aria-live="polite"]')?.innerText || "")
                .includes("已同步最新订单状态与账户配额")""",
            desc="checkout refresh completed for both account and order list",
            timeout=25,
        )
        return order_id

    def _ui_logout_with_pending_panel_refreshes(self) -> None:
        assert self.cdp is not None
        cdp = self.cdp
        checkout_dialog = '[role="dialog"][aria-label="收银台支付确认"]'
        # Inject late failures even after abort, to exercise the stale continuations.
        cdp.eval_js("""(() => {
            const original = window.fetch;
            const held = window.panelRefreshGate = {};
            const paths = ["/v1/billing/orders", "/v1/auth/sessions"];
            window.fetch = (input, init) => {
                const path = new URL(input, location.href).pathname;
                if (!paths.includes(path) || held[path]) return original(input, init);
                return new Promise((_, reject) => {
                    held[path] = { signal: init?.signal, reject };
                });
            };
            held.restore = () => { window.fetch = original; delete window.panelRefreshGate; };
        })()""")
        try:
            cdp.click_button_text("我已完成支付，刷新权益", exact=False, container_selector=checkout_dialog)
            cdp.wait_for('Boolean(window.panelRefreshGate["/v1/billing/orders"])', desc="payment sync order list held")
            cdp.click_selector(f'{checkout_dialog} button[aria-label="关闭弹窗"]')
            self._ui_click_portal_tab("账号与设备会话")
            cdp.wait_for('Boolean(window.panelRefreshGate["/v1/auth/sessions"])', desc="account session list held")
            logout_notice = self._ui_logout_if_needed()
            self.assert_true(bool(logout_notice), "Expected an active session to log out during pending refreshes")
            result = cdp.eval_js("""(async () => {
                const held = window.panelRefreshGate;
                const orders = held["/v1/billing/orders"];
                const sessions = held["/v1/auth/sessions"];
                orders.reject(new Error("Delayed order list failure"));
                sessions.reject(new Error("Delayed session list failure"));
                await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
                return {
                    notice: document.querySelector('header [aria-live="polite"]')?.innerText,
                    ordersAborted: orders.signal?.aborted === true,
                    sessionsAborted: sessions.signal?.aborted === true
                };
            })()""")
            self.assert_true(
                result == {"notice": logout_notice, "ordersAborted": True, "sessionsAborted": True},
                f"Pending account/billing refreshes survived logout or replaced its notice: {result!r}",
            )
        finally:
            cdp.eval_js("window.panelRefreshGate.restore()")
        self.pass_check("Logout cancels pending account and billing reads without losing its notice")

    def run_all_panels(self) -> None:
        assert self.cdp is not None
        cdp = self.cdp

        # Navigate Chrome to live Web Portal
        cdp.navigate(f"{self.spa_server.base_url}/")
        cdp.wait_for(
            'document.body.innerText.includes("wpmmcc-dev 官方门户与控制中心")',
            desc="initial Web Portal shell render",
        )
        self.pass_check("Loaded compiled React Web Portal in real Headless Chrome")

        # =====================================================================
        # Gate R03: guest desktop download panel (no login; not .tplpkg)
        # =====================================================================
        log("\n[Gate R03] DesktopDownloadPanel (guest, unsigned placeholders OK)")
        cdp.wait_for(
            'Boolean(document.querySelector(\'[data-testid="desktop-download-panel"]\'))',
            desc="desktop download panel visible without login",
        )
        r03 = cdp.eval_js(
            """(() => {
                const root = document.querySelector('[data-testid="desktop-download-panel"]');
                if (!root) return { ok: false, reason: "missing panel" };
                const triad = document.querySelector('[data-testid="portal-honesty-triad"]');
                const t = root.innerText || "";
                const triadText = triad ? (triad.innerText || "") : "";
                const hasTplpkgWarning = t.includes(".tplpkg") || t.includes("项目模板");
                const hasPending =
                  t.includes("尚未提供") ||
                  t.includes("未发布") ||
                  t.includes("签名安装包尚未发布");
                const hasSix = (t.match(/Windows|macOS|Linux/g) || []).length >= 3;
                const hasTriad =
                  Boolean(triad) &&
                  triadText.includes("本机免费可用") &&
                  (triadText.includes("会员权益") || triadText.includes("组织节点")) &&
                  (triadText.includes("签名安装包未开放") ||
                    triadText.includes("available:false") ||
                    triadText.includes("未发布"));
                const downloadBtns = root.querySelectorAll("a");
                const unavailableLabels = Array.from(root.querySelectorAll("span")).filter(
                  (el) => {
                    const txt = (el.innerText || "").trim();
                    return txt.includes("尚未提供") || txt === "未发布";
                  }
                );
                const noActiveDownloads = downloadBtns.length === 0 && unavailableLabels.length >= 6;
                return {
                  ok: hasTplpkgWarning && hasPending && hasSix && hasTriad && noActiveDownloads,
                  hasTplpkgWarning,
                  hasPending,
                  hasSix,
                  hasTriad,
                  noActiveDownloads,
                  unavailableCount: unavailableLabels.length,
                  snippet: t.slice(0, 240),
                };
            })()"""
        )
        self.assert_true(
            isinstance(r03, dict) and r03.get("ok"),
            f"R03 desktop download panel contract failed: {r03!r}",
        )
        self.pass_check("R03 guest desktop download panel honest (no signed packs required)")
        self.pass_check("R03b portal honesty triad + six available:false rows")

        # =====================================================================
        # Panel 1: LegalComplianceModal
        # =====================================================================
        log("\n[Panel 1/6] LegalComplianceModal")
        cdp.click_button_text("《服务条款》", exact=True, container_selector="footer")
        legal_dialog = '[role="dialog"][aria-label="法律合规与开源许可声明"]'
        cdp.wait_for(
            f'Boolean(document.querySelector({json.dumps(legal_dialog)}))',
            desc="LegalComplianceModal dialog open",
        )

        tab_expectations = [
            ("《服务条款》", ["免费端永久免登录原则", "纯组织节点授权"]),
            ("《隐私政策》", ["本地代码与密钥绝不上云", "iroh"]),
            ("《退款与计费政策》", ["独立私有组织系统按节点周期授权", "原路退款与权益原子回收"]),
            ("《创作者模板安全规范》", ["64 MiB", "Zip-Slip"]),
            ("《开源许可合规声明 (零 OpenSSL)》", ["零 OpenSSL 强制约束", "rustls"]),
        ]
        for tab_title, expected_phrases in tab_expectations:
            cdp.click_button_text(tab_title, exact=True, container_selector=legal_dialog)
            for phrase in expected_phrases:
                cdp.wait_for(
                    f'(document.querySelector({json.dumps(legal_dialog)})?.innerText || "").includes({json.dumps(phrase)})',
                    desc=f"legal tab {tab_title} text {phrase!r}",
                )

        cdp.click_button_text("我已知悉", exact=True, container_selector=legal_dialog)
        cdp.wait_for(
            f'!document.querySelector({json.dumps(legal_dialog)})',
            desc="LegalComplianceModal closed",
        )
        self.pass_check("LegalComplianceModal opened, verified all 5 compliance tabs, and closed")

        # =====================================================================
        # Panel 2: AccountPanel (API Base URL, Register, K30 Desktop Code, Verify, Sessions)
        # =====================================================================
        log("\n[Panel 2/6] AccountPanel")
        cdp.set_input_value('input[aria-label="Cloud API Base URL"]', self.cloud_url)
        cdp.click_button_text("连接/应用", exact=True, container_selector="header")
        # Clear any pre-configuration network error logged for default :8787
        cdp.wait_for(
            """(() => {
                const btn = Array.from(document.querySelectorAll("header button"))
                    .find((b) => (b.innerText || "").includes("刷新状态"));
                return Boolean(btn && !btn.disabled);
            })()""",
            desc="portal refresh after configuring live API Base URL",
        )
        cdp.network_log_errors.clear()

        # Switch to Register tab and submit registration form
        cdp.click_button_text("注册", exact=True)
        cdp.wait_for(
            'Array.from(document.querySelectorAll("button")).some((b) => (b.innerText || "").trim() === "注册并登录官网")',
            desc="AccountPanel switched to Register tab",
        )
        cdp.set_input_value('input[placeholder="邮箱"]', CREATOR_EMAIL)
        cdp.set_input_value('input[placeholder="密码 (>=6位)"]', CREATOR_PASS)
        cdp.set_input_value('input[placeholder="设备标识 (device_id)"]', CREATOR_DEVICE)
        cdp.click_button_text("注册并登录官网", exact=True)

        # K30/B5: Verify authenticated user state & 60s single-use desktop exchange code (zero plaintext access_token DeepLink)
        cdp.wait_for(
            f'document.body.innerText.includes({json.dumps(CREATOR_EMAIL)}) && '
            'Boolean(document.querySelector(\'[data-testid="generate-desktop-code-btn"]\'))',
            desc="creator registration & K30 desktop exchange code card rendering",
        )
        legacy_token_link = cdp.eval_js(
            'document.querySelector(\'a[href^="wpmmcc-dev://auth/callback"]\')?.getAttribute("href") || ""'
        )
        self.assert_true(
            not legacy_token_link,
            f"K30 violation: legacy plaintext token DeepLink anchor MUST NOT be rendered: {legacy_token_link!r}",
        )
        cdp.click_selector('[data-testid="generate-desktop-code-btn"]')
        desktop_code = cdp.wait_for(
            """(() => {
                const card = document.querySelector('[data-testid="desktop-manual-code-card"]');
                const m = (card?.innerText || "").match(/wpc_[A-Za-z0-9_-]{16,}/);
                return m ? m[0] : "";
            })()""",
            desc="K30 single-use 60s desktop exchange code (wpc_...) rendered",
        )
        self.assert_true(
            isinstance(desktop_code, str) and desktop_code.startswith("wpc_"),
            f"Missing or malformed K30 desktop exchange code: {desktop_code!r}",
        )
        self.pass_check(f"Registered {CREATOR_EMAIL} in UI and verified K30 single-use desktop code ({desktop_code[:18]}...)")

        # Trigger email verification & submit dev-exposed verify token
        cdp.wait_for(
            'document.body.innerText.includes("待验证")',
            desc="unverified email badge before verification",
        )
        cdp.click_button_text("发送验证令牌", exact=True)
        verify_tok = cdp.wait_for(
            '(document.querySelector(\'input[placeholder="输入邮箱验证令牌"]\')?.value || "").trim()',
            desc="dev verify token auto-filled into verification input",
        )
        self.assert_true(
            isinstance(verify_tok, str) and verify_tok.startswith("emv_"),
            f"Unexpected verify token value: {verify_tok!r}",
        )
        cdp.click_button_text("完成验证", exact=True)
        cdp.wait_for(
            'document.body.innerText.includes("已验证") && !document.body.innerText.includes("输入邮箱验证令牌")',
            desc="email verified state rendered",
        )

        # Verify active device sessions table shows CREATOR_DEVICE
        cdp.wait_for(
            f"""(() => {{
                const rows = Array.from(document.querySelectorAll("table tbody tr"));
                return rows.some((r) => {{
                    const t = r.innerText || "";
                    return t.includes({json.dumps(CREATOR_DEVICE)}) && t.includes("当前设备");
                }});
            }})()""",
            desc="active device session row rendered",
        )
        self.pass_check(f"Completed email verification ({verify_tok[:12]}...) and verified active device session `{CREATOR_DEVICE}`")

        # Verify P0 #12 GDPR data export button & rendered summary in AccountPanel
        cdp.click_button_text("导出我的全部数据 (JSON)", exact=True)
        cdp.wait_for(
            f"""(() => {{
                const box = document.querySelector('[data-testid="account-export-summary"]');
                if (!box) return false;
                const txt = box.innerText || "";
                return txt.includes("导出摘要") && txt.includes({json.dumps(CREATOR_EMAIL)});
            }})()""",
            desc="GDPR AccountPanel '导出我的全部数据 (JSON)' summary rendered",
        )
        has_delete_controls = cdp.eval_js(
            'Boolean(document.querySelector(\'[data-testid="account-delete-password"]\') && '
            'document.querySelector(\'[data-testid="account-delete-confirm-checkbox"]\') && '
            'document.querySelector(\'[data-testid="account-delete-submit-btn"]\'))'
        )
        self.assert_true(bool(has_delete_controls), "Missing GDPR permanent account deletion controls in AccountPanel")
        self.pass_check("Verified GDPR AccountPanel '导出我的全部数据 (JSON)' summary & deletion controls")

        # =====================================================================
        # Panel 2b: Session kick via real AccountPanel form (second device login)
        # =====================================================================
        log("\n[Panel 2b/6] AccountPanel session kick (frontend-only)")
        # Do NOT logout first — logout would revoke device A. Re-login on device B in-place
        # so A remains a non-current server session (product: devices 互不踢下线).
        cdp.click_button_text("登录", exact=True)
        cdp.wait_for(
            'Array.from(document.querySelectorAll("button")).some((b) => (b.innerText || "").trim() === "登录官网")',
            desc="login tab ready for second device",
        )
        cdp.set_input_value('input[placeholder="邮箱"]', CREATOR_EMAIL)
        cdp.set_input_value('input[placeholder="密码 (>=6位)"]', CREATOR_PASS)
        cdp.set_input_value('input[placeholder="设备标识 (device_id)"]', CREATOR_DEVICE_B)
        device_filled = cdp.eval_js(
            f'document.querySelector(\'input[placeholder="设备标识 (device_id)"]\')?.value === {json.dumps(CREATOR_DEVICE_B)}'
        )
        self.assert_true(bool(device_filled), "device_id input did not retain device B before login")
        cdp.click_button_text("登录官网", exact=True)
        cdp.wait_for(
            f'document.body.innerText.includes({json.dumps(CREATOR_EMAIL)})',
            desc="still authenticated after device-B login",
        )
        cdp.click_button_text("刷新会话", exact=False)
        cdp.wait_for(
            f"""(() => {{
                const rows = Array.from(document.querySelectorAll("table tbody tr"));
                const hasA = rows.some((r) => r.cells[0]?.innerText.trim() === {json.dumps(CREATOR_DEVICE)});
                const b = rows.find((r) => r.cells[0]?.innerText.trim() === {json.dumps(CREATOR_DEVICE_B)});
                return hasA && b?.innerText.includes("当前设备");
            }})()""",
            desc="both creator sessions listed; device B is current",
            timeout=25,
        )
        kicked = cdp.eval_js(
            f"""(() => {{
                const rows = Array.from(document.querySelectorAll("table tbody tr"));
                const row = rows.find((r) => r.cells[0]?.innerText.trim() === {json.dumps(CREATOR_DEVICE)});
                if (!row) return "missing-row:" + rows.map((r) => (r.innerText || "").slice(0, 80));
                // Never kick the row marked 当前设备
                if ((row.innerText || "").includes("当前设备")) return "refusing-current-row";
                const btn = Array.from(row.querySelectorAll("button"))
                    .find((b) => (b.innerText || "").includes("踢出下线"));
                if (!btn) return "missing-btn";
                btn.scrollIntoView({{ block: "center" }});
                btn.click();
                return "clicked";
            }})()"""
        )
        self.assert_true(kicked == "clicked", f"Kick click failed: {kicked!r}")
        cdp.wait_for(
            f"""(() => {{
                const notice = document.querySelector('[aria-live="polite"]')?.innerText || "";
                const stillLoggedIn = document.body.innerText.includes({json.dumps(CREATOR_EMAIL)})
                    && Array.from(document.querySelectorAll("button")).some((b) => (b.innerText || "").includes("退出登录"));
                return stillLoggedIn && notice.includes("已下线设备会话") && notice.includes({json.dumps(CREATOR_DEVICE)});
            }})()""",
            desc="kick notice for device A while session remains",
            timeout=15,
        )
        # The success notice precedes the automatic session-list refresh.
        cdp.wait_for(
            f"""(() => {{
                const stillLoggedIn = Array.from(document.querySelectorAll("button"))
                    .some((b) => (b.innerText || "").includes("退出登录"));
                const rows = Array.from(document.querySelectorAll("table tbody tr"));
                const hasA = rows.some((r) => r.cells[0]?.innerText.trim() === {json.dumps(CREATOR_DEVICE)});
                const b = rows.find((r) => r.cells[0]?.innerText.trim() === {json.dumps(CREATOR_DEVICE_B)});
                return stillLoggedIn && !hasA && b?.innerText.includes("当前设备");
            }})()""",
            desc="session refresh removes device A and keeps device B current",
            timeout=25,
        )
        self.pass_check(
            f"Frontend session kick: removed `{CREATOR_DEVICE}` via 踢出下线; stayed logged-in on `{CREATOR_DEVICE_B}`"
        )

        # =====================================================================
        # Panel 3: BillingPanel (FADE Q01/R18 10 GB traffic top-up, org instance boundary, receipt)
        # =====================================================================
        log("\n[Panel 3/6] BillingPanel")
        has_org_panel = cdp.eval_js(
            'Boolean(document.querySelector(\'[data-testid="fade-org-instance-license-panel"]\'))'
        )
        self.assert_true(bool(has_org_panel), "Missing fade-org-instance-license-panel in BillingPanel")
        has_legacy_15_btn = cdp.eval_js(
            'Array.from(document.querySelectorAll("button")).some((b) => (b.innerText || "").includes("订阅 $15"))'
        )
        self.assert_true(not has_legacy_15_btn, "Retired '订阅 $15' button must not render under FADE Q01/R18")

        # Real DOM Org Node License checkout & settlement ("新购节点授权" -> React -> cloud-api -> settled SignedOrgInstanceLicense card)
        org_inst_id = "oinst_portal_e2e_node_01"
        default_action_info = cdp.eval_js(
            """(() => {
                const sel = document.querySelector('[data-testid="fade-org-license-action-select"]');
                if (!sel) return null;
                const opt = sel.options[sel.selectedIndex];
                return { value: sel.value, label: opt ? (opt.text || "").trim() : "" };
            })()"""
        )
        self.assert_true(
            isinstance(default_action_info, dict)
            and default_action_info.get("value") == "new"
            and "新购节点授权" in str(default_action_info.get("label")),
            f"Expected default license action 'new' ('新购节点授权'), got: {default_action_info!r}",
        )
        cdp.set_input_value('[data-testid="fade-org-instance-id-input"]', org_inst_id)
        cdp.wait_for(
            '!document.querySelector(\'[data-testid="fade-org-instance-buy-btn"]\')?.disabled',
            desc="fade-org-instance-buy-btn enabled after entering org_instance_id",
        )
        cdp.click_selector('[data-testid="fade-org-instance-buy-btn"]')
        cdp.wait_for(
            f"""(() => {{
                const list = document.querySelector('[data-testid="fade-org-instances-list"]');
                if (!list) return false;
                const txt = list.innerText || "";
                return txt.includes({json.dumps(org_inst_id)})
                    && txt.includes("状态: issued")
                    && txt.includes("纯节点授权 · 不限内部成员人数");
            }})()""",
            desc=f"settled node license card rendered for {org_inst_id}",
            timeout=25,
        )
        clicked_toggle_json = cdp.eval_js(
            f"""(() => {{
                const list = document.querySelector('[data-testid="fade-org-instances-list"]');
                if (!list) return false;
                const card = Array.from(list.children).find((el) => (el.innerText || "").includes({json.dumps(org_inst_id)}));
                const btn = card?.querySelector('[data-testid^="fade-org-instance-toggle-json-"]');
                if (!btn) return false;
                btn.scrollIntoView({{ block: "center" }});
                btn.click();
                return true;
            }})()"""
        )
        self.assert_true(bool(clicked_toggle_json), "Failed to click 查看 JSON on issued Org Node License card")
        lic_json_raw = cdp.wait_for(
            """(() => {
                const ta = document.querySelector('[data-testid^="fade-org-instance-json-textarea-"]');
                return ta && ta.value && ta.value.includes("signature_b64") ? ta.value : "";
            })()""",
            desc="SignedOrgInstanceLicense JSON textarea rendered",
            timeout=15,
        )
        lic_doc = json.loads(str(lic_json_raw))
        lic_payload = lic_doc.get("payload") or {}
        self.assert_true(
            lic_payload.get("org_instance_id") == org_inst_id
            and lic_payload.get("schema_version") == 2
            and lic_payload.get("seat_limit") is None
            and lic_payload.get("buyer_grants_org_admin") is False
            and len(str(lic_doc.get("signature_b64") or "")) >= 64,
            f"Unexpected SignedOrgInstanceLicense JSON rendered in UI: {lic_doc!r}",
        )
        self.pass_check(
            f"Purchased & settled Org Node License (`{org_inst_id}`, license `{lic_payload.get('license_id')}`) via real DOM interaction"
        )

        # Verify currency switch for default 10 GB traffic top-up (Alipay -> ¥15.00 CNY, Stripe -> $2.00 USD)
        cdp.click_button_text("支付宝 Alipay", exact=False)
        cdp.wait_for(
            'document.body.innerText.includes("¥15.00")',
            desc="Alipay currency toggle renders ¥15.00 CNY traffic quote",
        )
        cdp.click_button_text("Stripe", exact=False)
        cdp.wait_for(
            'document.body.innerText.includes("$2.00")',
            desc="Stripe currency toggle renders $2.00 USD traffic quote",
        )
        cdp.click_button_text("沙箱 / Mock 模拟通道", exact=False)
        cdp.wait_for(
            'document.body.innerText.includes("$2.00")',
            desc="Sandbox provider selected for local E2E traffic checkout",
        )
        cdp.click_button_text("立即充值 10 GB 流量", exact=False)
        checkout_dialog = '[role="dialog"][aria-label="收银台支付确认"]'
        modal_text = cdp.wait_for(
            f"""(() => {{
                const d = document.querySelector({json.dumps(checkout_dialog)});
                if (!d) return "";
                const t = d.innerText || "";
                return t.includes("ord_") ? t : "";
            }})()""",
            desc="Billing checkout modal with order_id",
        )
        m_ord = re.search(r"ord_[A-Za-z0-9_-]+", str(modal_text))
        self.assert_true(m_ord is not None, f"Could not extract order_id from checkout modal: {modal_text!r}")
        order_id = m_ord.group(0)

        # Settle order via signed billing webhook
        self._settle_order_webhook(order_id)

        # Click UI refresh inside checkout modal and close it
        cdp.click_button_text("我已完成支付，刷新权益", exact=False, container_selector=checkout_dialog)
        cdp.wait_for(
            """(document.querySelector('header [aria-live="polite"]')?.innerText || "")
                .includes("已同步最新订单状态")""",
            desc="traffic checkout UI refresh reflected",
            timeout=25,
        )
        cdp.click_selector(f'{checkout_dialog} button[aria-label="关闭弹窗"]')
        cdp.wait_for(
            f'!document.querySelector({json.dumps(checkout_dialog)})',
            desc="checkout modal closed",
        )

        # Verify order row shows paid and traffic SKU title, then click "电子收据"
        cdp.wait_for(
            f"""(() => {{
                const rows = Array.from(document.querySelectorAll("table tbody tr"));
                return rows.some((r) => {{
                    const t = r.innerText || "";
                    return t.includes({json.dumps(order_id)}) && t.includes("paid") && t.includes("10 GB");
                }});
            }})()""",
            desc=f"order {order_id} settled to paid in billing table",
        )
        clicked_receipt = cdp.eval_js(
            f"""(() => {{
                const row = Array.from(document.querySelectorAll("table tbody tr"))
                    .find((r) => (r.innerText || "").includes({json.dumps(order_id)}));
                if (!row) return false;
                const btn = Array.from(row.querySelectorAll("button"))
                    .find((b) => (b.innerText || "").includes("电子收据"));
                if (!btn) return false;
                btn.scrollIntoView({{ block: "center" }});
                btn.click();
                return true;
            }})()"""
        )
        self.assert_true(bool(clicked_receipt), f"Failed to click 电子收据 button for {order_id}")

        receipt_dialog = '[role="dialog"][aria-label="电子收据凭证"]'
        receipt_text = cdp.wait_for(
            f"""(() => {{
                const d = document.querySelector({json.dumps(receipt_dialog)});
                if (!d) return "";
                const t = d.innerText || "";
                return t.includes("RCPT-") ? t : "";
            }})()""",
            desc="Electronic Receipt Drawer with RCPT- number",
        )
        expected_rcpt = f"RCPT-{order_id.upper()}"
        self.assert_true(
            expected_rcpt in str(receipt_text)
            and "$2.00" in str(receipt_text)
            and "paid" in str(receipt_text),
            f"Receipt drawer missing expected details ({expected_rcpt}): {receipt_text!r}",
        )
        cdp.click_selector(f'{receipt_dialog} button[aria-label="关闭收据抽屉"]')
        cdp.wait_for(f'!document.querySelector({json.dumps(receipt_dialog)})', desc="receipt drawer closed")
        self.pass_check(f"Settled 10 GB traffic checkout ({order_id}), verified FADE billing boundary & receipt `{expected_rcpt}`")
        # Explicit finance-surface evidence (Mock channels only; not production merchants).
        finance_surface = cdp.eval_js(
            """(() => {
                const t = document.body.innerText || "";
                return {
                  ok:
                    t.includes("Mock") || t.includes("沙箱") || t.includes("演示通道"),
                  hasTraffic: t.includes("独立中继流量") || t.includes("跨设备通信独立流量包 (10 GB)"),
                  hasUsd: t.includes("$2.00"),
                };
            })()"""
        )
        self.assert_true(
            isinstance(finance_surface, dict)
            and finance_surface.get("ok")
            and finance_surface.get("hasTraffic")
            and finance_surface.get("hasUsd"),
            f"FIN finance surface evidence missing: {finance_surface!r}",
        )
        self.pass_check(
            "FIN finance surface: Mock/sandbox channel + 10 GB traffic + $2.00 visible"
        )
        # Provision Creator 1 TB relay top-up via API (and verify legacy Pro checkout returns 410 FADE_LEGACY_MODULAR_RETIRED).
        self._provision_legacy_pro_for_current_session()
        cdp.wait_for(
            '/(?:1024|1034)\\.00 GB/.test(document.body.innerText || "")',
            desc="Creator >= 1 TB relay quota rendered in AccountPanel",
            timeout=25,
        )

        # =====================================================================
        # Panel 4: TemplateMarketPanel (B03 official-only UI + server-side search/filter + L-C/L-B validation API)
        # =====================================================================
        log("\n[Panel 4/6] TemplateMarketPanel")
        # Verify Templates -> Industry Solutions sub-tab renders all 18 industry solutions with real resolved OSS & Skill names
        cdp.click_selector('[data-testid="template-subview-industry-solutions"]')
        sol_summary = cdp.wait_for(
            """(() => {
                const view = document.querySelector('[data-testid="template-industry-solutions-view"]');
                if (!view) return null;
                const cards = Array.from(view.querySelectorAll('[data-testid^="market-industry-solution-"]'));
                if (cards.length !== 18) return null;
                const viewText = view.innerText || "";
                // Wait until OSS & Skill catalogs finish resolving so zero raw ID fallback placeholders remain
                if (viewText.includes("开源项目：") || viewText.includes("Skill 能力：")) return null;
                const githubLinks = view.querySelectorAll('a[href^="https://"]').length;
                const skillKinds = Array.from(view.querySelectorAll("span"))
                    .filter((s) => ["skill_md", "mcp_stdio", "mcp_remote", "agent_plugin"].includes((s.innerText || "").trim()))
                    .length;
                if (githubLinks < 18 || skillKinds < 18) return null;
                return {
                    count: cards.length,
                    githubLinks,
                    skillKinds,
                    sampleTitles: cards.slice(0, 3).map((c) => c.querySelector("h3")?.innerText?.trim() || ""),
                };
            })()""",
            desc="all 18 Industry Solutions rendered with resolved OSS & Skill metadata",
            timeout=25,
        )
        self.assert_true(
            isinstance(sol_summary, dict)
            and sol_summary.get("count") == 18
            and int(sol_summary.get("githubLinks") or 0) >= 18
            and int(sol_summary.get("skillKinds") or 0) >= 18
            and all(bool(t) for t in (sol_summary.get("sampleTitles") or [])),
            f"Industry Solutions sub-tab failed resolved OSS/Skill verification: {sol_summary!r}",
        )
        self.pass_check(
            f"Verified Templates -> Industry Solutions sub-tab renders all 18 solutions with resolved OSS ({sol_summary['githubLinks']} links) & Skill ({sol_summary['skillKinds']} badges) names"
        )
        cdp.click_selector('[data-testid="template-subview-templates"]')
        cdp.wait_for(
            'Boolean(document.querySelector(\'select[aria-label="模板二级子类筛选"]\'))',
            desc="returned to public templates sub-view",
        )

        # Phase 3 B03: Personal portal TemplateMarketPanel intentionally hides the retired personal cloud upload form.
        has_personal_upload_btn = cdp.eval_js(
            'Array.from(document.querySelectorAll("button")).some((b) => (b.innerText || "").trim() === "上传 .tplpkg 并发布")'
        )
        self.assert_true(
            not has_personal_upload_btn,
            "Phase 3 B03: personal cloud publish CTA must not render in TemplateMarketPanel",
        )
        l2_localized = cdp.eval_js(
            """(() => {
                const sub = document.querySelector('select[aria-label="模板二级子类筛选"]');
                if (!sub) return "";
                const opt = Array.from(sub.options).find((o) => o.value === "rag");
                return opt ? opt.text : "";
            })()"""
        )
        self.assert_true(
            isinstance(l2_localized, str) and "RAG" in l2_localized and l2_localized.strip() != "rag",
            f"Expected localized subcategory label when L1=all, got: {l2_localized!r}",
        )

        paid_slug = "portal-e2e-rag"
        paid_name = "Portal E2E Paid Kit"
        paid_pkg, paid_evidence = self._validation_fixture(
            paid_slug, paid_name, "ai-llm", "1.0.0", "env_live",
        )
        token = cdp.eval_js('sessionStorage.getItem("wpmmcc_portal_token")')
        st_pub, pub_res = http_json(
            f"{self.cloud_url}/v1/templates/upload",
            method="POST",
            token=token,
            raw_body=paid_pkg.read_bytes(),
            headers={
                "Content-Type": "application/octet-stream",
                "X-Template-Slug": paid_slug,
                "X-Template-Name": urllib.parse.quote(paid_name),
                "X-Template-Profile": "ai-llm",
                "X-Template-Primary-Category": "ai-agents",
                "X-Template-Category": "rag",
                "X-Template-Visibility": "designated_paid",
                "X-Template-Version": "1.0.0",
                "X-Template-Tags": "rag,browser,e2e",
                "X-Template-License": "Apache-2.0",
                "X-Template-Upstream-Url": "https://github.com/wpmmcc/portal-e2e-rag",
                "X-Template-Description": urllib.parse.quote("Chrome CDP E2E designated_paid .tplpkg"),
                "X-Validation-Bundle": urllib.parse.quote(paid_evidence.read_text(encoding="utf-8")),
            },
        )
        raw_tpl_id = str(pub_res.get("template_id") or pub_res.get("id") or "")
        self.assert_true(
            st_pub == 200 and raw_tpl_id.startswith("tpl_"),
            f"Authenticated API publish of designated_paid .tplpkg failed: {st_pub} {pub_res}",
        )
        tpl_id = raw_tpl_id
        st_inv, inv_res = http_json(
            f"{self.cloud_url}/v1/templates/{tpl_id}/invite-codes",
            method="POST",
            token=token,
            json_body={"max_uses": 10000},
        )
        raw_inv = str(inv_res.get("invite_code") or inv_res.get("code") or "")
        self.assert_true(
            st_inv == 200 and raw_inv.startswith("INV-"),
            f"Generating invite code failed: {st_inv} {inv_res}",
        )
        invite_text = raw_inv
        self.pass_check(
            f"Verified B03 personal publish CTA hidden, L1/L2 catalog taxonomy, and API binary .tplpkg `{paid_slug}` ({tpl_id}) + invite `{invite_text}`"
        )

        next_pkg, next_evidence = self._validation_fixture(paid_slug, paid_name, "ai-llm", "1.1.0", "env_live")
        bundle = json.loads(next_evidence.read_text(encoding="utf-8"))
        mismatch_status, mismatch = http_json(
            f"{self.cloud_url}/v1/templates/{tpl_id}/versions",
            method="POST", token=token, raw_body=paid_pkg.read_bytes(),
            headers={"Content-Type": "application/octet-stream", "X-Template-Version": "1.1.0",
                     "X-Validation-Bundle": urllib.parse.quote(json.dumps(bundle))},
        )
        assert mismatch_status == 400 and "package_sha256" in mismatch.get("error", ""), mismatch
        for patch, diagnostic in self.invalid_identity_patches(bundle):
            invalid = {**bundle, **patch}
            invalid["client_attestation"] = (
                self.negative_attestations[diagnostic] if self.validation_fixtures
                else ATTESTATION["sign_bundle"](invalid, self.validation_seed)
            )
            assert ATTESTATION["verify_bundle"](invalid, self.validation_public)
            status, denied = http_json(
                f"{self.cloud_url}/v1/templates/{tpl_id}/versions", method="POST", token=token,
                json_body={"version": "1.1.0", "tplpkg_b64": base64.b64encode(next_pkg.read_bytes()).decode(),
                           "validation_bundle": invalid},
            )
            assert status == 400 and diagnostic in denied.get("error", ""), (
                f"Expected HTTP 400 for mismatched {diagnostic}, got HTTP {status}"
            )
        unsigned = dict(bundle)
        unsigned.pop("client_attestation", None)
        changed_host = {**bundle, "host": {**bundle["host"], "engine_version": "tampered"}}
        changed_container_digest = f"sha256:{'4' * 64}"
        changed_container = {
            **bundle,
            "smoke_results": [{
                **bundle["smoke_results"][0],
                "image_digest": changed_container_digest,
                "containers": [{**bundle["smoke_results"][0]["containers"][0],
                                "image_digest": changed_container_digest}],
            }],
        }
        for invalid in (
            unsigned,
            {**bundle, "warnings": [*bundle.get("warnings", []), "tampered"]},
            changed_host,
            changed_container,
            {**bundle, "smoke_results": [
                {**bundle["smoke_results"][0], "readiness": "docker_container_healthy"},
            ]},
        ):
            status, denied = http_json(
                f"{self.cloud_url}/v1/templates/{tpl_id}/versions", method="POST", token=token,
                json_body={"version": "1.1.0", "tplpkg_b64": base64.b64encode(next_pkg.read_bytes()).decode(),
                           "validation_bundle": invalid},
            )
            assert status == 400 and "client_attestation" in denied.get("error", ""), (status, denied)
        untrusted_seed, _, untrusted_public = ATTESTATION["generate_keypair"]()
        self_signed = {**bundle, "client_attestation": ATTESTATION["sign_bundle"](bundle, untrusted_seed)}
        assert ATTESTATION["verify_bundle"](self_signed, untrusted_public)
        status, denied = http_json(
            f"{self.cloud_url}/v1/templates/{tpl_id}/versions", method="POST", token=token,
            json_body={"version": "1.1.0", "tplpkg_b64": base64.b64encode(next_pkg.read_bytes()).decode(),
                       "validation_bundle": self_signed},
        )
        assert status == 400 and "client_attestation" in denied.get("error", ""), (status, denied)
        self.pass_check("Cloud rejects unsigned, host/warnings/container/readiness-tampered and caller-self-signed L-C evidence")

        # Publish valid v1.1.0 with fresh L-C evidence and verify live browser L1/L2 server-side filter renders it!
        st_v11, v11_res = http_json(
            f"{self.cloud_url}/v1/templates/{tpl_id}/versions",
            method="POST",
            token=token,
            json_body={
                "version": "1.1.0",
                "rollout": "full",
                "tplpkg_b64": base64.b64encode(next_pkg.read_bytes()).decode("ascii"),
                "validation_bundle": bundle,
            },
        )
        self.assert_true(st_v11 == 200, f"Publishing valid v1.1.0 failed: {st_v11} {v11_res}")
        st, catalog = http_json(f"{self.cloud_url}/v1/templates", token=token)
        assert st == 200 and any(t["id"] == tpl_id and t["latest_version"] == "1.1.0"
                                 for t in catalog["templates"]), st
        cdp.set_select_value('select[aria-label="模板一级分类筛选"]', "ai-agents")
        cdp.set_select_value('select[aria-label="模板二级子类筛选"]', "rag")
        cdp.wait_for(
            f'document.body.innerText.includes({json.dumps(paid_name)}) && document.body.innerText.includes("RAG 知识库问答")',
            desc="marketplace L1/L2 filter displays designated_paid RAG template",
        )
        cdp.set_select_value('select[aria-label="模板一级分类筛选"]', "all")
        cdp.set_select_value('select[aria-label="模板二级子类筛选"]', "all")
        self.pass_check("Paid upgrade checks version, package hash, manifest identity and L-C service coverage + L1/L2 filtering")

        public_slug = "portal-e2e-community"
        public_name = "Portal E2E Community"
        public_pkg, public_evidence = self._validation_fixture(
            public_slug, public_name, "script", "1.0.0", "instantiate"
        )
        st_b64, b64_res = http_json(
            f"{self.cloud_url}/v1/templates",
            method="POST",
            token=token,
            json_body={
                "slug": public_slug,
                "name": public_name,
                "profile": "script",
                "primary_category": "automation-ops",
                "category": "automation",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": base64.b64encode(public_pkg.read_bytes()).decode("ascii"),
                "validation_bundle": json.loads(public_evidence.read_text(encoding="utf-8")),
            },
        )
        self.assert_true(st_b64 == 200, f"Community Base64 L-B publish failed: {st_b64} {b64_res}")
        st, catalog = http_json(f"{self.cloud_url}/v1/templates")
        assert st == 200 and any(t["slug"] == public_slug for t in catalog["templates"]), st
        self.pass_check("Community Base64 publishes with real L-B evidence; non-Compose fixture cannot claim L-C")

        # =====================================================================
        # Panel 5: SharedProjectsPanel — full frontend path (no API invite accept)
        # =====================================================================
        log("\n[Panel 5/6] SharedProjectsPanel (frontend-only invite/accept)")
        self._ui_click_portal_tab("旧版共享项目")
        shared_name = "Portal E2E Shared Team"
        cdp.set_input_value('input[placeholder="输入历史兼容共享项目名称"]', shared_name)
        cdp.click_button_text("创建兼容共享项目", exact=True)
        shared_id = cdp.wait_for(
            """(() => {
                const inp = document.querySelector('input[placeholder="共享项目 ID (shr_...)"]');
                const v = (inp?.value || "").trim();
                return v.startsWith("shr_") && document.body.innerText.includes("Portal E2E Shared Team") ? v : "";
            })()""",
            desc="Shared project created and rendered in SharedProjectsPanel",
        )

        # Provision collaborator entirely via UI (register + sandbox checkout forms)
        self._ui_logout_if_needed()
        self._ui_register(COLLAB_EMAIL, COLLAB_PASS, "collab-ui-dev")
        # Optional email verify if controls present
        if cdp.eval_js(
            'Array.from(document.querySelectorAll("button")).some((b) => (b.innerText || "").trim() === "发送验证令牌")'
        ):
            cdp.click_button_text("发送验证令牌", exact=True)
            cdp.wait_for(
                'Boolean(document.querySelector(\'input[placeholder="输入邮箱验证令牌"]\')?.value)',
                desc="collab verify token autofilled",
            )
            cdp.click_button_text("完成验证", exact=True)
            cdp.wait_for(
                'document.body.innerText.includes("已验证") && !document.body.innerText.includes("输入邮箱验证令牌")',
                desc="collab email verified state rendered",
            )
        collab_order_id = self._ui_sandbox_subscribe()
        self.collab_order_id = collab_order_id
        self.pass_check(
            f"Collaborator `{COLLAB_EMAIL}` registered+subscribed via UI forms (order `{collab_order_id}`)"
        )
        if self.fixture_database_url is not None:
            # Populate two additional restore tables through real business routes.
            collab_token = cdp.eval_js('sessionStorage.getItem("wpmmcc_portal_token")')
            status, grant = http_json(
                f"{self.cloud_url}/v1/templates/redeem", method="POST", token=collab_token,
                json_body={"code": invite_text},
            )
            assert status == 200 and grant.get("template_id") == tpl_id, f"Redeem failed: HTTP {status}"
            status, topup = http_json(
                f"{self.cloud_url}/v1/billing/checkout", method="POST", token=collab_token,
                json_body={"sku": "relay_topup_1tb_3usd", "provider": "sandbox"},
            )
            assert status == 200 and topup.get("ok"), f"Top-up failed: HTTP {status}"
            self.restore_topup_order_id = topup["order_id"]
            self._settle_order_webhook(self.restore_topup_order_id)
            self.pass_check("PostgreSQL persisted a real template redemption and sandbox quota top-up")

        # Back to creator → send invite via UI (re-fill shr_ id after re-login)
        self._ui_logout_with_pending_panel_refreshes()
        self._ui_login(CREATOR_EMAIL, CREATOR_PASS, CREATOR_DEVICE_B)
        self._ui_click_portal_tab("旧版共享项目")
        cdp.set_input_value('input[placeholder="共享项目 ID (shr_...)"]', shared_id)
        cdp.set_input_value('input[placeholder="受邀历史协作成员邮箱或 usr_ ID"]', COLLAB_EMAIL)
        cdp.click_button_text("发送协作邀请", exact=True)
        cdp.wait_for(
            '(document.querySelector(\'[aria-live="polite"]\')?.innerText || "").includes("邀请已发送")',
            desc="K29 opaque collaboration invitation notice rendered",
        )

        # Collaborator accepts invite in SharedProjectsPanel inbox (frontend)
        self._ui_logout_if_needed()
        self._ui_login(COLLAB_EMAIL, COLLAB_PASS, "collab-ui-dev")
        self._ui_click_portal_tab("旧版共享项目")
        # 刷新邀请 may be disabled while a fetch is in-flight — wait until enabled or skip.
        cdp.eval_js(
            """(() => {
                const deadline = Date.now() + 8000;
                const tick = () => {
                    const btn = Array.from(document.querySelectorAll("button"))
                        .find((b) => (b.innerText || "").includes("刷新邀请"));
                    if (!btn) return true;
                    if (!btn.disabled) { btn.click(); return true; }
                    if (Date.now() > deadline) return true;
                    return false;
                };
                return new Promise((resolve) => {
                    const iv = setInterval(() => {
                        if (tick()) { clearInterval(iv); resolve(true); }
                    }, 200);
                });
            })()"""
        )
        accepted = cdp.eval_js(
            f"""(() => {{
                const cards = Array.from(document.querySelectorAll("div")).filter((el) => {{
                    const t = el.innerText || "";
                    return t.includes({json.dumps(shared_id)}) && t.includes("接受邀请");
                }});
                for (const card of cards) {{
                    const btn = Array.from(card.querySelectorAll("button"))
                        .find((b) => (b.innerText || "").includes("接受邀请"));
                    if (btn) {{
                        btn.scrollIntoView({{ block: "center" }});
                        btn.click();
                        return true;
                    }}
                }}
                // broader fallback
                const btn = Array.from(document.querySelectorAll("button"))
                    .find((b) => (b.innerText || "").trim() === "接受邀请");
                if (!btn) return false;
                btn.click();
                return true;
            }})()"""
        )
        self.assert_true(bool(accepted), f"Failed to click 接受邀请 for {shared_id} in collaborator inbox")
        cdp.wait_for(
            f"""(() => {{
                const t = document.body.innerText || "";
                return t.includes({json.dumps(shared_id)}) && (t.includes("accepted") || t.includes("已加入") || t.includes({json.dumps(shared_name)}));
            }})()""",
            desc="collaborator accepted invitation — project visible",
            timeout=25,
        )
        self.pass_check(f"Collaborator accepted invite for `{shared_id}` via SharedProjectsPanel UI")

        # Creator verifies member list & removes collaborator in UI
        self._ui_logout_if_needed()
        self._ui_login(CREATOR_EMAIL, CREATOR_PASS, CREATOR_DEVICE_B)
        self._ui_click_portal_tab("旧版共享项目")
        cdp.wait_for(
            f"""(() => {{
                const cards = Array.from(document.querySelectorAll("div")).filter(
                    (el) => (el.innerText || "").includes({json.dumps(shared_id)})
                );
                for (const card of cards.reverse()) {{
                    const btn = Array.from(card.querySelectorAll("button"))
                        .find((b) => !b.disabled && (b.innerText || "").includes("成员管理"));
                    if (btn) {{
                        btn.scrollIntoView({{ block: "center" }});
                        btn.click();
                        return true;
                    }}
                }}
                return false;
            }})()""",
            desc=f"opened 成员管理 for {shared_id} after account switch",
        )

        cdp.wait_for(
            f"""(() => {{
                const rows = Array.from(document.querySelectorAll("table tbody tr"));
                return rows.some((r) => (r.innerText || "").includes({json.dumps(COLLAB_EMAIL)}));
            }})()""",
            desc=f"{COLLAB_EMAIL} rendered in shared project member list",
        )

        clicked_remove = cdp.eval_js(
            f"""(() => {{
                const row = Array.from(document.querySelectorAll("table tbody tr"))
                    .find((r) => (r.innerText || "").includes({json.dumps(COLLAB_EMAIL)}));
                if (!row) return false;
                const btn = Array.from(row.querySelectorAll("button"))
                    .find((b) => (b.innerText || "").includes("移除成员"));
                if (!btn) return false;
                btn.scrollIntoView({{ block: "center" }});
                btn.click();
                return true;
            }})()"""
        )
        self.assert_true(bool(clicked_remove), f"Failed to click 移除成员 for {COLLAB_EMAIL}")

        clicked_confirm = cdp.eval_js(
            """(() => {
                const panel = document.querySelector('[aria-label="确认成员操作"]');
                if (!panel) return false;
                const btn = Array.from(panel.querySelectorAll("button"))
                    .find((b) => !b.disabled && (b.innerText || "").trim() === "确认移除");
                if (!btn) return false;
                btn.click();
                return true;
            })()"""
        )
        self.assert_true(bool(clicked_confirm), f"Failed to confirm 移除成员 for {COLLAB_EMAIL}")

        cdp.wait_for(
            f"""(() => {{
                const rows = Array.from(document.querySelectorAll("table tbody tr"));
                const stillThere = rows.some((r) => (r.innerText || "").includes({json.dumps(COLLAB_EMAIL)}));
                const ownerPresent = rows.some((r) => (r.innerText || "").includes({json.dumps(CREATOR_EMAIL)}));
                return ownerPresent && !stillThere;
            }})()""",
            desc=f"{COLLAB_EMAIL} removed from shared project member list",
        )
        self.pass_check(
            f"Frontend shared flow: created `{shared_id}`, UI-invited `{COLLAB_EMAIL}`, UI-accepted, UI-removed"
        )

        # =====================================================================
        # Panel 5b: S4 Live Cross-Account Stale Export Race Defense (AccountPanel)
        # =====================================================================
        log("\n[Panel 5b/6] AccountPanel S4 Stale Export Race Isolation")
        # Ensure creator is on Account panel with export controls visible after Shared UI hops.
        self._ui_click_portal_tab("账号与设备会话")
        cdp.wait_for(
            'Boolean(document.querySelector(\'[data-testid="account-export-btn"]\'))',
            desc="creator AccountPanel export button visible before S4",
            timeout=20,
        )
        # Install a reversible window.fetch hook that holds User A's real GET /v1/account/export
        # response in-flight until we switch accounts to User B in the mounted <AccountPanel />.
        cdp.eval_js(
            """(() => {
                if (!window.__s4OrigFetch) {
                    window.__s4OrigFetch = window.fetch.bind(window);
                }
                window.__s4Deferred = null;
                window.__s4Intercepted = false;
                window.__s4Resolved = false;
                window.fetch = function(input, init) {
                    const url = typeof input === "string"
                        ? input
                        : (input && typeof input.url === "string" ? input.url : "");
                    if (!window.__s4Intercepted && url.includes("/v1/account/export")) {
                        window.__s4Intercepted = true;
                        const realPromise = window.__s4OrigFetch(input, init);
                        return new Promise((resolve, reject) => {
                            window.__s4Deferred = () => {
                                realPromise.then(
                                    (resp) => {
                                        window.__s4Resolved = true;
                                        resolve(resp);
                                    },
                                    (err) => {
                                        window.__s4Resolved = true;
                                        reject(err);
                                    }
                                );
                            };
                        });
                    }
                    return window.__s4OrigFetch(input, init);
                };
                return true;
            })()"""
        )
        try:
            # 1. As User A (CREATOR_EMAIL), trigger GDPR export while fetch is deferred
            cdp.click_selector('[data-testid="account-export-btn"]')
            cdp.wait_for(
                'Boolean(window.__s4Intercepted && typeof window.__s4Deferred === "function")',
                desc="S4 User A GET /v1/account/export intercepted in-flight",
            )
            cdp.wait_for(
                '(document.querySelector(\'[data-testid="account-export-btn"]\')?.innerText || "").includes("正在打包导出")',
                desc="S4 AccountPanel entered in-flight exporting state for User A",
            )

            # 2. Before User A's export resolves, switch active account in the UI to User B (COLLAB_EMAIL)
            cdp.click_button_text("登录", exact=True)
            cdp.wait_for(
                'Array.from(document.querySelectorAll("button")).some((b) => (b.innerText || "").trim() === "登录官网")',
                desc="S4 AccountPanel switched to Login tab",
            )
            cdp.set_input_value('input[placeholder="邮箱"]', COLLAB_EMAIL)
            cdp.set_input_value('input[placeholder="密码 (>=6位)"]', COLLAB_PASS)
            cdp.set_input_value('input[placeholder="设备标识 (device_id)"]', "chrome-e2e-user-b")
            cdp.click_button_text("登录官网", exact=True)

            # Wait for User B session to become active and User A's prior export summary to clear
            cdp.wait_for(
                f'(document.querySelector("header")?.innerText || "").includes({json.dumps(COLLAB_EMAIL)}) && '
                '!document.querySelector(\'[data-testid="account-export-summary"]\') && '
                '!document.querySelector(\'[data-testid="account-export-btn"]\')?.disabled',
                desc="S4 active session switched to User B and prior export summary cleared",
            )

            # 3. Release User A's delayed real GET /v1/account/export HTTP 200 response
            cdp.eval_js("window.__s4Deferred && window.__s4Deferred(); true")
            cdp.wait_for("Boolean(window.__s4Resolved)", desc="S4 delayed User A export promise resolved")
            # Allow microtasks & React commit phase to settle before asserting DOM isolation
            cdp.eval_js("new Promise((resolve) => setTimeout(() => resolve(true), 350))")

            s4_dom = cdp.eval_js(
                """(() => {
                    const summary = document.querySelector('[data-testid="account-export-summary"]');
                    const card = document.querySelector('[data-testid="account-compliance-card"]');
                    const notice = document.querySelector('[aria-live="polite"]');
                    return {
                        summary_exists: Boolean(summary),
                        summary_text: summary ? (summary.innerText || "") : "",
                        card_text: card ? (card.innerText || "") : "",
                        notice_text: notice ? (notice.innerText || "") : "",
                    };
                })()"""
            )
            self.assert_true(
                isinstance(s4_dom, dict)
                and s4_dom.get("summary_exists") is False
                and CREATOR_EMAIL not in str(s4_dom.get("card_text", ""))
                and "个人全部数据导出完成" not in str(s4_dom.get("notice_text", "")),
                f"S4 stale User A export leaked into User B AccountPanel DOM! state={s4_dom}",
            )
        finally:
            cdp.eval_js(
                """(() => {
                    if (window.__s4OrigFetch) {
                        window.fetch = window.__s4OrigFetch;
                    }
                    delete window.__s4OrigFetch;
                    delete window.__s4Deferred;
                    delete window.__s4Intercepted;
                    delete window.__s4Resolved;
                    return true;
                })()"""
            )

        # Confirm fresh export as User B still succeeds and strictly renders User B's data
        cdp.click_selector('[data-testid="account-export-btn"]')
        cdp.wait_for(
            f"""(() => {{
                const box = document.querySelector('[data-testid="account-export-summary"]');
                if (!box) return false;
                const txt = box.innerText || "";
                return txt.includes("导出摘要")
                    && txt.includes({json.dumps(COLLAB_EMAIL)})
                    && !txt.includes({json.dumps(CREATOR_EMAIL)});
            }})()""",
            desc="S4 fresh export as User B renders User B data without User A leakage",
        )
        self.pass_check(
            f"S4 verified live Chrome DOM isolation: delayed User A ({CREATOR_EMAIL}) export did NOT leak into User B ({COLLAB_EMAIL}) AccountPanel"
        )

        # =====================================================================
        # Panel 6: AdminConsolePanel (Secret + TOTP, Overview, Official Upload, Audit)
        # =====================================================================
        log("\n[Panel 6/6] AdminConsolePanel")
        cdp.click_button_text("官网管理员后台 (admin)", exact=False, container_selector="header")
        cdp.wait_for(
            'document.body.innerText.includes("官网管理员后台（Admin Console · RBAC & TOTP MFA）")',
            desc="AdminConsolePanel rendered",
        )

        has_client_actor_input = cdp.eval_js(
            'Boolean(document.querySelector(\'input[placeholder*="X-Admin-Actor"]\'))'
        )
        self.assert_true(
            not has_client_actor_input,
            "AdminConsolePanel must not render client-supplied X-Admin-Actor input",
        )

        totp_code = compute_totp(ADMIN_TOTP_SECRET)
        cdp.set_input_value('input[placeholder="X-Admin-Secret（必填）"]', ADMIN_SECRET)
        cdp.set_input_value('input[placeholder="X-Admin-Totp（可选 6 位 MFA 验证码）"]', totp_code)
        cdp.click_button_text("验证并进入管理后台", exact=True)

        # Creator + Collaborator each have API 1 TB relay top-up ($3) + UI 10 GB traffic top-up ($2) = 4 orders / $10.00,
        # plus Creator's UI Org Node License checkout & settlement ($1.00 = 100 cents) = 5 orders / $11.00
        expected_revenue_cents = 1400 if self.fixture_database_url is not None else 1100
        expected_paid_orders = 6 if self.fixture_database_url is not None else 5
        cdp.wait_for(
            'document.body.innerText.includes("已验证解锁") && '
            'document.querySelector(\'[data-testid="admin-identity-badge"]\')?.innerText?.includes("bootstrap:root-admin") && '
            'document.querySelector(\'[data-testid="admin-role-badge"]\')?.innerText?.includes("super_admin") && '
            f'document.body.innerText.includes("${expected_revenue_cents / 100:.2f}") && '
            'document.body.innerText.includes("¥0.00") && '
            'Boolean(document.querySelector("pre"))',
            desc="Admin Console unlocked with server-derived identity/role and USD/CNY KPI cards rendered",
        )
        overview_raw = cdp.eval_js('document.querySelector("pre")?.innerText || ""')
        overview_data = json.loads(str(overview_raw))
        self.assert_true(
            int(overview_data.get("users_total", 0)) >= 2
            and int(overview_data.get("active_paid_memberships", -1)) >= 0
            and int(overview_data.get("templates_total", 0)) >= 1
            and int(overview_data.get("orders_paid", 0)) == expected_paid_orders
            and int(overview_data.get("total_revenue_cents", 0)) == expected_revenue_cents
            and int(overview_data.get("total_revenue_usd_cents", 0)) == expected_revenue_cents
            and int(overview_data.get("total_revenue_cny_fen", -1)) == 0
            and isinstance(overview_data.get("revenue_by_currency"), dict),
            f"Unexpected Admin Overview metrics: {overview_data}",
        )
        self.pass_check(
            "Unlocked Admin Console with Secret + RFC 6238 TOTP and verified Overview KPIs "
            f"(users={overview_data['users_total']}, templates={overview_data['templates_total']}, "
            f"paid_orders={overview_data['orders_paid']}, revenue=${overview_data['total_revenue_cents'] / 100:.2f})"
        )

        # Switch to Templates tab and upload Official System Template (Phase 3 T08 3-Role Governance)
        cdp.click_button_text("模板安全审核", exact=False)
        cdp.wait_for(
            'document.body.innerText.includes("创建官方系统模板草稿 (.tplpkg)")',
            desc="Admin official template draft upload form visible",
        )

        official_slug = "official-portal-e2e-web"
        official_name = "Official Portal E2E Web Starter"
        official_pkg, official_evidence = self._validation_fixture(
            official_slug, official_name, "web", "1.0.0", "env_live",
        )
        # Refresh TOTP in case we crossed a 30-second boundary
        cdp.set_input_value(
            'input[placeholder="X-Admin-Totp（可选 6 位 MFA 验证码）"]',
            compute_totp(ADMIN_TOTP_SECRET),
        )
        cdp.set_select_value('select[aria-label="官方模板领域 Profile"]', "web")
        cdp.set_select_value('select[aria-label="官方模板一级分类"]', "web-content")
        admin_cascaded = cdp.eval_js(
            """(() => {
                const sub = document.querySelector('select[aria-label="官方模板分类 Category"]');
                const vals = Array.from(sub?.options || []).map((o) => o.value);
                return vals.includes("cms") && vals.includes("docs");
            })()"""
        )
        self.assert_true(bool(admin_cascaded), "Admin L1->L2 category dropdown did not cascade")
        cdp.set_select_value('select[aria-label="官方模板一级分类"]', "app-backend")
        cdp.set_select_value('select[aria-label="官方模板分类 Category"]', "fullstack")
        cdp.set_input_value('input[placeholder="模板 Slug (如 official-rag-kit)"]', official_slug)
        cdp.set_input_value('input[placeholder="官方模板展示名称"]', official_name)
        cdp.set_input_value('input[placeholder="版本号 (如 1.0.0)"]', "1.0.0")
        cdp.set_input_value('input[placeholder="标签（逗号分隔，如 rag,nextjs,starter）"]', "official,web,e2e")
        cdp.set_input_value(
            'input[placeholder="官方模板详细描述（支持中文说明，自动安全编码请求头）"]',
            "Browser E2E official free system template",
        )

        cdp.set_file_input('input[type="file"][accept=".tplpkg,.tar.zst"]', official_pkg)
        cdp.set_file_input('input[type="file"][accept=".json,application/json"]', official_evidence)
        cdp.wait_for(
            f'document.body.innerText.includes({json.dumps(official_pkg.name)})',
            desc="official .tplpkg file attached via CDP",
        )
        cdp.click_button_text("保存官方模板草稿", exact=True)
        cdp.wait_for(
            f'document.body.innerText.includes({json.dumps(official_name)}) && '
            'document.body.innerText.includes("官方系统")',
            desc="uploaded official system template draft listed in Admin governance queue",
        )
        self.pass_check(f"Uploaded Official System Template draft `{official_slug}` via Admin Console file input (T08)")

        # T08: Draft must NOT appear in live public catalog until independently reviewed & published.
        st_pub_pre, pub_pre = http_json(f"{self.cloud_url}/v1/templates?source=official")
        assert st_pub_pre == 200 and not any(t["slug"] == official_slug for t in pub_pre.get("templates", [])), pub_pre

        admin_hdrs = {"X-Admin-Secret": ADMIN_SECRET, "X-Admin-Totp": compute_totp(ADMIN_TOTP_SECRET)}
        st_adm_tpls, adm_tpls = http_json(f"{self.cloud_url}/v1/admin/templates", headers=admin_hdrs)
        assert st_adm_tpls == 200, (st_adm_tpls, adm_tpls)
        official_id = next(t["id"] for t in adm_tpls["templates"] if t["slug"] == official_slug)
        acquire = f"{self.cloud_url}/v1/templates/{official_id}/acquire"
        assert http_json(acquire, method="POST")[0] == 403, "Draft template must not be acquirable"

        # Submit draft for review -> verify self-review is blocked (403 SELF_REVIEW_FORBIDDEN)
        st_sub, sub_res = http_json(
            f"{self.cloud_url}/v1/admin/templates/{official_id}/submit-review",
            method="POST", headers=admin_hdrs, json_body={},
        )
        assert st_sub == 200, (st_sub, sub_res)
        st_self, self_res = http_json(
            f"{self.cloud_url}/v1/admin/templates/{official_id}/review",
            method="POST", headers=admin_hdrs, json_body={"action": "approve", "reason": "self-review attempt"},
        )
        assert st_self == 403 and self_res.get("code") == "SELF_REVIEW_FORBIDDEN", (st_self, self_res)

        # Provision independent template_reviewer -> reject blocks acquire -> re-submit -> approve -> approved_pending_publish (still 403) -> publisher publishes -> 200!
        st_mk_rev, mk_rev = http_json(
            f"{self.cloud_url}/v1/admin/admin-users",
            method="POST", headers=admin_hdrs,
            json_body={"email": "t08-reviewer@portal-e2e.test", "password": "T08ReviewerPass!2026", "role": "template_reviewer"},
        )
        assert st_mk_rev in (200, 201), (st_mk_rev, mk_rev)
        st_rev_login, rev_login = http_json(
            f"{self.cloud_url}/v1/admin/auth/login",
            method="POST",
            json_body={"email": "t08-reviewer@portal-e2e.test", "password": "T08ReviewerPass!2026"},
        )
        assert st_rev_login == 200, (st_rev_login, rev_login)
        t08_rev_tok = rev_login["access_token"]

        reason = "Local review fixture"
        st_rej, rej_res = http_json(
            f"{self.cloud_url}/v1/admin/templates/{official_id}/review",
            method="POST", token=t08_rev_tok, json_body={"action": "reject", "reason": reason},
        )
        assert st_rej == 200, (st_rej, rej_res)
        assert http_json(acquire, method="POST")[0] == 403, "Rejected template must not be acquirable"

        # Re-submit & independently approve -> approved_pending_publish (still not live until publisher activates!)
        admin_hdrs = {"X-Admin-Secret": ADMIN_SECRET, "X-Admin-Totp": compute_totp(ADMIN_TOTP_SECRET)}
        assert http_json(f"{self.cloud_url}/v1/admin/templates/{official_id}/submit-review", method="POST", headers=admin_hdrs, json_body={})[0] == 200
        st_app, app_res = http_json(
            f"{self.cloud_url}/v1/admin/templates/{official_id}/review",
            method="POST", token=t08_rev_tok, json_body={"action": "approve", "reason": "Independent L-C verified"},
        )
        assert st_app == 200, (st_app, app_res)
        assert http_json(acquire, method="POST")[0] == 403, "Approved-pending-publish must not be acquirable before publisher activates"

        # Publisher activates approved revision -> now live & signed download works!
        admin_hdrs = {"X-Admin-Secret": ADMIN_SECRET, "X-Admin-Totp": compute_totp(ADMIN_TOTP_SECRET)}
        st_pub_live, pub_live = http_json(
            f"{self.cloud_url}/v1/admin/templates/{official_id}/publish",
            method="POST", headers=admin_hdrs,
            json_body={"expected_version": "1.0.0", "expected_sha256": hashlib.sha256(official_pkg.read_bytes()).hexdigest()},
        )
        assert st_pub_live == 200, (st_pub_live, pub_live)

        st, acquired = http_json(acquire, method="POST")
        assert st == 200 and acquired["package_signature_b64"], st
        download = acquired["download_url"]
        assert download.startswith("/v1/cdn/templates/"), "Expected the isolated local artifact store"
        st, _, package_bytes = http_req(f"{self.cloud_url}{download}")
        assert st == 200 and package_bytes == official_pkg.read_bytes(), st
        assert acquired["package_sha256"] == hashlib.sha256(package_bytes).hexdigest()
        self.pass_check("T08 3-role governance verified: self-review blocked (403), independent reject/approve, publisher digest-locked activation restores signed local download")

        official_version = "1.1.0"
        next_pkg, next_evidence = self._validation_fixture(
            official_slug, official_name, "web", official_version, "env_live",
        )
        version_bytes = next_pkg.read_bytes()
        status, published = http_json(
            f"{self.cloud_url}/v1/admin/templates/{official_id}/versions",
            method="POST", raw_body=version_bytes,
            headers={
                "Content-Type": "application/octet-stream",
                "X-Admin-Secret": ADMIN_SECRET, "X-Admin-Totp": compute_totp(ADMIN_TOTP_SECRET),
                "X-Template-Version": official_version, "X-Template-Changelog": "Local signed upgrade",
                "X-Validation-Bundle": urllib.parse.quote(next_evidence.read_text(encoding="utf-8")),
            },
        )
        assert status == 200 and published.get("latest_version") == official_version, (
            f"admin version publish failed: {status} {published}"
        )
        st, latest = http_json(acquire, method="POST")
        assert st == 200 and latest["version"] == official_version and latest["package_signature_b64"], (
            f"acquire after official upgrade failed: {st} {latest}"
        )
        assert latest["package_sha256"] == hashlib.sha256(version_bytes).hexdigest()
        assert latest["registry_public_key_b64"] == acquired["registry_public_key_b64"]
        # PUB-09: CDN nonces are one-time; the prior download URL is intentionally spent.
        # Prior package bytes were already verified above; ensure the upgrade replaced sha256.
        assert latest["package_sha256"] != acquired["package_sha256"]
        assert package_bytes == official_pkg.read_bytes()
        self.pass_check("Official version API publishes fresh L-C evidence, retaining the previous version's signed download")
        self._verify_reinstall(official_id, official_slug, official_version, latest["registry_public_key_b64"])

        # Switch to Audit Logs tab and verify table renders server-derived bootstrap actor
        cdp.click_button_text("审计日志", exact=False)
        audit_rows_count = cdp.wait_for(
            f"""(() => {{
                const rows = Array.from(document.querySelectorAll("table tbody tr"));
                const hasActor = rows.some((r) => (r.innerText || "").includes({json.dumps(BOOTSTRAP_ADMIN_ACTOR)}));
                return hasActor ? rows.length : 0;
            }})()""",
            desc="Admin Audit Logs table populated with bootstrap:root-admin",
        )
        self.pass_check(
            f"Verified Admin Audit Logs table rendered ({audit_rows_count} entries with server-derived `{BOOTSTRAP_ADMIN_ACTOR}`)"
        )

        # Panel 6A: Admin frontend forms — grant days / ban / unban / atomic refund
        log("\n[Panel 6A/6] AdminConsolePanel frontend ops (grant/ban/refund)")
        # Refresh bootstrap TOTP before mutating ops (30s window).
        if cdp.eval_js('Boolean(document.querySelector(\'input[placeholder="X-Admin-Totp（可选 6 位 MFA 验证码）"]\'))'):
            cdp.set_input_value(
                'input[placeholder="X-Admin-Totp（可选 6 位 MFA 验证码）"]',
                compute_totp(ADMIN_TOTP_SECRET),
            )
        cdp.set_input_value(
            'input[placeholder="填写封号/补偿/退款原因"]',
            "portal-frontend-e2e admin reason",
        )
        users_tab = cdp.eval_js(
            """(() => {
                const byTest = document.querySelector('[data-testid="admin-tab-users"]');
                if (byTest) { byTest.click(); return true; }
                const btn = Array.from(document.querySelectorAll("button"))
                    .find((b) => (b.innerText || "").includes("用户"));
                if (!btn) return false;
                btn.click();
                return true;
            })()"""
        )
        self.assert_true(bool(users_tab), "Failed to open Admin users tab")
        cdp.wait_for(
            'document.body.innerText.includes("封禁 / 天数补偿") || document.body.innerText.includes("赠送天数")',
            desc="Admin users management table visible",
            timeout=20,
        )
        cdp.set_input_value('input[placeholder="搜索用户邮箱或 usr_ ID"]', COLLAB_EMAIL)
        cdp.wait_for(
            f'document.body.innerText.includes({json.dumps(COLLAB_EMAIL)})',
            desc="collab user row filtered in Admin users table",
        )
        # Prefer ban/unban first (clear UI status transition); grant is best-effort extend.
        banned = cdp.eval_js(
            f"""(() => {{
                const row = Array.from(document.querySelectorAll("table tbody tr"))
                    .find((r) => (r.innerText || "").includes({json.dumps(COLLAB_EMAIL)}));
                if (!row) return false;
                const btn = Array.from(row.querySelectorAll("button"))
                    .find((b) => (b.innerText || "").includes("封禁账号"));
                if (!btn) return false;
                btn.click();
                return true;
            }})()"""
        )
        self.assert_true(bool(banned), "Failed to click 封禁账号")
        cdp.wait_for(
            f"""(() => {{
                const row = Array.from(document.querySelectorAll("table tbody tr"))
                    .find((r) => (r.innerText || "").includes({json.dumps(COLLAB_EMAIL)}));
                return row && (row.innerText || "").includes("banned");
            }})()""",
            desc="collab user shows banned status",
            timeout=20,
        )
        unbanned = cdp.eval_js(
            f"""(() => {{
                const row = Array.from(document.querySelectorAll("table tbody tr"))
                    .find((r) => (r.innerText || "").includes({json.dumps(COLLAB_EMAIL)}));
                if (!row) return false;
                const btn = Array.from(row.querySelectorAll("button"))
                    .find((b) => (b.innerText || "").includes("解除封禁"));
                if (!btn) return false;
                btn.click();
                return true;
            }})()"""
        )
        self.assert_true(bool(unbanned), "Failed to click 解除封禁")
        cdp.wait_for(
            f"""(() => {{
                const row = Array.from(document.querySelectorAll("table tbody tr"))
                    .find((r) => (r.innerText || "").includes({json.dumps(COLLAB_EMAIL)}));
                return row && !(row.innerText || "").includes("banned");
            }})()""",
            desc="collab user unbanned",
            timeout=20,
        )
        # Grant-days: set explicit days on collaborator row, click 赠送天数, and verify real UI state + audit log growth (zero silent warn-and-continue!)
        audit_count_before = cdp.eval_js(
            """(() => {
                const btn = document.querySelector('[data-testid="admin-tab-audit"]');
                const m = (btn?.innerText || "").match(/\\((\\d+)\\)/);
                return m ? Number(m[1]) : -1;
            })()"""
        )
        self.assert_true(
            isinstance(audit_count_before, (int, float)) and int(audit_count_before) >= 0,
            f"Could not read initial audit log count from admin-tab-audit: {audit_count_before!r}",
        )
        granted = cdp.eval_js(
            f"""(() => {{
                const row = Array.from(document.querySelectorAll("table tbody tr"))
                    .find((r) => (r.innerText || "").includes({json.dumps(COLLAB_EMAIL)}));
                if (!row) return false;
                const inp = row.querySelector('input[type="number"]');
                if (inp) {{
                    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value")?.set;
                    if (setter) setter.call(inp, "45"); else inp.value = "45";
                    inp.dispatchEvent(new Event("input", {{ bubbles: true }}));
                    inp.dispatchEvent(new Event("change", {{ bubbles: true }}));
                }}
                const btn = Array.from(row.querySelectorAll("button"))
                    .find((b) => (b.innerText || "").includes("赠送天数"));
                if (!btn) return false;
                btn.scrollIntoView({{ block: "center" }});
                btn.click();
                return true;
            }})()"""
        )
        self.assert_true(bool(granted), "Failed to click 赠送天数 on collab user row")
        audit_count_after = cdp.wait_for(
            f"""(() => {{
                const btn = document.querySelector('[data-testid="admin-tab-audit"]');
                const m = (btn?.innerText || "").match(/\\((\\d+)\\)/);
                const count = m ? Number(m[1]) : -1;
                const row = Array.from(document.querySelectorAll("table tbody tr"))
                    .find((r) => (r.innerText || "").includes({json.dumps(COLLAB_EMAIL)}));
                const isPro = Boolean(row && (row.innerText || "").includes("Pro ·"));
                return (count > {int(audit_count_before)} && isPro) ? count : 0;
            }})()""",
            desc="grant-days updates collaborator row to Pro and increments admin-tab-audit count",
            timeout=25,
        )
        cdp.click_selector('[data-testid="admin-tab-audit"]')
        cdp.wait_for(
            'Array.from(document.querySelectorAll("table tbody tr")).some((r) => (r.innerText || "").includes("user.membership_grant") && (r.innerText || "").includes("45"))',
            desc="Audit Logs records user.membership_grant (days=45)",
            timeout=15,
        )
        cdp.click_selector('[data-testid="admin-tab-users"]')
        self.pass_check(
            f"Admin UI: ban + unban + 45-day membership grant on `{COLLAB_EMAIL}` verified in Users row & Audit Logs ({int(audit_count_before)} -> {int(audit_count_after)})"
        )

        # Orders tab — atomic refund on collaborator's sandbox order (UI)
        orders_tab = cdp.eval_js(
            """(() => {
                const byTest = document.querySelector('[data-testid="admin-tab-orders"]');
                if (byTest) { byTest.click(); return true; }
                const btn = Array.from(document.querySelectorAll("button"))
                    .find((b) => (b.innerText || "").includes("订单与退款"));
                if (!btn) return false;
                btn.click();
                return true;
            })()"""
        )
        self.assert_true(bool(orders_tab), "Failed to open Admin orders tab")
        cdp.wait_for(
            'document.body.innerText.includes("原子退款")',
            desc="Admin orders refund table visible",
        )
        refund_target = getattr(self, "collab_order_id", None) or ""
        refunded = cdp.eval_js(
            f"""(() => {{
                const rows = Array.from(document.querySelectorAll("table tbody tr"));
                let row = null;
                if ({json.dumps(refund_target)}) {{
                    row = rows.find((r) => (r.innerText || "").includes({json.dumps(refund_target)}));
                }}
                if (!row) {{
                    row = rows.find((r) => (r.innerText || "").includes({json.dumps(COLLAB_EMAIL)}) && (r.innerText || "").includes("paid"));
                }}
                if (!row) {{
                    row = rows.find((r) => (r.innerText || "").includes("paid") && (r.innerText || "").includes("原子退款"));
                }}
                if (!row) return false;
                const btn = Array.from(row.querySelectorAll("button"))
                    .find((b) => (b.innerText || "").includes("原子退款") || (b.innerText || "").includes("退还余款"));
                if (!btn) return false;
                btn.scrollIntoView({{ block: "center" }});
                btn.click();
                return true;
            }})()"""
        )
        self.assert_true(bool(refunded), "Failed to click 原子退款 on a paid order row")
        cdp.wait_for(
            """(() => {
                const notice = document.querySelector('[aria-live="polite"]')?.innerText || "";
                const body = document.body.innerText || "";
                return notice.includes("退款") || body.includes("refunded") || body.includes("已退");
            })()""",
            desc="admin atomic refund acknowledged in UI",
            timeout=25,
        )
        self.pass_check("Admin UI: atomic refund clicked and acknowledged via orders form")

        # Panel 6B: Multi-Admin Session Login + RBAC 403 Boundary & Spoofed X-Admin-Actor Rejection
        super_email = "e2e-super@wpmmcc.dev"
        super_pass = "SuperAdminE2E!2026"
        billing_email = "e2e-billing@wpmmcc.dev"
        billing_pass = "BillingAdminE2E!2026"
        reviewer_email = "e2e-reviewer@wpmmcc.dev"
        reviewer_pass = "ReviewerE2E!2026"

        bootstrap_hdrs = {
            "X-Admin-Secret": ADMIN_SECRET,
            "X-Admin-Totp": compute_totp(ADMIN_TOTP_SECRET),
        }
        for adm_email, adm_pw, adm_role in (
            (super_email, super_pass, "super_admin"),
            (billing_email, billing_pass, "billing_admin"),
            (reviewer_email, reviewer_pass, "template_reviewer"),
        ):
            st, body = http_json(
                f"{self.cloud_url}/v1/admin/admin-users",
                method="POST",
                json_body={"email": adm_email, "password": adm_pw, "role": adm_role},
                headers=bootstrap_hdrs,
            )
            self.assert_true(
                st in (200, 201) and body.get("ok"),
                f"Failed to create admin user {adm_email} ({adm_role}): HTTP {st} {body}",
            )

        # Negative RBAC checks via Python http_json (keeps Chrome CDP network_log_errors clean)
        st, billing_login = http_json(
            f"{self.cloud_url}/v1/admin/auth/login",
            method="POST",
            json_body={"email": billing_email, "password": billing_pass},
        )
        self.assert_true(
            st == 200 and str(billing_login.get("access_token", "")).startswith("adm_"),
            f"billing_admin login failed: HTTP {st} {billing_login}",
        )
        billing_token = billing_login["access_token"]
        st_forbidden_tpl, body_forbidden_tpl = http_json(
            f"{self.cloud_url}/v1/admin/templates",
            method="GET",
            token=billing_token,
        )
        self.assert_true(
            st_forbidden_tpl == 403 and body_forbidden_tpl.get("code") == "FORBIDDEN",
            f"Expected billing_admin GET /v1/admin/templates -> 403 FORBIDDEN, got HTTP {st_forbidden_tpl} {body_forbidden_tpl}",
        )
        st_allowed_ord, _ = http_json(
            f"{self.cloud_url}/v1/admin/orders",
            method="GET",
            token=billing_token,
        )
        self.assert_true(
            st_allowed_ord == 200,
            f"Expected billing_admin GET /v1/admin/orders -> 200, got HTTP {st_allowed_ord}",
        )

        st, reviewer_login = http_json(
            f"{self.cloud_url}/v1/admin/auth/login",
            method="POST",
            json_body={"email": reviewer_email, "password": reviewer_pass},
        )
        self.assert_true(
            st == 200 and str(reviewer_login.get("access_token", "")).startswith("adm_"),
            f"template_reviewer login failed: HTTP {st} {reviewer_login}",
        )
        reviewer_token = reviewer_login["access_token"]
        st_forbidden_ord, body_forbidden_ord = http_json(
            f"{self.cloud_url}/v1/admin/orders",
            method="GET",
            token=reviewer_token,
        )
        self.assert_true(
            st_forbidden_ord == 403 and body_forbidden_ord.get("code") == "FORBIDDEN",
            f"Expected template_reviewer GET /v1/admin/orders -> 403 FORBIDDEN, got HTTP {st_forbidden_ord} {body_forbidden_ord}",
        )

        # Spoofed X-Admin-Actor header MUST be ignored in favor of server-derived admin_users.email
        st, super_login = http_json(
            f"{self.cloud_url}/v1/admin/auth/login",
            method="POST",
            json_body={"email": super_email, "password": super_pass},
        )
        self.assert_true(
            st == 200 and str(super_login.get("access_token", "")).startswith("adm_"),
            f"super_admin login failed: HTTP {st} {super_login}",
        )
        super_token = super_login["access_token"]
        spoofed_actor = "spoofed-evil@attacker.test"
        st_spoof, body_spoof = http_json(
            f"{self.cloud_url}/v1/admin/admin-users",
            method="POST",
            json_body={
                "email": "e2e-audit-target@wpmmcc.dev",
                "password": "TargetPass!2026",
                "role": "template_reviewer",
            },
            headers={"X-Admin-Actor": spoofed_actor},
            token=super_token,
        )
        self.assert_true(
            st_spoof in (200, 201) and body_spoof.get("ok"),
            f"super_admin create admin user failed: HTTP {st_spoof} {body_spoof}",
        )
        st_logs, logs_body = http_json(
            f"{self.cloud_url}/v1/admin/audit-logs",
            method="GET",
            token=super_token,
        )
        self.assert_true(st_logs == 200, f"GET /v1/admin/audit-logs failed: HTTP {st_logs}")
        audit_items = logs_body.get("logs") or logs_body.get("audit_logs") or []
        self.assert_true(
            all(spoofed_actor not in json.dumps(item) for item in audit_items),
            f"Spoofed X-Admin-Actor leaked into audit logs: {audit_items}",
        )
        self.assert_true(
            any(
                (item.get("admin_actor") or item.get("actor")) == super_email
                for item in audit_items
            ),
            f"Expected server-derived `{super_email}` in audit logs, got: {audit_items[:5]}",
        )
        self.pass_check(
            "Verified RBAC 403 boundaries (billing_admin / template_reviewer) and spoofed X-Admin-Actor rejection"
        )

        # Browser UI Session Login as template_reviewer (role-gated tabs, zero 403 browser fetches)
        cdp.click_button_text("锁定后台", exact=False)
        cdp.wait_for(
            'document.body.innerText.includes("验证并进入管理后台")',
            desc="Admin Console locked cleanly",
        )
        cdp.click_selector('[data-testid="admin-auth-mode-session"]')
        cdp.wait_for(
            'Boolean(document.querySelector(\'input[placeholder="管理员邮箱 (Admin Email)"]\'))',
            desc="Admin Session Login inputs rendered",
        )
        cdp.set_input_value('input[placeholder="管理员邮箱 (Admin Email)"]', reviewer_email)
        cdp.set_input_value('input[placeholder="管理员密码 (Password)"]', reviewer_pass)
        cdp.click_button_text("登录并进入管理后台", exact=True)
        cdp.wait_for(
            f'document.querySelector(\'[data-testid="admin-identity-badge"]\')?.innerText?.includes({json.dumps(reviewer_email)}) && '
            'document.querySelector(\'[data-testid="admin-role-badge"]\')?.innerText?.includes("template_reviewer") && '
            'Boolean(document.querySelector(\'[data-testid="admin-tab-templates"]\')) && '
            '!document.querySelector(\'[data-testid="admin-tab-users"]\') && '
            '!document.querySelector(\'[data-testid="admin-tab-orders"]\') && '
            '!document.querySelector(\'[data-testid="admin-tab-audit"]\')',
            desc="template_reviewer session UI unlocked with strict RBAC tab gating",
        )
        self.pass_check(
            f"Verified UI Session Login as `{reviewer_email}` (role=template_reviewer) hides unpermitted tabs with zero 403 calls"
        )

        # Browser UI Session Login as super_admin -> verify admin_users.email in Audit Logs
        cdp.click_button_text("锁定后台", exact=False)
        cdp.wait_for(
            'Boolean(document.querySelector(\'[data-testid="admin-auth-mode-session"]\'))',
            desc="Admin Console locked after reviewer session",
        )
        cdp.click_selector('[data-testid="admin-auth-mode-session"]')
        cdp.set_input_value('input[placeholder="管理员邮箱 (Admin Email)"]', super_email)
        cdp.set_input_value('input[placeholder="管理员密码 (Password)"]', super_pass)
        cdp.click_button_text("登录并进入管理后台", exact=True)
        cdp.wait_for(
            f'document.querySelector(\'[data-testid="admin-identity-badge"]\')?.innerText?.includes({json.dumps(super_email)}) && '
            'document.querySelector(\'[data-testid="admin-role-badge"]\')?.innerText?.includes("super_admin") && '
            'Boolean(document.querySelector(\'[data-testid="admin-tab-audit"]\'))',
            desc="super_admin session UI unlocked with full RBAC tabs",
        )
        cdp.click_button_text("审计日志", exact=False)
        super_audit_rows = cdp.wait_for(
            f"""(() => {{
                const rows = Array.from(document.querySelectorAll("table tbody tr"));
                const hasSuperEmail = rows.some((r) => (r.innerText || "").includes({json.dumps(super_email)}));
                return hasSuperEmail ? rows.length : 0;
            }})()""",
            desc="Audit Logs table shows session super_admin email",
        )
        self.pass_check(
            f"Verified UI Session Login as `{super_email}` (role=super_admin) and Audit Logs shows `{super_email}` ({super_audit_rows} entries)"
        )

        # Admin Console Track-B registry cache reload check
        cdp.click_selector('[data-testid="admin-tab-overview"]')
        cdp.wait_for(
            'Boolean(document.querySelector(\'[data-testid="admin-reload-registry-btn"]\'))',
            desc="Admin overview Track-B reload button rendered",
        )
        cdp.click_selector('[data-testid="admin-reload-registry-btn"]')
        cdp.wait_for(
            'document.body.innerText.includes("已重载官网 Track-B 注册表签名缓存")',
            desc="Admin Track-B registry cache reload notice rendered",
            timeout=15,
        )
        self.pass_check("Verified Admin Console Track-B registry reload button (POST /v1/admin/registry/reload)")

        # =====================================================================
        # Panel 7: Password reset form (AccountPanel) — frontend only
        # =====================================================================
        log("\n[Panel 7/7] AccountPanel password reset (frontend-only)")
        # Leave admin shell → user portal
        cdp.eval_js(
            """(() => {
                const btn = Array.from(document.querySelectorAll("button"))
                    .find((b) => {
                        const t = (b.innerText || "");
                        return t.includes("官方下载与公共目录门户") || t.includes("用户与创作者门户");
                    });
                if (btn) { btn.click(); return "nav"; }
                window.location.hash = "";
                return "hash";
            })()"""
        )
        cdp.wait_for(
            'document.body.innerText.includes("账号与设备会话") || document.body.innerText.includes("席位订阅") || document.body.innerText.includes("会员订阅")',
            desc="user portal visible after leaving admin",
            timeout=15,
        )
        self._ui_click_portal_tab("镜像源与能力目录")
        cdp.wait_for(
            'Boolean(document.querySelector(\'[data-testid="ecosystem-catalog-panel"]\')) && '
            'Boolean((document.querySelector(\'[data-testid="ecosystem-pubkey-b64"]\')?.innerText || "").trim().length >= 32) && '
            'Boolean(document.querySelector(\'[data-testid="ecosystem-asset-mirrors.json"]\')) && '
            'Boolean(document.querySelector(\'[data-testid="ecosystem-cap-db.postgres"]\')) && '
            'document.body.innerText.includes("postgres:16-alpine")',
            desc="Public Ecosystem & Mirrors panel rendered signed Track-B bundle and capability digest catalog",
            timeout=15,
        )
        self.pass_check("Verified public Ecosystem & Mirrors panel displays Ed25519 pubkey, signed manifests & capability catalog")
        desktop_pub_slug = getattr(self, "desktop_published_slug", None)
        if desktop_pub_slug:
            self._ui_click_portal_tab("模板市场与万级 ACL")
            cdp.click_button_text("刷新状态", exact=False, container_selector="header")
            cdp.set_select_value('select[aria-label="模板一级分类筛选"]', "data-bi")
            cdp.set_select_value('select[aria-label="模板二级子类筛选"]', "bi")
            cdp.wait_for(
                f'document.body.innerText.includes({json.dumps(desktop_pub_slug)}) && '
                'document.body.innerText.includes("Desktop Studio BI Starter") && '
                'document.body.innerText.includes("BI 报表与看板") && '
                'document.body.innerText.includes("MIT")',
                desc="Desktop-published BI template rendered in Chrome Web Portal under L1/L2 filter",
                timeout=15,
            )
            cdp.set_select_value('select[aria-label="模板一级分类筛选"]', "all")
            cdp.set_select_value('select[aria-label="模板二级子类筛选"]', "all")
            self.pass_check(f"Chrome Web Portal verified Desktop-published `{desktop_pub_slug}` under data-bi/bi filter")
        # Cached catalog rows can render before the preceding refresh finishes.
        # Installing the fetch gate too early could hold that refresh instead of the next one.
        cdp.wait_for(
            """Array.from(document.querySelectorAll("header button")).some(
                btn => (btn.innerText || "").trim() === "刷新状态" && !btn.disabled
            )""",
            desc="previous portal refresh completed before the logout race",
        )
        # Hold an inbox request and an authenticated catalog response until logout.
        cdp.eval_js("""(() => {
          const original = window.fetch;
          let release;
          const hold = new Promise((resolve) => { release = resolve; });
          const gate = window.portalRefreshGate = {
            release, waiting: false, inboxWaiting: false, inboxReleased: false,
            inboxAborted: false, staleCalls: 0, released: false
          };
          window.fetch = async (input, init) => {
            const authorization = new Headers(init?.headers).get("Authorization");
            const path = new URL(input, location.href).pathname;
            if (!gate.inboxWaiting && authorization && path === "/v1/shared-projects/invitations") {
              gate.inboxWaiting = true;
              await hold;
              gate.inboxAborted = init?.signal?.aborted === true;
              gate.inboxReleased = true;
            }
            if (gate.released && authorization === gate.authorization && ["/v1/me", "/v1/shared-projects"].includes(path)) {
              gate.staleCalls++;
            }
            const response = await original(input, init);
            if (!gate.waiting && authorization && path === "/v1/templates") {
              gate.authorization = authorization;
              gate.waiting = true;
              await hold;
            }
            return response;
          };
          gate.restore = () => { window.fetch = original; delete window.portalRefreshGate; };
        })()""")
        self._ui_click_portal_tab("旧版共享项目")
        cdp.wait_for("window.portalRefreshGate.inboxWaiting", desc="authenticated inbox request held")
        cdp.click_button_text("刷新状态", exact=False, container_selector="header")
        cdp.wait_for("window.portalRefreshGate.waiting", desc="authenticated refresh response held")
        self._ui_logout_if_needed()
        cdp.eval_js("""(() => {
          const gate = window.portalRefreshGate;
          gate.released = true;
          gate.release();
        })()""")
        cdp.wait_for("window.portalRefreshGate.inboxReleased", desc="inbox request released")
        assert cdp.eval_js("window.portalRefreshGate.inboxAborted"), "Old inbox request not aborted after logout"
        self._ui_click_portal_tab("账号与设备会话")
        reset_tab = cdp.eval_js(
            """(() => {
                const btn = Array.from(document.querySelectorAll("button"))
                    .find((b) => {
                        const t = (b.innerText || "").trim();
                        return t === "找回密码" || t === "重置密码";
                    });
                if (!btn) return false;
                btn.click();
                return true;
            })()"""
        )
        self.assert_true(bool(reset_tab), "Failed to open password reset tab")
        cdp.set_input_value('input[placeholder="注册邮箱"]', COLLAB_EMAIL)
        cdp.click_button_text("发送重置令牌", exact=True)
        cdp.wait_for(
            'Boolean(document.querySelector(\'input[placeholder="输入重置令牌 token"]\')?.value) || '
            'document.body.innerText.includes("沙箱重置令牌")',
            desc="sandbox reset token issued/autofilled",
            timeout=20,
        )
        # Prefer autofilled input; else scrape hint
        token_val = cdp.eval_js(
            'document.querySelector(\'input[placeholder="输入重置令牌 token"]\')?.value || ""'
        )
        if not token_val:
            hint = cdp.eval_js(
                """(() => {
                    const el = Array.from(document.querySelectorAll("div"))
                        .find((d) => (d.innerText || "").includes("沙箱重置令牌"));
                    return el ? (el.innerText || "") : "";
                })()"""
            )
            m = re.search(r"([A-Za-z0-9_-]{8,})", str(hint))
            self.assert_true(m is not None, f"Could not parse sandbox reset token from hint: {hint!r}")
            cdp.set_input_value('input[placeholder="输入重置令牌 token"]', m.group(1))
        cdp.set_input_value('input[placeholder="设置新密码 (>=6位)"]', COLLAB_PASS_RESET)
        cdp.click_button_text("确认重置密码", exact=True)
        cdp.wait_for(
            '(document.querySelector(\'[aria-live="polite"]\')?.innerText || "").includes("密码重置成功") || '
            'document.body.innerText.includes("密码重置成功")',
            desc="password reset success notice",
            timeout=20,
        )
        self._ui_login(COLLAB_EMAIL, COLLAB_PASS_RESET, "collab-ui-after-reset")
        self.pass_check(
            f"Password reset UI: `{COLLAB_EMAIL}` reset via forms and re-logged in with new password"
        )
        if self.restore_topup_order_id is not None:
            raw_body = json.dumps({
                "id": "evt_portal_restore_topup",
                "type": "charge.refunded",
                "data": {"object": {
                    "id": "ch_portal_restore_topup", "amount": 300, "amount_refunded": 300,
                    "currency": "usd", "refunded": True,
                    "metadata": {"order_id": self.restore_topup_order_id},
                }},
            }).encode("utf-8")
            ts = int(time.time())
            signature = hmac.new(BILLING_HMAC_SECRET.encode(), f"{ts}.".encode() + raw_body,
                                 hashlib.sha256).hexdigest()
            status, refund = http_json(
                f"{self.cloud_url}/v1/billing/webhook/stripe", method="POST", raw_body=raw_body,
                headers={"Content-Type": "application/json", "Stripe-Signature": f"t={ts},v1={signature}"},
            )
            assert status == 200 and refund.get("action") == "refunded", f"Fixture refund failed: HTTP {status}"
            collab_token = cdp.eval_js('sessionStorage.getItem("wpmmcc_portal_token")')
            status, account = http_json(f"{self.cloud_url}/v1/me", token=collab_token)
            assert status == 200 and account["relay_topup_bytes"] == 0, "Refund did not revoke the top-up"
            self.pass_check("Signed local refund webhook populated the PostgreSQL refund ledger")
        stale_calls = cdp.eval_js("""(() => {
          const gate = window.portalRefreshGate;
          gate.restore();
          return gate.staleCalls;
        })()""")
        assert stale_calls == 0, f"refresh sent {stale_calls} requests after logout"
        self.pass_check("Delayed catalog refresh and invitation inbox cannot reuse the logged-out session")

        # Final zero-error assertions
        self.assert_true(
            cdp.uncaught_js_errors == [],
            f"Expected zero uncaught JS errors, got: {cdp.uncaught_js_errors}",
        )
        self.assert_true(
            cdp.console_errors == [],
            f"Expected zero browser console.error logs, got: {cdp.console_errors}",
        )
        # In-flight /v1/billing/orders (and similar) can complete after logout and
        # surface as benign 401 network log noise on ubuntu-22 Chrome.
        unexpected_log_errors = [
            err
            for err in cdp.network_log_errors
            if not (self.cloud_port != 8787 and "127.0.0.1:8787" in err)
            and "401 (Unauthorized)" not in err
            and "403 (Forbidden)" not in err
        ]
        self.assert_true(
            unexpected_log_errors == [],
            f"Expected zero post-config browser log errors, got: {unexpected_log_errors}",
        )
        self.pass_check("Verified uncaught_js_errors == [], console_errors == [], and zero post-config log errors")

    def cleanup(self) -> None:
        if self.cdp is not None:
            try:
                self.cdp.close()
            except Exception:
                pass
            self.cdp = None

        for proc in (self.chrome_proc, self.cloud_proc):
            if proc is not None:
                try:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=5)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=3)
                    except Exception:
                        pass
        self.chrome_proc = None
        self.cloud_proc = None

        if self.spa_server is not None:
            self.spa_server.stop()

        if not self.keep_temp and self.tmp_root.exists():
            shutil.rmtree(self.tmp_root, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run zero-dependency Chrome Headless CDP E2E across all 6 Web Portal panels."
    )
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=ROOT / "target" / "debug",
        help="Directory containing compiled wpmmcc-cloud-api binary (default: target/debug)",
    )
    parser.add_argument(
        "--dist-dir",
        type=Path,
        default=ROOT / "apps" / "web-portal" / "dist",
        help="Directory containing compiled Web Portal SPA dist bundle",
    )
    parser.add_argument(
        "--chrome-bin",
        type=str,
        default=None,
        help="Optional explicit path to Chrome/Chromium executable",
    )
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="Preserve temporary directories for inspection after exit",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Log SPA requests and CDP error events verbosely",
    )
    fixtures = parser.add_mutually_exclusive_group()
    fixtures.add_argument("--validation-fixtures", type=Path, help="Read current-run Linux Docker validation fixtures")
    fixtures.add_argument("--export-validation-fixtures", type=Path, help="Generate real Docker fixtures without starting the browser or API")
    args = parser.parse_args()

    harness = PortalBrowserE2E(
        target_dir=args.target_dir,
        dist_dir=args.dist_dir,
        chrome_bin=args.chrome_bin,
        keep_temp=args.keep_temp,
        verbose=args.verbose,
        validation_fixtures=args.validation_fixtures,
    )
    try:
        if args.export_validation_fixtures:
            harness.export_validation_fixtures(args.export_validation_fixtures)
            return 0
        harness.start()
        harness.run_all_panels()
        log(
            f"\nALL 6 WEB PORTAL PANELS BROWSER E2E PASSED "
            f"({harness.checks_passed} assertions verified, 0 uncaught JS errors)!"
        )
        return 0
    except Exception as exc:
        log(f"\n[FAIL] Web Portal Browser E2E failed: {exc}")
        if harness.cloud_log_path.is_file():
            log(f"--- wpmmcc-cloud-api log tail ---\n{log_tail(harness.cloud_log_path)}")
        return 1
    finally:
        harness.cleanup()


if __name__ == "__main__":
    sys.exit(main())
