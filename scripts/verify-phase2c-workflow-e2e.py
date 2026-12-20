#!/usr/bin/env python3
"""
Standalone Local & Optional Cluster/CPA Phase 2C Workflow End-to-End Verification Suite.

Covers Phase 2C (`2C-M1`..`2C-M3`):
  1. Local Workflow Engine + MCP (`P2C-ENGINE-LOCAL`):
     - `wpmmcc-dev-mcp --self-check` confirms `20` tools, contract `>= 2.2`, `0` L3 tools,
       including `workflow_inspect` & `workflow_trigger`.
     - `workflow.save` rejects cyclic DAG with `TOPOLOGY_CYCLE_DETECTED`.
     - SSRF guard rejects `http://169.254.169.254/latest/meta-data` (`VALIDATION_FAILED`).
     - Remote placement guard rejects `target_execution_host != "local"` when a
       `Shortcut` (`app_shortcut`) node is in the DAG (`ENV_UNAVAILABLE`).
     - Save & execute a multi-node DAG combining a local HTTP mock/app + Data Connection
       (`app_data_connection`) + Condition branch + mock n8n & Node-RED webhooks,
       verifying `workflow_inspect` / `workflow_trigger` via stdio MCP and
       `workflow_run_status` node-by-node outputs (`succeeded` vs `skipped`).
     - Verify malformed JSON from BYO model endpoint fails closed (`VALIDATION_FAILED`).
  2. Remote/Standalone `wpmmcc-workflow-runner` Auth & Webhook (`P2C-RUNNER-CONTAINER`):
     - Spawn `wpmmcc-workflow-runner` with ephemeral `--auth-token` and `--hmac-secret`.
     - Verify `GET /healthz` (`200`), unauthenticated `/v1/runs/execute` & `/v1/webhooks/*`
       fail with `401`, invalid Bearer/HMAC fails with `401`.
     - Verify valid Bearer `POST /v1/runs/execute` and valid HMAC-SHA256
       `POST /v1/webhooks/{path}` execute and return `WorkflowRunRecord`.
     - Verify SSRF guard on `wpmmcc-workflow-runner` & zero raw secrets persisted to disk.
  3. Real CPA BYO Model & Headless Agent Decision Nodes (`P2C-AI-DECISION-CPA`):
     - When `--cpa-base-url` and `--cpa-api-key` are supplied at runtime (zero hardcoded
       endpoints/keys in this script), configure `byo_model_config_upsert`, execute
       `byo_model_decision` and headless `agent_decision` (`codex`) workflows, assert
       structured JSON output + conditional route selection, and verify malformed JSON
       fails closed. Marks `blocked` cleanly when omitted unless `--require-cluster`.
  4. Optional Remote SSH Runner Check (`P2C-CLUSTER-RUNNER`):
     - When `--ssh-host` is provided, verifies remote SSH / runner container lifecycle
       without disturbing existing host workloads; marks `blocked` otherwise.

Usage:
  python3 scripts/verify-phase2c-workflow-e2e.py
  python3 scripts/verify-phase2c-workflow-e2e.py --bin-dir target/debug --report /tmp/p2c-report.json
  python3 scripts/verify-phase2c-workflow-e2e.py --cpa-base-url http://... --cpa-api-key sk-... --cpa-model ...
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.server
import json
import os
import platform
import queue
import re
import secrets
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
IS_WINDOWS = sys.platform.startswith("win") or os.name == "nt"
EXE_SUFFIX = ".exe" if IS_WINDOWS else ""

FORBIDDEN_L3_TOOL_PATTERNS = (
    "delete_",
    "destroy_",
    "publish_",
    "billing_",
    "refund_",
    "revoke_",
    "freeze_",
    "secret_set",
    "release_export",
    "release_trigger",
    "approve_merge",
    "deploy_prod",
    "vault_set_master_password",
)

EXPECTED_PHASE2C_MCP_TOOLS = {
    "get_project_brief",
    "manage_spec",
    "request_user_decision",
    "env_control",
    "update_board_card",
    "submit_for_testing",
    "manage_issues",
    "sync_project_assets",
    "vcs_checkpoint",
    "prepare_release_artifacts",
    "manage_operation",
    "ade_task_list",
    "ade_task_claim",
    "ade_task_progress",
    "ade_task_submit",
    "deploy_recipe_submit",
    "data_connection_list",
    "data_connection_invoke",
    "workflow_inspect",
    "workflow_trigger",
}

SSRF_TEST_URL = "http://169.254.169.254/latest/meta-data"

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def log(msg: str) -> None:
    print(msg, flush=True)


def assert_true(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def bin_name(stem: str) -> str:
    return f"{stem}{EXE_SUFFIX}"


def auto_discover_bin_dir(explicit: Path | None) -> Path:
    if explicit is not None:
        return explicit.resolve()
    target_base = Path(os.environ.get("CARGO_TARGET_DIR", str(ROOT / "target")))
    candidates = [
        target_base / "debug",
        target_base / "release",
        ROOT / "target" / "debug",
        ROOT / "target" / "release",
    ]
    for cand in candidates:
        if (cand / bin_name("wpmmcc-workflow-runner")).is_file() or (
            cand / bin_name("wpmmcc-desktop")
        ).is_file():
            return cand.resolve()
    return (ROOT / "target" / "debug").resolve()


def reserve_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _popen_kwargs() -> dict[str, Any]:
    if not IS_WINDOWS:
        return {}
    return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}


def stop_proc(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def read_line_with_timeout(stream: Any, timeout: float, label: str) -> str:
    q: queue.Queue[str | None] = queue.Queue()

    def _reader() -> None:
        try:
            raw = stream.readline()
            if not raw:
                q.put(None)
                return
            q.put(raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw))
        except Exception:
            q.put(None)

    threading.Thread(target=_reader, daemon=True).start()
    try:
        line = q.get(timeout=timeout)
    except queue.Empty as exc:
        raise TimeoutError(f"{label} timed out after {timeout:.0f}s") from exc
    return "" if line is None else line.strip()


def isolated_env(home_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env.pop(k, None)
    home_str = str(home_dir)
    env["HOME"] = home_str
    env["USERPROFILE"] = home_str
    env["XDG_CONFIG_HOME"] = str(home_dir / ".config")
    env["XDG_DATA_HOME"] = str(home_dir / ".local" / "share")
    env["XDG_CACHE_HOME"] = str(home_dir / ".cache")
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = "127.0.0.1,localhost"
    env["WPMMCC_SECRET_BACKEND"] = "file"
    env["WPMMCC_ALLOW_LOCAL_API_URL"] = "1"
    env.pop("WPMMCC_VAULT_PASSPHRASE", None)
    if extra:
        env.update(extra)
    return env


def http_raw(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, headers=dict(headers or {}), method=method)
    try:
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def http_json(
    url: str,
    method: str = "GET",
    json_body: Any = None,
    headers: dict[str, str] | None = None,
    token: str | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, str], Any]:
    hdrs = dict(headers or {})
    raw = None
    if json_body is not None:
        raw = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    st, rh, data = http_raw(url, method=method, body=raw, headers=hdrs, timeout=timeout)
    if not data:
        return st, rh, {}
    try:
        return st, rh, json.loads(data.decode("utf-8"))
    except Exception:
        return st, rh, {"_raw": data.decode("utf-8", errors="replace")}


def wait_http_200(url: str, proc: subprocess.Popen[bytes] | None = None, timeout: float = 20.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            err_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(
                f"Process exited early (rc={proc.returncode}) while waiting for {url}: {err_out[-1000:]}"
            )
        try:
            st, _, data = http_json(url, timeout=2.0)
            if st == 200 and isinstance(data, dict):
                return data
            last_err = f"HTTP {st} {data}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.2)
    raise TimeoutError(f"Timed out waiting for {url}: {last_err}")


def matches_forbidden_l3_tool(tool_name: str) -> str | None:
    lower = tool_name.lower()
    for pat in FORBIDDEN_L3_TOOL_PATTERNS:
        if pat in lower or (pat.endswith("_") and lower.endswith(f"_{pat[:-1]}")):
            return pat
    return None


def parse_semver_pair(raw: Any) -> tuple[int, int] | None:
    if not isinstance(raw, str):
        return None
    m = re.fullmatch(r"\s*(\d+)\.(\d+)(?:\.\d+)?\s*", raw)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def sign_runner_hmac(secret: str, timestamp: str, method: str, path: str, body_bytes: bytes) -> str:
    msg = f"{timestamp}.{method.upper()}.{path}.".encode("utf-8") + body_bytes
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


class LocalWorkflowMockServer:
    """Loopback HTTP mock server simulating local apps, DataConnection MCP, n8n, Node-RED, and malformed LLM."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.hits: dict[str, list[dict[str, Any]]] = {}
        self.httpd: _ThreadingHttpServer | None = None
        self.port = 0

    def record_hit(self, path: str, payload: Any) -> None:
        with self.lock:
            self.hits.setdefault(path, []).append({"payload": payload, "ts": time.time()})

    def hit_count(self, path: str) -> int:
        with self.lock:
            return len(self.hits.get(path, []))

    def start(self) -> str:
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length") or "0")
                return self.rfile.read(length) if length > 0 else b""

            def _send_json(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                parent.record_hit(self.path, None)
                if self.path == "/app/health":
                    self._send_json(200, {"ok": True, "service": "local-mock-app", "status": "healthy"})
                    return
                self._send_json(404, {"error": "not_found", "path": self.path})

            def do_POST(self) -> None:  # noqa: N802
                raw = self._read_body()
                try:
                    parsed = json.loads(raw.decode("utf-8")) if raw else {}
                except Exception:
                    parsed = {"_raw": raw.decode("utf-8", errors="replace")}
                parent.record_hit(self.path, parsed)

                if self.path == "/mcp/github":
                    req_id = parsed.get("id", 1) if isinstance(parsed, dict) else 1
                    method = parsed.get("method", "") if isinstance(parsed, dict) else ""
                    if method == "initialize":
                        self._send_json(
                            200,
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "protocolVersion": "2024-11-05",
                                    "capabilities": {"tools": {}},
                                    "serverInfo": {"name": "mock-github-mcp", "platform_id": "github"},
                                },
                            },
                        )
                        return
                    if method == "tools/list":
                        self._send_json(
                            200,
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "tools": [
                                        {
                                            "name": "github_list_issues",
                                            "description": "List mock issues",
                                            "annotations": {"readOnlyHint": True},
                                        }
                                    ]
                                },
                            },
                        )
                        return
                    self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [{"type": "text", "text": json.dumps({"issues": [{"id": "ISS-201"}]})}],
                                "structuredContent": {"issues": [{"id": "ISS-201"}], "count": 1},
                                "isError": False,
                            },
                        },
                    )
                    return

                if self.path == "/n8n/webhook/triage":
                    self._send_json(
                        200,
                        {"ok": True, "engine": "n8n", "route": "approved", "echo": parsed},
                    )
                    return

                if self.path == "/n8n/webhook/escalate":
                    self._send_json(200, {"ok": True, "engine": "n8n", "branch": "escalate"})
                    return

                if self.path == "/node-red/flow/notify":
                    self._send_json(
                        200,
                        {"ok": True, "engine": "node-red", "notified": True, "echo": parsed},
                    )
                    return

                if self.path == "/node-red/flow/rejected":
                    self._send_json(200, {"ok": True, "engine": "node-red", "branch": "rejected"})
                    return

                if self.path == "/node-red/flow/resolve":
                    self._send_json(200, {"ok": True, "engine": "node-red", "branch": "resolve"})
                    return

                if self.path.endswith("/chat/completions"):
                    self._send_json(
                        200,
                        {
                            "id": "chatcmpl-malformed-test",
                            "object": "chat.completion",
                            "choices": [
                                {
                                    "index": 0,
                                    "message": {
                                        "role": "assistant",
                                        "content": "MALFORMED_NOT_JSON {{{ invalid",
                                    },
                                    "finish_reason": "stop",
                                }
                            ],
                        },
                    )
                    return

                self._send_json(404, {"error": "not_found", "path": self.path})

        self.httpd = _ThreadingHttpServer(("127.0.0.1", 0), Handler)
        self.port = int(self.httpd.server_address[1])
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        if self.httpd is not None:
            try:
                self.httpd.shutdown()
                self.httpd.server_close()
            except Exception:
                pass
            self.httpd = None


class _ThreadingHttpServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class CrossOsMcpClient:
    """Cross-OS newline-delimited JSON-RPC 2.0 MCP stdio client."""

    def __init__(self, mcp_bin: Path, profile: str, project_dir: Path, env: dict[str, str]) -> None:
        self.mcp_bin = mcp_bin
        self.profile = profile
        self.project_dir = project_dir
        self.env = env
        self.proc: subprocess.Popen[bytes] | None = None
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._stderr_lines: list[str] = []
        self._next_id = 1

    def start(self) -> None:
        self.proc = subprocess.Popen(
            [str(self.mcp_bin), "--profile", self.profile],
            cwd=str(self.project_dir),
            env=self.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_popen_kwargs(),
        )
        assert self.proc.stdout is not None and self.proc.stderr is not None

        def _read_stdout(stream: Any) -> None:
            try:
                for raw_line in stream:
                    text = raw_line.decode("utf-8", errors="replace").strip()
                    if text:
                        self._lines.put(text)
            finally:
                self._lines.put(None)

        def _read_stderr(stream: Any) -> None:
            for raw_line in stream:
                self._stderr_lines.append(raw_line.decode("utf-8", errors="replace").rstrip())

        threading.Thread(target=_read_stdout, args=(self.proc.stdout,), daemon=True).start()
        threading.Thread(target=_read_stderr, args=(self.proc.stderr,), daemon=True).start()

    def _send(self, obj: dict[str, Any]) -> None:
        assert self.proc is not None and self.proc.stdin is not None
        self.proc.stdin.write((json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any] | None = None, timeout: float = 60.0) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"Timed out waiting for MCP response to {method}")
            try:
                line = self._lines.get(timeout=min(0.5, rem))
            except queue.Empty:
                continue
            if line is None:
                raise RuntimeError(
                    f"wpmmcc-dev-mcp exited unexpectedly (rc={self.proc.poll() if self.proc else None}). "
                    f"STDERR: {' | '.join(self._stderr_lines[-10:])}"
                )
            msg = json.loads(line)
            if msg.get("id") == req_id:
                if msg.get("error") is not None:
                    raise RuntimeError(f"MCP error for {method}: {msg['error']}")
                return msg["result"]

    def initialize(self) -> dict[str, Any]:
        res = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "wpmmcc-phase2c-e2e", "version": "1.0.0"},
            },
        )
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return res

    def list_tools(self) -> list[dict[str, Any]]:
        return list(self.request("tools/list", {}).get("tools", []))

    def call_tool(self, name: str, arguments: dict[str, Any], timeout: float = 60.0) -> dict[str, Any]:
        res = self.request("tools/call", {"name": name, "arguments": arguments}, timeout=timeout)
        content = res.get("content", [])
        assert_true(
            bool(content) and isinstance(content[0], dict) and "text" in content[0],
            f"Unexpected MCP tools/call result for {name}: {res!r}",
        )
        return json.loads(content[0]["text"])

    def stop(self) -> None:
        if self.proc is not None:
            if self.proc.stdin is not None:
                try:
                    self.proc.stdin.close()
                except Exception:
                    pass
            stop_proc(self.proc)
            self.proc = None


class DesktopUiBridgeHandle:
    def __init__(self, desktop_bin: Path, home_dir: Path, profile: str, extra_env: dict[str, str] | None = None) -> None:
        self.desktop_bin = desktop_bin
        self.home_dir = home_dir
        self.profile = profile
        self.extra_env = dict(extra_env or {})
        self.token = secrets.token_hex(24)
        self.proc: subprocess.Popen[bytes] | None = None
        self.listen_addr = ""

    def start(self) -> str:
        if self.proc is not None and self.proc.poll() is None:
            return self.listen_addr
        env = isolated_env(self.home_dir, {**self.extra_env, "WPMMCC_UI_BRIDGE_TOKEN": self.token})
        self.proc = subprocess.Popen(
            [str(self.desktop_bin), "--profile", self.profile, "--ui-bridge", "127.0.0.1:0"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_popen_kwargs(),
        )
        assert self.proc.stdout is not None and self.proc.stderr is not None
        first_line = read_line_with_timeout(
            self.proc.stdout,
            timeout=45.0,
            label=f"wpmmcc-desktop --ui-bridge ({self.profile})",
        )
        if not first_line:
            err = self.proc.stderr.read().decode("utf-8", errors="replace")
            stop_proc(self.proc)
            self.proc = None
            raise RuntimeError(f"wpmmcc-desktop --ui-bridge failed ({self.profile}): {err}")
        info = json.loads(first_line)
        assert_true(info.get("ok") is True and bool(info.get("listen_addr")), f"Invalid UI bridge banner: {info}")
        self.listen_addr = str(info["listen_addr"])
        for stream in (self.proc.stdout, self.proc.stderr):
            threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()
        return self.listen_addr

    def dispatch(
        self,
        project_dir: Path | None,
        command: str,
        params: dict[str, Any] | None = None,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        self.start()
        req_obj: dict[str, Any] = {"command": command}
        if params is not None:
            req_obj["params"] = params
        st, _, body = http_json(
            f"http://{self.listen_addr}/api/ui/dispatch",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token},
            json_body={"project_dir": str(project_dir) if project_dir else None, "request": req_obj},
            timeout=timeout,
        )
        assert_true(st == 200 and isinstance(body, dict), f"POST /api/ui/dispatch {command} failed: HTTP {st} {body}")
        return body

    def stop(self) -> None:
        stop_proc(self.proc)
        self.proc = None
        daemon_json = self.home_dir / f".wpmmcc-dev-{self.profile}" / "daemon.json"
        if daemon_json.is_file():
            try:
                info = json.loads(daemon_json.read_text(encoding="utf-8"))
                addr = str(info.get("listen_addr", "")).strip()
                tok = str(info.get("token", "")).strip()
                if addr.startswith("127.0.0.1:") and tok:
                    http_json(
                        f"http://{addr}/v1/owner/shutdown",
                        method="POST",
                        headers={"Authorization": f"Bearer {tok}"},
                        json_body={},
                        timeout=8.0,
                    )
                deadline = time.monotonic() + 5.0
                while daemon_json.is_file() and time.monotonic() < deadline:
                    time.sleep(0.05)
            except Exception:
                pass


class Phase2CWorkflowE2ERunner:
    def __init__(self, bin_dir: Path, keep_temp: bool = False) -> None:
        self.bin_dir = bin_dir
        self.keep_temp = keep_temp
        self.cli_bin = bin_dir / bin_name("wpmmcc-dev")
        self.mcp_bin = bin_dir / bin_name("wpmmcc-dev-mcp")
        self.desktop_bin = bin_dir / bin_name("wpmmcc-desktop")
        self.runner_bin = bin_dir / bin_name("wpmmcc-workflow-runner")

        self.run_id = secrets.token_hex(4)
        self.tmp_root = Path(tempfile.mkdtemp(prefix=f"wpmmcc-p2c-{self.run_id}-"))
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.procs: list[subprocess.Popen[bytes]] = []
        self.bridges: list[DesktopUiBridgeHandle] = []
        self.docker_containers: list[str] = []
        self.mock_server = LocalWorkflowMockServer()
        self.checks: list[dict[str, Any]] = []

    def record(
        self,
        check_id: str,
        status: str,
        category: str,
        detail: str,
        *,
        uses_mock: bool = False,
        blocked_reason: str | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "id": check_id,
            "status": status,
            "category": category,
            "uses_mock": uses_mock,
            "detail": detail,
        }
        if blocked_reason:
            entry["blocked_reason"] = blocked_reason
        self.checks.append(entry)
        log(f"[{status.upper()} {check_id}] {detail}" + (f" ({blocked_reason})" if blocked_reason else ""))

    def _init_git_project(self, br: DesktopUiBridgeHandle, proj_dir: Path, name: str, env: dict[str, str]) -> str:
        init_res = br.dispatch(None, "project_init", {"dir": str(proj_dir), "name": name, "profile": "web", "overwrite": True})
        assert_true(init_res.get("ok") is True, f"project_init failed: {init_res}")
        for gcmd in (
            ["git", "-c", "commit.gpgsign=false", "init", "-b", "main"],
            ["git", "-c", "commit.gpgsign=false", "config", "user.email", "p2c@example.invalid"],
            ["git", "-c", "commit.gpgsign=false", "config", "user.name", "P2C Test"],
            ["git", "-c", "commit.gpgsign=false", "add", "."],
            ["git", "-c", "commit.gpgsign=false", "commit", "-m", "init"],
        ):
            subprocess.run(gcmd, cwd=proj_dir, env=env, check=True, capture_output=True, timeout=30)
        return str(init_res["project_id"])

    # ------------------------------------------------------------------
    # 1. Local Workflow Engine + MCP + Guards (`P2C-ENGINE-LOCAL`)
    # ------------------------------------------------------------------
    def test_local_workflow_engine_and_mcp(self, mock_url: str) -> None:
        for b in (self.mcp_bin, self.desktop_bin):
            assert_true(b.is_file(), f"Missing binary: {b} (bin_dir={self.bin_dir})")

        prof = f"p2c-local-{self.run_id}"
        pw = f"P2C-Vault-{secrets.token_urlsafe(12)}"
        env = isolated_env(self.home_dir, {"WPMMCC_VAULT_PASSPHRASE": pw})

        # 1a. wpmmcc-dev-mcp --self-check (20 tools, 0 L3 tools, contract >= 2.2)
        sc = subprocess.run(
            [str(self.mcp_bin), "--profile", prof, "--self-check"],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            **_popen_kwargs(),
        )
        assert_true(sc.returncode == 0, f"wpmmcc-dev-mcp --self-check failed: rc={sc.returncode} {sc.stderr}")
        sc_json = json.loads(sc.stdout.strip())
        tools_list = list(sc_json.get("tools") or [])
        ver_pair = parse_semver_pair(sc_json.get("mcp_contract_version"))
        bad_patterns = [f"{t}:{pat}" for t in tools_list if (pat := matches_forbidden_l3_tool(t))]
        assert_true(
            sc_json.get("ok") is True
            and int(sc_json.get("tool_count") or 0) == 20
            and EXPECTED_PHASE2C_MCP_TOOLS.issubset(set(tools_list))
            and ver_pair is not None
            and ver_pair >= (2, 2)
            and sc_json.get("l3_exposed") is False
            and not bad_patterns,
            f"Unexpected MCP --self-check result: {sc_json}, bad_patterns={bad_patterns}",
        )

        br = DesktopUiBridgeHandle(self.desktop_bin, self.home_dir, prof, extra_env={"WPMMCC_VAULT_PASSPHRASE": pw})
        br.start()
        self.bridges.append(br)

        proj_dir = self.tmp_root / "wf-local-proj"
        proj_id = self._init_git_project(br, proj_dir, "P2C Local Workflow Proj", env)

        # 1b. Cyclic DAG must be rejected by workflow.save with TOPOLOGY_CYCLE_DETECTED
        cyc_def = {
            "schema_version": 1,
            "workflow_id": f"wf_cycle_{self.run_id}",
            "workspace_id": "personal",
            "name": "Cyclic DAG Rejection Test",
            "description": "Must reject cycles",
            "nodes": [
                {"node_id": "n1", "kind": "trigger_manual", "label": "Start", "position_x": 0.0, "position_y": 0.0, "config": {}},
                {"node_id": "n2", "kind": "condition", "label": "Loop", "position_x": 180.0, "position_y": 0.0, "config": {"expression": "true"}},
            ],
            "edges": [
                {"edge_id": "e1", "source": "n1", "target": "n2"},
                {"edge_id": "e2", "source": "n2", "target": "n1"},
            ],
            "triggers": [],
            "target_execution_host": "local",
        }
        cyc_res = br.dispatch(None, "workflow_save", {"definition": cyc_def})
        assert_true(
            cyc_res.get("ok") is False and cyc_res.get("error", {}).get("code") == "TOPOLOGY_CYCLE_DETECTED",
            f"Expected TOPOLOGY_CYCLE_DETECTED for cyclic DAG, got: {cyc_res}",
        )

        # 1c. SSRF guard rejects cloud metadata IP on BYO model & workflow nodes
        ssrf_byo = br.dispatch(
            None,
            "byo_model_config_upsert",
            {
                "req": {
                    "config_id": f"byo_ssrf_{self.run_id}",
                    "name": "SSRF Probe",
                    "provider_kind": "openai",
                    "base_url": SSRF_TEST_URL,
                    "model": "probe",
                    "api_key": "dummy_test_key",
                    "workspace_id": "personal",
                }
            },
        )
        assert_true(
            ssrf_byo.get("ok") is False and ssrf_byo.get("error", {}).get("code") in ("VALIDATION_FAILED", "INVALID_PARAMS"),
            f"Expected SSRF rejection on byo_model_config_upsert, got: {ssrf_byo}",
        )

        ssrf_wf = {
            "schema_version": 1,
            "workflow_id": f"wf_ssrf_{self.run_id}",
            "workspace_id": "personal",
            "name": "SSRF Node Guard Test",
            "description": "Must reject metadata IP",
            "nodes": [
                {"node_id": "n0", "kind": "trigger_manual", "label": "Start", "position_x": 0.0, "position_y": 0.0, "config": {}},
                {"node_id": "n1", "kind": "n8n", "label": "Metadata SSRF", "position_x": 200.0, "position_y": 0.0, "config": {"webhook_url": SSRF_TEST_URL, "method": "GET"}},
            ],
            "edges": [{"edge_id": "e1", "source": "n0", "target": "n1"}],
            "triggers": [],
            "target_execution_host": "local",
        }
        ssrf_save = br.dispatch(None, "workflow_save", {"definition": ssrf_wf})
        if ssrf_save.get("ok") is True:
            ssrf_trig = br.dispatch(None, "workflow_trigger", {"workflow_id": ssrf_wf["workflow_id"], "workspace_id": "personal", "inputs": {}})
            assert_true(
                ssrf_trig.get("ok") is False and ssrf_trig.get("error", {}).get("code") == "VALIDATION_FAILED",
                f"Expected SSRF rejection on workflow_trigger, got: {ssrf_trig}",
            )
        else:
            assert_true(
                ssrf_save.get("error", {}).get("code") == "VALIDATION_FAILED",
                f"Expected VALIDATION_FAILED for SSRF URL on workflow_save, got: {ssrf_save}",
            )

        # 1d. Remote placement guard rejects Shortcut node on non-local target_execution_host (`ENV_UNAVAILABLE`)
        remote_shortcut_wf = {
            "schema_version": 1,
            "workflow_id": f"wf_placement_{self.run_id}",
            "workspace_id": "personal",
            "name": "Remote Shortcut Placement Guard",
            "description": "Must fail closed with ENV_UNAVAILABLE",
            "nodes": [
                {"node_id": "n0", "kind": "trigger_manual", "label": "Start", "position_x": 0.0, "position_y": 0.0, "config": {}},
                {"node_id": "n_sc", "kind": "app_shortcut", "label": "Local Shortcut", "position_x": 200.0, "position_y": 0.0, "config": {"shortcut_id": "sc_local_only", "args": []}},
            ],
            "edges": [{"edge_id": "e1", "source": "n0", "target": "n_sc"}],
            "triggers": [],
            "target_execution_host": "srv_remote_s6",
        }
        place_save = br.dispatch(None, "workflow_save", {"definition": remote_shortcut_wf})
        if place_save.get("ok") is True:
            place_trig = br.dispatch(None, "workflow_trigger", {"workflow_id": remote_shortcut_wf["workflow_id"], "workspace_id": "personal", "inputs": {}})
            assert_true(
                place_trig.get("ok") is False and place_trig.get("error", {}).get("code") == "ENV_UNAVAILABLE",
                f"Expected ENV_UNAVAILABLE for remote Shortcut DAG on workflow_trigger, got: {place_trig}",
            )
        else:
            assert_true(
                place_save.get("error", {}).get("code") == "ENV_UNAVAILABLE",
                f"Expected ENV_UNAVAILABLE for remote Shortcut DAG on workflow_save, got: {place_save}",
            )

        # 1e. Connect DataConnection + Grant to Workflow/Project + Save & Execute Real Multi-Node DAG via MCP
        wf_id = f"wf_local_dag_{self.run_id}"
        dc_conn = br.dispatch(
            None,
            "data_connection_connect",
            {
                "req": {
                    "workspace_id": "personal",
                    "platform_id": "github",
                    "app_name": "P2C Local GitHub MCP",
                    "transport_kind": "official_remote_http",
                    "auth_mode": "bearer_token",
                    "endpoint_url": f"{mock_url}/mcp/github",
                    "token_or_secret": "p2c_local_mock_token",
                    "granted_scopes": "read_write",
                }
            },
        )
        assert_true(dc_conn.get("ok") is True, f"data_connection_connect failed: {dc_conn}")
        dc_app_id = (dc_conn.get("data") or {}).get("application", {}).get("app_id") or (dc_conn.get("data") or {}).get("app_id")
        assert_true(isinstance(dc_app_id, str) and dc_app_id, f"Missing DataConnection app_id: {dc_conn}")

        for subj_type, subj_id in (("workflow", wf_id), ("project", proj_id)):
            gr = br.dispatch(
                None,
                "data_connection_grant",
                {
                    "req": {
                        "workspace_id": "personal",
                        "app_id": dc_app_id,
                        "subject_type": subj_type,
                        "subject_id": subj_id,
                        "access_mode": "read_write",
                        "allowed_tools": [],
                    }
                },
            )
            assert_true(gr.get("ok") is True, f"data_connection_grant ({subj_type}) failed: {gr}")

        dag_def = {
            "schema_version": 1,
            "workflow_id": wf_id,
            "workspace_id": "personal",
            "name": "P2C Local Mixed DAG",
            "description": "Local HTTP + DataConnection + n8n + Condition + Node-RED",
            "nodes": [
                {"node_id": "n_trigger", "kind": "trigger_manual", "label": "Manual Start", "position_x": 40.0, "position_y": 100.0, "config": {}},
                {"node_id": "n_local_app", "kind": "n8n", "label": "Local Mock App Health", "position_x": 220.0, "position_y": 100.0, "config": {"webhook_url": f"{mock_url}/app/health", "method": "GET"}},
                {"node_id": "n_dc", "kind": "app_data_connection", "label": "GitHub DataConnection", "position_x": 400.0, "position_y": 100.0, "config": {"connection_id": dc_app_id, "tool_name": "github_list_issues", "params": {"repo": "demo/app"}}},
                {"node_id": "n_n8n", "kind": "n8n", "label": "n8n Triage Webhook", "position_x": 580.0, "position_y": 100.0, "config": {"webhook_url": f"{mock_url}/n8n/webhook/triage", "method": "POST", "payload": {"ticket": "{{inputs.ticket}}", "health": "{{nodes.n_local_app.output.status}}"}}},
                {"node_id": "n_cond", "kind": "condition", "label": "Approved Route?", "position_x": 760.0, "position_y": 100.0, "config": {"expression": "nodes.n_n8n.output.body.route == 'approved'", "true_route": "true", "false_route": "false"}},
                {"node_id": "n_nodered_true", "kind": "node_red", "label": "Node-RED Notify", "position_x": 960.0, "position_y": 40.0, "config": {"endpoint_url": f"{mock_url}/node-red/flow/notify", "method": "POST", "payload": {"approved": True}}},
                {"node_id": "n_nodered_false", "kind": "node_red", "label": "Node-RED Reject", "position_x": 960.0, "position_y": 180.0, "config": {"endpoint_url": f"{mock_url}/node-red/flow/rejected", "method": "POST", "payload": {"approved": False}}},
            ],
            "edges": [
                {"edge_id": "e1", "source": "n_trigger", "target": "n_local_app"},
                {"edge_id": "e2", "source": "n_local_app", "target": "n_dc"},
                {"edge_id": "e3", "source": "n_dc", "target": "n_n8n"},
                {"edge_id": "e4", "source": "n_n8n", "target": "n_cond"},
                {"edge_id": "e5", "source": "n_cond", "target": "n_nodered_true", "source_handle": "true"},
                {"edge_id": "e6", "source": "n_cond", "target": "n_nodered_false", "source_handle": "false"},
            ],
            "triggers": [{"trigger_id": "trg_manual", "kind": "trigger_manual", "enabled": True, "config": {}}],
            "target_execution_host": "local",
        }
        save_ok = br.dispatch(None, "workflow_save", {"definition": dag_def})
        assert_true(save_ok.get("ok") is True, f"workflow_save failed: {save_ok}")

        listed = br.dispatch(None, "workflow_list", {"workspace_id": "personal"})
        assert_true(listed.get("ok") is True, f"workflow_list failed: {listed}")
        got = br.dispatch(None, "workflow_get", {"workflow_id": wf_id, "workspace_id": "personal"})
        assert_true(got.get("ok") is True, f"workflow_get failed: {got}")

        mcp = CrossOsMcpClient(self.mcp_bin, prof, proj_dir, env)
        mcp.start()
        try:
            mcp.initialize()
            live_tools = mcp.list_tools()
            live_names = {str(t.get("name", "")) for t in live_tools}
            assert_true(
                len(live_tools) == 20 and EXPECTED_PHASE2C_MCP_TOOLS.issubset(live_names),
                f"Live MCP tools/list unexpected: count={len(live_tools)} tools={sorted(live_names)}",
            )

            insp = mcp.call_tool("workflow_inspect", {"workflow_id": wf_id, "workspace_id": "personal"})
            assert_true(insp.get("ok") is True, f"MCP workflow_inspect failed: {insp}")
            insp_data = insp.get("data") or {}
            assert_true(
                insp_data.get("workflow_id") == wf_id
                or (insp_data.get("workflow") or {}).get("workflow_id") == wf_id
                or (insp_data.get("definition") or {}).get("workflow_id") == wf_id,
                f"workflow_inspect did not return workflow {wf_id}: {insp}",
            )

            trig = mcp.call_tool(
                "workflow_trigger",
                {
                    "workflow_id": wf_id,
                    "workspace_id": "personal",
                    "inputs": {"ticket": "P2C-LOCAL-1"},
                    "trigger_kind": "mcp",
                },
            )
            assert_true(trig.get("ok") is True, f"MCP workflow_trigger failed: {trig}")
            trig_data = trig.get("data") or {}
            run_id = trig_data.get("run_id") or (trig_data.get("run") or {}).get("run_id")
            assert_true(isinstance(run_id, str) and run_id, f"Missing run_id from workflow_trigger: {trig}")
        finally:
            mcp.stop()

        run_rec = self._poll_run_terminal(br, run_id, "personal")
        assert_true(run_rec.get("status") == "succeeded", f"Expected workflow run succeeded, got: {run_rec}")
        logs_by_id = {nl.get("node_id"): nl for nl in (run_rec.get("node_logs") or []) if isinstance(nl, dict)}
        for ok_nid in ("n_trigger", "n_local_app", "n_dc", "n_n8n", "n_cond", "n_nodered_true"):
            assert_true(
                logs_by_id.get(ok_nid, {}).get("status") == "succeeded",
                f"Expected node {ok_nid} succeeded, got: {logs_by_id.get(ok_nid)}",
            )
        assert_true(
            logs_by_id.get("n_nodered_false", {}).get("status") == "skipped",
            f"Expected inactive branch n_nodered_false skipped, got: {logs_by_id.get('n_nodered_false')}",
        )
        assert_true(self.mock_server.hit_count("/app/health") >= 1, "Local mock app /app/health was not hit")
        assert_true(self.mock_server.hit_count("/mcp/github") >= 1, "DataConnection /mcp/github was not hit")
        assert_true(self.mock_server.hit_count("/n8n/webhook/triage") == 1, "n8n webhook should be hit once")
        assert_true(self.mock_server.hit_count("/node-red/flow/notify") == 1, "Node-RED true branch should be hit once")
        assert_true(self.mock_server.hit_count("/node-red/flow/rejected") == 0, "Node-RED false branch must NOT be hit")

        # 1f. Malformed JSON fail-closed check via loopback mock OpenAI endpoint
        bad_byo_id = f"byo_bad_json_{self.run_id}"
        up_bad = br.dispatch(
            None,
            "byo_model_config_upsert",
            {
                "req": {
                    "config_id": bad_byo_id,
                    "name": "Malformed JSON Mock LLM",
                    "provider_kind": "openai",
                    "base_url": f"{mock_url}/bad-llm/v1",
                    "model": "mock-malformed",
                    "api_key": "mock_key_malformed_test",
                    "workspace_id": "personal",
                }
            },
        )
        assert_true(up_bad.get("ok") is True, f"byo_model_config_upsert (local mock) failed: {up_bad}")
        bad_wf = {
            "schema_version": 1,
            "workflow_id": f"wf_bad_json_{self.run_id}",
            "workspace_id": "personal",
            "name": "Malformed BYO JSON Fail-Closed",
            "description": "Must fail closed on non-JSON model output",
            "nodes": [
                {"node_id": "n0", "kind": "trigger_manual", "label": "Start", "position_x": 0.0, "position_y": 0.0, "config": {}},
                {
                    "node_id": "n_bad",
                    "kind": "byo_model_decision",
                    "label": "Malformed LLM",
                    "position_x": 200.0,
                    "position_y": 0.0,
                    "config": {
                        "byo_model_config_id": bad_byo_id,
                        "prompt": "Return JSON",
                        "output_schema": {"type": "object", "required": ["route_key"], "properties": {"route_key": {"type": "string"}}},
                    },
                },
            ],
            "edges": [{"edge_id": "e1", "source": "n0", "target": "n_bad"}],
            "triggers": [],
            "target_execution_host": "local",
        }
        assert_true(br.dispatch(None, "workflow_save", {"definition": bad_wf}).get("ok") is True, "save bad_wf failed")
        bad_trig = br.dispatch(None, "workflow_trigger", {"workflow_id": bad_wf["workflow_id"], "workspace_id": "personal", "inputs": {}})
        bad_status = (bad_trig.get("data") or {}).get("status") or (bad_trig.get("data") or {}).get("run", {}).get("status")
        assert_true(
            bad_trig.get("ok") is False or bad_status == "failed",
            f"Expected malformed JSON BYO decision to fail closed, got: {bad_trig}",
        )
        br.stop()

        self.record(
            "P2C-ENGINE-LOCAL",
            "PASS",
            "real_acceptance",
            "MCP --self-check (20 tools, 0 L3), cycle rejection, SSRF guard, remote Shortcut placement guard, mixed DAG (DataConnection/n8n/Condition/Node-RED) via stdio MCP + malformed JSON fail-closed verified",
            uses_mock=True,
        )

    def _poll_run_terminal(self, br: DesktopUiBridgeHandle, run_id: str, workspace_id: str, timeout: float = 60.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        last_res: dict[str, Any] = {}
        while time.monotonic() < deadline:
            res = br.dispatch(None, "workflow_run_status", {"run_id": run_id, "workspace_id": workspace_id})
            assert_true(res.get("ok") is True, f"workflow_run_status failed: {res}")
            data = res.get("data") or {}
            rec = data.get("run") if isinstance(data.get("run"), dict) else data
            last_res = rec
            if rec.get("status") in ("succeeded", "failed", "cancelled", "unknown"):
                return rec
            time.sleep(0.25)
        raise TimeoutError(f"Timed out waiting for run {run_id}: {last_res}")

    # ------------------------------------------------------------------
    # 2. Standalone / Container `wpmmcc-workflow-runner` Auth & Webhook
    # ------------------------------------------------------------------
    def test_workflow_runner_auth_and_webhooks(self, mock_url: str) -> None:
        assert_true(self.runner_bin.is_file(), f"Missing binary: {self.runner_bin} (bin_dir={self.bin_dir})")
        port = reserve_port()
        auth_token = f"p2c_tok_{secrets.token_hex(16)}"
        hmac_secret = f"p2c_hmac_{secrets.token_hex(16)}"
        runner_data = self.tmp_root / "runner-data"
        runner_data.mkdir(parents=True, exist_ok=True)

        proc = subprocess.Popen(
            [
                str(self.runner_bin),
                "--listen",
                f"127.0.0.1:{port}",
                "--auth-token",
                auth_token,
                "--hmac-secret",
                hmac_secret,
                "--data-dir",
                str(runner_data),
            ],
            env=isolated_env(self.home_dir),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_popen_kwargs(),
        )
        self.procs.append(proc)
        base_url = f"http://127.0.0.1:{port}"
        hz = wait_http_200(f"{base_url}/healthz", proc=proc, timeout=20.0)
        assert_true(hz.get("ok") is True and hz.get("service") == "wpmmcc-workflow-runner", f"Unexpected /healthz: {hz}")

        inline_wf = {
            "schema_version": 1,
            "workflow_id": f"wf_runner_exec_{self.run_id}",
            "workspace_id": "personal",
            "name": "Runner Execute Test",
            "description": "Authenticated runner execution",
            "nodes": [
                {"node_id": "n0", "kind": "trigger_manual", "label": "Start", "position_x": 0.0, "position_y": 0.0, "config": {}},
                {"node_id": "n1", "kind": "n8n", "label": "Runner n8n", "position_x": 200.0, "position_y": 0.0, "config": {"webhook_url": f"{mock_url}/n8n/webhook/triage", "method": "POST", "payload": {"runner": True}}},
            ],
            "edges": [{"edge_id": "e1", "source": "n0", "target": "n1"}],
            "triggers": [],
            "target_execution_host": "local",
        }

        # 2a. Unauthenticated requests must return 401
        st_unauth_exec, _, _ = http_json(
            f"{base_url}/v1/runs/execute",
            method="POST",
            json_body={"workflow": inline_wf, "inputs": {"test": 1}},
        )
        assert_true(st_unauth_exec == 401, f"Expected 401 on unauthenticated /v1/runs/execute, got {st_unauth_exec}")

        st_unauth_hook, _, _ = http_json(
            f"{base_url}/v1/webhooks/p2c-hook",
            method="POST",
            json_body={"event": "unauth"},
        )
        assert_true(st_unauth_hook == 401, f"Expected 401 on unauthenticated /v1/webhooks/p2c-hook, got {st_unauth_hook}")

        st_bad_tok, _, _ = http_json(
            f"{base_url}/v1/runs/execute",
            method="POST",
            token="wrong_bearer_token",
            json_body={"workflow": inline_wf, "inputs": {}},
        )
        assert_true(st_bad_tok == 401, f"Expected 401 on wrong Bearer token, got {st_bad_tok}")

        st_bad_hmac, _, _ = http_json(
            f"{base_url}/v1/webhooks/p2c-hook",
            method="POST",
            headers={"X-Wpmmcc-Timestamp": str(int(time.time())), "X-Wpmmcc-Signature": "sha256=" + "0" * 64},
            json_body={"event": "bad_sig"},
        )
        assert_true(st_bad_hmac == 401, f"Expected 401 on invalid HMAC signature, got {st_bad_hmac}")

        # 2b. Authenticated Bearer /v1/runs/execute
        dummy_runner_secret = f"ephemeral_byo_{secrets.token_hex(8)}"
        st_exec, _, exec_body = http_json(
            f"{base_url}/v1/runs/execute",
            method="POST",
            token=auth_token,
            json_body={
                "workflow": inline_wf,
                "inputs": {"via": "bearer"},
                "trigger_kind": "manual",
                "byo_models": [
                    {
                        "config_id": "ephemeral_mem_only",
                        "provider_kind": "openai",
                        "base_url": f"{mock_url}/bad-llm/v1",
                        "model": "mem-only",
                        "api_key": dummy_runner_secret,
                    }
                ],
            },
        )
        assert_true(st_exec == 200 and exec_body.get("status") == "succeeded", f"Authenticated /v1/runs/execute failed: {st_exec} {exec_body}")
        exec_run_id = exec_body.get("run_id")
        assert_true(isinstance(exec_run_id, str) and exec_run_id, f"Missing run_id from runner execute: {exec_body}")

        # 2c. Register webhook workflow & invoke via HMAC-SHA256
        hook_wf = {
            "schema_version": 1,
            "workflow_id": f"wf_runner_hook_{self.run_id}",
            "workspace_id": "personal",
            "name": "Runner Webhook Test",
            "description": "HMAC authenticated webhook",
            "nodes": [
                {"node_id": "n0", "kind": "trigger_webhook", "label": "Webhook", "position_x": 0.0, "position_y": 0.0, "config": {"webhook_path": "p2c-hook", "method": "POST"}},
                {"node_id": "n1", "kind": "node_red", "label": "Node-RED Hook Action", "position_x": 200.0, "position_y": 0.0, "config": {"endpoint_url": f"{mock_url}/node-red/flow/notify", "method": "POST", "payload": {"via": "hmac_webhook"}}},
            ],
            "edges": [{"edge_id": "e1", "source": "n0", "target": "n1"}],
            "triggers": [{"trigger_id": "trg_wh", "kind": "trigger_webhook", "enabled": True, "webhook_path": "p2c-hook", "config": {}}],
            "target_execution_host": "local",
        }
        st_reg, _, reg_body = http_json(
            f"{base_url}/v1/workflows/register",
            method="POST",
            token=auth_token,
            json_body={"workflow": hook_wf},
        )
        assert_true(st_reg == 200 and reg_body.get("registered") is True, f"POST /v1/workflows/register failed: {st_reg} {reg_body}")

        hook_payload = json.dumps({"order_id": "ORD-P2C-99"}).encode("utf-8")
        ts_str = str(int(time.time()))
        sig_hdr = sign_runner_hmac(hmac_secret, ts_str, "POST", "/v1/webhooks/p2c-hook", hook_payload)
        st_wh, _, wh_raw = http_raw(
            f"{base_url}/v1/webhooks/p2c-hook",
            method="POST",
            body=hook_payload,
            headers={
                "Content-Type": "application/json",
                "X-Wpmmcc-Timestamp": ts_str,
                "X-Wpmmcc-Signature": sig_hdr,
            },
        )
        wh_body = json.loads(wh_raw.decode("utf-8")) if wh_raw else {}
        assert_true(st_wh == 200 and wh_body.get("status") == "succeeded", f"HMAC webhook execution failed: {st_wh} {wh_body}")

        st_get, _, get_body = http_json(f"{base_url}/v1/runs/{exec_run_id}", token=auth_token)
        assert_true(st_get == 200 and get_body.get("run_id") == exec_run_id, f"GET /v1/runs/{exec_run_id} failed: {st_get} {get_body}")

        # 2d. SSRF check directly on workflow-runner
        ssrf_runner_wf = {
            "schema_version": 1,
            "workflow_id": f"wf_runner_ssrf_{self.run_id}",
            "workspace_id": "personal",
            "name": "Runner SSRF Guard",
            "description": "Reject metadata IP",
            "nodes": [
                {"node_id": "n0", "kind": "trigger_manual", "label": "Start", "position_x": 0.0, "position_y": 0.0, "config": {}},
                {"node_id": "n1", "kind": "n8n", "label": "SSRF", "position_x": 200.0, "position_y": 0.0, "config": {"webhook_url": SSRF_TEST_URL, "method": "GET"}},
            ],
            "edges": [{"edge_id": "e1", "source": "n0", "target": "n1"}],
            "triggers": [],
            "target_execution_host": "local",
        }
        st_ssrf, _, ssrf_body = http_json(
            f"{base_url}/v1/runs/execute",
            method="POST",
            token=auth_token,
            json_body={"workflow": ssrf_runner_wf, "inputs": {}},
        )
        assert_true(
            st_ssrf != 200 or ssrf_body.get("status") == "failed",
            f"Expected workflow-runner SSRF rejection, got HTTP {st_ssrf} {ssrf_body}",
        )

        # 2e. Confirm zero raw secrets persisted in runner_data
        for p in runner_data.rglob("*"):
            if p.is_file():
                txt = p.read_text(encoding="utf-8", errors="replace")
                assert_true(dummy_runner_secret not in txt, f"Raw BYO secret leaked to runner disk: {p}")

        stop_proc(proc)
        self.record(
            "P2C-RUNNER-CONTAINER",
            "PASS",
            "real_acceptance",
            "wpmmcc-workflow-runner /healthz, 401 unauth/bad-auth rejection, Bearer /v1/runs/execute, HMAC-SHA256 /v1/webhooks/*, SSRF guard & zero-secret disk check verified",
        )

    # ------------------------------------------------------------------
    # 3. Real CPA BYO Model & Headless Agent Decision Nodes
    # ------------------------------------------------------------------
    def test_optional_cpa_ai_decision_nodes(self, args: argparse.Namespace, mock_url: str) -> None:
        cpa_url = (args.cpa_base_url or "").strip().rstrip("/")
        cpa_key = (args.cpa_api_key or "").strip()
        if not cpa_url or not cpa_key:
            self.record(
                "P2C-AI-DECISION-CPA",
                "blocked",
                "real_acceptance",
                "Real CPA BYO Model & Agent Decision node verification skipped",
                blocked_reason="--cpa-base-url and --cpa-api-key not provided at runtime",
            )
            return

        cpa_model = (args.cpa_model or "").strip() or "gpt-5.6-terra"
        agent_id = (args.agent_id or "").strip() or "codex"
        prof = f"p2c-cpa-{self.run_id}"
        pw = f"P2C-Cpa-{secrets.token_urlsafe(12)}"

        cpa_home = self.tmp_root / "cpa-home"
        codex_dir = cpa_home / ".codex"
        codex_dir.mkdir(parents=True, exist_ok=True)
        (codex_dir / "config.toml").write_text(
            "\n".join([
                f"model = {json.dumps(cpa_model)}",
                'model_provider = "cpa"',
                "",
                "[model_providers.cpa]",
                'name = "CPA"',
                f"base_url = {json.dumps(cpa_url)}",
                'env_key = "CODEX_API_KEY"',
                'wire_api = "responses"',
                "",
            ]),
            encoding="utf-8",
        )

        cpa_env = {
            "WPMMCC_VAULT_PASSPHRASE": pw,
            "OPENAI_BASE_URL": cpa_url,
            "OPENAI_API_KEY": cpa_key,
            "CODEX_API_KEY": cpa_key,
            "OPENAI_MODEL": cpa_model,
            "WPMMCC_ADE_MODEL_OVERRIDE": cpa_model,
        }
        br = DesktopUiBridgeHandle(self.desktop_bin, cpa_home, prof, extra_env=cpa_env)
        br.start()
        self.bridges.append(br)

        proj_dir = self.tmp_root / "cpa-wf-proj"
        self._init_git_project(br, proj_dir, "P2C CPA Workflow Proj", isolated_env(cpa_home, cpa_env))

        # 3a. Configure BYO model pointing to runtime CPA endpoint & verify secret is not returned in list
        byo_id = f"byo_cpa_{self.run_id}"
        up = br.dispatch(
            None,
            "byo_model_config_upsert",
            {
                "req": {
                    "config_id": byo_id,
                    "name": "CPA Runtime Model",
                    "provider_kind": "openai",
                    "base_url": cpa_url,
                    "model": cpa_model,
                    "api_key": cpa_key,
                    "workspace_id": "personal",
                }
            },
        )
        assert_true(up.get("ok") is True, f"byo_model_config_upsert (CPA) failed: {up}")

        lst = br.dispatch(None, "byo_model_config_list", {"workspace_id": "personal"})
        assert_true(lst.get("ok") is True and cpa_key not in json.dumps(lst), f"BYO model list failed or leaked api_key: {lst}")

        # 3b. Execute workflow with byo_model_decision + conditional route selection
        byo_wf_id = f"wf_cpa_byo_{self.run_id}"
        byo_wf = {
            "schema_version": 1,
            "workflow_id": byo_wf_id,
            "workspace_id": "personal",
            "name": "CPA BYO Model Decision Route",
            "description": "Real CPA structured JSON decision routing",
            "nodes": [
                {"node_id": "n0", "kind": "trigger_manual", "label": "Start", "position_x": 0.0, "position_y": 100.0, "config": {}},
                {
                    "node_id": "n_byo",
                    "kind": "byo_model_decision",
                    "label": "CPA BYO Classifier",
                    "position_x": 220.0,
                    "position_y": 100.0,
                    "config": {
                        "byo_model_config_id": byo_id,
                        "system_prompt": "You are a strict JSON router. Output only raw JSON matching the schema.",
                        "prompt": "Classify urgent production outage ticket: return {\"route_key\": \"escalate\", \"reason\": \"outage\"}.",
                        "output_schema": {
                            "type": "object",
                            "properties": {
                                "route_key": {"type": "string", "enum": ["escalate", "resolve"]},
                                "reason": {"type": "string"},
                            },
                            "required": ["route_key", "reason"],
                        },
                        "route_keys": ["escalate", "resolve"],
                        "temperature": 0.0,
                    },
                    "timeout_secs": 90,
                },
                {"node_id": "n_escalate", "kind": "n8n", "label": "Escalate", "position_x": 460.0, "position_y": 40.0, "config": {"webhook_url": f"{mock_url}/n8n/webhook/escalate", "method": "POST"}},
                {"node_id": "n_resolve", "kind": "node_red", "label": "Resolve", "position_x": 460.0, "position_y": 180.0, "config": {"endpoint_url": f"{mock_url}/node-red/flow/resolve", "method": "POST"}},
            ],
            "edges": [
                {"edge_id": "e1", "source": "n0", "target": "n_byo"},
                {"edge_id": "e2", "source": "n_byo", "target": "n_escalate", "source_handle": "escalate"},
                {"edge_id": "e3", "source": "n_byo", "target": "n_resolve", "source_handle": "resolve"},
            ],
            "triggers": [],
            "target_execution_host": "local",
        }
        assert_true(br.dispatch(None, "workflow_save", {"definition": byo_wf}).get("ok") is True, "save CPA BYO workflow failed")
        trig_byo = br.dispatch(None, "workflow_trigger", {"workflow_id": byo_wf_id, "workspace_id": "personal", "inputs": {}}, timeout=120.0)
        assert_true(trig_byo.get("ok") is True, f"CPA BYO workflow_trigger failed: {trig_byo}")
        byo_run_id = (trig_byo.get("data") or {}).get("run_id") or (trig_byo.get("data") or {}).get("run", {}).get("run_id")
        byo_rec = self._poll_run_terminal(br, str(byo_run_id), "personal", timeout=120.0)
        assert_true(byo_rec.get("status") == "succeeded", f"CPA BYO workflow failed: {byo_rec}")
        byo_logs = {nl.get("node_id"): nl for nl in (byo_rec.get("node_logs") or []) if isinstance(nl, dict)}
        byo_out = byo_logs.get("n_byo", {}).get("output") or {}
        chosen_byo = byo_out.get("route_key")
        assert_true(chosen_byo in ("escalate", "resolve"), f"CPA BYO output missing valid route_key: {byo_out}")
        other_byo = "n_resolve" if chosen_byo == "escalate" else "n_escalate"
        chosen_node = "n_escalate" if chosen_byo == "escalate" else "n_resolve"
        assert_true(byo_logs.get(chosen_node, {}).get("status") == "succeeded", f"Chosen BYO branch {chosen_node} did not succeed: {byo_logs}")
        assert_true(byo_logs.get(other_byo, {}).get("status") == "skipped", f"Unchosen BYO branch {other_byo} was not skipped: {byo_logs}")

        # 3c. Execute workflow with headless agent_decision node (codex -> CPA)
        agent_wf_id = f"wf_cpa_agent_{self.run_id}"
        agent_wf = {
            "schema_version": 1,
            "workflow_id": agent_wf_id,
            "workspace_id": "personal",
            "name": "CPA Headless Agent Decision",
            "description": "Headless agent_decision JSON schema & conditional routing",
            "nodes": [
                {"node_id": "n0", "kind": "trigger_manual", "label": "Start", "position_x": 0.0, "position_y": 100.0, "config": {}},
                {
                    "node_id": "n_agent",
                    "kind": "agent_decision",
                    "label": "Headless Agent Decision",
                    "position_x": 220.0,
                    "position_y": 100.0,
                    "config": {
                        "agent_id": agent_id,
                        "working_dir": str(proj_dir),
                        "prompt": "Respond ONLY with valid raw JSON: {\"route_key\": \"escalate\", \"reason\": \"agent_verified\"}.",
                        "output_schema": {
                            "type": "object",
                            "properties": {
                                "route_key": {"type": "string", "enum": ["escalate", "resolve"]},
                                "reason": {"type": "string"},
                            },
                            "required": ["route_key", "reason"],
                        },
                        "route_keys": ["escalate", "resolve"],
                    },
                    "timeout_secs": 150,
                },
                {"node_id": "n_escalate", "kind": "n8n", "label": "Escalate", "position_x": 460.0, "position_y": 40.0, "config": {"webhook_url": f"{mock_url}/n8n/webhook/escalate", "method": "POST"}},
                {"node_id": "n_resolve", "kind": "node_red", "label": "Resolve", "position_x": 460.0, "position_y": 180.0, "config": {"endpoint_url": f"{mock_url}/node-red/flow/resolve", "method": "POST"}},
            ],
            "edges": [
                {"edge_id": "e1", "source": "n0", "target": "n_agent"},
                {"edge_id": "e2", "source": "n_agent", "target": "n_escalate", "source_handle": "escalate"},
                {"edge_id": "e3", "source": "n_agent", "target": "n_resolve", "source_handle": "resolve"},
            ],
            "triggers": [],
            "target_execution_host": "local",
        }
        assert_true(br.dispatch(None, "workflow_save", {"definition": agent_wf}).get("ok") is True, "save CPA Agent workflow failed")
        trig_ag = br.dispatch(None, "workflow_trigger", {"workflow_id": agent_wf_id, "workspace_id": "personal", "inputs": {}}, timeout=180.0)
        assert_true(trig_ag.get("ok") is True, f"CPA Agent workflow_trigger failed: {trig_ag}")
        ag_run_id = (trig_ag.get("data") or {}).get("run_id") or (trig_ag.get("data") or {}).get("run", {}).get("run_id")
        ag_rec = self._poll_run_terminal(br, str(ag_run_id), "personal", timeout=180.0)
        assert_true(ag_rec.get("status") == "succeeded", f"CPA Agent workflow failed: {ag_rec}")
        ag_logs = {nl.get("node_id"): nl for nl in (ag_rec.get("node_logs") or []) if isinstance(nl, dict)}
        ag_out = ag_logs.get("n_agent", {}).get("output") or {}
        chosen_ag = ag_out.get("route_key")
        assert_true(chosen_ag in ("escalate", "resolve"), f"CPA Agent output missing valid route_key: {ag_out}")
        other_ag = "n_resolve" if chosen_ag == "escalate" else "n_escalate"
        chosen_ag_node = "n_escalate" if chosen_ag == "escalate" else "n_resolve"
        assert_true(ag_logs.get(chosen_ag_node, {}).get("status") == "succeeded", f"Chosen Agent branch {chosen_ag_node} did not succeed: {ag_logs}")
        assert_true(ag_logs.get(other_ag, {}).get("status") == "skipped", f"Unchosen Agent branch {other_ag} was not skipped: {ag_logs}")

        br.stop()
        self.record(
            "P2C-AI-DECISION-CPA",
            "PASS",
            "real_acceptance",
            f"Real CPA ({cpa_model}) byo_model_decision (route={chosen_byo}) & headless agent_decision ({agent_id}, route={chosen_ag}) + conditional routing verified",
        )

    # ------------------------------------------------------------------
    # 4. Optional Remote SSH Runner Cluster Check
    # ------------------------------------------------------------------
    def test_optional_ssh_cluster_runner(self, args: argparse.Namespace) -> None:
        ssh_host = (args.ssh_host or "").strip()
        if not ssh_host:
            self.record(
                "P2C-CLUSTER-RUNNER",
                "blocked",
                "real_acceptance",
                "Remote SSH workflow-runner cluster check skipped",
                blocked_reason="--ssh-host not provided at runtime",
            )
            return

        ssh_port = str(args.ssh_port or "22").strip()
        ssh_user = (args.ssh_user or "root").strip()
        ssh_pw = (args.ssh_password or "").strip()
        host_key_sha256 = (args.ssh_host_key_sha256 or "").strip()
        prof = f"p2c-ssh-{self.run_id}"
        pw = f"P2C-Ssh-{secrets.token_urlsafe(12)}"

        br = DesktopUiBridgeHandle(self.desktop_bin, self.home_dir, prof, extra_env={"WPMMCC_VAULT_PASSPHRASE": pw})
        br.start()
        self.bridges.append(br)

        srv_id = f"srv_p2c_{self.run_id}"
        upsert_params: dict[str, Any] = {
            "server_id": srv_id,
            "name": f"P2C Cluster Node ({ssh_host})",
            "host": ssh_host,
            "port": int(ssh_port),
            "ssh_user": ssh_user,
            "auth_mode": "password" if ssh_pw else "ssh_key",
            "runtime_kind": "docker",
        }
        if ssh_pw:
            upsert_params["ssh_password"] = ssh_pw
        if host_key_sha256:
            upsert_params["host_key_sha256"] = host_key_sha256

        up = br.dispatch(None, "server_upsert", upsert_params)
        assert_true(up.get("ok") is True, f"server_upsert failed: {up}")
        prb = br.dispatch(None, "server_probe", {"server_id": srv_id}, timeout=45.0)
        assert_true(
            prb.get("ok") is True
            and (prb.get("data") or {}).get("server", {}).get("status") == "ready",
            f"server_probe failed or unreachable: {prb}",
        )

        runner_name = f"wpmmcc-p2c-runner-{self.run_id}"
        dep = br.dispatch(
            None,
            "workflow_runner_deploy",
            {
                "req": {
                    "workspace_id": "personal",
                    "target_host_id": srv_id,
                    "host_port": reserve_port(),
                    "runner_name": runner_name,
                }
            },
            timeout=180.0,
        )
        assert_true(
            dep.get("ok") is True and bool((dep.get("data") or {}).get("endpoint_url")),
            f"workflow_runner_deploy to {srv_id} failed: {dep}",
        )
        br.stop()

        self.record(
            "P2C-CLUSTER-RUNNER",
            "PASS",
            "real_acceptance",
            f"Remote SSH target {ssh_user}@{ssh_host}:{ssh_port} probed ready and deployed workflow-runner ({runner_name})",
        )

    def cleanup(self) -> None:
        self.mock_server.stop()
        for br in self.bridges:
            br.stop()
        self.bridges.clear()
        for p in self.procs:
            stop_proc(p)
        self.procs.clear()
        for cid in self.docker_containers:
            subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
        self.docker_containers.clear()
        if not self.keep_temp and self.tmp_root.exists():
            shutil.rmtree(self.tmp_root, ignore_errors=True)
        elif self.keep_temp:
            log(f"[INFO] Preserved temp dir: {self.tmp_root}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Phase 2C Workflow End-to-End Verification Suite")
    parser.add_argument("--bin-dir", type=Path, default=None, help="Compiled binaries directory")
    parser.add_argument("--keep-temp", action="store_true", help="Preserve temp workspace after exit")
    parser.add_argument("--cpa-base-url", default=os.environ.get("WPMMCC_CPA_BASE_URL", ""))
    parser.add_argument("--cpa-api-key", default=os.environ.get("WPMMCC_CPA_API_KEY", ""))
    parser.add_argument("--cpa-model", default=os.environ.get("WPMMCC_CPA_MODEL", ""))
    parser.add_argument("--agent-id", default=os.environ.get("WPMMCC_PHASE2C_AGENT_ID", "codex"))
    parser.add_argument("--ssh-host", default=os.environ.get("WPMMCC_PHASE2C_SSH_HOST", ""))
    parser.add_argument("--ssh-port", default=os.environ.get("WPMMCC_PHASE2C_SSH_PORT", "22"))
    parser.add_argument("--ssh-user", default=os.environ.get("WPMMCC_PHASE2C_SSH_USER", "root"))
    parser.add_argument("--ssh-password", default=os.environ.get("WPMMCC_PHASE2C_SSH_PASSWORD", ""))
    parser.add_argument("--ssh-host-key-sha256", default=os.environ.get("WPMMCC_PHASE2C_SSH_HOST_KEY_SHA256", ""))
    parser.add_argument("--require-cluster", action="store_true", help="Fail if cluster/CPA checks are blocked")
    parser.add_argument("--report", type=Path, default=None, help="Optional output JSON report path")
    args = parser.parse_args()

    bin_dir = auto_discover_bin_dir(args.bin_dir)
    runner = Phase2CWorkflowE2ERunner(bin_dir=bin_dir, keep_temp=args.keep_temp)
    try:
        mock_url = runner.mock_server.start()
        runner.test_local_workflow_engine_and_mcp(mock_url)
        runner.test_workflow_runner_auth_and_webhooks(mock_url)
        runner.test_optional_cpa_ai_decision_nodes(args, mock_url)
        runner.test_optional_ssh_cluster_runner(args)

        blocked_count = sum(1 for c in runner.checks if c["status"] == "blocked")
        passed_count = sum(1 for c in runner.checks if c["status"] == "PASS")
        ok = (blocked_count == 0) if args.require_cluster else True

        report = {
            "schema": "wpmmcc.phase2c_workflow_e2e.v1",
            "ok": ok,
            "os": platform.system(),
            "arch": platform.machine(),
            "bin_dir": str(bin_dir),
            "checks_passed": passed_count,
            "checks_blocked": blocked_count,
            "checks": runner.checks,
        }
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            log(f"[REPORT] Wrote {args.report}")
        log(f"[SUMMARY] Phase 2C Workflow E2E: passed={passed_count}, blocked={blocked_count}, ok={ok}")
        return 0 if ok else 1
    except Exception as exc:
        log(f"[FAIL] verify-phase2c-workflow-e2e.py failed: {exc}")
        return 1
    finally:
        runner.cleanup()


if __name__ == "__main__":
    sys.exit(main())
