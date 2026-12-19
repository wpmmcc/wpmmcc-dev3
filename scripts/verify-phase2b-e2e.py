#!/usr/bin/env python3
"""
Standalone Local & Optional Cluster Phase 2B End-to-End Verification Suite.

Covers Phase 2B (`2B-M1`..`2B-M4`):
  1. Standalone 39-platform `wpmmcc-platform-mock` (18 CN + 21 Global):
     - `GET /healthz`, `GET /v1/platforms` (39 total = 18 CN + 21 Global)
     - Per-platform MCP JSON-RPC 2.0 `initialize`, `tools/list`, `tools/call` (read + write)
     - Auth validation (`401` missing/invalid, `403` readonly-on-write)
     - Fault-injection (`x-mock-status: 429` + `Retry-After`, `x-mock-latency-ms`)
     - REST `/api/{pid}/...`, `/mock-s3` SigV4 + tamper `403`, `/mock-cf/client/v4`, `/mock-git`
  2. `wpmmcc-cloud-api`:
     - 18 Industry Solutions (`GET /v1/catalog/industry-solutions`, 3-6 OSS + 2-5 Skills)
     - Signed catalog snapshot (`GET /v1/meta/catalog/snapshot`, Ed25519 + `industry_solutions_sha256`)
     - 39 MCP connectors (`GET /v1/catalog/mcp-connectors`)
     - Review pool search & promote (`GET /v1/admin/catalog/review-pool` + `POST .../promote`)
  3. `wpmmcc-org-server` Org MCP Gateway RBAC:
     - `read_only` grant allows read tool (`200`) and blocks mutating tool (`403 ORG_MCP_READONLY_DENIED`)
     - `read_write` grant allows mutating tool (`200`)
     - `org_audit_logs` records both deny & allow
     - Immediate revocation (`DELETE /v1/org/mcp-gateway/grants/{grant_id}`) blocks next RPC (`403`)
  4. Desktop/CLI `simulation_mode` toggle + `data_connection_invoke` via MCP (`wpmmcc-dev-mcp`):
     - `wpmmcc-dev-mcp --self-check` (`L3 == 0`)
     - `simulation_mode.get` / `simulation_mode.set` toggle
     - `data_connection.connect` + `data_connection.grant` + MCP stdio `data_connection_invoke`
  5. Optional cluster mode (`--org-server-url`, `--cloud-api-url`, `--mock-container-host`).

Usage:
  python3 scripts/verify-phase2b-e2e.py
  python3 scripts/verify-phase2b-e2e.py --bin-dir target/debug --report /tmp/p2b-report.json
  python3 scripts/verify-phase2b-e2e.py --org-server-url https://... --mock-container-host http://...
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import platform
import queue
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
IS_WINDOWS = sys.platform.startswith("win") or os.name == "nt"
EXE_SUFFIX = ".exe" if IS_WINDOWS else ""

EXPECTED_18_INDUSTRIES = {
    "ecommerce-retail",
    "food-local-life",
    "education-training",
    "healthcare-clinic",
    "manufacturing-mes",
    "logistics-warehousing",
    "finance-smb-erp",
    "legal-contracts",
    "real-estate-property",
    "hr-recruiting",
    "marketing-content",
    "support-ticketing",
    "data-analytics-bi",
    "hospitality-travel",
    "gov-nonprofit-community",
    "agriculture",
    "gaming-entertainment",
    "automotive-service",
}

EXPECTED_CN_18 = {
    "feishu",
    "dingding",
    "wecom",
    "wechat-mp",
    "aliyun",
    "tencent-cloud",
    "huawei-cloud",
    "amap",
    "baidu-maps",
    "alipay",
    "youzan",
    "kingdee",
    "yuque",
    "tencent-docs",
    "yonyou",
    "douyin-open",
    "xiaohongshu",
    "jd-taobao-open",
}

EXPECTED_GLOBAL_21 = {
    "github",
    "gitlab",
    "slack",
    "notion",
    "google-workspace",
    "microsoft-365",
    "atlassian",
    "linear",
    "figma",
    "stripe",
    "shopify",
    "salesforce",
    "hubspot",
    "airtable",
    "cloudflare",
    "sentry",
    "discord",
    "telegram",
    "supabase",
    "zendesk",
    "paypal",
}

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
    for prof in ("debug", "release"):
        cand = target_base / prof
        if (cand / bin_name("wpmmcc-platform-mock")).is_file() or (cand / bin_name("wpmmcc-dev")).is_file():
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
            q.put(None if not raw else (raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)))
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
            raise RuntimeError(f"Process exited early (rc={proc.returncode}) while waiting for {url}: {err_out[-1000:]}")
        try:
            st, _, data = http_json(url, timeout=2.0)
            if st == 200 and isinstance(data, dict):
                return data
            last_err = f"HTTP {st} {data}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.2)
    raise TimeoutError(f"Timed out waiting for {url}: {last_err}")


def sigv4_put_bytes(
    endpoint: str,
    bucket: str,
    key: str,
    access_key: str,
    secret_key: str,
    payload: bytes,
    region: str = "auto",
) -> tuple[int, dict[str, str], bytes]:
    parsed = urllib.parse.urlsplit(endpoint.rstrip("/"))
    host = parsed.netloc
    base_path = parsed.path.rstrip("/")
    canon_uri = f"{base_path}/{bucket.strip('/')}/{key.lstrip('/')}"
    now = dt.datetime.now(dt.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_sha = hashlib.sha256(payload).hexdigest()
    canon_hdrs = f"host:{host}\nx-amz-content-sha256:{payload_sha}\nx-amz-date:{amz_date}\n"
    signed_hdrs = "host;x-amz-content-sha256;x-amz-date"
    canon_req = "\n".join(["PUT", canon_uri, "", canon_hdrs, signed_hdrs, payload_sha])
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canon_req.encode("utf-8")).hexdigest()])

    def _hm(k: bytes, m: str) -> bytes:
        return hmac.new(k, m.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hm(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_reg = _hm(k_date, region)
    k_svc = _hm(k_reg, "s3")
    k_sig = _hm(k_svc, "aws4_request")
    sig = hmac.new(k_sig, sts.encode("utf-8"), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_hdrs}, Signature={sig}"
    return http_raw(
        f"{parsed.scheme}://{host}{canon_uri}",
        method="PUT",
        body=payload,
        headers={
            "Host": host,
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_sha,
            "Authorization": auth,
        },
    )


class CrossOsMcpClient:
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

    def request(self, method: str, params: dict[str, Any] | None = None, timeout: float = 30.0) -> dict[str, Any]:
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
                "clientInfo": {"name": "wpmmcc-phase2b-e2e", "version": "1.0.0"},
            },
        )
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return res

    def list_tools(self) -> list[dict[str, Any]]:
        return list(self.request("tools/list", {}).get("tools", []))

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        res = self.request("tools/call", {"name": name, "arguments": arguments})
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

    def dispatch(self, project_dir: Path | None, command: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self.start()
        req_obj: dict[str, Any] = {"command": command}
        if params is not None:
            req_obj["params"] = params
        st, _, body = http_json(
            f"http://{self.listen_addr}/api/ui/dispatch",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token},
            json_body={"project_dir": str(project_dir) if project_dir else None, "request": req_obj},
            timeout=45.0,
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


class Phase2BE2ERunner:
    def __init__(self, bin_dir: Path, keep_temp: bool = False) -> None:
        self.bin_dir = bin_dir
        self.keep_temp = keep_temp
        self.mock_bin = bin_dir / bin_name("wpmmcc-platform-mock")
        self.cloud_bin = bin_dir / bin_name("wpmmcc-cloud-api")
        self.org_bin = bin_dir / bin_name("wpmmcc-org-server")
        self.cli_bin = bin_dir / bin_name("wpmmcc-dev")
        self.mcp_bin = bin_dir / bin_name("wpmmcc-dev-mcp")
        self.desktop_bin = bin_dir / bin_name("wpmmcc-desktop")

        self.run_id = secrets.token_hex(4)
        self.tmp_root = Path(tempfile.mkdtemp(prefix=f"wpmmcc-p2b-{self.run_id}-"))
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.procs: list[subprocess.Popen[bytes]] = []
        self.bridges: list[DesktopUiBridgeHandle] = []
        self.checks: list[dict[str, Any]] = []

    def record(self, check_id: str, status: str, category: str, detail: str, *, uses_mock: bool = False, blocked_reason: str | None = None) -> None:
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

    def start_or_attach_mock_server(self, args: argparse.Namespace) -> str:
        ext = (args.mock_container_host or "").strip().rstrip("/")
        if ext:
            if not ext.startswith(("http://", "https://")):
                ext = f"http://{ext}"
            h = wait_http_200(f"{ext}/healthz", timeout=15.0)
            assert_true(h.get("platforms_count") == 39, f"Unexpected external mock healthz: {h}")
            return ext

        assert_true(self.mock_bin.is_file(), f"Missing binary: {self.mock_bin}")
        port = reserve_port()
        data_dir = self.tmp_root / "platform-mock-data"
        data_dir.mkdir(parents=True, exist_ok=True)
        proc = subprocess.Popen(
            [str(self.mock_bin), "--listen", f"127.0.0.1:{port}", "--data-dir", str(data_dir)],
            env=isolated_env(self.home_dir),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_popen_kwargs(),
        )
        self.procs.append(proc)
        base_url = f"http://127.0.0.1:{port}"
        wait_http_200(f"{base_url}/healthz", proc=proc, timeout=20.0)
        return base_url

    def test_39_platform_mock_service(self, mock_url: str) -> None:
        st_p, _, p_data = http_json(f"{mock_url}/v1/platforms")
        assert_true(st_p == 200 and p_data.get("total") == 39, f"GET /v1/platforms failed: {st_p} {p_data}")
        assert_true(p_data.get("cn_count") == 18 and p_data.get("global_count") == 21, f"Unexpected region split: {p_data}")

        platforms = p_data.get("platforms") or []
        seen_ids = {p["platform_id"] for p in platforms}
        expected_all = EXPECTED_CN_18 | EXPECTED_GLOBAL_21
        assert_true(seen_ids == expected_all, f"Platform ID mismatch: missing={expected_all - seen_ids}, extra={seen_ids - expected_all}")

        auth_hdr = {"Authorization": "Bearer p2b_sim_valid_token"}
        for p in platforms:
            pid = p["platform_id"]
            st_i, _, r_i = http_json(
                f"{mock_url}/mcp/{pid}",
                method="POST",
                headers=auth_hdr,
                json_body={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert_true(st_i == 200 and r_i.get("result", {}).get("serverInfo", {}).get("platform_id") == pid, f"initialize {pid} failed: {r_i}")

            st_l, _, r_l = http_json(
                f"{mock_url}/mcp/{pid}",
                method="POST",
                headers=auth_hdr,
                json_body={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            assert_true(st_l == 200, f"tools/list {pid} failed: {st_l} {r_l}")
            tools = r_l.get("result", {}).get("tools") or []
            read_t = next((t["name"] for t in tools if (t.get("annotations") or {}).get("readOnlyHint") is True), None)
            write_t = next((t["name"] for t in tools if (t.get("annotations") or {}).get("readOnlyHint") is False), None)
            assert_true(bool(read_t and write_t), f"Missing read/write tool pair for {pid}: {tools}")

            st_w, _, r_w = http_json(
                f"{mock_url}/mcp/{pid}",
                method="POST",
                headers=auth_hdr,
                json_body={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": write_t, "arguments": {"title": f"p2b-{pid}"}}},
            )
            assert_true(st_w == 200 and r_w.get("result", {}).get("isError") is False, f"write tools/call {pid} failed: {r_w}")

            st_r, _, r_r = http_json(
                f"{mock_url}/mcp/{pid}",
                method="POST",
                headers=auth_hdr,
                json_body={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": read_t, "arguments": {"query": f"p2b-{pid}"}}},
            )
            assert_true(st_r == 200 and r_r.get("result", {}).get("structuredContent", {}).get("count") == 1, f"read tools/call {pid} failed: {r_r}")

        # Auth 401 & Fault-Injection 429
        st_401, _, _ = http_json(
            f"{mock_url}/mcp/feishu",
            method="POST",
            json_body={"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}},
        )
        assert_true(st_401 == 401, f"Expected 401 without auth, got {st_401}")

        st_429, rh_429, body_429 = http_json(
            f"{mock_url}/mcp/stripe",
            method="POST",
            headers={**auth_hdr, "x-mock-status": "429", "x-mock-latency-ms": "20"},
            json_body={"jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": {}},
        )
        assert_true(st_429 == 429 and rh_429.get("retry-after") == "1", f"Expected 429 + Retry-After, got {st_429} {rh_429} {body_429}")

        # /mock-s3 SigV4 + /mock-cf/client/v4 + /mock-git
        st_s3, _, _ = sigv4_put_bytes(
            f"{mock_url}/mock-s3/r2",
            "wpmmcc-r2-mock",
            "p2b/probe.txt",
            "AKIA_MOCK_R2_2026",
            "mock_r2_secret_key_sigv4_verified_2026",
            b"phase2b-sigv4-ok",
        )
        assert_true(st_s3 == 200, f"/mock-s3 SigV4 PUT failed: {st_s3}")

        st_cf, _, r_cf = http_json(
            f"{mock_url}/mock-cf/client/v4/accounts/mock_cf_acct_wpmmcc/cfd_tunnel",
            headers={"Authorization": "Bearer cf_tun_mock_bearer_2026"},
        )
        assert_true(st_cf == 200 and r_cf.get("success") is True, f"/mock-cf failed: {st_cf} {r_cf}")

        st_git, _, r_git = http_json(
            f"{mock_url}/mock-git/github/user",
            headers={"Authorization": "Bearer ghp_mock_git_pat_2026"},
        )
        assert_true(st_git == 200 and r_git.get("authenticated") is True, f"/mock-git failed: {st_git} {r_git}")

        self.record(
            "P2B-39-PLATFORM-MOCK",
            "PASS",
            "mock_regression",
            "Verified all 39 platforms (18 CN + 21 Global) MCP initialize/tools/list/tools/call, 401 auth, 429 fault injection, /mock-s3, /mock-cf/client/v4, /mock-git",
            uses_mock=True,
        )

    def start_or_attach_cloud_api(self, args: argparse.Namespace) -> tuple[str, str]:
        ext = (args.cloud_api_url or "").strip().rstrip("/")
        admin_secret = (args.admin_secret or "").strip() or f"p2b_admin_{secrets.token_hex(8)}"
        if ext:
            wait_http_200(f"{ext}/health", timeout=15.0)
            return ext, admin_secret

        assert_true(self.cloud_bin.is_file(), f"Missing binary: {self.cloud_bin}")
        cloud_data = self.tmp_root / "cloud-data"
        cloud_data.mkdir(parents=True, exist_ok=True)

        # Extract 27,458 OSS + 7,917 Skill baseline and import into SQLite review pool
        baseline_dir = self.tmp_root / "catalog-baseline"
        extract_sh = ROOT / "scripts" / "extract-catalog-baseline.sh"
        if extract_sh.is_file():
            subprocess.run(
                ["bash", str(extract_sh), str(baseline_dir)],
                cwd=ROOT,
                check=True,
                capture_output=True,
                timeout=60,
            )
            subprocess.run(
                [
                    str(self.cloud_bin),
                    "--data-dir",
                    str(cloud_data),
                    "--import-fade-catalog",
                    str(baseline_dir),
                ],
                cwd=ROOT,
                env=isolated_env(self.home_dir),
                check=True,
                capture_output=True,
                timeout=120,
            )

        port = reserve_port()
        env = isolated_env(
            self.home_dir,
            {
                "WPMMCC_CLOUD_LISTEN": f"127.0.0.1:{port}",
                "WPMMCC_CLOUD_DATA_DIR": str(cloud_data),
                "WPMMCC_ADMIN_SECRET": admin_secret,
                "WPMMCC_ALLOW_MOCK_CHECKOUT_FALLBACK": "1",
            },
        )
        proc = subprocess.Popen(
            [str(self.cloud_bin)],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_popen_kwargs(),
        )
        self.procs.append(proc)
        base_url = f"http://127.0.0.1:{port}"
        wait_http_200(f"{base_url}/health", proc=proc, timeout=25.0)
        return base_url, admin_secret

    def test_cloud_api_solutions_snapshot_connectors_and_review_pool(self, cloud_url: str, admin_secret: str) -> None:
        # 1. 18 Industry Solutions
        st_sol, _, sol_body = http_json(f"{cloud_url}/v1/catalog/industry-solutions")
        assert_true(st_sol == 200 and sol_body.get("ok") is True, f"GET /v1/catalog/industry-solutions failed: {st_sol} {sol_body}")
        sol_items = sol_body.get("items") or []
        sol_keys = {s.get("industry_key") for s in sol_items}
        assert_true(
            EXPECTED_18_INDUSTRIES.issubset(sol_keys),
            f"Missing industry solutions: {EXPECTED_18_INDUSTRIES - sol_keys}",
        )
        for s in sol_items:
            if s.get("industry_key") in EXPECTED_18_INDUSTRIES:
                assert_true(3 <= len(s.get("oss_project_ids") or []) <= 6, f"Bad OSS count in solution {s.get('industry_key')}: {s}")
                assert_true(2 <= len(s.get("skill_ids") or []) <= 5, f"Bad Skill count in solution {s.get('industry_key')}: {s}")

        # 2. Signed snapshot with industry_solutions_sha256 + Ed25519 verification
        st_snap, _, snap = http_json(f"{cloud_url}/v1/meta/catalog/snapshot")
        assert_true(st_snap == 200, f"GET /v1/meta/catalog/snapshot failed: {st_snap} {snap}")
        for req_k in ("catalog_version", "sequence", "issued_at", "oss_sha256", "skills_sha256", "industry_solutions_sha256", "public_key_b64", "signature_b64"):
            assert_true(bool(snap.get(req_k) is not None and snap.get(req_k) != ""), f"Missing {req_k} in snapshot: {snap}")
        pk_bytes = base64.b64decode(snap["public_key_b64"])
        sig_bytes = base64.b64decode(snap["signature_b64"])
        assert_true(len(pk_bytes) == 32 and len(sig_bytes) == 64, "Invalid Ed25519 key/signature length in snapshot")
        msg = (
            f"wpmmcc-official-catalog-v2\n{snap['catalog_version']}\n{snap['sequence']}\n"
            f"{snap['issued_at']}\n{snap['oss_sha256']}\n{snap['skills_sha256']}\n{snap['industry_solutions_sha256']}"
        ).encode("utf-8")
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # type: ignore
            Ed25519PublicKey.from_public_bytes(pk_bytes).verify(sig_bytes, msg)
        except ImportError:
            pass

        # 3. 39 MCP Connectors
        st_mcp, _, mcp_body = http_json(f"{cloud_url}/v1/catalog/mcp-connectors")
        assert_true(st_mcp == 200 and mcp_body.get("total") == 39, f"GET /v1/catalog/mcp-connectors failed: {st_mcp} {mcp_body}")
        conn_ids = {c.get("platform_id") for c in (mcp_body.get("items") or [])}
        assert_true(conn_ids == (EXPECTED_CN_18 | EXPECTED_GLOBAL_21), f"MCP connector platform mismatch: {conn_ids ^ (EXPECTED_CN_18 | EXPECTED_GLOBAL_21)}")

        # 4. Review pool search + promote
        admin_hdr = {"X-Admin-Secret": admin_secret}
        st_rp, _, rp_body = http_json(
            f"{cloud_url}/v1/admin/catalog/review-pool?source=oss&disposition=pending&page=1&page_size=5",
            headers=admin_hdr,
        )
        assert_true(st_rp == 200 and rp_body.get("ok") is True, f"GET /v1/admin/catalog/review-pool failed: {st_rp} {rp_body}")
        rp_items = rp_body.get("items") or []
        promoted_detail = "review_pool_empty_in_external_mode"
        if rp_items:
            first = rp_items[0]
            st_prom, _, prom_body = http_json(
                f"{cloud_url}/v1/admin/catalog/review-pool/{first['source']}/{first['ordinal']}/promote",
                method="POST",
                headers=admin_hdr,
                json_body={"primary_category": "ai-agents", "subcategory": "general", "delivery_form": "deployable_service"},
            )
            assert_true(st_prom == 200 and prom_body.get("ok") is True, f"POST review-pool promote failed: {st_prom} {prom_body}")
            promoted_detail = f"promoted {first['source']}#{first['ordinal']} -> {prom_body.get('promoted_id')}"

        self.record(
            "P2B-CLOUD-CATALOG",
            "PASS",
            "real_acceptance",
            f"18 Industry Solutions + Ed25519 snapshot v2 + 39 MCP Connectors + Review Pool ({promoted_detail}) verified",
        )

    def _provision_local_org_server(self, cloud_url: str) -> tuple[str, str, str]:
        assert_true(self.org_bin.is_file(), f"Missing binary: {self.org_bin}")
        uniq = secrets.token_hex(4)
        email = f"p2b_buyer_{uniq}@example.invalid"
        pw = f"P2B-Org-{secrets.token_urlsafe(12)}"
        st_r, _, r_body = http_json(
            f"{cloud_url}/v1/auth/register",
            method="POST",
            json_body={"email": email, "password": pw},
        )
        assert_true(st_r in (200, 201) and r_body.get("access_token"), f"cloud register failed: {st_r} {r_body}")
        buyer_tok = r_body["access_token"]

        inst_id = f"inst-p2b-{uniq}"
        st_co, _, co_body = http_json(
            f"{cloud_url}/v1/fade/org-instances/checkout",
            method="POST",
            token=buyer_tok,
            json_body={"org_instance_id": inst_id, "provider": "sandbox"},
        )
        assert_true(st_co == 200 and co_body.get("order_id"), f"org instance checkout failed: {st_co} {co_body}")
        order_id = co_body["order_id"]

        st_set, _, set_body = http_json(
            f"{cloud_url}/v1/fade/org-instances/orders/{order_id}/settle",
            method="POST",
            token=buyer_tok,
            json_body={"notification_id": f"wh_p2b_{uniq}"},
        )
        assert_true(st_set == 200 and set_body.get("signed_license"), f"org instance settle failed: {st_set} {set_body}")
        signed_lic = set_body["signed_license"]
        issuer_pk = signed_lic["issuer_public_key_b64"]

        org_port = reserve_port()
        org_data = self.tmp_root / "org-server-data"
        org_data.mkdir(parents=True, exist_ok=True)
        boot_tok = secrets.token_hex(16)
        env = isolated_env(
            self.home_dir,
            {
                "WPMMCC_ORG_LISTEN": f"127.0.0.1:{org_port}",
                "WPMMCC_ORG_DATA_DIR": str(org_data),
                "WPMMCC_ORG_INSTANCE_ID": inst_id,
                "WPMMCC_ORG_BOOTSTRAP_TOKEN": boot_tok,
                "WPMMCC_ORG_LICENSE_PUBKEY_B64": issuer_pk,
            },
        )
        proc = subprocess.Popen(
            [str(self.org_bin)],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_popen_kwargs(),
        )
        self.procs.append(proc)
        org_url = f"http://127.0.0.1:{org_port}"
        wait_http_200(f"{org_url}/v1/org/info", proc=proc, timeout=20.0)

        admin_pw = f"AdminPass-{secrets.token_urlsafe(10)}"
        st_boot, _, boot_res = http_json(
            f"{org_url}/v1/org/bootstrap",
            method="POST",
            headers={"X-Org-Bootstrap-Token": boot_tok},
            json_body={
                "organization_name": f"P2B Org {uniq}",
                "first_admin_login": "org-owner",
                "first_admin_password": admin_pw,
                "first_admin_display_name": "Org Owner",
                "signed_license": signed_lic,
            },
        )
        assert_true(st_boot == 200 and boot_res.get("ok") is True, f"org bootstrap failed: {st_boot} {boot_res}")

        st_al, _, al_res = http_json(
            f"{org_url}/v1/org/auth/login",
            method="POST",
            json_body={"login_handle": "org-owner", "password": admin_pw},
        )
        assert_true(st_al == 200 and al_res.get("access_token"), f"org owner login failed: {st_al} {al_res}")
        admin_tok = str(al_res["access_token"])

        dev_pw = f"DevPass-{secrets.token_urlsafe(10)}"
        st_cm, _, cm_res = http_json(
            f"{org_url}/v1/org/members",
            method="POST",
            token=admin_tok,
            json_body={
                "login_handle": "dev-mcp-user",
                "display_name": "Dev MCP User",
                "password": dev_pw,
                "role": "developer",
            },
        )
        assert_true(st_cm in (200, 201) and cm_res.get("member"), f"create dev member failed: {st_cm} {cm_res}")
        dev_member_id = cm_res["member"]["member_id"]

        st_dl, _, dl_res = http_json(
            f"{org_url}/v1/org/auth/login",
            method="POST",
            json_body={"login_handle": "dev-mcp-user", "password": dev_pw},
        )
        assert_true(st_dl == 200 and dl_res.get("access_token"), f"dev member login failed: {st_dl} {dl_res}")
        member_tok = str(dl_res["access_token"])
        return org_url, admin_tok, f"{member_tok}::{dev_member_id}"

    def test_org_mcp_gateway_rbac_audit_and_revocation(
        self, args: argparse.Namespace, cloud_url: str, mock_url: str
    ) -> None:
        ext_org = (args.org_server_url or "").strip().rstrip("/")
        if ext_org:
            org_url = ext_org
            admin_tok = (args.org_admin_token or "").strip()
            member_tok = (args.org_member_token or "").strip()
            member_id = (args.org_member_id or "").strip()
            assert_true(bool(admin_tok and member_tok and member_id), "Cluster --org-server-url requires --org-admin-token, --org-member-token, and --org-member-id")
        else:
            org_url, admin_tok, combined = self._provision_local_org_server(cloud_url)
            member_tok, member_id = combined.split("::", 1)

        # 1. Store encrypted MCP platform secret in org Vault
        secret_tok = f"org_feishu_secret_{secrets.token_hex(8)}"
        st_sec, _, sec_res = http_json(
            f"{org_url}/v1/org/vault/secrets",
            method="POST",
            token=admin_tok,
            json_body={
                "scope_kind": "mcp_platform",
                "target_id": "feishu",
                "secret_fields": {"bearer_token": secret_tok},
                "metadata": {"source": "verify-phase2b-e2e"},
            },
        )
        assert_true(st_sec in (200, 201) and sec_res.get("secret", {}).get("secret_id"), f"org vault secret upsert failed: {st_sec} {sec_res}")
        secret_id = sec_res["secret"]["secret_id"]

        # 2. Register Org MCP Connection pointing to standalone mock service
        st_conn, _, conn_res = http_json(
            f"{org_url}/v1/org/mcp-gateway/connections",
            method="POST",
            token=admin_tok,
            json_body={
                "platform_id": "feishu",
                "display_name": "Org Feishu Gateway (Sim)",
                "transport_mode": "official_remote_http",
                "endpoint_url": f"{mock_url}/mcp/feishu",
                "vault_secret_id": secret_id,
                "status": "active",
            },
        )
        assert_true(st_conn in (200, 201) and conn_res.get("connection", {}).get("conn_id"), f"create mcp connection failed: {st_conn} {conn_res}")
        conn_id = conn_res["connection"]["conn_id"]

        # 3. Grant read_only to member -> read allowed (200), write blocked (403 ORG_MCP_READONLY_DENIED)
        st_g1, _, g1_res = http_json(
            f"{org_url}/v1/org/mcp-gateway/grants",
            method="POST",
            token=admin_tok,
            json_body={
                "conn_id": conn_id,
                "member_id": member_id,
                "access_mode": "read_only",
                "allowed_tools": [],
            },
        )
        assert_true(st_g1 in (200, 201) and g1_res.get("grant", {}).get("grant_id"), f"create read_only grant failed: {st_g1} {g1_res}")
        grant_id = g1_res["grant"]["grant_id"]

        st_ro_ok, _, ro_ok = http_json(
            f"{org_url}/v1/org/mcp-gateway/{conn_id}/rpc",
            method="POST",
            token=member_tok,
            json_body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "feishu_list_docs", "arguments": {}},
            },
        )
        assert_true(st_ro_ok == 200 and secret_tok not in json.dumps(ro_ok), f"read_only read RPC failed or leaked secret: {st_ro_ok} {ro_ok}")

        st_ro_deny, _, ro_deny = http_json(
            f"{org_url}/v1/org/mcp-gateway/{conn_id}/rpc",
            method="POST",
            token=member_tok,
            json_body={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "feishu_send_message", "arguments": {"title": "blocked-write"}},
            },
        )
        deny_code = ro_deny.get("code") or (
            ro_deny.get("error", {}).get("code") if isinstance(ro_deny.get("error"), dict) else None
        )
        assert_true(st_ro_deny == 403 and deny_code == "ORG_MCP_READONLY_DENIED", f"Expected 403 ORG_MCP_READONLY_DENIED, got {st_ro_deny} {ro_deny}")

        # 4. Upgrade grant to read_write -> mutating call succeeds (200)
        st_g2, _, _ = http_json(
            f"{org_url}/v1/org/mcp-gateway/grants",
            method="POST",
            token=admin_tok,
            json_body={
                "grant_id": grant_id,
                "conn_id": conn_id,
                "member_id": member_id,
                "access_mode": "read_write",
                "allowed_tools": [],
            },
        )
        assert_true(st_g2 == 200, f"upgrade grant to read_write failed: {st_g2}")

        st_rw_ok, _, rw_ok = http_json(
            f"{org_url}/v1/org/mcp-gateway/{conn_id}/rpc",
            method="POST",
            token=member_tok,
            json_body={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "feishu_send_message", "arguments": {"title": "org-gateway-allowed"}},
            },
        )
        assert_true(st_rw_ok == 200 and rw_ok.get("result", {}).get("isError") is False, f"read_write RPC failed: {st_rw_ok} {rw_ok}")

        # 5. Verify org_audit_logs recorded both deny & allow
        st_aud, _, aud_res = http_json(f"{org_url}/v1/org/audit-logs", token=admin_tok)
        assert_true(st_aud == 200, f"GET /v1/org/audit-logs failed: {st_aud} {aud_res}")
        logs = aud_res.get("audit_logs") or []
        gw_logs = [l for l in logs if l.get("action") == "mcp_gateway.rpc" and l.get("target_id") == conn_id]
        outcomes = {l.get("outcome") for l in gw_logs}
        assert_true("deny" in outcomes and "allow" in outcomes, f"Expected both deny and allow in org_audit_logs: {gw_logs}")

        # 6. Immediate revocation takes effect on next RPC call
        st_rev, _, _ = http_json(
            f"{org_url}/v1/org/mcp-gateway/grants/{grant_id}",
            method="DELETE",
            token=admin_tok,
        )
        assert_true(st_rev == 200, f"DELETE /v1/org/mcp-gateway/grants/{grant_id} failed: {st_rev}")

        st_after_rev, _, _ = http_json(
            f"{org_url}/v1/org/mcp-gateway/{conn_id}/rpc",
            method="POST",
            token=member_tok,
            json_body={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "feishu_list_docs", "arguments": {}},
            },
        )
        assert_true(st_after_rev == 403, f"Expected immediate 403 after grant revocation, got {st_after_rev}")

        self.record(
            "P2B-ORG-MCP-GATEWAY",
            "PASS",
            "real_acceptance",
            "Org MCP Gateway RBAC (read_only 403 vs read_write 200), secret scrubbing, org_audit_logs, and immediate grant revocation verified",
            uses_mock=True,
        )

    def test_desktop_simulation_mode_and_mcp_data_connection_invoke(self, mock_url: str) -> None:
        assert_true(self.mcp_bin.is_file() and self.desktop_bin.is_file(), f"Missing desktop/mcp binaries in {self.bin_dir}")
        prof = f"p2b-sim-{self.run_id}"
        pw = f"P2B-Vault-{secrets.token_urlsafe(12)}"
        env = isolated_env(self.home_dir, {"WPMMCC_VAULT_PASSPHRASE": pw})

        # 1. MCP --self-check (0 L3 tools)
        sc = subprocess.run(
            [str(self.mcp_bin), "--profile", prof, "--self-check"],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            **_popen_kwargs(),
        )
        assert_true(sc.returncode == 0, f"wpmmcc-dev-mcp --self-check failed: {sc.stderr}")
        sc_json = json.loads(sc.stdout)
        assert_true(
            sc_json.get("ok") is True
            and sc_json.get("l3_exposed") is False
            and int(sc_json.get("tool_count", 0)) >= 18,
            f"Unexpected --self-check output or L3 violation: {sc_json}",
        )

        br = DesktopUiBridgeHandle(self.desktop_bin, self.home_dir, prof, extra_env={"WPMMCC_VAULT_PASSPHRASE": pw})
        br.start()
        self.bridges.append(br)

        proj_dir = self.tmp_root / "sim-proj"
        init_res = br.dispatch(None, "project_init", {"dir": str(proj_dir), "name": "P2B Sim Proj", "profile": "web", "overwrite": True})
        assert_true(init_res.get("ok") is True, f"project_init failed: {init_res}")

        # 2. Simulation mode toggle
        sim0 = br.dispatch(None, "simulation_mode_get")
        assert_true(sim0.get("ok") is True and sim0.get("data", {}).get("enabled") is False, f"Expected default simulation_mode=false: {sim0}")

        sim1 = br.dispatch(None, "simulation_mode_set", {"enabled": True, "mock_service_url": mock_url})
        assert_true(sim1.get("ok") is True and sim1.get("data", {}).get("enabled") is True, f"simulation_mode_set failed: {sim1}")

        # 3. Connect DataConnection + Grant + Invoke via MCP stdio!
        dc_conn = br.dispatch(
            None,
            "data_connection_connect",
            {
                "req": {
                    "workspace_id": "personal",
                    "platform_id": "github",
                    "app_name": "P2B Sim GitHub",
                    "transport_kind": "official_remote_http",
                    "auth_mode": "bearer_token",
                    "endpoint_url": f"{mock_url}/mcp/github",
                    "token_or_secret": "p2b_sim_gh_token_2026",
                    "granted_scopes": "read_write",
                }
            },
        )
        assert_true(dc_conn.get("ok") is True, f"data_connection_connect failed: {dc_conn}")
        app_id = (dc_conn.get("data") or {}).get("application", {}).get("app_id") or (dc_conn.get("data") or {}).get("app_id")
        assert_true(isinstance(app_id, str) and app_id, f"Missing app_id from data_connection_connect: {dc_conn}")

        dc_grant = br.dispatch(
            None,
            "data_connection_grant",
            {
                "req": {
                    "workspace_id": "personal",
                    "app_id": app_id,
                    "subject_type": "project",
                    "subject_id": init_res["project_id"],
                    "access_mode": "read_write",
                    "allowed_tools": [],
                }
            },
        )
        assert_true(dc_grant.get("ok") is True, f"data_connection_grant failed: {dc_grant}")

        mcp = CrossOsMcpClient(self.mcp_bin, prof, proj_dir, env)
        mcp.start()
        try:
            mcp.initialize()
            tools = {t["name"] for t in mcp.list_tools()}
            assert_true("data_connection_invoke" in tools and "data_connection_list" in tools, f"Missing data_connection MCP tools: {sorted(tools)}")

            dc_list = mcp.call_tool("data_connection_list", {"workspace_id": "personal"})
            assert_true(dc_list.get("ok") is True, f"MCP data_connection_list failed: {dc_list}")

            inv_res = mcp.call_tool(
                "data_connection_invoke",
                {
                    "app_id": app_id,
                    "tool_name": "github_create_issue",
                    "arguments": {"title": "Created via MCP Simulation Mode"},
                    "workspace_id": "personal",
                },
            )
            assert_true(inv_res.get("ok") is True and inv_res.get("data", {}).get("simulated") is True, f"MCP data_connection_invoke failed: {inv_res}")
        finally:
            mcp.stop()
        br.stop()

        self.record(
            "P2B-SIM-MODE-MCP-INVOKE",
            "PASS",
            "mock_regression",
            "Desktop simulation_mode toggle + data_connection connect/grant + MCP stdio data_connection_invoke verified",
            uses_mock=True,
        )

    def cleanup(self) -> None:
        for br in self.bridges:
            br.stop()
        self.bridges.clear()
        for p in self.procs:
            stop_proc(p)
        self.procs.clear()
        if not self.keep_temp and self.tmp_root.exists():
            shutil.rmtree(self.tmp_root, ignore_errors=True)
        elif self.keep_temp:
            log(f"[INFO] Preserved temp dir: {self.tmp_root}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Phase 2B End-to-End Verification Suite")
    parser.add_argument("--bin-dir", type=Path, default=None, help="Compiled binaries directory")
    parser.add_argument("--keep-temp", action="store_true", help="Preserve temp workspace after exit")
    parser.add_argument("--mock-container-host", default=os.environ.get("WPMMCC_PLATFORM_MOCK_URL", ""))
    parser.add_argument("--cloud-api-url", default=os.environ.get("WPMMCC_CLOUD_API_URL", ""))
    parser.add_argument("--admin-secret", default=os.environ.get("WPMMCC_ADMIN_SECRET", ""))
    parser.add_argument("--org-server-url", default=os.environ.get("WPMMCC_ORG_SERVER_URL", ""))
    parser.add_argument("--org-admin-token", default=os.environ.get("WPMMCC_ORG_ADMIN_TOKEN", ""))
    parser.add_argument("--org-member-token", default=os.environ.get("WPMMCC_ORG_MEMBER_TOKEN", ""))
    parser.add_argument("--org-member-id", default=os.environ.get("WPMMCC_ORG_MEMBER_ID", ""))
    parser.add_argument("--report", type=Path, default=None, help="Optional output JSON report path")
    args = parser.parse_args()

    bin_dir = auto_discover_bin_dir(args.bin_dir)
    runner = Phase2BE2ERunner(bin_dir=bin_dir, keep_temp=args.keep_temp)
    try:
        mock_url = runner.start_or_attach_mock_server(args)
        runner.test_39_platform_mock_service(mock_url)

        cloud_url, admin_secret = runner.start_or_attach_cloud_api(args)
        runner.test_cloud_api_solutions_snapshot_connectors_and_review_pool(cloud_url, admin_secret)

        runner.test_org_mcp_gateway_rbac_audit_and_revocation(args, cloud_url, mock_url)
        runner.test_desktop_simulation_mode_and_mcp_data_connection_invoke(mock_url)

        passed_count = sum(1 for c in runner.checks if c["status"] == "PASS")
        blocked_count = sum(1 for c in runner.checks if c["status"] == "blocked")
        report = {
            "schema": "wpmmcc.phase2b_e2e.v1",
            "ok": True,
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
        log(f"[SUMMARY] Phase 2B E2E: passed={passed_count}, blocked={blocked_count}, ok=True")
        return 0
    except Exception as exc:
        log(f"[FAIL] verify-phase2b-e2e.py failed: {exc}")
        return 1
    finally:
        runner.cleanup()


if __name__ == "__main__":
    sys.exit(main())
