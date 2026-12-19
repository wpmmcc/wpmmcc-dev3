#!/usr/bin/env python3
"""
Standalone Local & Optional Cluster Phase 2A End-to-End Verification Suite.

Covers Phase 2A (`2A-M1`..`2A-M4`):
  1. Master-password encrypted `secrets-vault.json` v2 round-trip
     (set master password / lock / fail-closed VaultLocked / wrong passphrase /
     unlock / corrupt JSON fail-closed) + `integrations-vault.json` plaintext
     secret migration into `SecretBackend`.
  2. 4-type Application registration & listing (`ContainerService`, `Shortcut`,
     `DataConnection`, `ProjectOutput`) + uniform `workflow_node_descriptor`,
     plus `data_connection_list` and read-only `fade_task_project_kanban_summary`.
  3. `wpmmcc-dev-mcp --self-check` (`>= 17` tools, `0` L3 tools, contract `>= 2.2`)
     + real stdio JSON-RPC `ade_task_list` / `ade_task_claim` / `ade_task_progress` /
     `ade_task_submit` / `deploy_recipe_submit` + human L3 confirmation flow.
  4. Optional cluster mode (`--org-server-url`, `--ssh-target`, `--cpa-base-url`)
     for real `org-server` Vault/Bastion probe/exec & CPA Agent continuation
     verification (all runtime targets/credentials supplied strictly via CLI/env).

Usage:
  python3 scripts/verify-phase2a-e2e.py
  python3 scripts/verify-phase2a-e2e.py --bin-dir target/debug --report /tmp/p2a-report.json
  python3 scripts/verify-phase2a-e2e.py --org-server-url https://... --ssh-target ...
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import queue
import re
import secrets
import shutil
import socket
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

EXPECTED_PHASE2A_MCP_TOOLS = {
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
    candidates = [
        ROOT / "target" / "debug",
        ROOT / "target" / "release",
    ]
    target_root = ROOT / "target"
    if target_root.is_dir():
        for sub in sorted(target_root.iterdir()):
            if sub.is_dir():
                for prof in ("debug", "release"):
                    cand = sub / prof
                    if cand.is_dir():
                        candidates.append(cand)
    for cand in candidates:
        if (cand / bin_name("wpmmcc-dev")).is_file():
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


def http_json(
    url: str,
    method: str = "GET",
    json_body: Any = None,
    headers: dict[str, str] | None = None,
    token: str | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, Any]]:
    hdrs = dict(headers or {})
    body: bytes | None = None
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw.decode("utf-8")) if raw else {})
    except urllib.error.HTTPError as err:
        raw = err.read()
        try:
            return err.code, (json.loads(raw.decode("utf-8")) if raw else {})
        except Exception:
            return err.code, {"_raw": raw.decode("utf-8", errors="replace")}


def extract_json_envelope(raw: str) -> dict[str, Any]:
    for line in reversed(raw.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                return json.loads(s)
            except Exception:
                continue
    return {"_raw": raw}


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
                "clientInfo": {"name": "wpmmcc-phase2a-e2e", "version": "1.0.0"},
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
        st, body = http_json(
            f"http://{self.listen_addr}/api/ui/dispatch",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token},
            json_body={"project_dir": str(project_dir) if project_dir else None, "request": req_obj},
            timeout=45.0,
        )
        assert_true(st == 200 and isinstance(body, dict), f"POST /api/ui/dispatch {command} failed: HTTP {st} {body}")
        return body

    def list_pending(self) -> list[dict[str, Any]]:
        self.start()
        st, body = http_json(
            f"http://{self.listen_addr}/api/ui/l3-pending",
            headers={"X-Wpmmcc-Ui-Token": self.token},
        )
        assert_true(st == 200 and body.get("ok"), f"GET /api/ui/l3-pending failed: {st} {body}")
        return list(body.get("requests", []))

    def approve(self, request_id: str, ttl_secs: int = 60) -> str:
        self.start()
        st, body = http_json(
            f"http://{self.listen_addr}/api/ui/approve-l3-request",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token},
            json_body={"request_id": request_id, "ttl_secs": ttl_secs},
        )
        assert_true(st == 200 and body.get("ok") and bool(body.get("ticket")), f"approve failed: {st} {body}")
        return str(body["ticket"])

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


class Phase2AE2ERunner:
    def __init__(self, bin_dir: Path, keep_temp: bool = False) -> None:
        self.bin_dir = bin_dir
        self.keep_temp = keep_temp
        self.cli_bin = bin_dir / bin_name("wpmmcc-dev")
        self.mcp_bin = bin_dir / bin_name("wpmmcc-dev-mcp")
        self.desktop_bin = bin_dir / bin_name("wpmmcc-desktop")

        run_id = secrets.token_hex(4)
        self.tmp_root = Path(tempfile.mkdtemp(prefix=f"wpmmcc-p2a-{run_id}-"))
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.bridges: list[DesktopUiBridgeHandle] = []
        self.checks: list[dict[str, Any]] = []

    def record(self, check_id: str, status: str, category: str, detail: str, *, blocked_reason: str | None = None) -> None:
        entry: dict[str, Any] = {
            "id": check_id,
            "status": status,
            "category": category,
            "detail": detail,
        }
        if blocked_reason:
            entry["blocked_reason"] = blocked_reason
        self.checks.append(entry)
        tag = status.upper()
        log(f"[{tag} {check_id}] {detail}" + (f" ({blocked_reason})" if blocked_reason else ""))

    def new_bridge(
        self,
        profile: str,
        extra_env: dict[str, str] | None = None,
        home_dir: Path | None = None,
    ) -> DesktopUiBridgeHandle:
        br = DesktopUiBridgeHandle(self.desktop_bin, home_dir or self.home_dir, profile, extra_env=extra_env)
        br.start()
        self.bridges.append(br)
        return br

    def run_cli(
        self,
        args: list[str],
        profile: str,
        project_dir: Path | None = None,
        ui_ticket: str | None = None,
        extra_env: dict[str, str] | None = None,
        timeout: int = 60,
        home_dir: Path | None = None,
    ) -> tuple[int, dict[str, Any], str]:
        cmd = [str(self.cli_bin), "--json", "--profile", profile]
        if project_dir is not None:
            cmd.extend(["--project-dir", str(project_dir)])
        if ui_ticket:
            cmd.extend(["--ui-ticket", ui_ticket])
        cmd.extend(args)
        proc = subprocess.run(
            cmd,
            env=isolated_env(home_dir or self.home_dir, extra_env),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            **_popen_kwargs(),
        )
        return proc.returncode, extract_json_envelope(proc.stdout or ""), proc.stderr or ""

    # ------------------------------------------------------------------
    # 1. Master-Password Vault v2 + Integrations Migration
    # ------------------------------------------------------------------
    def test_vault_v2_and_integrations_migration(self) -> None:
        prof = f"p2a-vault-{self.run_id}"
        br = self.new_bridge(prof)
        proj = self.tmp_root / "vault-proj"

        init_res = br.dispatch(None, "project_init", {"dir": str(proj), "name": "Vault V2 Proj", "profile": "web", "overwrite": True})
        assert_true(init_res.get("ok") is True, f"project_init failed: {init_res}")

        st0 = br.dispatch(None, "vault_status")
        assert_true(st0.get("ok") is True, f"vault_status failed: {st0}")
        assert_true(
            st0.get("data", {}).get("backend") == "profile_file_vault",
            f"Expected profile_file_vault backend, got: {st0}",
        )

        master_pw = f"P2A-Master-{secrets.token_urlsafe(16)}"
        set_pw = br.dispatch(
            None,
            "vault_set_master_password",
            {"current_passphrase": None, "new_passphrase": master_pw, "idle_lock_secs": 900},
        )
        assert_true(set_pw.get("ok") is True, f"vault_set_master_password failed: {set_pw}")
        assert_true(
            set_pw.get("data", {}).get("master_password_configured") is True
            and set_pw.get("data", {}).get("unlocked") is True,
            f"Expected configured+unlocked vault status: {set_pw}",
        )

        secret_val = f"p2a_secret_{secrets.token_hex(12)}"
        sec_res = br.dispatch(
            proj,
            "secret_set",
            {"key": "P2A_VAULT_KEY", "value": secret_val, "env_profile": "dev"},
        )
        assert_true(sec_res.get("ok") is True, f"secret_set after master password failed: {sec_res}")

        vault_file = self.home_dir / f".wpmmcc-dev-{prof}" / "secrets-vault.json"
        assert_true(vault_file.is_file(), f"Missing secrets-vault.json at {vault_file}")
        vault_raw = vault_file.read_text(encoding="utf-8")
        assert_true(secret_val not in vault_raw, "Plaintext secret leaked into secrets-vault.json!")
        vault_json = json.loads(vault_raw)
        assert_true(vault_json.get("schema_version") == 2, f"Expected schema_version=2, got: {vault_json}")
        assert_true(
            bool(vault_json.get("salt_b64"))
            and bool(vault_json.get("nonce_b64"))
            and bool(vault_json.get("ciphertext_b64")),
            f"Missing AEAD envelope fields in secrets-vault.json: {list(vault_json.keys())}",
        )

        # Lock -> must fail closed with VAULT_LOCKED on secret write
        lk = br.dispatch(None, "vault_lock")
        assert_true(lk.get("ok") is True and lk.get("data", {}).get("unlocked") is False, f"vault_lock failed: {lk}")

        locked_write = br.dispatch(
            proj,
            "secret_set",
            {"key": "P2A_WHILE_LOCKED", "value": "should_fail", "env_profile": "dev"},
        )
        assert_true(
            locked_write.get("ok") is False and locked_write.get("error", {}).get("code") == "VAULT_LOCKED",
            f"Expected VAULT_LOCKED when vault locked, got: {locked_write}",
        )

        # Wrong passphrase -> must fail closed and stay locked
        bad_unlock = br.dispatch(
            None,
            "vault_unlock",
            {"passphrase": f"wrong-{secrets.token_hex(8)}", "idle_lock_secs": 900},
        )
        assert_true(
            bad_unlock.get("ok") is False
            and bad_unlock.get("error", {}).get("code") in ("VAULT_LOCKED", "VALIDATION_FAILED", "INVALID_PARAMS"),
            f"Expected wrong passphrase rejection, got: {bad_unlock}",
        )

        # Correct passphrase -> unlocks & allows write
        ok_unlock = br.dispatch(
            None,
            "vault_unlock",
            {"passphrase": master_pw, "idle_lock_secs": 900},
        )
        assert_true(
            ok_unlock.get("ok") is True and ok_unlock.get("data", {}).get("unlocked") is True,
            f"vault_unlock with correct passphrase failed: {ok_unlock}",
        )
        sec_res2 = br.dispatch(
            proj,
            "secret_set",
            {"key": "P2A_AFTER_UNLOCK", "value": f"ok_{secrets.token_hex(8)}", "env_profile": "dev"},
        )
        assert_true(sec_res2.get("ok") is True, f"secret_set after unlock failed: {sec_res2}")
        br.stop()

        # Corrupt secrets-vault.json fail-closed check (isolated profile)
        corrupt_prof = f"p2a-corrupt-{self.run_id}"
        corrupt_dir = self.home_dir / f".wpmmcc-dev-{corrupt_prof}"
        corrupt_dir.mkdir(parents=True, exist_ok=True)
        corrupt_vault = corrupt_dir / "secrets-vault.json"
        corrupt_payload = '{"schema_version": 2, "corrupt": '
        corrupt_vault.write_text(corrupt_payload, encoding="utf-8")
        corrupt_br = self.new_bridge(corrupt_prof, extra_env={"WPMMCC_VAULT_PASSPHRASE": master_pw})
        corrupt_status = corrupt_br.dispatch(None, "vault_status")
        corrupt_write = corrupt_br.dispatch(
            proj,
            "secret_set",
            {"key": "P2A_CORRUPT_GUARD", "value": "never_overwrite", "env_profile": "dev"},
        )
        assert_true(
            (corrupt_status.get("ok") is False or corrupt_write.get("ok") is False)
            and corrupt_vault.read_text(encoding="utf-8") == corrupt_payload,
            f"Corrupt vault must fail closed without overwriting file: status={corrupt_status} write={corrupt_write}",
        )
        corrupt_br.stop()

        # Legacy plaintext integrations-vault.json migration check
        mig_prof = f"p2a-mig-{self.run_id}"
        mig_pass = f"P2A-Mig-{secrets.token_urlsafe(16)}"
        mig_v2_dir = self.home_dir / f".wpmmcc-dev-{mig_prof}" / "v2-state"
        mig_v2_dir.mkdir(parents=True, exist_ok=True)
        mig_file = mig_v2_dir / "integrations-vault.json"
        legacy_oss = f"legacy_oss_{secrets.token_hex(8)}"
        legacy_r2 = f"legacy_r2_{secrets.token_hex(8)}"
        legacy_cf = f"legacy_cf_{secrets.token_hex(8)}"
        legacy_git = f"legacy_git_{secrets.token_hex(8)}"
        mig_file.write_text(
            json.dumps(
                {
                    "view": {
                        "oss": {"provider": "minio-s3", "endpoint": "https://oss.example.invalid", "bucket": "b1", "region": "us-east-1", "access_key_id": "ak1"},
                        "r2": {"account_id": "acct1", "endpoint": "https://r2.example.invalid", "bucket": "b2", "access_key_id": "ak2"},
                        "cf_tunnel": {"enabled": True, "account_id": "cf1", "zone_domain": "example.invalid", "tunnel_name": "t1", "api_base_url": ""},
                        "git_platforms": [{"platform": "github", "base_url": "https://api.github.com", "username": "u1", "token_configured": True}],
                    },
                    "oss_secret_key": legacy_oss,
                    "r2_secret_key": legacy_r2,
                    "cf_tunnel_token": legacy_cf,
                    "git_tokens": {"github": legacy_git},
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        mig_br = self.new_bridge(mig_prof, extra_env={"WPMMCC_VAULT_PASSPHRASE": mig_pass})
        mig_br.dispatch(
            None,
            "vault_set_master_password",
            {"current_passphrase": None, "new_passphrase": mig_pass, "idle_lock_secs": 900},
        )
        mig_view = mig_br.dispatch(None, "integrations_get")
        assert_true(mig_view.get("ok") is True, f"integrations_get migration failed: {mig_view}")
        vdata = mig_view.get("data") or {}
        assert_true(
            vdata.get("oss", {}).get("secret_configured") is True
            and vdata.get("r2", {}).get("secret_configured") is True
            and vdata.get("cf_tunnel", {}).get("token_configured") is True,
            f"Expected migrated *_configured=true flags: {vdata}",
        )
        scrubbed_raw = mig_file.read_text(encoding="utf-8")
        for leaked in (legacy_oss, legacy_r2, legacy_cf, legacy_git):
            assert_true(leaked not in scrubbed_raw, "Legacy plaintext secret still on disk in integrations-vault.json!")
        mig_br.stop()

        self.record(
            "P2A-VAULT-V2",
            "PASS",
            "real_acceptance",
            "Master-password secrets-vault.json v2 (lock/unlock/wrong-passphrase/corrupt fail-closed) + integrations-vault.json plaintext scrubbing verified",
        )

    # ------------------------------------------------------------------
    # 2. 4-Type Apps + WorkflowNodeDescriptor + DataConnection + Kanban Summary
    # ------------------------------------------------------------------
    def test_four_type_apps_and_descriptors(self) -> None:
        prof = f"p2a-apps-{self.run_id}"
        pw = f"P2A-Apps-{secrets.token_urlsafe(16)}"
        br = self.new_bridge(prof, extra_env={"WPMMCC_VAULT_PASSPHRASE": pw})
        proj = self.tmp_root / "apps-proj"
        init_res = br.dispatch(None, "project_init", {"dir": str(proj), "name": "Apps Proj", "profile": "web", "overwrite": True})
        assert_true(init_res.get("ok") is True, f"project_init failed: {init_res}")
        proj_id = init_res["project_id"]

        card_res = br.dispatch(
            proj,
            "board_upsert",
            {"card_id": "TASK-KANBAN-1", "title": "P2A Kanban Summary Card", "column": "doing", "note": "summary check"},
        )
        assert_true(card_res.get("ok") is True, f"board_upsert failed: {card_res}")

        app_specs = [
            {
                "workspace_id": "personal",
                "app_name": "P2A Container App",
                "app_type": "container_service",
                "target_host_id": "local",
                "host_port": reserve_port(),
            },
            {
                "workspace_id": "personal",
                "app_name": "P2A Shortcut App",
                "app_type": "shortcut",
                "shortcut_spec": {
                    "target_kind": "external_url",
                    "target": "https://example.invalid/docs",
                    "args": [],
                    "open_in_browser": True,
                },
            },
            {
                "workspace_id": "personal",
                "app_name": "P2A GitHub Data Conn",
                "app_type": "data_connection",
                "data_connection_spec": {
                    "platform_id": "github",
                    "transport_kind": "official_remote_http",
                    "auth_mode": "bearer_token",
                    "granted_scopes": "read_only",
                    "source_scope": "personal",
                    "endpoint_url": "https://api.github.com/mcp",
                },
            },
            {
                "workspace_id": "personal",
                "app_name": "P2A Project Output App",
                "app_type": "project_output",
                "source_project_id": proj_id,
            },
        ]
        for spec in app_specs:
            reg = br.dispatch(None, "fade_app_register_typed", spec)
            assert_true(reg.get("ok") is True, f"fade_app_register_typed ({spec['app_type']}) failed: {reg}")

        listed = br.dispatch(None, "fade_app_list", {"workspace_id": "personal"})
        assert_true(listed.get("ok") is True, f"fade_app_list failed: {listed}")
        apps = listed.get("data", {}).get("applications") or []
        by_type = {a.get("app_type"): a for a in apps if isinstance(a, dict)}
        for expected_type in ("container_service", "shortcut", "data_connection", "project_output"):
            assert_true(expected_type in by_type, f"Missing app_type `{expected_type}` in fade_app_list: {sorted(by_type)}")
            app_obj = by_type[expected_type]
            wnd = app_obj.get("workflow_node_descriptor")
            assert_true(
                app_obj.get("workflow_node_capable") is True
                and isinstance(wnd, dict)
                and wnd.get("app_id") == app_obj.get("app_id")
                and wnd.get("app_type") == expected_type
                and wnd.get("invocation_kind") in ("http_endpoint", "mcp_tool_call", "local_exec", "container_exec"),
                f"Invalid workflow_node_descriptor for {expected_type}: {app_obj}",
            )

        dcs = br.dispatch(None, "data_connection_list", {"workspace_id": "personal"})
        assert_true(dcs.get("ok") is True, f"data_connection_list failed: {dcs}")

        kanban = br.dispatch(None, "fade_task_project_kanban_summary", {"workspace_id": "personal"})
        assert_true(kanban.get("ok") is True, f"fade_task_project_kanban_summary failed: {kanban}")
        items = kanban.get("data", {}).get("items") if isinstance(kanban.get("data"), dict) else kanban.get("data")
        assert_true(
            isinstance(items, list) and any(i.get("card_id") == "TASK-KANBAN-1" for i in items if isinstance(i, dict)),
            f"Expected TASK-KANBAN-1 in project_kanban_summary: {kanban}",
        )
        br.stop()

        self.record(
            "P2A-4TYPE-APPS",
            "PASS",
            "real_acceptance",
            "Registered & listed all 4 FadeAppType variants with WorkflowNodeDescriptor + data_connection_list + read-only project_kanban_summary",
        )

    # ------------------------------------------------------------------
    # 3. MCP >= 17 tools, 0 L3 + stdio ADE/Recipe flow + Human L3 confirm
    # ------------------------------------------------------------------
    def test_mcp_and_continuation_flow(self) -> None:
        prof = f"p2a-mcp-{self.run_id}"
        pw = f"P2A-Mcp-{secrets.token_urlsafe(16)}"
        env = isolated_env(self.home_dir, {"WPMMCC_VAULT_PASSPHRASE": pw})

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
        ver_pair = parse_semver_pair(sc_json.get("mcp_contract_version"))
        tools_list = list(sc_json.get("tools") or [])
        bad_patterns = [f"{t}:{pat}" for t in tools_list if (pat := matches_forbidden_l3_tool(t))]
        assert_true(
            sc_json.get("ok") is True
            and int(sc_json.get("tool_count") or 0) >= 17
            and EXPECTED_PHASE2A_MCP_TOOLS.issubset(set(tools_list))
            and ver_pair is not None
            and ver_pair >= (2, 2)
            and sc_json.get("l3_exposed") is False
            and not bad_patterns,
            f"Unexpected MCP --self-check output: {sc_json}, bad_patterns={bad_patterns}",
        )

        br = self.new_bridge(prof, extra_env={"WPMMCC_VAULT_PASSPHRASE": pw})
        proj = self.tmp_root / "mcp-cont-proj"
        init_res = br.dispatch(None, "project_init", {"dir": str(proj), "name": "MCP Continuation Proj", "profile": "web", "overwrite": True})
        assert_true(init_res.get("ok") is True, f"project_init failed: {init_res}")
        for gcmd in (
            ["git", "-c", "commit.gpgsign=false", "init", "-b", "main"],
            ["git", "-c", "commit.gpgsign=false", "config", "user.email", "p2a@example.invalid"],
            ["git", "-c", "commit.gpgsign=false", "config", "user.name", "P2A Test"],
            ["git", "-c", "commit.gpgsign=false", "add", "."],
            ["git", "-c", "commit.gpgsign=false", "commit", "-m", "init"],
        ):
            subprocess.run(gcmd, cwd=proj, env=env, check=True, capture_output=True, timeout=30)

        assign_res = br.dispatch(
            proj,
            "ade_task_assign",
            {
                "scope_kind": "project",
                "target_project_dir": str(proj),
                "lifecycle_mode": "stateful_worktree",
                "item_kind": "board_task",
                "item_id": "CARD-CONT-1",
                "title": "Repair container compose recipe",
                "assigned_agent_id": "claude",
                "execution_rules": "Fix docker-compose.yml and submit recipe",
            },
        )
        assert_true(assign_res.get("ok") is True, f"ade_task_assign failed: {assign_res}")
        assignment_id = (
            (assign_res.get("data") or {}).get("assignment", {}).get("assignment_id")
            or (assign_res.get("data") or {}).get("assignment_id")
        )
        assert_true(isinstance(assignment_id, str) and assignment_id, f"Missing assignment_id: {assign_res}")

        mcp = CrossOsMcpClient(self.mcp_bin, prof, proj, env)
        try:
            mcp.start()
            mcp.initialize()
            live_tools = mcp.list_tools()
            live_names = {str(t.get("name", "")) for t in live_tools}
            assert_true(
                len(live_tools) >= 17 and EXPECTED_PHASE2A_MCP_TOOLS.issubset(live_names),
                f"Live MCP tools/list missing 2A tools: {sorted(live_names)}",
            )

            lst = mcp.call_tool("ade_task_list", {})
            assert_true(lst.get("ok") is True, f"MCP ade_task_list failed: {lst}")

            clm = mcp.call_tool("ade_task_claim", {"assignment_id": assignment_id, "agent_id": "claude", "note": "claimed via stdio MCP"})
            assert_true(clm.get("ok") is True, f"MCP ade_task_claim failed: {clm}")

            prg = mcp.call_tool("ade_task_progress", {"assignment_id": assignment_id, "progress_note": "synthesizing compose", "progress_pct": 60})
            assert_true(prg.get("ok") is True, f"MCP ade_task_progress failed: {prg}")

            compose_yaml = (
                "services:\n"
                "  app:\n"
                "    image: alpine:3.20\n"
                "    command: [\"sh\", \"-c\", \"sleep 30\"]\n"
                "    read_only: true\n"
                "    cap_drop:\n"
                "      - ALL\n"
                "    security_opt:\n"
                "      - no-new-privileges:true\n"
                "    mem_limit: \"128m\"\n"
                "    cpus: \"0.5\"\n"
                "    restart: \"no\"\n"
            )
            sub = mcp.call_tool(
                "ade_task_submit",
                {
                    "assignment_id": assignment_id,
                    "summary": "Prepared hardened compose recipe",
                    "changed_files": ["docker-compose.yml"],
                },
            )
            assert_true(sub.get("ok") is True, f"MCP ade_task_submit failed: {sub}")

            rec = mcp.call_tool(
                "deploy_recipe_submit",
                {
                    "task_id": assignment_id,
                    "compose_yaml": compose_yaml,
                    "summary": "Submitted recipe awaiting human L3 confirm",
                },
            )
            assert_true(rec.get("ok") is True, f"MCP deploy_recipe_submit failed: {rec}")
        finally:
            mcp.stop()

        apps_before = br.dispatch(None, "fade_app_list", {"workspace_id": "personal"})
        assert_true(
            not any(a.get("name") == "P2A Confirmed Recipe App" for a in (apps_before.get("data", {}).get("applications") or [])),
            "App must NOT be created prior to human L3 confirmation!",
        )

        rc0, env0, _ = self.run_cli(
            ["secret", "set", "--key", "P2A_L3_CHECK", "--value", "v1", "--env-profile", "dev"],
            profile=prof,
            project_dir=proj,
            extra_env={"WPMMCC_VAULT_PASSPHRASE": pw},
        )
        assert_true(
            rc0 != 0 and env0.get("error", {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"Expected AUTH_HUMAN_APPROVAL_REQUIRED from CLI L3 command: rc={rc0} env={env0}",
        )
        m = re.search(r"l3req_[0-9a-f]{32}", f"{env0.get('error', {}).get('hint', '')} {env0.get('error', {}).get('message', '')}")
        assert_true(m is not None, f"Missing l3req_ id in L3 error: {env0}")
        assert m is not None
        ticket = br.approve(m.group(0))
        rc1, env1, _ = self.run_cli(
            ["secret", "set", "--key", "P2A_L3_CHECK", "--value", "v1", "--env-profile", "dev"],
            profile=prof,
            project_dir=proj,
            ui_ticket=ticket,
            extra_env={"WPMMCC_VAULT_PASSPHRASE": pw},
        )
        assert_true(rc1 == 0 and env1.get("ok") is True, f"Approved L3 ticket failed: {env1}")

        confirm_res = br.dispatch(
            proj,
            "deploy_continuation_confirm_app",
            {
                "workspace_id": "personal",
                "task_id": assignment_id,
                "app_name": "P2A Confirmed Recipe App",
                "target_host_id": "local",
                "host_port": reserve_port(),
                "compose_yaml": compose_yaml,
            },
        )
        assert_true(confirm_res.get("ok") is True, f"deploy_continuation_confirm_app failed: {confirm_res}")
        apps_after = br.dispatch(None, "fade_app_list", {"workspace_id": "personal"})
        assert_true(
            any(a.get("name") == "P2A Confirmed Recipe App" for a in (apps_after.get("data", {}).get("applications") or [])),
            f"Expected P2A Confirmed Recipe App after human L3 confirmation: {apps_after}",
        )
        br.stop()

        self.record(
            "P2A-MCP-CONTINUATION",
            "PASS",
            "real_acceptance",
            f"MCP --self-check ({len(tools_list)} tools, contract v{sc_json.get('mcp_contract_version')}, 0 L3) + stdio ADE/recipe submit + human L3 confirmation verified",
        )

    # ------------------------------------------------------------------
    # 4. Optional Cluster Mode: Real org-server Bastion + CPA Agent
    # ------------------------------------------------------------------
    def test_optional_cluster_org_bastion_and_cpa(self, args: argparse.Namespace) -> None:
        org_url = (args.org_server_url or "").strip().rstrip("/")
        ssh_target = (args.ssh_target or "").strip()
        if not org_url or not ssh_target:
            self.record(
                "P2A-CLUSTER-BASTION",
                "blocked",
                "real_acceptance",
                "org-server Vault/Bastion cluster probe skipped",
                blocked_reason="--org-server-url and/or --ssh-target not provided at runtime",
            )
        else:
            token = (args.org_admin_token or "").strip()
            if not token:
                assert_true(
                    bool(args.org_login_handle and args.org_password),
                    "Provide --org-admin-token OR --org-login-handle + --org-password with --org-server-url",
                )
                st_l, body_l = http_json(
                    f"{org_url}/v1/org/auth/login",
                    method="POST",
                    json_body={"login_handle": args.org_login_handle, "password": args.org_password},
                )
                assert_true(st_l == 200 and body_l.get("access_token"), f"org-server login failed: {st_l} {body_l}")
                token = str(body_l["access_token"])

            if args.ssh_password or args.ssh_privkey_path:
                ssh_host = ssh_target
                ssh_port = ""
                if ":" in ssh_target and not ssh_target.startswith("["):
                    ssh_host, _, ssh_port = ssh_target.rpartition(":")
                secret_fields: dict[str, str] = {}
                metadata: dict[str, str] = {
                    "source": "verify-phase2a-e2e",
                    "host": ssh_host,
                }
                if ssh_port:
                    metadata["port"] = ssh_port
                if args.ssh_user:
                    metadata["username"] = args.ssh_user
                if args.ssh_password:
                    secret_fields["ssh_password"] = args.ssh_password
                if args.ssh_privkey_path:
                    secret_fields["ssh_privkey"] = Path(args.ssh_privkey_path).read_text(encoding="utf-8")
                if args.ssh_host_key_sha256:
                    metadata["host_key_sha256"] = args.ssh_host_key_sha256
                st_u, body_u = http_json(
                    f"{org_url}/v1/org/vault/secrets",
                    method="POST",
                    token=token,
                    json_body={
                        "scope_kind": "host_ssh",
                        "target_id": args.ssh_host_id or ssh_target,
                        "secret_fields": secret_fields,
                        "metadata": metadata,
                    },
                )
                assert_true(st_u in (200, 201), f"POST /v1/org/vault/secrets failed: {st_u} {body_u}")

            st_list, body_list = http_json(f"{org_url}/v1/org/vault/secrets", token=token)
            assert_true(st_list == 200, f"GET /v1/org/vault/secrets failed: {st_list} {body_list}")
            list_dump = json.dumps(body_list)
            for sensitive in (args.ssh_password, args.cpa_api_key):
                if sensitive:
                    assert_true(sensitive not in list_dump, "Plaintext secret leaked in /v1/org/vault/secrets!")

            st_prb, body_prb = http_json(
                f"{org_url}/v1/org/bastion/probe",
                method="POST",
                token=token,
                json_body={"host_id": args.ssh_host_id or ssh_target, "action": "probe"},
                timeout=45.0,
            )
            assert_true(st_prb == 200 and body_prb.get("ok") is True, f"POST /v1/org/bastion/probe failed: {st_prb} {body_prb}")
            self.record(
                "P2A-CLUSTER-BASTION",
                "PASS",
                "real_acceptance",
                f"org-server Vault write-only metadata + Bastion probe verified against {args.ssh_host_id or ssh_target}",
            )

        cpa_url = (args.cpa_base_url or "").strip()
        cpa_key = (args.cpa_api_key or "").strip()
        agent_id = (args.agent_id or "").strip()
        if not cpa_url or not cpa_key or not agent_id:
            self.record(
                "P2A-CLUSTER-CPA-AGENT",
                "blocked",
                "real_acceptance",
                "CPA headless Agent continuation skipped",
                blocked_reason="--cpa-base-url, --cpa-api-key, and --agent-id not all provided at runtime",
            )
        else:
            prof = f"p2a-cpa-{self.run_id}"
            pw = f"P2A-Cpa-{secrets.token_urlsafe(16)}"
            cpa_home = self.tmp_root / "cpa-home"
            codex_dir = cpa_home / ".codex"
            codex_dir.mkdir(parents=True, exist_ok=True)
            cpa_model = (args.cpa_model or "").strip()
            toml_lines: list[str] = []
            if cpa_model:
                toml_lines.append(f"model = {json.dumps(cpa_model)}")
            toml_lines.extend([
                'model_provider = "cpa"',
                "",
                "[model_providers.cpa]",
                'name = "CPA"',
                f"base_url = {json.dumps(cpa_url)}",
                'env_key = "CODEX_API_KEY"',
                'wire_api = "responses"',
                "",
            ])
            (codex_dir / "config.toml").write_text("\n".join(toml_lines), encoding="utf-8")

            cpa_env = {
                "WPMMCC_VAULT_PASSPHRASE": pw,
                "OPENAI_BASE_URL": cpa_url,
                "OPENAI_API_KEY": cpa_key,
                "CODEX_API_KEY": cpa_key,
                "OPENAI_MODEL": cpa_model,
            }
            if cpa_model:
                cpa_env["WPMMCC_ADE_MODEL_OVERRIDE"] = cpa_model
            br = self.new_bridge(prof, extra_env=cpa_env, home_dir=cpa_home)
            proj = self.tmp_root / "cpa-proj"
            init_cpa = br.dispatch(None, "project_init", {"dir": str(proj), "name": "CPA Proj", "profile": "web", "overwrite": True})
            assert_true(init_cpa.get("ok") is True, f"CPA project_init failed: {init_cpa}")
            git_env = isolated_env(cpa_home, cpa_env)
            for gcmd in (
                ["git", "-c", "commit.gpgsign=false", "init", "-b", "main"],
                ["git", "-c", "commit.gpgsign=false", "config", "user.email", "p2a@example.invalid"],
                ["git", "-c", "commit.gpgsign=false", "config", "user.name", "P2A Test"],
                ["git", "-c", "commit.gpgsign=false", "add", "."],
                ["git", "-c", "commit.gpgsign=false", "commit", "-m", "init"],
            ):
                subprocess.run(gcmd, cwd=proj, env=git_env, check=True, capture_output=True, timeout=30)

            task_res = br.dispatch(
                proj,
                "template_task_upsert",
                {
                    "repo_name": "cpa-continuation-demo",
                    "git_url": "https://example.invalid/cpa-continuation-demo.git",
                    "assigned_agent_id": agent_id,
                    "status": "pending",
                    "rules_text": "Operate strictly inside the isolated worktree and reply concisely with OK.",
                    "requirements_text": "Verify headless CPA Agent launch on continuation task.",
                },
            )
            assert_true(task_res.get("ok") is True, f"template_task_upsert failed: {task_res}")
            cpa_task_id = ((task_res.get("data") or {}).get("task") or {}).get("task_id")
            assert_true(isinstance(cpa_task_id, str) and cpa_task_id, f"Missing task_id from template_task_upsert: {task_res}")

            wt_dir = proj / ".wpmmcc-dev" / "worktrees" / cpa_task_id
            wt_dir.mkdir(parents=True, exist_ok=True)
            rc_launch, launch_res, err_launch = self.run_cli(
                [
                    "task-agent-launch",
                    "--task-id",
                    cpa_task_id,
                    "--agent-id",
                    agent_id,
                    "--worktree-path",
                    str(wt_dir),
                    "--prompt",
                    "Reply with OK and inspect project brief via MCP if available.",
                ],
                profile=prof,
                project_dir=proj,
                extra_env=cpa_env,
                timeout=180,
                home_dir=cpa_home,
            )
            br.stop()
            assert_true(
                rc_launch == 0 and launch_res.get("ok") is True,
                f"task-agent-launch failed: rc={rc_launch} env={launch_res} stderr={err_launch!r}",
            )
            self.record(
                "P2A-CLUSTER-CPA-AGENT",
                "PASS",
                "real_acceptance",
                f"Headless CPA Agent launch ({agent_id}, task_id={cpa_task_id}) verified",
            )

    def cleanup(self) -> None:
        for br in self.bridges:
            br.stop()
        self.bridges.clear()
        if not self.keep_temp and self.tmp_root.exists():
            shutil.rmtree(self.tmp_root, ignore_errors=True)
        elif self.keep_temp:
            log(f"[INFO] Preserved temp dir: {self.tmp_root}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Phase 2A End-to-End Verification Suite")
    parser.add_argument("--bin-dir", type=Path, default=None, help="Compiled binaries directory")
    parser.add_argument("--keep-temp", action="store_true", help="Preserve temp workspace after exit")
    parser.add_argument("--org-server-url", default=os.environ.get("WPMMCC_ORG_SERVER_URL", ""))
    parser.add_argument("--org-login-handle", default=os.environ.get("WPMMCC_ORG_LOGIN_HANDLE", ""))
    parser.add_argument("--org-password", default=os.environ.get("WPMMCC_ORG_PASSWORD", ""))
    parser.add_argument("--org-admin-token", default=os.environ.get("WPMMCC_ORG_ADMIN_TOKEN", ""))
    parser.add_argument("--ssh-target", default=os.environ.get("WPMMCC_PHASE2A_SSH_TARGET", ""))
    parser.add_argument("--ssh-host-id", default=os.environ.get("WPMMCC_PHASE2A_SSH_HOST_ID", ""))
    parser.add_argument("--ssh-user", default=os.environ.get("WPMMCC_PHASE2A_SSH_USER", ""))
    parser.add_argument("--ssh-password", default=os.environ.get("WPMMCC_PHASE2A_SSH_PASSWORD", ""))
    parser.add_argument("--ssh-privkey-path", default=os.environ.get("WPMMCC_PHASE2A_SSH_PRIVKEY_PATH", ""))
    parser.add_argument("--ssh-host-key-sha256", default=os.environ.get("WPMMCC_PHASE2A_SSH_HOST_KEY_SHA256", ""))
    parser.add_argument("--cpa-base-url", default=os.environ.get("WPMMCC_CPA_BASE_URL", ""))
    parser.add_argument("--cpa-api-key", default=os.environ.get("WPMMCC_CPA_API_KEY", ""))
    parser.add_argument("--cpa-model", default=os.environ.get("WPMMCC_CPA_MODEL", ""))
    parser.add_argument("--agent-id", default=os.environ.get("WPMMCC_PHASE2A_AGENT_ID", ""))
    parser.add_argument("--require-cluster", action="store_true", help="Fail if cluster/CPA checks are blocked")
    parser.add_argument("--report", type=Path, default=None, help="Optional output JSON report path")
    args = parser.parse_args()

    bin_dir = auto_discover_bin_dir(args.bin_dir)
    runner = Phase2AE2ERunner(bin_dir=bin_dir, keep_temp=args.keep_temp)
    try:
        for b in (runner.cli_bin, runner.mcp_bin, runner.desktop_bin):
            assert_true(b.is_file(), f"Missing required binary: {b} (bin_dir={bin_dir})")

        runner.test_vault_v2_and_integrations_migration()
        runner.test_four_type_apps_and_descriptors()
        runner.test_mcp_and_continuation_flow()
        runner.test_optional_cluster_org_bastion_and_cpa(args)

        blocked_count = sum(1 for c in runner.checks if c["status"] == "blocked")
        passed_count = sum(1 for c in runner.checks if c["status"] == "PASS")
        ok = (blocked_count == 0) if args.require_cluster else True

        report = {
            "schema": "wpmmcc.phase2a_e2e.v1",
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
        log(f"[SUMMARY] Phase 2A E2E: passed={passed_count}, blocked={blocked_count}, ok={ok}")
        return 0 if ok else 1
    except Exception as exc:
        log(f"[FAIL] verify-phase2a-e2e.py failed: {exc}")
        return 1
    finally:
        runner.cleanup()


if __name__ == "__main__":
    sys.exit(main())
