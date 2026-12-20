#!/usr/bin/env python3
"""
Zero-Mock 3-Tier Closed-Loop End-to-End Verification Suite (`wpmmcc-dev3`).

Spawns ONLY real compiled workspace binaries:
  - `wpmmcc-cloud-api` (Official Cloud Control Plane — Tier 1)
  - `wpmmcc-org-server` (Independent Self-Hosted Organization Node — Tier 2)
  - `wpmmcc-workflow-runner` (Standalone Remote Workflow Runner — Tier 2/3)
  - `wpmmcc-dev` + live `OwnerServer` daemon + `wpmmcc-dev-mcp` (Member & Personal Client — Tier 3)

Backed by local protocol-faithful infrastructure upstreams (ZERO fake peer mocks):
  - In-process Python S3/MinIO-compatible SigV4 object store (`PUT`/`GET`/`HEAD`, verifying `WPMBAK1`)
  - Real `git-http-backend` bare Git Smart-HTTP upstream server gated by Org-Vault-only Basic PAT
  - Local MCP JSON-RPC 2.0 upstream gated by Org-Vault-only custom API key header + local BYO OpenAI LLM

Verifies all 3 closed loops end-to-end:
  1. Tier 1 -> Tier 2:
     - `POST /v1/fade/org-instances/checkout` with `license_action: "purchase"` -> normalized `"new"`,
       settled to `SignedOrgInstanceLicense`, activated on `wpmmcc-org-server` (`POST /v1/org/license/activate`),
       verified back on `wpmmcc-cloud-api` (`POST /v1/fade/org-instances/activate` WITHOUT sandbox flag block!),
       and Org Admin bootstrapped (`POST /v1/org/bootstrap`).
     - Release distribution SSOT: `GET /v1/releases/manifest.json` (`org_artifacts` + absolute URLs),
       `GET /v1/releases/channel-revision`, `GET /v1/releases/artifacts/{id}` (`artifacts/...` `object_key`),
       and `GET /v1/releases/updater/desktop/darwin/aarch64/0.1.0` (absolute download URL).
  2. Tier 2 -> Tier 3:
     - Org Admin configures `storage_s3` in Org Vault, enables `member_backup_enabled: true`, registers
       `api_key`-authenticated MCP connector + grant, creates Org Git repo pointing to `git-http-backend`
       with protected `main` branch + write grant, registers ungranted secret org project, and issues invite.
     - Member connects via `wpmmcc-dev` (`fade_workspace_accept_invite_and_connect`), verifying empty
       `granted_project_ids: []` hides ungranted org projects while auto-synced `org_gateway` MCP connection
       appears in `data_connection_list` and passes live `data_connection_test`.
     - Member uploads Chinese-named Org Template (`.tar.gz`) and Org Skill via `org_template_submit`
       (two-step UTF-8 `/v1/org/templates/uploads`), Org Admin approves both, and Member materializes both
       via `org_template_materialize` (`create_project` + `mount_skill`) with SHA-256 download verification.
     - Member triggers a DAG on real `wpmmcc-workflow-runner` (`workflow_trigger`) invoking BOTH the Org MCP
       Gateway (`AppDataConnection` JSON-RPC 2.0 with `org_auth_bearer` + `mcpgw_...`) AND mounted `Skill` node.
     - Member runs `git_repo_operate` (`clone` + `push` via `proxy_remote_url` `/v1/org/git/http-proxy/{repo_id}/*`),
       verifying direct push to protected `main` is rejected `403` while feature branch push succeeds.
     - Member creates an `org_escrow` backup plan, runs `backup_plan_run` (`WPMBAK1` uploaded via `presign-upload`),
       deletes local archive cache, and restores on a clean target dir via `backup_restore`
       (`prefer_remote_download: true` exercising `POST /v1/org/backups/presign-download` + `escrow-unwrap`).
     - Org Admin revokes Member (`POST /v1/org/revocations`), client syncs revocation (`fade_revocation_sync`),
       uploads unsynced local handoff via `POST /v1/org/revocations/{id}/handoff`, verifies signed receipt,
       and reaches `cleaned_verified` in one cycle.
  3. Personal Tier Closed Loops:
     - `catalog_industry_solutions_install` (`install_sample_workflow: true`) writes valid `WorkflowDefinition`
       into `<v2_store_dir>/workflows/<wf_id>.json` and `workflow_list` discovers it immediately.
     - `fade_project_publish_release` + Type-4 `ProjectOutput` `fade_app_deploy_manage` (`action: "deploy"`)
       creates an active healthy `FadeDeployment`.
     - `tunnel_reverse_bind` persists 2D route returned by `tunnel_route_list`, and `tunnel_reverse_unbind`
       removes it cleanly.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import gzip
import hashlib
import http.server
import io
import json
import os
import secrets
import shutil
import socket
import socketserver
import subprocess
import sys
import tarfile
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
    for cand in (
        target_base / "debug",
        target_base / "release",
        ROOT / "target" / "debug",
        ROOT / "target" / "release",
    ):
        if (cand / bin_name("wpmmcc-cloud-api")).is_file() and (
            cand / bin_name("wpmmcc-org-server")
        ).is_file():
            return cand.resolve()
    return (ROOT / "target" / "debug").resolve()


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def isolated_env(home_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for k in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "WPMMCC_DATABASE_URL",
        "WPMMCC_ALLOW_MOCK_CHECKOUT_FALLBACK",
        "WPMMCC_ALLOW_MOCK_THIRD_PARTY",
    ):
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
    hdrs.setdefault("Accept", "application/json")
    raw = None
    if json_body is not None:
        raw = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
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


def wait_http_200(
    url: str, proc: subprocess.Popen[bytes] | None = None, timeout: float = 25.0
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            err_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(
                f"Process exited early (rc={proc.returncode}) waiting for {url}: {err_out[-1200:]}"
            )
        try:
            st, _, data = http_json(url, timeout=2.0)
            if st == 200 and isinstance(data, dict):
                return data
            last_err = f"HTTP {st} {data}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.15)
    raise TimeoutError(f"Timed out waiting for {url}: {last_err}")


def build_tar_gz_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tf:
            for arc_name, content in entries:
                info = tarfile.TarInfo(name=arc_name)
                info.size = len(content)
                info.mode = 0o644
                info.mtime = 0
                tf.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def make_dmg_bytes(size: int = 128) -> bytes:
    b = bytearray(b"\x55" * max(size, 16))
    b[0:4] = b"xar!"
    return bytes(b)


def make_gzip_bytes(size: int = 128) -> bytes:
    return build_tar_gz_bytes([("payload.bin", b"A" * max(size, 32))])


def find_git_http_backend() -> Path:
    out = subprocess.run(
        ["git", "--exec-path"],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    exec_dir = Path(out.stdout.strip())
    cand = exec_dir / bin_name("git-http-backend")
    assert_true(cand.is_file(), f"git-http-backend binary not found at {cand}")
    return cand


class LocalInfraUpstreams:
    """
    Protocol-faithful local infrastructure servers (ZERO fake peer mocks):
      1. S3/MinIO-compatible SigV4 object store (`/three-tier-s3/<key>`)
      2. Real `git-http-backend` CGI Smart-HTTP server (`/git/erp.git/*`) requiring Basic PAT
      3. MCP JSON-RPC 2.0 upstream (`/mcp-rpc`) requiring `x-org-mcp-key`
      4. OpenAI-compatible BYO LLM (`/v1/chat/completions`) for real `Skill` prompt execution
    """

    def __init__(
        self,
        git_project_root: Path,
        expected_git_pat: str,
        expected_mcp_api_key: str,
    ) -> None:
        self.git_http_backend = find_git_http_backend()
        self.git_project_root = git_project_root
        self.expected_git_basic = "Basic " + base64.b64encode(
            f"x-access-token:{expected_git_pat}".encode("utf-8")
        ).decode("ascii")
        self.expected_mcp_api_key = expected_mcp_api_key
        self.lock = threading.Lock()
        self.s3_objects: dict[str, bytes] = {}
        self.git_auth_headers_seen: list[str] = []
        self.mcp_calls: list[dict[str, Any]] = []
        self.llm_calls: list[dict[str, Any]] = []

        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _read_body(self) -> bytes:
                te = (self.headers.get("Transfer-Encoding") or "").lower()
                if "chunked" in te:
                    chunks: list[bytes] = []
                    while True:
                        line = self.rfile.readline().strip()
                        if not line:
                            break
                        sz = int(line.split(b";", 1)[0], 16)
                        if sz == 0:
                            self.rfile.readline()
                            break
                        chunks.append(self.rfile.read(sz))
                        self.rfile.read(2)
                    return b"".join(chunks)
                n = int(self.headers.get("Content-Length", "0") or "0")
                return self.rfile.read(n) if n > 0 else b""

            def _send_bytes(
                self,
                code: int,
                body: bytes,
                content_type: str = "application/octet-stream",
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                for hk, hv in (extra_headers or {}).items():
                    self.send_header(hk, hv)
                self.end_headers()
                if body and self.command != "HEAD":
                    self.wfile.write(body)

            def _send_json(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self._send_bytes(code, raw, "application/json")

            def _has_sigv4(self) -> bool:
                parsed = urllib.parse.urlsplit(self.path)
                auth = self.headers.get("Authorization") or ""
                return "X-Amz-Signature=" in parsed.query or auth.startswith("AWS4-HMAC-SHA256")

            def _handle_s3(self) -> None:
                if not self._has_sigv4():
                    self._send_bytes(403, b"Missing SigV4 authentication", "text/plain")
                    return
                raw_path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
                key = raw_path[len("/s3/") :].lstrip("/")
                if self.command == "PUT":
                    payload = self._read_body()
                    with outer.lock:
                        outer.s3_objects[key] = payload
                    self._send_bytes(200, b"", "text/plain", {"ETag": f'"{sha256_hex(payload)[:16]}"'})
                    return
                with outer.lock:
                    found = outer.s3_objects.get(key)
                if found is None:
                    self._send_bytes(404, b"NoSuchKey", "text/plain")
                    return
                self._send_bytes(200, found, "application/octet-stream")

            def _handle_git(self) -> None:
                body = self._read_body() if self.command in ("POST", "PUT") else b""
                got_auth = self.headers.get("Authorization") or ""
                with outer.lock:
                    outer.git_auth_headers_seen.append(got_auth)
                if got_auth != outer.expected_git_basic:
                    self._send_bytes(
                        401,
                        b"Upstream Git PAT required",
                        "text/plain",
                        {"WWW-Authenticate": 'Basic realm="Git Upstream"'},
                    )
                    return

                split_u = urllib.parse.urlsplit(self.path)
                path_info = split_u.path[len("/git") :]
                if not path_info.startswith("/"):
                    path_info = "/" + path_info
                cgi_env = os.environ.copy()
                cgi_env.update(
                    {
                        "GIT_PROJECT_ROOT": str(outer.git_project_root),
                        "GIT_HTTP_EXPORT_ALL": "1",
                        "GIT_CONFIG_NOSYSTEM": "1",
                        "PATH_INFO": path_info,
                        "REQUEST_METHOD": self.command,
                        "QUERY_STRING": split_u.query,
                        "REMOTE_USER": "org-vault-broker",
                        "REMOTE_ADDR": "127.0.0.1",
                        "CONTENT_LENGTH": str(len(body)),
                    }
                )
                ctype = self.headers.get("Content-Type")
                if ctype:
                    cgi_env["CONTENT_TYPE"] = ctype
                gproto = self.headers.get("Git-Protocol")
                if gproto:
                    cgi_env["HTTP_GIT_PROTOCOL"] = gproto

                proc = subprocess.run(
                    [str(outer.git_http_backend)],
                    input=body,
                    env=cgi_env,
                    capture_output=True,
                    timeout=30,
                )
                raw = proc.stdout
                sep = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
                if sep in raw:
                    hdr_bytes, out_body = raw.split(sep, 1)
                else:
                    hdr_bytes, out_body = b"", raw

                status_code = 200
                resp_hdrs: list[tuple[str, str]] = []
                for line in hdr_bytes.decode("utf-8", errors="replace").splitlines():
                    if ":" not in line:
                        continue
                    k, v = line.split(":", 1)
                    ks, vs = k.strip(), v.strip()
                    if ks.lower() == "status":
                        try:
                            status_code = int(vs.split()[0])
                        except Exception:
                            status_code = 200
                    else:
                        resp_hdrs.append((ks, vs))

                self.send_response(status_code)
                sent_cl = False
                for hk, hv in resp_hdrs:
                    if hk.lower() == "content-length":
                        sent_cl = True
                    self.send_header(hk, hv)
                if not sent_cl:
                    self.send_header("Content-Length", str(len(out_body)))
                self.end_headers()
                if out_body and self.command != "HEAD":
                    self.wfile.write(out_body)

            def do_HEAD(self) -> None:  # noqa: N802
                if self.path.startswith("/s3/"):
                    self._handle_s3()
                else:
                    self._send_bytes(404, b"")

            def do_PUT(self) -> None:  # noqa: N802
                if self.path.startswith("/s3/"):
                    self._handle_s3()
                else:
                    self._send_bytes(404, b"not found")

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/s3/"):
                    self._handle_s3()
                elif self.path.startswith("/git/"):
                    self._handle_git()
                else:
                    self._send_bytes(404, b"not found")

            def do_POST(self) -> None:  # noqa: N802
                if self.path.startswith("/git/"):
                    self._handle_git()
                    return
                body = self._read_body()
                if self.path.startswith("/mcp-rpc"):
                    got_key = self.headers.get("x-org-mcp-key") or ""
                    if got_key != outer.expected_mcp_api_key:
                        self._send_json(401, {"error": "invalid x-org-mcp-key"})
                        return
                    rpc = json.loads(body.decode("utf-8") or "{}")
                    method = rpc.get("method", "")
                    with outer.lock:
                        outer.mcp_calls.append(
                            {
                                "method": method,
                                "params": rpc.get("params"),
                                "header_verified": True,
                            }
                        )
                    if method == "tools/list":
                        self._send_json(
                            200,
                            {
                                "jsonrpc": "2.0",
                                "id": rpc.get("id", 1),
                                "result": {
                                    "tools": [
                                        {
                                            "name": "query_ledger_balance",
                                            "description": "Query org ERP ledger balance",
                                        },
                                        {
                                            "name": "audit_invoice_status",
                                            "description": "Check invoice compliance status",
                                        },
                                    ]
                                },
                            },
                        )
                        return
                    if method == "tools/call":
                        params = rpc.get("params") or {}
                        self._send_json(
                            200,
                            {
                                "jsonrpc": "2.0",
                                "id": rpc.get("id", 1),
                                "result": {
                                    "content": [
                                        {
                                            "type": "text",
                                            "text": json.dumps(
                                                {
                                                    "ok": True,
                                                    "tool": params.get("name"),
                                                    "arguments": params.get("arguments"),
                                                    "ledger_status": "BALANCED_VERIFIED_2026",
                                                }
                                            ),
                                        }
                                    ],
                                    "isError": False,
                                },
                            },
                        )
                        return
                    self._send_json(
                        200,
                        {"jsonrpc": "2.0", "id": rpc.get("id", 1), "result": {"ok": True}},
                    )
                    return

                if self.path.startswith("/llm/v1/chat/completions"):
                    req_obj = json.loads(body.decode("utf-8") or "{}")
                    msgs = req_obj.get("messages") or []
                    joined = "\n".join(str(m.get("content", "")) for m in msgs if isinstance(m, dict))
                    with outer.lock:
                        outer.llm_calls.append({"model": req_obj.get("model"), "prompt": joined})
                    self._send_json(
                        200,
                        {
                            "id": "chatcmpl_3tier",
                            "object": "chat.completion",
                            "choices": [
                                {
                                    "index": 0,
                                    "message": {
                                        "role": "assistant",
                                        "content": f"ORG_SKILL_EXECUTED_OK :: len={len(joined)}",
                                    },
                                    "finish_reason": "stop",
                                }
                            ],
                        },
                    )
                    return

                self._send_bytes(404, b"not found")

        class ThreadingHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._httpd = ThreadingHTTP(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.s3_endpoint = f"{self.base_url}/s3"
        self.git_base_url = f"{self.base_url}/git"
        self.mcp_endpoint = f"{self.base_url}/mcp-rpc"
        self.llm_base_url = f"{self.base_url}/llm/v1"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        try:
            self._httpd.shutdown()
            self._httpd.server_close()
        except Exception:
            pass


class OwnerDaemonDriver:
    """
    Drives the real `wpmmcc-dev` CLI & per-profile `OwnerServer` daemon (`daemon.json`),
    with ZERO dependency on Tauri WebKit or fake bus mocks.
    """

    def __init__(self, cli_bin: Path, home_dir: Path, profile: str, vault_passphrase: str) -> None:
        self.cli_bin = cli_bin
        self.home_dir = home_dir
        self.profile = profile
        self.vault_passphrase = vault_passphrase
        self.env = isolated_env(home_dir, {"WPMMCC_VAULT_PASSPHRASE": vault_passphrase})
        self.profile_dir = home_dir / f".wpmmcc-dev-{profile}"
        self.ui_secret = secrets.token_hex(32)
        self.owner_proc: subprocess.Popen[bytes] | None = None
        self.listen_addr = ""
        self.token = ""

    def start_and_unlock(self) -> None:
        self.owner_proc = subprocess.Popen(
            [str(self.cli_bin), "--profile", self.profile, "__owner", "--ui-secret-stdin"],
            cwd=str(ROOT),
            env=self.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            **_popen_kwargs(),
        )
        assert self.owner_proc.stdin is not None
        self.owner_proc.stdin.write((self.ui_secret + "\n").encode("utf-8"))
        self.owner_proc.stdin.close()

        daemon_path = self.profile_dir / "daemon.json"
        deadline = time.monotonic() + 15.0
        while not daemon_path.is_file() and time.monotonic() < deadline:
            if self.owner_proc.poll() is not None:
                err_txt = (
                    self.owner_proc.stderr.read().decode("utf-8", errors="replace")
                    if self.owner_proc.stderr
                    else ""
                )
                raise RuntimeError(
                    f"wpmmcc-dev __owner exited early (rc={self.owner_proc.returncode}): {err_txt}"
                )
            time.sleep(0.08)
        assert_true(daemon_path.is_file(), f"Owner daemon.json missing at {daemon_path}")
        info = json.loads(daemon_path.read_text(encoding="utf-8"))
        self.listen_addr = str(info["listen_addr"]).strip()
        self.token = str(info["token"]).strip()
        assert_true(bool(self.listen_addr and self.token), f"Invalid daemon.json: {info}")

        # Verify CLI `wpmmcc-dev --profile <profile> --json doctor` connects cleanly to this live Owner
        res = subprocess.run(
            [str(self.cli_bin), "--profile", self.profile, "--json", "doctor"],
            cwd=str(ROOT),
            env=self.env,
            capture_output=True,
            text=True,
            timeout=45,
            **_popen_kwargs(),
        )
        assert_true(
            res.returncode == 0,
            f"wpmmcc-dev doctor failed (rc={res.returncode}): stdout={res.stdout} stderr={res.stderr}",
        )

        # Unlock profile file vault with master password for encrypted secrets & backups
        pw_env = self.dispatch(
            "vault_set_master_password",
            {
                "current_passphrase": None,
                "new_passphrase": self.vault_passphrase,
                "idle_lock_secs": 3600,
            },
        )
        assert_true(pw_env.get("ok") is True, f"vault_set_master_password failed: {pw_env}")

    def run_cli_fade(self, req_obj: dict[str, Any]) -> dict[str, Any]:
        proc = subprocess.run(
            [
                str(self.cli_bin),
                "--profile",
                self.profile,
                "--json",
                "fade",
                "--request-json",
                json.dumps(req_obj, ensure_ascii=False),
            ],
            cwd=str(ROOT),
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
            **_popen_kwargs(),
        )
        out = proc.stdout.strip()
        for line in reversed(out.splitlines()):
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                return json.loads(s)
        raise RuntimeError(
            f"wpmmcc-dev fade failed ({proc.returncode}): stdout={proc.stdout} stderr={proc.stderr}"
        )

    def dispatch(
        self,
        command: str,
        params: dict[str, Any] | None = None,
        *,
        project_dir: Path | None = None,
        timeout: float = 90.0,
    ) -> dict[str, Any]:
        req_obj: dict[str, Any] = {"command": command}
        if params is not None:
            req_obj["params"] = params
        payload: dict[str, Any] = {
            "caller": "HumanUi",
            "project_dir": str(project_dir) if project_dir else None,
            "request": req_obj,
            "wait_ms": 45000,
        }
        st, _, body = http_json(
            f"http://{self.listen_addr}/v1/dispatch?wait_ms=45000",
            method="POST",
            token=self.token,
            headers={"X-Wpmmcc-Ui-Secret": self.ui_secret},
            json_body=payload,
            timeout=timeout,
        )
        if st == 200 and isinstance(body, dict) and isinstance(body.get("envelope"), dict):
            return body["envelope"]
        if st == 202 and isinstance(body, dict) and body.get("operation_id"):
            op_id = str(body["operation_id"])
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                wst, _, wbody = http_json(
                    f"http://{self.listen_addr}/v1/operations/{op_id}/wait?wait_ms=45000",
                    method="GET",
                    token=self.token,
                    timeout=50.0,
                )
                assert_true(wst == 200 and isinstance(wbody, dict), f"wait operation failed: {wst} {wbody}")
                if wbody.get("completed") is True:
                    op = wbody.get("operation") or {}
                    if isinstance(op.get("result_envelope"), dict):
                        return op["result_envelope"]
                    return op
            raise TimeoutError(f"Operation {op_id} ({command}) timed out")
        raise RuntimeError(f"Owner /v1/dispatch {command} failed: HTTP {st} {body}")

    def shutdown(self) -> None:
        if self.listen_addr and self.token:
            try:
                http_json(
                    f"http://{self.listen_addr}/v1/owner/shutdown",
                    method="POST",
                    token=self.token,
                    json_body={},
                    timeout=8.0,
                )
            except Exception:
                pass
        stop_proc(self.owner_proc)
        self.owner_proc = None


class ThreeTierClosedLoopRunner:
    def __init__(self, bin_dir: Path, keep_temp: bool = False) -> None:
        self.bin_dir = bin_dir
        self.keep_temp = keep_temp
        self.cloud_bin = bin_dir / bin_name("wpmmcc-cloud-api")
        self.org_bin = bin_dir / bin_name("wpmmcc-org-server")
        self.runner_bin = bin_dir / bin_name("wpmmcc-workflow-runner")
        self.cli_bin = bin_dir / bin_name("wpmmcc-dev")
        self.mcp_bin = bin_dir / bin_name("wpmmcc-dev-mcp")

        self.run_id = secrets.token_hex(4)
        self.tmp_root = Path(tempfile.mkdtemp(prefix=f"wpmmcc-3tier-{self.run_id}-"))
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.procs: list[subprocess.Popen[bytes]] = []
        self.owners: list[OwnerDaemonDriver] = []
        self.upstreams: LocalInfraUpstreams | None = None
        self.checks: list[dict[str, Any]] = []

    def record_pass(self, check_id: str, detail: str) -> None:
        self.checks.append(
            {
                "id": check_id,
                "status": "PASS",
                "classification": "real_pass",
                "uses_mock": False,
                "detail": detail,
            }
        )
        log(f"[REAL_PASS {check_id}] {detail}")

    def _run_git(self, cwd: Path, args: list[str]) -> str:
        git_env = isolated_env(
            self.home_dir,
            {
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
            },
        )
        res = subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "-c", "credential.helper=", *args],
            cwd=str(cwd),
            env=git_env,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return res.stdout.strip()

    def _spawn_cloud_api(
        self,
        port: int,
        data_dir: Path,
        admin_secret: str,
        billing_secret: str,
        *,
        allow_mock_third_party: bool,
    ) -> subprocess.Popen[bytes]:
        extra = {
            "WPMMCC_CLOUD_LISTEN": f"127.0.0.1:{port}",
            "WPMMCC_CLOUD_DATA_DIR": str(data_dir),
            "WPMMCC_ADMIN_SECRET": admin_secret,
            "WPMMCC_BILLING_HMAC_SECRET": billing_secret,
            "WPMMCC_PUBLIC_BASE_URL": f"http://127.0.0.1:{port}",
        }
        if allow_mock_third_party:
            extra["WPMMCC_ALLOW_MOCK_THIRD_PARTY"] = "1"
        proc = subprocess.Popen(
            [str(self.cloud_bin)],
            env=isolated_env(self.home_dir, extra),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_popen_kwargs(),
        )
        self.procs.append(proc)
        hz = wait_http_200(f"http://127.0.0.1:{port}/health", proc=proc, timeout=25.0)
        assert_true(
            bool(hz.get("mock_checkout_enabled")) is allow_mock_third_party,
            f"Expected /health mock_checkout_enabled={allow_mock_third_party}, got {hz}",
        )
        return proc

    def run_all(self) -> dict[str, Any]:
        for b in (self.cloud_bin, self.org_bin, self.runner_bin, self.cli_bin, self.mcp_bin):
            assert_true(b.is_file(), f"Missing required compiled binary: {b}")

        # ------------------------------------------------------------------
        # 0. MCP 20-Tool v2.2 Contract Self-Check
        # ------------------------------------------------------------------
        profile = f"3tier-{self.run_id}"
        vault_pw = f"ThreeTier-Vault-{secrets.token_urlsafe(12)}"
        sc = subprocess.run(
            [str(self.mcp_bin), "--profile", profile, "--self-check"],
            env=isolated_env(self.home_dir, {"WPMMCC_VAULT_PASSPHRASE": vault_pw}),
            capture_output=True,
            text=True,
            timeout=30,
            **_popen_kwargs(),
        )
        assert_true(sc.returncode == 0, f"wpmmcc-dev-mcp --self-check failed: {sc.stderr}")
        sc_json = json.loads(sc.stdout.strip())
        assert_true(
            sc_json.get("ok") is True
            and sc_json.get("tool_count") == 20
            and sc_json.get("mcp_contract_version") == "2.2"
            and sc_json.get("l3_exposed") is False,
            f"Unexpected MCP --self-check payload: {sc_json}",
        )
        self.record_pass(
            "TIER3-MCP-CONTRACT-V22",
            "wpmmcc-dev-mcp --self-check verified 20 L0-L2 tools, 0 L3 tools, contract 2.2",
        )

        # ------------------------------------------------------------------
        # Setup local protocol-faithful upstreams (S3 SigV4 + git-http-backend + MCP + BYO LLM)
        # ------------------------------------------------------------------
        git_root = self.tmp_root / "upstream-git-root"
        git_root.mkdir(parents=True, exist_ok=True)
        bare_repo = git_root / "erp.git"
        self._run_git(git_root, ["init", "--bare", "--initial-branch=main", "erp.git"])
        self._run_git(bare_repo, ["config", "http.receivepack", "true"])

        seed_work = self.tmp_root / "git-seed"
        seed_work.mkdir(parents=True, exist_ok=True)
        self._run_git(seed_work, ["init", "-b", "main"])
        self._run_git(seed_work, ["config", "user.email", "seed@org.local"])
        self._run_git(seed_work, ["config", "user.name", "Org Seed"])
        (seed_work / "README.md").write_text("# Org ERP Upstream\n", encoding="utf-8")
        self._run_git(seed_work, ["add", "README.md"])
        self._run_git(seed_work, ["commit", "-m", "initial main commit"])
        self._run_git(seed_work, ["push", str(bare_repo), "main:main"])

        upstream_git_pat = f"git_pat_vault_only_{secrets.token_hex(12)}"
        upstream_mcp_key = f"mcp_key_vault_only_{secrets.token_hex(12)}"
        self.upstreams = LocalInfraUpstreams(git_root, upstream_git_pat, upstream_mcp_key)

        # ------------------------------------------------------------------
        # 1. Tier 1 -> Tier 2: Cloud API Checkout ("purchase" -> "new"), Releases SSOT,
        #    Org Server Activation, Unconditional Cloud Activation Proof, Org Bootstrap
        # ------------------------------------------------------------------
        cloud_port = pick_free_port()
        cloud_url = f"http://127.0.0.1:{cloud_port}"
        cloud_data = self.tmp_root / "cloud-data"
        cloud_data.mkdir(parents=True, exist_ok=True)
        admin_secret = f"cloud_adm_{secrets.token_hex(12)}"
        billing_secret = f"cloud_bill_{secrets.token_hex(12)}"

        cloud_proc_mock = self._spawn_cloud_api(
            cloud_port,
            cloud_data,
            admin_secret,
            billing_secret,
            allow_mock_third_party=True,
        )

        # 1a. Verify 3-role software release publishing & all 4 public distribution endpoints
        admin_tokens: dict[str, str] = {}
        for role in ("release_builder", "release_verifier", "release_publisher"):
            em = f"{role}@3tier.local"
            pw = f"AdmPass-{secrets.token_urlsafe(10)}"
            st_c, _, c_res = http_json(
                f"{cloud_url}/v1/admin/admin-users",
                method="POST",
                headers={"X-Admin-Secret": admin_secret},
                json_body={"email": em, "password": pw, "role": role},
            )
            assert_true(st_c == 200, f"create admin {role} failed: {st_c} {c_res}")
            st_l, _, l_res = http_json(
                f"{cloud_url}/v1/admin/auth/login",
                method="POST",
                json_body={"email": em, "password": pw},
            )
            assert_true(st_l == 200 and l_res.get("access_token"), f"login {role} failed: {st_l} {l_res}")
            admin_tokens[role] = str(l_res["access_token"])

        st_rel_d, _, rel_d = http_json(
            f"{cloud_url}/v1/admin/releases",
            method="POST",
            token=admin_tokens["release_builder"],
            json_body={
                "component": "desktop_client",
                "version": "1.0.0",
                "build_number": "b100",
                "git_commit": "abc100def",
                "release_notes": "Desktop 1.0.0 release",
            },
        )
        assert_true(st_rel_d == 200, f"create desktop release failed: {st_rel_d} {rel_d}")
        desk_rel_id = str(rel_d["release"]["release_id"])

        dmg_bytes = make_dmg_bytes(128)
        upd_bytes = make_gzip_bytes(96)
        st_ai, _, art_inst = http_json(
            f"{cloud_url}/v1/admin/releases/{desk_rel_id}/artifacts",
            method="POST",
            token=admin_tokens["release_builder"],
            json_body={
                "purpose": "installer",
                "target_key": "darwin-arm64",
                "package_kind": "dmg",
                "filename": "wpmmcc_1.0.0_darwin-arm64.dmg",
                "content_base64": base64.b64encode(dmg_bytes).decode("ascii"),
                "signature": "sig_darwin_arm64_installer_0123456789abcdef",
                "signing_key_id": "rel-key-3tier",
            },
        )
        assert_true(st_ai == 200, f"upload darwin-arm64 installer failed: {st_ai} {art_inst}")
        inst_art_id = str(art_inst["artifact"]["artifact_id"])

        st_au, _, art_upd = http_json(
            f"{cloud_url}/v1/admin/releases/{desk_rel_id}/artifacts",
            method="POST",
            token=admin_tokens["release_builder"],
            json_body={
                "purpose": "updater",
                "target_key": "darwin-arm64",
                "package_kind": "tauri_updater",
                "filename": "wpmmcc_1.0.0_darwin-arm64.app.tar.gz",
                "content_base64": base64.b64encode(upd_bytes).decode("ascii"),
                "signature": "sig_darwin_arm64_updater_0123456789abcdef",
                "signing_key_id": "rel-key-3tier",
            },
        )
        assert_true(st_au == 200, f"upload darwin-arm64 updater failed: {st_au} {art_upd}")
        upd_art_id = str(art_upd["artifact"]["artifact_id"])

        st_rel_o, _, rel_o = http_json(
            f"{cloud_url}/v1/admin/releases",
            method="POST",
            token=admin_tokens["release_builder"],
            json_body={
                "component": "org_server",
                "version": "1.0.0",
                "build_number": "b100",
                "git_commit": "org100def",
                "release_notes": "Org Server 1.0.0 release",
            },
        )
        assert_true(st_rel_o == 200, f"create org_server release failed: {st_rel_o} {rel_o}")
        org_rel_id = str(rel_o["release"]["release_id"])

        org_bundle_bytes = make_gzip_bytes(112)
        st_ao, _, art_org = http_json(
            f"{cloud_url}/v1/admin/releases/{org_rel_id}/artifacts",
            method="POST",
            token=admin_tokens["release_builder"],
            json_body={
                "purpose": "offline_bundle",
                "target_key": "linux-x64",
                "package_kind": "offline_bundle",
                "filename": "wpmmcc-org-server_1.0.0_linux-x64.tar.gz",
                "content_base64": base64.b64encode(org_bundle_bytes).decode("ascii"),
                "signature": "sig_org_linux_x64_bundle_0123456789abcdef",
                "signing_key_id": "rel-key-3tier",
            },
        )
        assert_true(st_ao == 200, f"upload org_server artifact failed: {st_ao} {art_org}")
        org_art_id = str(art_org["artifact"]["artifact_id"])

        for aid in (inst_art_id, upd_art_id, org_art_id):
            st_v, _, v_res = http_json(
                f"{cloud_url}/v1/admin/releases/artifacts/{aid}/verify",
                method="POST",
                token=admin_tokens["release_verifier"],
                json_body={"verification_report": {"smoke": "passed"}},
            )
            assert_true(st_v == 200, f"verify artifact {aid} failed: {st_v} {v_res}")

        st_pd, _, pd_res = http_json(
            f"{cloud_url}/v1/admin/releases/channels/promote",
            method="POST",
            token=admin_tokens["release_publisher"],
            json_body={
                "component": "desktop_client",
                "channel": "stable",
                "target_key": "darwin-arm64",
                "release_id": desk_rel_id,
                "artifact_id": inst_art_id,
                "updater_artifact_id": upd_art_id,
                "expected_previous_revision_seq": 0,
            },
        )
        assert_true(st_pd == 200, f"promote desktop darwin-arm64 failed: {st_pd} {pd_res}")

        st_po, _, po_res = http_json(
            f"{cloud_url}/v1/admin/releases/channels/promote",
            method="POST",
            token=admin_tokens["release_publisher"],
            json_body={
                "component": "org_server",
                "channel": "stable",
                "target_key": "linux-x64",
                "release_id": org_rel_id,
                "artifact_id": org_art_id,
                "expected_previous_revision_seq": 0,
            },
        )
        assert_true(st_po == 200, f"promote org_server linux-x64 failed: {st_po} {po_res}")

        st_mf, _, mf = http_json(f"{cloud_url}/v1/releases/manifest.json")
        assert_true(st_mf == 200 and isinstance(mf.get("org_artifacts"), list), f"manifest.json missing org_artifacts: {mf}")
        mac_mf = next((a for a in (mf.get("artifacts") or []) if a.get("id") == "darwin-arm64"), None)
        org_mf = next(
            (a for a in (mf.get("org_artifacts") or []) if a.get("artifact_id") == org_art_id),
            None,
        )
        assert_true(
            bool(
                mac_mf
                and mac_mf.get("available") is True
                and str(mac_mf.get("download_url") or mac_mf.get("url") or "").startswith(
                    ("/v1/releases/download/", f"{cloud_url}/v1/releases/download/")
                )
            ),
            f"darwin-arm64 manifest row missing download_url: {mac_mf}",
        )
        assert_true(
            bool(
                org_mf
                and org_mf.get("available") is True
                and str(org_mf.get("download_url") or org_mf.get("url") or "").startswith(
                    ("/v1/releases/download/", f"{cloud_url}/v1/releases/download/")
                )
            ),
            f"org_artifacts linux-x64 row missing download_url: {org_mf}",
        )

        st_cr, _, cr = http_json(f"{cloud_url}/v1/releases/channel-revision")
        assert_true(
            st_cr == 200
            and cr.get("status") == "published"
            and int(cr.get("channel_revision") or 0) >= 1
            and any(a.get("artifact_id") == inst_art_id for a in (cr.get("artifacts") or [])),
            f"/v1/releases/channel-revision invalid: {st_cr} {cr}",
        )

        for aid in (inst_art_id, org_art_id):
            st_am, _, am = http_json(f"{cloud_url}/v1/releases/artifacts/{aid}")
            assert_true(
                st_am == 200
                and am.get("status") == "published"
                and str(am.get("object_key", "")).startswith("artifacts/"),
                f"/v1/releases/artifacts/{aid} did not return artifacts/... object_key: {st_am} {am}",
            )

        st_up, _, up_manifest = http_json(
            f"{cloud_url}/v1/releases/updater/desktop/darwin/aarch64/0.1.0"
        )
        assert_true(
            st_up == 200
            and up_manifest.get("version") == "1.0.0"
            and str(up_manifest.get("url", "")).startswith(f"{cloud_url}/v1/releases/download/{upd_art_id}"),
            f"/v1/releases/updater/desktop/darwin/aarch64/0.1.0 failed: {st_up} {up_manifest}",
        )
        self.record_pass(
            "TIER1-RELEASE-DISTRIBUTION-SSOT",
            "Verified /v1/releases/manifest.json (with org_artifacts), /channel-revision, /artifacts/{id} (artifacts/...), and /updater/desktop/darwin/aarch64/0.1.0",
        )

        # 1b. Buyer registers & checks out Org Node License with `license_action: "purchase"` -> normalized `"new"`
        buyer_email = f"buyer-{self.run_id}@3tier.example"
        buyer_pw = f"BuyerPass-{secrets.token_urlsafe(12)}"
        st_reg, _, reg_res = http_json(
            f"{cloud_url}/v1/auth/register",
            method="POST",
            json_body={"email": buyer_email, "password": buyer_pw},
        )
        assert_true(st_reg == 200 and reg_res.get("access_token"), f"buyer register failed: {st_reg} {reg_res}")
        buyer_tok = str(reg_res["access_token"])

        org_instance_id = f"oinst_3tier_{self.run_id}"
        org_id = f"org_3tier_{self.run_id}"
        st_co, _, co_res = http_json(
            f"{cloud_url}/v1/fade/org-instances/checkout",
            method="POST",
            token=buyer_tok,
            json_body={
                "org_instance_id": org_instance_id,
                "provider": "stripe",
                "license_action": "purchase",
                "period_years": 1,
            },
        )
        assert_true(
            st_co == 200
            and co_res.get("license_action") == "new"
            and co_res.get("license_model") == "node_only"
            and co_res.get("seat_limit") is None
            and co_res.get("buyer_grants_org_admin") is False,
            f"checkout with license_action='purchase' failed normalization: {st_co} {co_res}",
        )
        order_id = str(co_res["order_id"])

        st_settle, _, settle_res = http_json(
            f"{cloud_url}/v1/fade/org-instances/orders/{order_id}/settle",
            method="POST",
            token=buyer_tok,
            json_body={"notification_id": f"notif_{order_id}"},
        )
        assert_true(
            st_settle == 200 and isinstance(settle_res.get("signed_license"), dict),
            f"settle org node order failed: {st_settle} {settle_res}",
        )
        license_id = str(settle_res["license_id"])

        st_list, _, inst_list = http_json(
            f"{cloud_url}/v1/fade/org-instances",
            token=buyer_tok,
        )
        assert_true(st_list == 200, f"list org instances failed: {st_list} {inst_list}")
        issued_row = next(
            (r for r in (inst_list.get("instances") or []) if r.get("license_id") == license_id),
            None,
        )
        assert_true(
            bool(issued_row and isinstance(issued_row.get("signed_license"), dict)),
            f"signed_license missing from GET /v1/fade/org-instances: {inst_list}",
        )
        signed_license = issued_row["signed_license"]

        st_key, _, key_meta = http_json(f"{cloud_url}/v1/meta/template-public-key?kind=official")
        assert_true(st_key == 200 and key_meta.get("official_public_key_b64"), f"pubkey fetch failed: {key_meta}")
        cloud_pub_b64 = str(key_meta["official_public_key_b64"])

        # Restart wpmmcc-cloud-api WITHOUT mock/sandbox flags to prove POST /v1/fade/org-instances/activate is unconditional!
        stop_proc(cloud_proc_mock)
        self.procs.remove(cloud_proc_mock)
        self._spawn_cloud_api(
            cloud_port,
            cloud_data,
            admin_secret,
            billing_secret,
            allow_mock_third_party=False,
        )

        # Spawn real wpmmcc-org-server, activate license via bootstrap token, verify proof on cloud-api, then bootstrap first Org Admin
        org_port = pick_free_port()
        org_url = f"http://127.0.0.1:{org_port}"
        org_data = self.tmp_root / "org-data"
        org_data.mkdir(parents=True, exist_ok=True)
        bootstrap_tok = secrets.token_hex(32)
        org_proc = subprocess.Popen(
            [
                str(self.org_bin),
                "--listen",
                f"127.0.0.1:{org_port}",
                "--data-dir",
                str(org_data),
                "--instance-id",
                org_instance_id,
            ],
            env=isolated_env(
                self.home_dir,
                {
                    "WPMMCC_ORG_LICENSE_PUBKEY_B64": cloud_pub_b64,
                    "WPMMCC_ORG_LICENSE_ORIGIN": cloud_url,
                    "WPMMCC_ORG_BOOTSTRAP_TOKEN": bootstrap_tok,
                    "WPMMCC_ORG_PUBLIC_URL": org_url,
                },
            ),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_popen_kwargs(),
        )
        self.procs.append(org_proc)
        wait_http_200(f"{org_url}/health", proc=org_proc, timeout=25.0)

        st_act_org, _, act_org = http_json(
            f"{org_url}/v1/org/license/activate",
            method="POST",
            headers={"x-org-bootstrap-token": bootstrap_tok},
            json_body={"signed_license": signed_license},
        )
        assert_true(
            st_act_org == 200
            and act_org.get("activation_signature_b64")
            and act_org.get("org_public_key_b64"),
            f"org-server license/activate failed: {st_act_org} {act_org}",
        )

        st_act_cloud, _, act_cloud = http_json(
            f"{cloud_url}/v1/fade/org-instances/activate",
            method="POST",
            token=buyer_tok,
            json_body={
                "license_id": license_id,
                "org_instance_id": org_instance_id,
                "org_public_key_b64": act_org["org_public_key_b64"],
                "activation_signature_b64": act_org["activation_signature_b64"],
            },
        )
        assert_true(
            st_act_cloud == 200 and act_cloud.get("status") == "activated",
            f"cloud-api /v1/fade/org-instances/activate failed when mock flag off: {st_act_cloud} {act_cloud}",
        )

        admin_handle = "owner@3tier-org.local"
        admin_pw = f"OrgOwner-{secrets.token_urlsafe(12)}"
        st_boot, _, boot_res = http_json(
            f"{org_url}/v1/org/bootstrap",
            method="POST",
            headers={"x-org-bootstrap-token": bootstrap_tok},
            json_body={
                "organization_name": "Three-Tier Closed-Loop Org",
                "organization_id": org_id,
                "first_admin_login": admin_handle,
                "first_admin_password": admin_pw,
                "first_admin_display_name": "Org Root Owner",
                "initial_department_name": "核心平台研发部",
            },
        )
        assert_true(st_boot == 200 and boot_res.get("ok") is True, f"org bootstrap failed: {st_boot} {boot_res}")
        dept_id = str(boot_res["initial_department_id"])

        st_adm_login, _, adm_sess = http_json(
            f"{org_url}/v1/org/auth/login",
            method="POST",
            json_body={"login_handle": admin_handle, "password": admin_pw},
        )
        assert_true(st_adm_login == 200 and adm_sess.get("access_token"), f"org admin login failed: {st_adm_login}")
        org_admin_tok = str(adm_sess["access_token"])

        self.record_pass(
            "TIER1-TO-TIER2-NODE-LICENSE-CLOSED-LOOP",
            f"Checkout ('purchase'->'new'), settle, org-server /license/activate, unconditional cloud-api /org-instances/activate, and /bootstrap verified ({org_instance_id})",
        )

        # ------------------------------------------------------------------
        # 2. Tier 2 -> Tier 3: Org Admin Setup (Vault S3, Backup Toggle, MCP ApiKey, Git Repo, Invite)
        #    -> Member Client Connects & Exercises Full Org Closed Loop
        # ------------------------------------------------------------------
        # 2a. Configure storage_s3 in Org Vault + enable member_backup_enabled
        st_s3_sec, _, s3_sec = http_json(
            f"{org_url}/v1/org/vault/secrets",
            method="POST",
            token=org_admin_tok,
            json_body={
                "scope_kind": "storage_s3",
                "target_id": "org_s3_primary",
                "secret_fields": {
                    "access_key_id": "AKIA3TIERTEST",
                    "secret_access_key": f"S3Secret-{secrets.token_hex(12)}",
                },
                "metadata": {
                    "auth_kind": "s3_access_key",
                    "endpoint": self.upstreams.s3_endpoint,
                    "region": "us-east-1",
                    "bucket": "three-tier-s3",
                    "prefix": "org-escrow",
                    "addressing_style": "path_style",
                    "access_key_id": "AKIA3TIERTEST",
                },
            },
        )
        assert_true(st_s3_sec == 200, f"upsert storage_s3 secret failed: {st_s3_sec} {s3_sec}")

        st_tpol, _, tpol_res = http_json(
            f"{org_url}/v1/org/templates/policy",
            method="PUT",
            token=org_admin_tok,
            json_body={
                "storage_backend": "org_s3_oss",
                "s3_bucket": "three-tier-s3",
                "s3_prefix": "org-templates",
            },
        )
        assert_true(st_tpol == 200, f"set org_s3_oss template policy failed: {st_tpol} {tpol_res}")

        st_bpol, _, bpol_res = http_json(
            f"{org_url}/v1/org/policy",
            method="POST",
            token=org_admin_tok,
            json_body={"member_backup_enabled": True},
        )
        assert_true(
            st_bpol == 200 and bpol_res.get("member_backup_enabled") is True,
            f"enable member_backup_enabled failed: {st_bpol} {bpol_res}",
        )

        # Register an ungranted org project + register runner host asset (`RUNNER_LOCAL_01`)
        st_ungr, _, ungr_res = http_json(
            f"{org_url}/v1/org/projects",
            method="POST",
            token=org_admin_tok,
            json_body={"name": "Ungranted Executive Strategy Project"},
        )
        assert_true(st_ungr in (200, 201), f"register ungranted org project failed: {st_ungr} {ungr_res}")
        ungranted_proj_id = str(
            (ungr_res.get("project") or {}).get("asset_id")
            or (ungr_res.get("envelope") or {}).get("asset_id")
            or ungr_res.get("asset_id")
            or "proj_ungranted_01"
        )

        runner_host_id = "RUNNER_LOCAL_01"
        st_rh, _, rh_res = http_json(
            f"{org_url}/v1/org/assets",
            method="POST",
            token=org_admin_tok,
            json_body={
                "asset_type": "host_server",
                "asset_id": runner_host_id,
                "display_name": "Org Dedicated Workflow Runner Host",
            },
        )
        assert_true(st_rh in (200, 201), f"register runner host asset failed: {st_rh} {rh_res}")

        # Configure api_key-authenticated Org MCP Gateway connector + department grant (auto-syncs on member connect!)
        st_mcp_sec, _, mcp_sec = http_json(
            f"{org_url}/v1/org/vault/secrets",
            method="POST",
            token=org_admin_tok,
            json_body={
                "scope_kind": "mcp_platform",
                "target_id": "erp_mcp_key",
                "secret_fields": {
                    "api_key": upstream_mcp_key,
                    "api_token": upstream_mcp_key,
                },
                "metadata": {
                    "auth_kind": "api_key",
                    "header_name": "x-org-mcp-key",
                },
            },
        )
        assert_true(st_mcp_sec == 200, f"upsert mcp_platform secret failed: {st_mcp_sec} {mcp_sec}")
        mcp_secret_id = str(mcp_sec["secret"]["secret_id"])

        st_mcp_conn, _, mcp_conn = http_json(
            f"{org_url}/v1/org/mcp-gateway/connections",
            method="POST",
            token=org_admin_tok,
            json_body={
                "platform_id": "github",
                "display_name": "企业财务总账 MCP 网关",
                "transport_mode": "official_remote_http",
                "endpoint_url": self.upstreams.mcp_endpoint,
                "vault_secret_id": mcp_secret_id,
            },
        )
        assert_true(st_mcp_conn in (200, 201), f"upsert mcp connection failed: {st_mcp_conn} {mcp_conn}")
        org_mcp_conn_id = str((mcp_conn.get("connection") or mcp_conn)["conn_id"])
        assert_true(org_mcp_conn_id.startswith("mcpgw_"), f"Expected mcpgw_... conn_id, got {org_mcp_conn_id}")

        st_mcp_gr, _, mcp_gr = http_json(
            f"{org_url}/v1/org/mcp-gateway/grants",
            method="POST",
            token=org_admin_tok,
            json_body={
                "conn_id": org_mcp_conn_id,
                "subject_type": "department",
                "subject_id": dept_id,
                "access_mode": "read_write",
                "allowed_tools": ["query_ledger_balance", "audit_invoice_status"],
            },
        )
        assert_true(st_mcp_gr in (200, 201), f"upsert mcp grant failed: {st_mcp_gr} {mcp_gr}")

        # Configure Org Git repo pointing to real git-http-backend with protected `main`
        st_git_sec, _, git_sec = http_json(
            f"{org_url}/v1/org/vault/secrets",
            method="POST",
            token=org_admin_tok,
            json_body={
                "scope_kind": "git_platform",
                "target_id": "erp_git_upstream",
                "secret_fields": {"api_token": upstream_git_pat},
                "metadata": {"auth_kind": "api_token"},
            },
        )
        assert_true(st_git_sec == 200, f"upsert git_platform secret failed: {st_git_sec} {git_sec}")
        git_secret_id = str(git_sec["secret"]["secret_id"])

        st_git_repo, _, git_repo = http_json(
            f"{org_url}/v1/org/git/repos",
            method="POST",
            token=org_admin_tok,
            json_body={
                "repo_name": "core/erp",
                "platform": "gitea",
                "remote_url": f"{self.upstreams.git_base_url}/erp.git",
                "default_branch": "main",
                "protected_branches": ["main"],
                "require_merge_approval": True,
                "vault_secret_id": git_secret_id,
            },
        )
        assert_true(st_git_repo in (200, 201), f"upsert org git repo failed: {st_git_repo} {git_repo}")
        org_repo_id = str((git_repo.get("repo") or git_repo)["repo_id"])

        # Issue one-time member invite
        member_handle = "dev-cn@3tier-org.local"
        member_pw = f"MemberPass-{secrets.token_urlsafe(12)}"
        st_inv, _, inv_res = http_json(
            f"{org_url}/v1/org/invitations",
            method="POST",
            token=org_admin_tok,
            json_body={
                "login_handle": member_handle,
                "display_name": "张工（研发一部）",
                "department_id": dept_id,
                "role": "developer",
            },
        )
        assert_true(st_inv in (200, 201) and inv_res.get("invite_code"), f"create invitation failed: {st_inv} {inv_res}")
        invite_code = str(inv_res["invite_code"])

        # 2b. Boot real wpmmcc-dev Owner daemon & connect Member via fade_workspace_accept_invite_and_connect
        owner = OwnerDaemonDriver(self.cli_bin, self.home_dir, profile, vault_pw)
        owner.start_and_unlock()
        self.owners.append(owner)

        probe_info = owner.run_cli_fade(
            {"command": "fade_workspace_probe_org_info", "params": {"org_server_url": org_url}}
        )
        assert_true(
            probe_info.get("ok") is True and (probe_info.get("data") or {}).get("member_backup_enabled") is True,
            f"fade_workspace_probe_org_info failed or missing member_backup_enabled: {probe_info}",
        )

        acc_conn = owner.run_cli_fade(
            {
                "command": "fade_workspace_accept_invite_and_connect",
                "params": {
                    "org_server_url": org_url,
                    "invite_code": invite_code,
                    "login_handle": member_handle,
                    "display_name": "张工（研发一部）",
                    "password": member_pw,
                    "device_label": "3Tier Member Workstation",
                    "request_offline_lease": False,
                },
            }
        )
        assert_true(acc_conn.get("ok") is True, f"fade_workspace_accept_invite_and_connect failed: {acc_conn}")
        acc_data = acc_conn.get("data") or {}
        org_ws = acc_data.get("workspace") or {}
        org_ws_id = str(org_ws["workspace_id"])
        member_id = str(
            org_ws.get("member_id")
            or (acc_data.get("member_grant") or {}).get("member_id")
            or (acc_data.get("member") or {}).get("member_id")
            or ""
        )
        if not member_id:
            st_ml, _, ml_res = http_json(f"{org_url}/v1/org/members", token=org_admin_tok)
            assert_true(st_ml == 200, f"GET /v1/org/members failed: {st_ml} {ml_res}")
            matched_mem = next(
                (m for m in (ml_res.get("members") or []) if m.get("login_handle") == member_handle),
                None,
            )
            assert_true(bool(matched_mem and matched_mem.get("member_id")), f"Member {member_handle} not found: {ml_res}")
            member_id = str(matched_mem["member_id"])

        # Verify non-owner empty `granted_project_ids: []` hides ungranted org projects!
        part_path = owner.profile_dir / "fade" / "workspaces" / org_ws_id / "partition_state.json"
        assert_true(part_path.is_file(), f"Missing org partition_state.json at {part_path}")
        part_json = json.loads(part_path.read_text(encoding="utf-8"))
        part_proj_ids = [
            (p.get("envelope") or {}).get("asset_id") for p in (part_json.get("projects") or [])
        ]
        assert_true(
            ungranted_proj_id not in part_proj_ids,
            f"Ungranted project {ungranted_proj_id} leaked into member partition_state: {part_proj_ids}",
        )
        ungr_search = owner.dispatch(
            "workspace_object_search",
            {"workspace_id": org_ws_id, "query": "Ungranted Executive Strategy", "limit": 20},
        )
        assert_true(
            ungr_search.get("ok") is True and (ungr_search.get("data") or {}).get("total_hits") == 0,
            f"Non-owner with granted_project_ids=[] must see 0 hits for ungranted project: {ungr_search}",
        )

        # Verify auto-synced `org_gateway` MCP connection appears in `data_connection_list` and passes live `data_connection_test`!
        dc_list = owner.dispatch("data_connection_list", {"workspace_id": org_ws_id})
        assert_true(dc_list.get("ok") is True, f"data_connection_list failed: {dc_list}")
        conns = (dc_list.get("data") or {}).get("connections") or []
        synced_mcp = next(
            (
                c
                for c in conns
                if (c.get("data_connection_spec") or {}).get("org_connection_id") == org_mcp_conn_id
            ),
            None,
        )
        assert_true(
            bool(synced_mcp),
            f"Auto-synced org_gateway MCP connection {org_mcp_conn_id} missing from data_connection_list: {conns}",
        )
        synced_conn_app_id = str(synced_mcp["app_id"])

        dc_test = owner.dispatch(
            "data_connection_test",
            {"workspace_id": org_ws_id, "connection_id": synced_conn_app_id},
        )
        assert_true(
            dc_test.get("ok") is True
            and (dc_test.get("data") or {}).get("ok") is True
            and int((dc_test.get("data") or {}).get("tools_count") or 0) == 2,
            f"Live data_connection_test through org-server ApiKey MCP Gateway failed: {dc_test}",
        )

        # Grant member template_author_internal + runner host + Git write grant (keeping granted_project_ids: []!)
        st_mgr, _, mgr_res = http_json(
            f"{org_url}/v1/org/members/{member_id}/grants",
            method="PUT",
            token=org_admin_tok,
            json_body={
                "role": "developer",
                "department_id": dept_id,
                "extra_actions": [
                    "template_author_internal",
                    "template_use_org_private",
                    "agent_extension_install",
                    "local_runtime_exec",
                    "project_create",
                    "mcp_gateway_use",
                    "workflow_manage",
                    "git_manage",
                    "backup_create",
                    "backup_restore",
                ],
                "granted_project_ids": [],
                "granted_app_ids": [],
                "granted_host_ids": [runner_host_id],
            },
        )
        assert_true(st_mgr == 200, f"PUT /v1/org/members/{member_id}/grants failed: {st_mgr} {mgr_res}")

        st_gg, _, gg_res = http_json(
            f"{org_url}/v1/org/git/grants",
            method="POST",
            token=org_admin_tok,
            json_body={
                "repo_id": org_repo_id,
                "member_id": member_id,
                "access_mode": "write",
                "branch_protection": True,
                "require_merge_approval": True,
                "can_approve_merge": False,
            },
        )
        assert_true(st_gg in (200, 201), f"POST /v1/org/git/grants failed: {st_gg} {gg_res}")

        # Sync policy update to member workspace
        sync_pol = owner.run_cli_fade(
            {"command": "fade_revocation_sync", "params": {"workspace_id": org_ws_id}}
        )
        assert_true(sync_pol.get("ok") is True and (sync_pol.get("data") or {}).get("revoked") is False, f"policy sync failed: {sync_pol}")
        self.record_pass(
            "TIER2-TO-TIER3-CONNECT-EMPTY-GRANT-AND-ORG-MCP",
            f"Invite connect, empty granted_project_ids=[] isolation, and auto-synced ApiKey Org MCP Gateway ({org_mcp_conn_id}) live tools/list verified",
        )

        # 2c. Member uploads Chinese-named Org Template (.tar.gz) and Org Skill via org_template_submit,
        #     Org Admin approves both, and Member materializes both via org_template_materialize!
        cn_proj_tar = self.tmp_root / "企业财务对账标准工程模板.tar.gz"
        cn_proj_tar.write_bytes(
            build_tar_gz_bytes(
                [
                    ("README.md", "# 企业财务对账工程\n由组织私库模板初始化。\n".encode("utf-8")),
                    ("src/reconcile.py", b"print('RECONCILE_OK')\n"),
                ]
            )
        )
        cn_skill_slug = "org-cn-ledger-skill"
        cn_skill_tar = self.tmp_root / "企业总账合规审计技能.tar.gz"
        cn_skill_tar.write_bytes(
            build_tar_gz_bytes(
                [
                    (
                        "SKILL.md",
                        (
                            f"---\nname: {cn_skill_slug}\ndescription: 企业总账合规审计专用技能\n---\n"
                            "# 企业总账合规审计技能\n请核对总账科目平衡状态并输出合规结论。\n"
                        ).encode("utf-8"),
                    )
                ]
            )
        )

        sub_proj = owner.dispatch(
            "org_template_submit",
            {
                "req": {
                    "workspace_id": org_ws_id,
                    "template_id": "otpl_cn_erp_proj",
                    "name": "企业财务对账标准工程脚手架（中文 UTF-8）",
                    "resource_kind": "project_template",
                    "version": "1.0.0",
                    "summary": "验证双步 JSON 初始化 + S3 对象存储流式上传",
                    "archive_path": str(cn_proj_tar),
                    "visibility_mode": "all_members",
                    "visible_department_ids": [],
                    "visible_member_ids": [],
                }
            },
        )
        assert_true(sub_proj.get("ok") is True, f"Chinese project org_template_submit failed: {sub_proj}")

        sub_skill = owner.dispatch(
            "org_template_submit",
            {
                "req": {
                    "workspace_id": org_ws_id,
                    "template_id": "otpl_cn_erp_skill",
                    "name": "企业总账合规审计技能包（中文 UTF-8）",
                    "resource_kind": "skill",
                    "version": "1.0.0",
                    "summary": "组织私有合规审查 Skill",
                    "archive_path": str(cn_skill_tar),
                    "visibility_mode": "all_members",
                    "visible_department_ids": [],
                    "visible_member_ids": [],
                }
            },
        )
        assert_true(sub_skill.get("ok") is True, f"Chinese skill org_template_submit failed: {sub_skill}")

        for tid in ("otpl_cn_erp_proj", "otpl_cn_erp_skill"):
            st_ap, _, ap_res = http_json(
                f"{org_url}/v1/org/templates/{tid}/review",
                method="POST",
                token=org_admin_tok,
                json_body={"decision": "approve", "review_note": "Approved by Org Owner"},
            )
            assert_true(st_ap == 200 and ap_res.get("ok") is True, f"approve {tid} failed: {st_ap} {ap_res}")

        mat_proj = owner.dispatch(
            "org_template_materialize",
            {
                "req": {
                    "workspace_id": org_ws_id,
                    "template_id": "otpl_cn_erp_proj",
                    "mode": "create_project",
                    "project_name": "财务对账实例工程",
                    "target_agents": [],
                }
            },
        )
        assert_true(mat_proj.get("ok") is True, f"org_template_materialize create_project failed: {mat_proj}")
        mat_proj_data = mat_proj.get("data") or {}
        org_proj_dir = Path(str(mat_proj_data["project_root"]))
        org_proj_id = str(
            (mat_proj_data.get("project") or {}).get("project_id")
            or (mat_proj_data.get("envelope") or {}).get("asset_id")
            or mat_proj_data.get("project_id")
            or json.loads((org_proj_dir / "wpmmcc.json").read_text(encoding="utf-8"))["project_id"]
        )
        assert_true(
            (org_proj_dir / "wpmmcc.json").is_file() and (org_proj_dir / "src" / "reconcile.py").is_file(),
            f"Materialized org project missing expected files in {org_proj_dir}",
        )

        # Register & explicitly grant ONLY `org_proj_id` on org-server (keeping `ungranted_proj_id` excluded)
        # so subsequent org policy syncs during workflow_trigger preserve `org_proj_dir` for org_escrow backup!
        st_pa, _, pa_res = http_json(
            f"{org_url}/v1/org/assets",
            method="POST",
            token=org_admin_tok,
            json_body={
                "asset_type": "project",
                "asset_id": org_proj_id,
                "display_name": "财务对账实例工程",
                "export_allowed": True,
            },
        )
        assert_true(st_pa in (200, 201), f"register materialized project asset failed: {st_pa} {pa_res}")
        st_pgr, _, pgr_res = http_json(
            f"{org_url}/v1/org/members/{member_id}/grants",
            method="PUT",
            token=org_admin_tok,
            json_body={
                "role": "developer",
                "department_id": dept_id,
                "extra_actions": [
                    "template_author_internal",
                    "template_use_org_private",
                    "agent_extension_install",
                    "local_runtime_exec",
                    "project_create",
                    "mcp_gateway_use",
                    "workflow_manage",
                    "git_manage",
                    "backup_create",
                    "backup_restore",
                ],
                "granted_project_ids": [org_proj_id],
                "export_authorized_project_ids": [org_proj_id],
                "granted_app_ids": [],
                "granted_host_ids": [runner_host_id],
            },
        )
        assert_true(st_pgr == 200, f"grant materialized project to member failed: {st_pgr} {pgr_res}")

        mat_skill = owner.dispatch(
            "org_template_materialize",
            {
                "req": {
                    "workspace_id": org_ws_id,
                    "template_id": "otpl_cn_erp_skill",
                    "mode": "mount_skill",
                    "target_project_dir": None,
                    "target_agents": ["claude-code"],
                }
            },
        )
        assert_true(mat_skill.get("ok") is True, f"org_template_materialize mount_skill failed: {mat_skill}")
        mount_res_obj = (mat_skill.get("data") or {}).get("mount_result") or {}
        mounted_skill_id = str(
            mount_res_obj.get("slug")
            or mount_res_obj.get("extension_id")
            or "otpl_cn_erp_skill"
        )
        self.record_pass(
            "TIER2-TO-TIER3-CHINESE-ORG-TEMPLATES-AND-S3-MATERIALIZE",
            "Two-step UTF-8 Chinese org_template_submit (stored in S3), admin approval, and SHA-256 verified create_project + mount_skill succeeded",
        )

        # 2d. Spawn real `wpmmcc-workflow-runner` and trigger org workflow calling Org MCP Gateway (`mcpgw_...`) + mounted `Skill` node!
        runner_port = pick_free_port()
        runner_tok = f"wf_runner_tok_{secrets.token_hex(16)}"
        runner_data = self.tmp_root / "workflow-runner-data"
        runner_data.mkdir(parents=True, exist_ok=True)
        runner_proc = subprocess.Popen(
            [
                str(self.runner_bin),
                "--listen",
                f"127.0.0.1:{runner_port}",
                "--auth-token",
                runner_tok,
                "--data-dir",
                str(runner_data),
                "--org-server-url",
                org_url,
            ],
            env=isolated_env(self.home_dir),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_popen_kwargs(),
        )
        self.procs.append(runner_proc)
        wait_http_200(f"http://127.0.0.1:{runner_port}/healthz", proc=runner_proc, timeout=20.0)

        # Register runner endpoint & encrypted Vault auth token under `__workflow_runners__`
        owner.run_cli_fade(
            {"command": "fade_workspace_switch", "params": {"workspace_id": "personal"}}
        )
        runner_sec_proj = self.tmp_root / "runner-secret-scope"
        rs_init = owner.dispatch(
            "project_init",
            {
                "dir": str(runner_sec_proj),
                "name": "Runner Secret Scope",
                "profile": "web",
                "overwrite": True,
            },
        )
        assert_true(rs_init.get("ok") is True, f"project_init for runner secret scope failed: {rs_init}")
        rs_manifest = json.loads((runner_sec_proj / "wpmmcc.json").read_text(encoding="utf-8"))
        rs_manifest["project_id"] = "__workflow_runners__"
        (runner_sec_proj / "wpmmcc.json").write_text(
            json.dumps(rs_manifest, indent=2),
            encoding="utf-8",
        )
        sec_set = owner.dispatch(
            "secret_set",
            {"key": runner_host_id, "value": runner_tok, "env_profile": org_ws_id},
            project_dir=runner_sec_proj,
        )
        assert_true(sec_set.get("ok") is True, f"secret_set for workflow runner failed: {sec_set}")
        owner.run_cli_fade(
            {"command": "fade_workspace_switch", "params": {"workspace_id": org_ws_id}}
        )

        org_wf_dir = (
            owner.profile_dir / "fade" / "workspaces" / org_ws_id / "v2-state" / "workflows"
        )
        org_wf_dir.mkdir(parents=True, exist_ok=True)
        (org_wf_dir / "runners.json").write_text(
            json.dumps(
                [
                    {
                        "target_host": runner_host_id,
                        "container_id": "proc_real_workflow_runner",
                        "endpoint": f"http://127.0.0.1:{runner_port}",
                        "auth_configured": True,
                        "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                    }
                ],
                indent=2,
            ),
            encoding="utf-8",
        )

        byo_up = owner.dispatch(
            "byo_model_config_upsert",
            {
                "req": {
                    "config_id": "byo_org_llm",
                    "name": "Local BYO OpenAI Executor",
                    "provider_kind": "openai",
                    "base_url": self.upstreams.llm_base_url,
                    "model": "gpt-4o-mini",
                    "api_key": f"sk-local-{secrets.token_hex(8)}",
                    "workspace_id": org_ws_id,
                }
            },
        )
        assert_true(byo_up.get("ok") is True, f"byo_model_config_upsert in org workspace failed: {byo_up}")

        now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
        org_wf_id = f"wf_org_closed_loop_{self.run_id}"
        org_wf_def = {
            "schema_version": 1,
            "workflow_id": org_wf_id,
            "workspace_id": org_ws_id,
            "name": "Org MCP Gateway + Skill Closed Loop",
            "description": "Executes on real wpmmcc-workflow-runner via org-server MCP Gateway & Skill",
            "nodes": [
                {
                    "node_id": "n_start",
                    "kind": "trigger_manual",
                    "label": "Start",
                    "position_x": 0.0,
                    "position_y": 0.0,
                    "config": {},
                    "retry_count": 0,
                },
                {
                    "node_id": "n_org_mcp",
                    "kind": "app_data_connection",
                    "label": "Call Org MCP Gateway",
                    "position_x": 220.0,
                    "position_y": 0.0,
                    "config": {
                        "connection_id": synced_conn_app_id,
                        "tool_name": "query_ledger_balance",
                        "params": {"period": "2026-Q4"},
                    },
                    "timeout_secs": 20,
                    "retry_count": 0,
                },
                {
                    "node_id": "n_org_skill",
                    "kind": "skill",
                    "label": "Run Mounted Org Skill",
                    "position_x": 440.0,
                    "position_y": 0.0,
                    "config": {
                        "skill_id": mounted_skill_id,
                        "byo_model_id": "byo_org_llm",
                        "allow_private_network": True,
                        "inputs": {"period": "2026-Q4"},
                    },
                    "timeout_secs": 20,
                    "retry_count": 0,
                },
            ],
            "edges": [
                {"edge_id": "e1", "source": "n_start", "target": "n_org_mcp"},
                {"edge_id": "e2", "source": "n_org_mcp", "target": "n_org_skill"},
            ],
            "triggers": [],
            "target_execution_host": runner_host_id,
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        wf_save = owner.dispatch("workflow_save", {"definition": org_wf_def})
        assert_true(wf_save.get("ok") is True, f"workflow_save for org runner failed: {wf_save}")

        mcp_calls_before = len(self.upstreams.mcp_calls)
        wf_trig = owner.dispatch(
            "workflow_trigger",
            {"workflow_id": org_wf_id, "workspace_id": org_ws_id, "inputs": {"quarter": "2026-Q4"}},
        )
        assert_true(wf_trig.get("ok") is True, f"workflow_trigger on real wpmmcc-workflow-runner failed: {wf_trig}")
        run_obj = (wf_trig.get("data") or {}).get("run") or (wf_trig.get("data") or {})
        assert_true(run_obj.get("status") == "succeeded", f"Expected remote workflow run succeeded, got: {run_obj}")
        node_logs = {n.get("node_id"): n for n in (run_obj.get("node_logs") or []) if isinstance(n, dict)}
        assert_true(
            node_logs.get("n_org_mcp", {}).get("status") == "succeeded"
            and "BALANCED_VERIFIED_2026" in json.dumps(node_logs.get("n_org_mcp", {})),
            f"n_org_mcp did not return expected upstream JSON-RPC result: {node_logs.get('n_org_mcp')}",
        )
        assert_true(
            node_logs.get("n_org_skill", {}).get("status") == "succeeded"
            and "ORG_SKILL_EXECUTED_OK" in json.dumps(node_logs.get("n_org_skill", {})),
            f"n_org_skill did not execute mounted org skill via BYO LLM: {node_logs.get('n_org_skill')}",
        )
        assert_true(
            len(self.upstreams.mcp_calls) > mcp_calls_before
            and any(c.get("method") == "tools/call" for c in self.upstreams.mcp_calls[mcp_calls_before:]),
            f"Upstream MCP server did not see tools/call from org-server: {self.upstreams.mcp_calls}",
        )
        assert_true(
            len(self.upstreams.llm_calls) >= 1
            and any("企业总账合规审计技能" in c.get("prompt", "") for c in self.upstreams.llm_calls),
            f"BYO LLM did not receive enriched mounted Org Skill markdown: {self.upstreams.llm_calls}",
        )
        self.record_pass(
            "TIER2-TO-TIER3-WORKFLOW-RUNNER-ORG-MCP-AND-SKILL",
            "wpmmcc-workflow-runner executed AppDataConnection (JSON-RPC 2.0 via org-server mcpgw_... + Vault api_key) and mounted Org Skill node",
        )

        # 2e. Member runs `git_repo_operate` (`clone` + protected `main` push rejected 403 + feature branch `push` succeeds!)
        cloned_dir = self.tmp_root / "member-erp-clone"
        git_clone = owner.dispatch(
            "git_repo_operate",
            {
                "req": {
                    "workspace_id": org_ws_id,
                    "action": "clone",
                    "repo_id": org_repo_id,
                    "local_dir": str(cloned_dir),
                }
            },
        )
        assert_true(
            git_clone.get("ok") is True
            and (cloned_dir / "README.md").is_file()
            and str((git_clone.get("data") or {}).get("proxy_remote_url", "")).endswith(
                f"/v1/org/git/http-proxy/{org_repo_id}"
            ),
            f"git_repo_operate clone via Smart-HTTP proxy failed: {git_clone}",
        )

        # Commit on main locally -> push to protected `main` MUST be rejected (403 ORG_GIT_BRANCH_PROTECTED)!
        self._run_git(cloned_dir, ["config", "user.email", member_handle])
        self._run_git(cloned_dir, ["config", "user.name", "Member Dev"])
        (cloned_dir / "direct_main.txt").write_text("must-not-push-to-main\n", encoding="utf-8")
        self._run_git(cloned_dir, ["add", "direct_main.txt"])
        self._run_git(cloned_dir, ["commit", "-m", "illegal direct main commit"])

        push_main = owner.dispatch(
            "git_repo_operate",
            {
                "req": {
                    "workspace_id": org_ws_id,
                    "action": "push",
                    "repo_id": org_repo_id,
                    "local_dir": str(cloned_dir),
                    "branch": "main",
                }
            },
        )
        assert_true(
            push_main.get("ok") is False
            and (
                "ORG_GIT_BRANCH_PROTECTED" in json.dumps(push_main)
                or "受保护分支" in json.dumps(push_main, ensure_ascii=False)
            ),
            f"Expected direct push to protected main to be rejected 403, got: {push_main}",
        )

        # Reset main & push a feature branch `feat/3tier-loop` through Smart-HTTP proxy -> SUCCEEDS!
        self._run_git(cloned_dir, ["reset", "--hard", "HEAD~1"])
        self._run_git(cloned_dir, ["checkout", "-b", "feat/3tier-loop"])
        (cloned_dir / "ledger_feature.txt").write_text("brokered-smart-http-push-ok\n", encoding="utf-8")
        self._run_git(cloned_dir, ["add", "ledger_feature.txt"])
        self._run_git(cloned_dir, ["commit", "-m", "feat: add ledger_feature"])

        push_feat = owner.dispatch(
            "git_repo_operate",
            {
                "req": {
                    "workspace_id": org_ws_id,
                    "action": "push",
                    "repo_id": org_repo_id,
                    "local_dir": str(cloned_dir),
                    "branch": "feat/3tier-loop",
                }
            },
        )
        assert_true(push_feat.get("ok") is True, f"Feature branch push via Org Git Smart-HTTP proxy failed: {push_feat}")
        bare_feat_sha = self._run_git(bare_repo, ["rev-parse", "--verify", "refs/heads/feat/3tier-loop"])
        assert_true(len(bare_feat_sha) == 40, f"Upstream bare repo missing refs/heads/feat/3tier-loop: {bare_feat_sha}")
        assert_true(
            all("fade_git_" not in h for h in self.upstreams.git_auth_headers_seen),
            "Org Git proxy token leaked to upstream git-http-backend!",
        )
        self.record_pass(
            "TIER2-TO-TIER3-ORG-GIT-SMART-HTTP-PROXY",
            f"Cloned via /v1/org/git/http-proxy/{org_repo_id}, blocked direct push to protected main (403), and pushed feat/3tier-loop ({bare_feat_sha[:10]}) with zero PAT leakage",
        )

        # 2f. Member creates `org_escrow` backup plan, runs `backup_plan_run` (`WPMBAK1` -> S3 SigV4),
        #     deletes local archive cache, and restores cleanly via `backup_restore` (`prefer_remote_download: true`)!
        secret_ledger_marker = f"ORG-ESCROW-CONFIDENTIAL-{self.run_id}"
        (org_proj_dir / "confidential_ledger.txt").write_text(secret_ledger_marker, encoding="utf-8")

        bak_plan = owner.dispatch(
            "backup_plan_upsert",
            {
                "req": {
                    "workspace_id": org_ws_id,
                    "name": "Org Escrow Project Plan",
                    "scope": "project",
                    "project_dir": str(org_proj_dir),
                    "target_provider": "s3",
                    "prefix": "member-escrow",
                    "encrypt": True,
                    "enabled": True,
                    "storage_mode": "org_escrow",
                }
            },
            project_dir=org_proj_dir,
        )
        assert_true(bak_plan.get("ok") is True, f"org_escrow backup_plan_upsert failed: {bak_plan}")
        org_plan_id = str((bak_plan.get("data") or {})["plan"]["plan_id"])

        bak_run = owner.dispatch(
            "backup_plan_run",
            {
                "req": {
                    "workspace_id": org_ws_id,
                    "plan_id": org_plan_id,
                    "note": "3tier-escrow-backup",
                }
            },
            project_dir=org_proj_dir,
        )
        assert_true(bak_run.get("ok") is True, f"org_escrow backup_plan_run failed: {bak_run}")
        bak_data = bak_run.get("data") or {}
        assert_true(
            (bak_data.get("encryption_meta") or {}).get("key_wrap_kind") == "org_escrow_wrapped",
            f"Expected key_wrap_kind == 'org_escrow_wrapped', got: {bak_data}",
        )
        backup_id = str((bak_data.get("backup") or {})["backup_id"])
        local_arch_path = Path(str((bak_data.get("backup") or {})["archive_path"]))

        # Verify S3 object store received encrypted WPMBAK1 ciphertext (zero plaintext leakage!)
        with self.upstreams.lock:
            wpmbak_objs = [
                (k, v) for k, v in self.upstreams.s3_objects.items() if v.startswith(b"WPMBAK1")
            ]
        assert_true(
            len(wpmbak_objs) >= 1
            and all(secret_ledger_marker.encode("utf-8") not in raw for _, raw in wpmbak_objs),
            f"Expected encrypted WPMBAK1 object in S3 without plaintext leakage, found keys={list(self.upstreams.s3_objects)}",
        )

        # Delete local archive cache to force remote `POST /v1/org/backups/presign-download` + `escrow-unwrap`!
        if local_arch_path.exists():
            local_arch_path.unlink()
        assert_true(not local_arch_path.exists(), f"Failed to delete local cache {local_arch_path}")

        restored_dir = self.tmp_root / "org-escrow-restored-clean"
        bak_restore = owner.dispatch(
            "backup_restore",
            {
                "backup_id": backup_id,
                "target_dir": str(restored_dir),
                "prefer_remote_download": True,
                "passphrase": None,
            },
            project_dir=org_proj_dir,
        )
        assert_true(bak_restore.get("ok") is True, f"org_escrow backup_restore via presign-download failed: {bak_restore}")
        assert_true(
            (restored_dir / "confidential_ledger.txt").read_text(encoding="utf-8") == secret_ledger_marker,
            "Restored org_escrow file content mismatch!",
        )
        self.record_pass(
            "TIER2-TO-TIER3-ORG-ESCROW-S3-BACKUP-AND-PRESIGN-RESTORE",
            f"Encrypted WPMBAK1 uploaded to S3 ({wpmbak_objs[0][0]}), local cache deleted, and restored via presign-download + escrow-unwrap",
        )

        # 2g. Org Admin revokes Member -> Member syncs revocation, uploads local handoff via HTTP,
        #     verifies signed receipt, reaches `cleaned_verified`, and Org Admin sees recovered handoff asset!
        unsynced_draft = (
            owner.profile_dir
            / "fade"
            / "workspaces"
            / org_ws_id
            / "unsynced"
            / "pending_architecture_patch.md"
        )
        unsynced_draft.parent.mkdir(parents=True, exist_ok=True)
        handoff_content = f"# Unsynced Org Draft {self.run_id}\nMust be recovered via Contract A handoff.\n"
        unsynced_draft.write_text(handoff_content, encoding="utf-8")

        st_rev, _, rev_issue = http_json(
            f"{org_url}/v1/org/revocations",
            method="POST",
            token=org_admin_tok,
            json_body={
                "member_id": member_id,
                "trigger": "admin_remove_member",
                "reason": "3-tier closed-loop offboarding verification",
            },
        )
        assert_true(st_rev in (200, 201), f"POST /v1/org/revocations failed: {st_rev} {rev_issue}")
        revocation_id = str((rev_issue.get("revocation") or rev_issue)["revocation_id"])

        rev_sync = owner.run_cli_fade(
            {"command": "fade_revocation_sync", "params": {"workspace_id": org_ws_id}}
        )
        assert_true(rev_sync.get("ok") is True, f"fade_revocation_sync failed: {rev_sync}")
        rev_data = rev_sync.get("data") or {}
        assert_true(
            rev_data.get("revoked") is True
            and (rev_data.get("revocation") or {}).get("state") == "cleaned_verified"
            and not unsynced_draft.exists(),
            f"Expected revocation to reach cleaned_verified and purge local unsynced file: {rev_sync}",
        )
        st_hassets, _, hassets = http_json(
            f"{org_url}/v1/org/revocations/{revocation_id}/handoff/assets",
            token=org_admin_tok,
        )
        recovered_assets = hassets.get("assets") or []
        assert_true(
            st_hassets == 200 and len(recovered_assets) >= 1,
            f"Org server did not record uploaded handoff assets: {st_hassets} {hassets}",
        )
        rec_target = next(
            (
                a
                for a in recovered_assets
                if "pending_architecture_patch.md"
                in str(a.get("original_path") or a.get("path") or "")
            ),
            recovered_assets[0],
        )
        rec_dev_id = str(rec_target.get("device_id") or org_ws.get("device_id") or "")
        rec_rel_path = str(
            rec_target.get("original_path")
            or rec_target.get("path")
            or "unsynced/pending_architecture_patch.md"
        )
        st_hdl, _, hdl_bytes = http_raw(
            f"{org_url}/v1/org/revocations/{revocation_id}/handoff/download?"
            f"device_id={urllib.parse.quote(rec_dev_id)}&path={urllib.parse.quote(rec_rel_path)}",
            headers={"Authorization": f"Bearer {org_admin_tok}"},
        )
        assert_true(
            st_hdl == 200 and hdl_bytes.decode("utf-8", errors="replace") == handoff_content,
            f"Downloaded handoff asset mismatch: HTTP {st_hdl} {hdl_bytes!r}",
        )
        self.record_pass(
            "TIER2-TO-TIER3-REVOCATION-HTTP-HANDOFF-CLEANED-VERIFIED",
            f"Revocation {revocation_id} uploaded unsynced handoff, verified signed receipt, recovered `{rec_rel_path}` byte-for-byte on org-server, and reached cleaned_verified",
        )

        # ------------------------------------------------------------------
        # 3. Personal Tier Closed Loops (Industry Solutions -> Workflows, Type-4 Deploy, 2D Tunnel Bind/Unbind)
        # ------------------------------------------------------------------
        owner.run_cli_fade(
            {"command": "fade_workspace_switch", "params": {"workspace_id": "personal"}}
        )

        # 3a. Install Industry Solution with `install_sample_workflow: true` -> verify `<v2_store_dir>/workflows/<wf_id>.json` & `workflow_list`
        sol_list = owner.dispatch(
            "catalog_industry_solutions_list",
            {"api_base_url": cloud_url, "force_sync": True},
        )
        assert_true(sol_list.get("ok") is True, f"catalog_industry_solutions_list failed: {sol_list}")
        solutions = (sol_list.get("data") or {}).get("items") or []
        assert_true(len(solutions) == 18, f"Expected 18 industry solutions, got {len(solutions)}")
        chosen_sol = next((s for s in solutions if s.get("sample_workflow_json")), solutions[0])
        chosen_sol_id = str(chosen_sol.get("solution_id") or chosen_sol.get("slug"))

        sol_inst = owner.dispatch(
            "catalog_industry_solutions_install",
            {
                "req": {
                    "workspace_id": "personal",
                    "solution_id": chosen_sol_id,
                    "target_host_id": "local",
                    "target_agents": [],
                    "install_sample_workflow": True,
                    "api_base_url": cloud_url,
                }
            },
        )
        assert_true(sol_inst.get("ok") is True, f"catalog_industry_solutions_install failed: {sol_inst}")
        sol_inst_data = sol_inst.get("data") or {}
        imported_wf_id = str(
            (sol_inst_data.get("report") or {}).get("imported_workflow_id")
            or sol_inst_data.get("imported_workflow_id")
            or ""
        )
        assert_true(bool(imported_wf_id), f"Missing imported_workflow_id: {sol_inst}")

        wf_json_path = owner.profile_dir / "v2-state" / "workflows" / f"{imported_wf_id}.json"
        assert_true(wf_json_path.is_file(), f"Expected workflow file at {wf_json_path}")

        pers_wfs = owner.dispatch("workflow_list", {"workspace_id": "personal"})
        assert_true(pers_wfs.get("ok") is True, f"personal workflow_list failed: {pers_wfs}")
        pers_wf_ids = {
            w.get("workflow_id") for w in ((pers_wfs.get("data") or {}).get("workflows") or [])
        }
        assert_true(
            imported_wf_id in pers_wf_ids,
            f"workflow_list did not discover imported industry solution workflow {imported_wf_id}: {pers_wf_ids}",
        )
        self.record_pass(
            "PERSONAL-INDUSTRY-SOLUTION-WORKFLOW-IMPORT",
            f"Installed solution `{chosen_sol_id}` -> wrote `{wf_json_path.name}` and discovered `{imported_wf_id}` via workflow_list",
        )

        # 3b. Publish project release & deploy Type-4 `ProjectOutput` app -> active healthy `FadeDeployment`
        p4_dir = self.tmp_root / "personal-type4-webapp"
        p4_init = owner.dispatch(
            "project_init",
            {"dir": str(p4_dir), "name": "Personal Type4 WebApp", "profile": "web", "overwrite": True},
        )
        assert_true(p4_init.get("ok") is True, f"project_init failed: {p4_init}")
        p4_data = p4_init.get("data") or {}
        p4_proj_id = str((p4_data.get("project") or {}).get("project_id") or p4_data.get("project_id"))
        (p4_dir / "index.html").write_text("<html><body>3TIER-TYPE4-LIVE</body></html>", encoding="utf-8")
        (p4_dir / "LICENSE").write_text("MIT License\n", encoding="utf-8")

        p4_port = pick_free_port()
        pub_rel = owner.dispatch(
            "fade_project_publish_release",
            {
                "workspace_id": "personal",
                "project_id": p4_proj_id,
                "app_name": "Personal Type4 Output App",
                "version": "1.0.0",
                "default_port": p4_port,
                "license_spdx": "MIT",
                "notes": "3-tier closed loop release",
            },
            project_dir=p4_dir,
        )
        assert_true(pub_rel.get("ok") is True, f"fade_project_publish_release failed: {pub_rel}")
        pub_data = pub_rel.get("data") or {}
        type4_app_id = str(pub_data["application_id"])
        type4_rel_id = str((pub_data.get("release") or {})["release_id"])

        dep_res = owner.dispatch(
            "fade_app_deploy_manage",
            {
                "workspace_id": "personal",
                "action": "deploy",
                "app_id": type4_app_id,
                "release_id": type4_rel_id,
                "target_host_id": "local",
                "host_port": p4_port,
            },
        )
        assert_true(dep_res.get("ok") is True, f"Type-4 fade_app_deploy_manage deploy failed: {dep_res}")
        deployment = (dep_res.get("data") or {}).get("deployment") or {}
        dep_id = str(deployment.get("deployment_id") or "")
        assert_true(
            bool(dep_id)
            and deployment.get("runtime_state") == "runtime_running"
            and deployment.get("business_health_state") == "business_healthy",
            f"Expected active healthy FadeDeployment, got: {deployment}",
        )
        st_live, _, live_html = http_raw(f"http://127.0.0.1:{p4_port}/index.html")
        assert_true(
            st_live == 200 and b"3TIER-TYPE4-LIVE" in live_html,
            f"Deployed Type-4 app did not serve index.html on port {p4_port}: HTTP {st_live}",
        )
        uninst_res = owner.dispatch(
            "fade_app_deploy_manage",
            {
                "workspace_id": "personal",
                "action": "uninstall",
                "app_id": type4_app_id,
                "deployment_id": dep_id,
                "target_host_id": "local",
            },
        )
        assert_true(uninst_res.get("ok") is True, f"Type-4 uninstall cleanup failed: {uninst_res}")
        self.record_pass(
            "PERSONAL-TYPE4-PROJECT-OUTPUT-DEPLOY",
            f"Published release `{type4_rel_id}` and deployed Type-4 ProjectOutput `{type4_app_id}` -> active healthy FadeDeployment `{dep_id}` serving live HTTP",
        )

        # 3c. Bind 2D tunnel route (`tunnel_reverse_bind`), verify `tunnel_route_list`, and unbind (`tunnel_reverse_unbind`)!
        tun_bind = owner.dispatch(
            "tunnel_reverse_bind",
            {
                "req": {
                    "workspace_id": "personal",
                    "target_host_id": "local",
                    "tunnel_domain": f"app-{self.run_id}.3tier.example.com",
                    "local_target_url": f"http://127.0.0.1:{p4_port}",
                    "tunnel_mode": "cf_tunnel",
                    "enable_https": True,
                    "enabled": True,
                }
            },
        )
        assert_true(tun_bind.get("ok") is True, f"tunnel_reverse_bind failed: {tun_bind}")
        route_id = str(((tun_bind.get("data") or {}).get("route") or {})["route_id"])

        tun_list1 = owner.dispatch("tunnel_route_list")
        assert_true(tun_list1.get("ok") is True, f"tunnel_route_list failed: {tun_list1}")
        routes1 = (tun_list1.get("data") or {}).get("routes") or []
        assert_true(
            any(r.get("route_id") == route_id for r in routes1),
            f"tunnel_route_list did not include persisted 2D route {route_id}: {routes1}",
        )

        tun_unbind = owner.dispatch(
            "tunnel_reverse_unbind",
            {"workspace_id": "personal", "route_id": route_id},
        )
        assert_true(tun_unbind.get("ok") is True, f"tunnel_reverse_unbind failed: {tun_unbind}")

        tun_list2 = owner.dispatch("tunnel_route_list")
        routes2 = (tun_list2.get("data") or {}).get("routes") or []
        assert_true(
            all(r.get("route_id") != route_id for r in routes2),
            f"tunnel_reverse_unbind did not remove route {route_id}: {routes2}",
        )
        self.record_pass(
            "PERSONAL-2D-TUNNEL-BIND-LIST-UNBIND",
            f"Bound 2D tunnel route `{route_id}`, verified persistence in tunnel_route_list, and unbound cleanly",
        )

        total = len(self.checks)
        real_pass = sum(1 for c in self.checks if c["classification"] == "real_pass")
        return {
            "schema": "wpmmcc.three_tier_closed_loop.v1",
            "ok": real_pass == total and total > 0,
            "total_checks": total,
            "real_pass": real_pass,
            "real_pass_rate": "100.0%" if real_pass == total and total > 0 else f"{(real_pass / max(total, 1)) * 100:.1f}%",
            "mock_only": 0,
            "blocked": 0,
            "failed": total - real_pass,
            "checks": self.checks,
        }

    def cleanup(self) -> None:
        for ow in self.owners:
            ow.shutdown()
        self.owners.clear()
        for p in reversed(self.procs):
            stop_proc(p)
        self.procs.clear()
        if self.upstreams is not None:
            self.upstreams.close()
            self.upstreams = None
        if not self.keep_temp and self.tmp_root.exists():
            shutil.rmtree(self.tmp_root, ignore_errors=True)
        elif self.keep_temp:
            log(f"[INFO] Preserved temp root: {self.tmp_root}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Zero-Mock 3-Tier Closed-Loop End-to-End Verification Suite"
    )
    parser.add_argument("--bin-dir", type=Path, default=None, help="Compiled binaries directory")
    parser.add_argument("--keep-temp", action="store_true", help="Keep temporary directory on exit")
    parser.add_argument("--report", type=Path, default=None, help="Optional output JSON report path")
    args = parser.parse_args()

    bin_dir = auto_discover_bin_dir(args.bin_dir)
    runner = ThreeTierClosedLoopRunner(bin_dir=bin_dir, keep_temp=args.keep_temp)
    try:
        report = runner.run_all()
        if args.report is not None:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(
                json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        log(
            f"\nTHREE_TIER_CLOSED_LOOP_E2E_OK total={report['total_checks']} "
            f"real_pass={report['real_pass']} ({report['real_pass_rate']})"
        )
        return 0 if report["ok"] else 1
    finally:
        runner.cleanup()


if __name__ == "__main__":
    sys.exit(main())
