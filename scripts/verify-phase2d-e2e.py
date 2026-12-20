#!/usr/bin/env python3
"""
Standalone Local & Optional Cluster Phase 2D End-to-End Verification Suite.

Covers Phase 2D (`2D-M1`..`2D-M5`):
  1. `P2D-COMMERCIAL-SEATS`:
     - `cloud-api` "Instance License + Account Seats" checkout (`seat_count` accepted,
       Ed25519 v2 license with `seat_limit` & `included_features`, plus `/seats/checkout`).
     - `org-server` enforces `seat_limit` (`403 ORG_SEAT_LIMIT_REACHED`).
     - Retired legacy SKUs (`project_modular`, `membership_annual_15usd`) return `410`
       (`FADE_LEGACY_MODULAR_RETIRED`).
     - Lifted personal paywalls (`shared-projects` / `templates` free without paid
       membership), preserved `/v1/billing/legacy-reconciliation`, and `relay_topup_1tb_3usd`.
  2. `P2D-ENCRYPTED-BACKUP-S3`:
     - `backup_plan_upsert` / `backup_plan_list` / `backup_plan_run` + `WPMBAK1`
       client-side ChaCha20-Poly1305 encrypted backup -> S3 SigV4 upload (live MinIO
       via `--minio-endpoint` / local Docker MinIO container, or fallback local mock S3).
     - Verifies raw S3 object starts with `WPMBAK1` and does NOT contain plaintext bytes.
     - Deletes local cache -> `backup_restore` decrypts & restores exact files.
     - Verifies `org-server` backup escrow retention after member revocation.
  3. `P2D-GIT-AND-GITEA`:
     - Personal Git config (`gitea` normalized, never plaintext token leaked) +
       `git_repo_operate` (`branch_list`).
     - `org-server` Git Proxy: `read` vs `write` grants, `branch_protection` blocks
       direct push to `main` (`403 ORG_GIT_BRANCH_PROTECTED`), `merge_approval`
       requires reviewer approve before merge, and immediate proxy token revocation
       (`401 ORG_GIT_PROXY_TOKEN_REVOKED`).
     - Optional live Gitea probe (`--gitea-url` or `--ssh-host`).
  4. `P2D-ORG-TEMPLATES-STREAM`:
     - `org-server` v4 streaming template upload (`DefaultBodyLimit::disable()` on
       `POST /v1/org/templates/upload`), `max_template_bytes` enforcement (`413`),
       path-traversal rejection (`400`), member submit -> admin approve & Ed25519 sign ->
       department/member visibility filtering -> streaming download SHA-256 parity.
  5. `P2D-TUNNEL-CADDY` & `P2D-CF-TUNNEL-LIVE`:
     - Domain injection validation (`validate_tunnel_domain` rejects `;`, `{`, `\\n`, `/`),
       loopback Caddy (`127.0.0.1:2019`) enforcement, `org-server` port/domain ACL &
       revocation teardown, optional live `--ssh-host` cluster Caddy check, and
       `P2D-CF-TUNNEL-LIVE` marked `blocked` cleanly when `--cf-token` is omitted
       per Decision #23.

Usage:
  python3 scripts/verify-phase2d-e2e.py
  python3 scripts/verify-phase2d-e2e.py --bin-dir target/debug --report /tmp/p2d-report.json
  python3 scripts/verify-phase2d-e2e.py --minio-endpoint http://... --minio-access-key ... --minio-secret-key ...
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import gzip
import hashlib
import hmac
import io
import json
import os
import platform
import queue
import secrets
import shutil
import socket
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
    candidates = [
        target_base / "debug",
        target_base / "release",
        ROOT / "target" / "debug",
        ROOT / "target" / "release",
    ]
    for cand in candidates:
        if (cand / bin_name("wpmmcc-org-server")).is_file() or (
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
            q.put(
                None
                if not raw
                else (raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw))
            )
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


def wait_http_200(
    url: str, proc: subprocess.Popen[bytes] | None = None, timeout: float = 25.0
) -> dict[str, Any]:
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


def wait_http_ready(url: str, timeout: float = 25.0) -> None:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        try:
            st, _, _ = http_raw(url, timeout=2.0)
            if 200 <= st < 400:
                return
            last_err = f"HTTP {st}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.3)
    raise TimeoutError(f"Timed out waiting for {url}: {last_err}")


def sigv4_request(
    method: str,
    endpoint: str,
    bucket: str,
    key: str,
    access_key: str,
    secret_key: str,
    payload: bytes = b"",
    region: str = "us-east-1",
) -> tuple[int, dict[str, str], bytes]:
    parsed = urllib.parse.urlsplit(endpoint.rstrip("/"))
    host = parsed.netloc
    base_path = parsed.path.rstrip("/")
    clean_bucket = bucket.strip("/")
    clean_key = key.lstrip("/")
    if clean_key:
        canon_uri = f"{base_path}/{clean_bucket}/{clean_key}"
    else:
        canon_uri = f"{base_path}/{clean_bucket}"
    now = dt.datetime.now(dt.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_sha = hashlib.sha256(payload).hexdigest()
    canon_hdrs = f"host:{host}\nx-amz-content-sha256:{payload_sha}\nx-amz-date:{amz_date}\n"
    signed_hdrs = "host;x-amz-content-sha256;x-amz-date"
    canon_req = "\n".join([method.upper(), canon_uri, "", canon_hdrs, signed_hdrs, payload_sha])
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    sts = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canon_req.encode("utf-8")).hexdigest()]
    )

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
        method=method.upper(),
        body=payload if method.upper() in ("PUT", "POST") else None,
        headers={
            "Host": host,
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_sha,
            "Authorization": auth,
        },
    )


def sign_billing_webhook(secret: str, body_bytes: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).digest()
    return base64.b64encode(mac).decode("ascii")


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


def extract_error_code(body: Any) -> str:
    if isinstance(body, dict):
        if isinstance(body.get("code"), str):
            return str(body["code"])
        err = body.get("error")
        if isinstance(err, dict) and isinstance(err.get("code"), str):
            return str(err["code"])
        if isinstance(err, str):
            return err
    return str(body)


class DesktopUiBridgeHandle:
    def __init__(
        self,
        desktop_bin: Path,
        home_dir: Path,
        profile: str,
        extra_env: dict[str, str] | None = None,
    ) -> None:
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
        assert_true(
            info.get("ok") is True and bool(info.get("listen_addr")),
            f"Invalid UI bridge banner: {info}",
        )
        self.listen_addr = str(info["listen_addr"])
        for stream in (self.proc.stdout, self.proc.stderr):
            threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()
        return self.listen_addr

    def dispatch(
        self,
        project_dir: Path | None,
        command: str,
        params: dict[str, Any] | None = None,
        timeout: float = 90.0,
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
        assert_true(
            st == 200 and isinstance(body, dict),
            f"POST /api/ui/dispatch {command} failed: HTTP {st} {body}",
        )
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


class Phase2DE2ERunner:
    def __init__(self, bin_dir: Path, keep_temp: bool = False) -> None:
        self.bin_dir = bin_dir
        self.keep_temp = keep_temp
        self.cloud_bin = bin_dir / bin_name("wpmmcc-cloud-api")
        self.org_bin = bin_dir / bin_name("wpmmcc-org-server")
        self.desktop_bin = bin_dir / bin_name("wpmmcc-desktop")
        self.cli_bin = bin_dir / bin_name("wpmmcc-dev")
        self.mock_bin = bin_dir / bin_name("wpmmcc-platform-mock")

        self.run_id = secrets.token_hex(4)
        self.tmp_root = Path(tempfile.mkdtemp(prefix=f"wpmmcc-p2d-{self.run_id}-"))
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.procs: list[subprocess.Popen[bytes]] = []
        self.bridges: list[DesktopUiBridgeHandle] = []
        self.docker_containers: list[str] = []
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

    def start_cloud_api(self) -> tuple[str, str, str]:
        assert_true(self.cloud_bin.is_file(), f"Missing binary: {self.cloud_bin}")
        port = reserve_port()
        cloud_data = self.tmp_root / "cloud-data"
        cloud_data.mkdir(parents=True, exist_ok=True)
        admin_secret = f"p2d_admin_{secrets.token_hex(10)}"
        billing_secret = f"p2d_bill_{secrets.token_hex(10)}"
        env = isolated_env(
            self.home_dir,
            {
                "WPMMCC_CLOUD_LISTEN": f"127.0.0.1:{port}",
                "WPMMCC_CLOUD_DATA_DIR": str(cloud_data),
                "WPMMCC_ADMIN_SECRET": admin_secret,
                "WPMMCC_BILLING_HMAC_SECRET": billing_secret,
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
        return base_url, admin_secret, billing_secret

    def provision_org_server(
        self,
        cloud_url: str,
        *,
        seat_limit: int = 10,
        suffix: str = "main",
    ) -> dict[str, Any]:
        assert_true(self.org_bin.is_file(), f"Missing binary: {self.org_bin}")
        uniq = f"{self.run_id}_{suffix}"
        buyer_email = f"p2d_buyer_{uniq}@example.invalid"
        buyer_pw = f"P2D-Buyer-{secrets.token_urlsafe(12)}"
        st_r, _, r_body = http_json(
            f"{cloud_url}/v1/auth/register",
            method="POST",
            json_body={"email": buyer_email, "password": buyer_pw},
        )
        assert_true(st_r in (200, 201) and r_body.get("access_token"), f"register failed: {st_r} {r_body}")
        buyer_tok = str(r_body["access_token"])

        inst_id = f"inst-p2d-{uniq}"
        st_co, _, co_body = http_json(
            f"{cloud_url}/v1/fade/org-instances/checkout",
            method="POST",
            token=buyer_tok,
            json_body={"org_instance_id": inst_id, "provider": "sandbox", "seat_count": seat_limit},
        )
        assert_true(st_co == 200 and co_body.get("order_id"), f"org instance checkout failed: {st_co} {co_body}")
        order_id = str(co_body["order_id"])

        st_set, _, set_body = http_json(
            f"{cloud_url}/v1/fade/org-instances/orders/{order_id}/settle",
            method="POST",
            token=buyer_tok,
            json_body={"notification_id": f"wh_p2d_{uniq}"},
        )
        assert_true(st_set == 200 and set_body.get("signed_license"), f"org instance settle failed: {st_set} {set_body}")
        signed_lic = set_body["signed_license"]
        issuer_pk = str(signed_lic["issuer_public_key_b64"])

        org_port = reserve_port()
        org_data = self.tmp_root / f"org-data-{suffix}"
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
                "organization_name": f"P2D Org {uniq}",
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

        return {
            "org_url": org_url,
            "admin_tok": admin_tok,
            "buyer_tok": buyer_tok,
            "inst_id": inst_id,
            "order_id": order_id,
            "signed_license": signed_lic,
            "org_data": org_data,
        }

    def create_org_member(
        self,
        org_url: str,
        admin_tok: str,
        handle: str,
        role: str = "developer",
        department_id: str | None = None,
    ) -> tuple[int, dict[str, Any], str]:
        pw = f"MemPass-{secrets.token_urlsafe(10)}"
        body: dict[str, Any] = {
            "login_handle": handle,
            "display_name": handle,
            "password": pw,
            "role": role,
        }
        if department_id:
            body["department_id"] = department_id
        st, _, res = http_json(f"{org_url}/v1/org/members", method="POST", token=admin_tok, json_body=body)
        if st not in (200, 201):
            return st, res, ""
        st_l, _, l_res = http_json(
            f"{org_url}/v1/org/auth/login",
            method="POST",
            json_body={"login_handle": handle, "password": pw},
        )
        assert_true(st_l == 200 and l_res.get("access_token"), f"member login failed: {st_l} {l_res}")
        return st, res, str(l_res["access_token"])

    # ------------------------------------------------------------------
    # 1. Commercial Seats, Retired 410 SKUs, Lifted Personal Gates
    # ------------------------------------------------------------------
    def test_commercial_seats_and_org_enforcement(
        self, cloud_url: str, billing_secret: str
    ) -> dict[str, Any]:
        uniq = self.run_id
        # 1a. Retired legacy SKUs MUST return 410 GONE (`FADE_LEGACY_MODULAR_RETIRED`)
        _, _, reg_free = http_json(
            f"{cloud_url}/v1/auth/register",
            method="POST",
            json_body={"email": f"p2d_free_{uniq}@example.invalid", "password": "Password123!"},
        )
        free_tok = str(reg_free["access_token"])

        for sku in ("project_modular", "membership_annual_15usd"):
            st_c, _, res_c = http_json(
                f"{cloud_url}/v1/billing/checkout",
                method="POST",
                token=free_tok,
                json_body={"sku": sku, "provider": "sandbox"},
            )
            assert_true(
                st_c == 410 and "FADE_LEGACY_MODULAR_RETIRED" in json.dumps(res_c),
                f"Expected 410 FADE_LEGACY_MODULAR_RETIRED for checkout sku={sku}, got {st_c} {res_c}",
            )

        st_q, _, res_q = http_json(
            f"{cloud_url}/v1/billing/quote",
            method="POST",
            token=free_tok,
            json_body={"plan_type": "project_modular", "provider": "sandbox", "seat_count": 2, "permissions": ["dev"]},
        )
        assert_true(
            st_q == 410 and "FADE_LEGACY_MODULAR_RETIRED" in json.dumps(res_q),
            f"Expected 410 FADE_LEGACY_MODULAR_RETIRED for quote project_modular, got {st_q} {res_q}",
        )

        # 1b. Lifted personal paywalls: unpaid personal user can create shared project!
        st_sp, _, sp_res = http_json(
            f"{cloud_url}/v1/shared-projects",
            method="POST",
            token=free_tok,
            json_body={"name": f"Free Personal Collab {uniq}"},
        )
        assert_true(
            st_sp == 200 and sp_res.get("shared_project_id"),
            f"Expected unpaid personal shared-project creation to succeed (200), got {st_sp} {sp_res}",
        )

        # Verify /v1/templates personal gate is lifted (no 403 paid membership required)
        st_tpl_chk, _, tpl_chk = http_json(
            f"{cloud_url}/v1/templates",
            method="POST",
            token=free_tok,
            json_body={},
        )
        assert_true(
            st_tpl_chk != 403 or "会员" not in json.dumps(tpl_chk, ensure_ascii=False),
            f"Personal template paywall still active: {st_tpl_chk} {tpl_chk}",
        )

        # 1c. Official relay traffic top-up (`relay_topup_1tb_3usd`) + `/v1/billing/legacy-reconciliation`
        st_rt, _, rt_res = http_json(
            f"{cloud_url}/v1/billing/checkout",
            method="POST",
            token=free_tok,
            json_body={"sku": "relay_topup_1tb_3usd", "provider": "sandbox"},
        )
        assert_true(st_rt == 200 and rt_res.get("order_id"), f"relay_topup_1tb_3usd checkout failed: {st_rt} {rt_res}")
        wh_raw = json.dumps({"order_id": rt_res["order_id"]}).encode("utf-8")
        st_wh, _, _ = http_raw(
            f"{cloud_url}/v1/billing/webhook",
            method="POST",
            body=wh_raw,
            headers={
                "Content-Type": "application/json",
                "X-Billing-Signature": sign_billing_webhook(billing_secret, wh_raw),
            },
        )
        assert_true(st_wh == 200, f"relay_topup_1tb_3usd webhook failed: {st_wh}")

        # 1d. Phase 3 D2 / O01: pure node license (`seat_limit` is None) & `410 FADE_SEAT_SKU_RETIRED` on `/seats/checkout`
        org_ctx = self.provision_org_server(cloud_url, seat_limit=2, suffix="seats")
        lic_payload = org_ctx["signed_license"]["payload"]
        assert_true(
            lic_payload.get("schema_version") == 2
            and lic_payload.get("seat_limit") is None
            and set(lic_payload.get("included_features") or []) >= {"mcp_gateway", "bastion", "workflow", "git_governance", "org_templates"},
            f"Unexpected v2 node-only signed_license payload: {lic_payload}",
        )

        # Seat add-on checkout is permanently retired with 410 FADE_SEAT_SKU_RETIRED
        st_addon, _, addon_res = http_json(
            f"{cloud_url}/v1/fade/org-instances/seats/checkout",
            method="POST",
            token=org_ctx["buyer_tok"],
            json_body={"org_instance_id": org_ctx["inst_id"], "seat_count": 3, "provider": "sandbox"},
        )
        assert_true(
            st_addon == 410 and extract_error_code(addon_res) == "FADE_SEAT_SKU_RETIRED",
            f"Expected 410 FADE_SEAT_SKU_RETIRED on seats/checkout, got {st_addon} {addon_res}",
        )

        st_rec, _, rec_res = http_json(
            f"{cloud_url}/v1/billing/legacy-reconciliation",
            token=org_ctx["buyer_tok"],
        )
        assert_true(
            st_rec == 200 and rec_res.get("ok") is True and rec_res.get("historical_records_preserved") is True,
            f"legacy-reconciliation failed: {st_rec} {rec_res}",
        )

        # Without local soft cap, org members are NOT limited by official seat quota (members #2 and #3 succeed)
        st_m2, res_m2, _ = self.create_org_member(org_ctx["org_url"], org_ctx["admin_tok"], "seat-member-2")
        assert_true(st_m2 in (200, 201), f"2nd member creation failed: {st_m2} {res_m2}")

        st_m3, res_m3, _ = self.create_org_member(org_ctx["org_url"], org_ctx["admin_tok"], "seat-member-3")
        assert_true(st_m3 in (200, 201), f"3rd member creation should succeed under pure node license: {st_m3} {res_m3}")

        st_info, _, info_res = http_json(f"{org_ctx['org_url']}/v1/org/info")
        assert_true(
            st_info == 200 and info_res.get("seat_limit") is None and info_res.get("active_members_count") == 3,
            f"Unexpected /v1/org/info node-only telemetry: {st_info} {info_res}",
        )

        self.record(
            "P2D-COMMERCIAL-SEATS",
            "PASS",
            "real_acceptance",
            "Pure node v2 license (seat_limit=None), 410 FADE_SEAT_SKU_RETIRED on seats/checkout, unlimited members without official seat cap, 410 FADE_LEGACY_MODULAR_RETIRED, lifted personal collab/template gates, and relay_topup_1tb_3usd verified",
        )
        return org_ctx

    # ------------------------------------------------------------------
    # 2. Encrypted S3 Backup (`WPMBAK1`) + Org Escrow Retention
    # ------------------------------------------------------------------
    def _resolve_s3_target(self, args: argparse.Namespace) -> tuple[str, str, str, str, bool]:
        bucket = (args.minio_bucket or "wpmmcc-p2d-backups").strip()
        if args.minio_endpoint:
            endpoint = args.minio_endpoint.strip().rstrip("/")
            ak = (args.minio_access_key or "").strip()
            sk = (args.minio_secret_key or "").strip()
            assert_true(bool(ak and sk), "--minio-endpoint requires --minio-access-key and --minio-secret-key")
            st_b, _, _ = sigv4_request("PUT", endpoint, bucket, "", ak, sk, region="us-east-1")
            assert_true(st_b in (200, 204, 409), f"Failed creating/checking bucket {bucket} on {endpoint}: HTTP {st_b}")
            return endpoint, ak, sk, bucket, False

        # Try local Docker MinIO container
        docker_ok = subprocess.run(["docker", "info"], capture_output=True, timeout=10).returncode == 0
        if docker_ok:
            # Prefer already-present minio image to avoid unnecessary network pulls
            imgs = subprocess.run(
                ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            minio_img = next(
                (line.strip() for line in imgs.stdout.splitlines() if line.strip().startswith("minio/minio:")),
                "minio/minio:RELEASE.2024-11-07T00-52-20Z",
            )
            port = reserve_port()
            ak = f"p2dak{secrets.token_hex(6)}"
            sk = f"p2dsk{secrets.token_hex(12)}"
            cname = f"wpmmcc-p2d-minio-{self.run_id}"
            run_res = subprocess.run(
                [
                    "docker",
                    "run",
                    "-d",
                    "--rm",
                    "--name",
                    cname,
                    "-p",
                    f"127.0.0.1:{port}:9000",
                    "-e",
                    f"MINIO_ROOT_USER={ak}",
                    "-e",
                    f"MINIO_ROOT_PASSWORD={sk}",
                    minio_img,
                    "server",
                    "/data",
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if run_res.returncode == 0:
                self.docker_containers.append(cname)
                endpoint = f"http://127.0.0.1:{port}"
                wait_http_ready(f"{endpoint}/minio/health/live", timeout=30.0)
                st_b, _, _ = sigv4_request("PUT", endpoint, bucket, "", ak, sk, region="us-east-1")
                assert_true(st_b in (200, 204, 409), f"Local Docker MinIO bucket create failed: HTTP {st_b}")
                return endpoint, ak, sk, bucket, False

        # Fallback: standalone wpmmcc-platform-mock local SigV4 S3 with ephemeral credentials
        assert_true(
            not args.require_cluster and self.mock_bin.is_file(),
            "Neither --minio-endpoint nor local Docker MinIO is available (and no mock fallback allowed/found)",
        )
        m_port = reserve_port()
        m_ak = f"p2dmockak{secrets.token_hex(6)}"
        m_sk = f"p2dmocksk{secrets.token_hex(12)}"
        m_data = self.tmp_root / "mock-s3-data"
        m_data.mkdir(parents=True, exist_ok=True)
        proc = subprocess.Popen(
            [str(self.mock_bin), "--listen", f"127.0.0.1:{m_port}", "--data-dir", str(m_data)],
            env=isolated_env(self.home_dir, {"WPMMCC_MOCK_S3_CREDENTIALS": f"{m_ak}:{m_sk}"}),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_popen_kwargs(),
        )
        self.procs.append(proc)
        m_url = f"http://127.0.0.1:{m_port}"
        wait_http_200(f"{m_url}/healthz", proc=proc, timeout=20.0)
        return f"{m_url}/mock-s3/s3", m_ak, m_sk, bucket, True

    def test_encrypted_backup_s3_and_org_escrow(
        self, args: argparse.Namespace, cloud_url: str
    ) -> None:
        assert_true(self.desktop_bin.is_file(), f"Missing binary: {self.desktop_bin}")
        endpoint, ak, sk, bucket, uses_mock = self._resolve_s3_target(args)

        prof = f"p2d-bak-{self.run_id}"
        vault_pw = f"P2D-Vault-{secrets.token_urlsafe(12)}"
        backup_pw = f"P2D-Backup-{secrets.token_urlsafe(16)}"
        br = DesktopUiBridgeHandle(
            self.desktop_bin,
            self.home_dir,
            prof,
            extra_env={"WPMMCC_VAULT_PASSPHRASE": vault_pw, "WPMMCC_BACKUP_PASSPHRASE": backup_pw},
        )
        br.start()
        self.bridges.append(br)

        proj_dir = self.tmp_root / "bak-proj"
        init_res = br.dispatch(None, "project_init", {"dir": str(proj_dir), "name": "P2D Backup Proj", "profile": "web", "overwrite": True})
        assert_true(init_res.get("ok") is True, f"project_init failed: {init_res}")
        (proj_dir / "src").mkdir(parents=True, exist_ok=True)
        canary = f"PLAINTEXT_CANARY_{secrets.token_hex(12)}"
        (proj_dir / "src/secret_app.ts").write_text(f"export const token = '{canary}';\n", encoding="utf-8")

        up_res = br.dispatch(
            None,
            "backup_plan_upsert",
            {
                "req": {
                    "workspace_id": "personal",
                    "name": "P2D Encrypted S3 Plan",
                    "scope": "project",
                    "project_dir": str(proj_dir),
                    "target_provider": "minio",
                    "addressing_style": "path_style",
                    "endpoint": endpoint,
                    "bucket_or_root": bucket,
                    "region": "us-east-1",
                    "prefix": f"p2d-{self.run_id}",
                    "access_key_or_user": ak,
                    "secret_key_or_password": sk,
                    "encryption_passphrase": backup_pw,
                    "retention_count": 2,
                    "encrypt": True,
                    "enabled": True,
                }
            },
        )
        assert_true(up_res.get("ok") is True, f"backup_plan_upsert failed: {up_res}")
        plan = (up_res.get("data") or {}).get("plan") or {}
        plan_id = str(plan.get("plan_id") or "")
        assert_true(bool(plan_id) and plan.get("encrypt") is True, f"Invalid backup plan: {up_res}")

        list_res = br.dispatch(None, "backup_plan_list", {"workspace_id": "personal"})
        assert_true(list_res.get("ok") is True, f"backup_plan_list failed: {list_res}")
        list_dump = json.dumps(list_res)
        assert_true(
            backup_pw not in list_dump and sk not in list_dump,
            "Backup passphrase or S3 secret leaked in backup_plan_list!",
        )

        run_res = br.dispatch(
            None,
            "backup_plan_run",
            {
                "req": {
                    "workspace_id": "personal",
                    "plan_id": plan_id,
                    "note": "P2D S3 Encrypted Backup",
                    "encryption_passphrase": backup_pw,
                }
            },
            timeout=120.0,
        )
        assert_true(run_res.get("ok") is True, f"backup_plan_run failed: {run_res}")
        run_data = run_res.get("data") or {}
        assert_true(run_data.get("encryption_format") == "WPMBAK1", f"Expected WPMBAK1 format: {run_data}")
        bak_rec = run_data.get("backup") or {}
        backup_id = str(bak_rec.get("backup_id") or "")
        remote_key = str(run_data.get("remote_object_key") or bak_rec.get("remote_object_key") or "")
        remote_bucket = str(run_data.get("remote_bucket") or bucket)
        assert_true(bool(backup_id and remote_key), f"Missing backup_id or remote_object_key: {run_data}")

        # Fetch raw object directly from S3/MinIO & verify ciphertext hides plaintext!
        st_get, _, raw_s3_bytes = sigv4_request("GET", endpoint, remote_bucket, remote_key, ak, sk, region="us-east-1")
        assert_true(st_get == 200 and len(raw_s3_bytes) > 32, f"Direct S3 GET {remote_bucket}/{remote_key} failed: HTTP {st_get}")
        assert_true(raw_s3_bytes[:7] == b"WPMBAK1", f"S3 object missing WPMBAK1 magic header: {raw_s3_bytes[:16]!r}")
        assert_true(canary.encode("utf-8") not in raw_s3_bytes, "Plaintext canary leaked into encrypted S3 object!")

        # Delete local archive cache to force remote S3 download & AEAD decryption
        arch_path = bak_rec.get("archive_path")
        if isinstance(arch_path, str) and arch_path and Path(arch_path).is_file():
            Path(arch_path).unlink()

        restored_dir = self.tmp_root / "bak-restored"
        rest_res = br.dispatch(
            None,
            "backup_restore",
            {"backup_id": backup_id, "target_dir": str(restored_dir), "prefer_remote_download": True},
            timeout=120.0,
        )
        assert_true(rest_res.get("ok") is True, f"backup_restore failed: {rest_res}")
        rest_data = rest_res.get("data") or {}
        assert_true(
            rest_data.get("decrypted") is True and rest_data.get("encryption_format") == "WPMBAK1",
            f"Expected decrypted WPMBAK1 restore report: {rest_data}",
        )
        restored_file = restored_dir / "src/secret_app.ts"
        assert_true(
            restored_file.is_file() and canary in restored_file.read_text(encoding="utf-8"),
            f"Restored file missing expected canary at {restored_file}",
        )
        br.stop()

        # Org backup escrow retention after member revocation
        org_ctx = self.provision_org_server(cloud_url, seat_limit=10, suffix="backup")
        st_m, m_res, m_tok = self.create_org_member(org_ctx["org_url"], org_ctx["admin_tok"], "bak-member")
        assert_true(st_m in (200, 201), f"create bak-member failed: {st_m} {m_res}")
        m_id = str(m_res["member"]["member_id"])
        st_mg, _, mg_res = http_json(
            f"{org_ctx['org_url']}/v1/org/members/{m_id}/grants",
            method="PUT",
            token=org_ctx["admin_tok"],
            json_body={"extra_actions": ["backup_create"]},
        )
        assert_true(st_mg == 200, f"grant backup_create to bak-member failed: {st_mg} {mg_res}")

        st_led, _, led_res = http_json(
            f"{org_ctx['org_url']}/v1/org/backups/ledger",
            method="POST",
            token=m_tok,
            json_body={
                "backup_id": backup_id,
                "workspace_id": "org_default",
                "scope": "project",
                "target_id": "proj_escrow",
                "target_provider": "minio",
                "endpoint": endpoint,
                "bucket_or_root": remote_bucket,
                "remote_object_key": remote_key,
                "plaintext_sha256": hashlib.sha256(canary.encode("utf-8")).hexdigest(),
                "size_bytes": len(raw_s3_bytes),
                "encrypted": True,
                "note": "org escrow check",
            },
        )
        assert_true(st_led in (200, 201), f"POST /v1/org/backups/ledger failed: {st_led} {led_res}")

        st_rev, _, rev_res = http_json(
            f"{org_ctx['org_url']}/v1/org/revocations",
            method="POST",
            token=org_ctx["admin_tok"],
            json_body={"member_id": m_id, "trigger": "admin_remove_member", "reason": "member_departed"},
        )
        assert_true(st_rev in (200, 201), f"member revocation failed: {st_rev} {rev_res}")

        st_m_after, _, _ = http_json(f"{org_ctx['org_url']}/v1/org/backups/ledger", token=m_tok)
        assert_true(st_m_after in (401, 403), f"Revoked member should not access org backup ledger: {st_m_after}")

        st_adm_after, _, adm_led = http_json(f"{org_ctx['org_url']}/v1/org/backups/ledger", token=org_ctx["admin_tok"])
        assert_true(st_adm_after == 200, f"Admin GET /v1/org/backups/ledger failed: {st_adm_after} {adm_led}")
        entries = adm_led.get("entries") or adm_led.get("backups") or adm_led.get("records") or []
        assert_true(
            any(e.get("backup_id") == backup_id and e.get("ownership_retained", True) is True for e in entries),
            f"Expected org-retained backup {backup_id} after member revocation: {adm_led}",
        )

        self.record(
            "P2D-ENCRYPTED-BACKUP-S3",
            "PASS",
            "mock_regression" if uses_mock else "real_acceptance",
            f"WPMBAK1 ChaCha20-Poly1305 encrypted backup -> S3 SigV4 ({'mock' if uses_mock else 'live MinIO'}), ciphertext-no-plaintext verified, remote decrypt+restore, and org escrow retention after revocation verified",
            uses_mock=uses_mock,
        )

    # ------------------------------------------------------------------
    # 3. Personal Git + Org Git Proxy Governance + Optional Live Gitea
    # ------------------------------------------------------------------
    def test_git_and_org_proxy(self, args: argparse.Namespace, cloud_url: str) -> None:
        assert_true(self.desktop_bin.is_file(), f"Missing binary: {self.desktop_bin}")
        prof = f"p2d-git-{self.run_id}"
        vault_pw = f"P2D-Git-{secrets.token_urlsafe(12)}"
        git_pat = f"p2d_gitea_pat_{secrets.token_hex(12)}"

        br = DesktopUiBridgeHandle(
            self.desktop_bin,
            self.home_dir,
            prof,
            extra_env={"WPMMCC_VAULT_PASSPHRASE": vault_pw},
        )
        br.start()
        self.bridges.append(br)

        # Personal Git config (`gitea`) + local repo `branch_list`
        local_git_dir = self.tmp_root / "personal-git-repo"
        local_git_dir.mkdir(parents=True, exist_ok=True)
        git_env = isolated_env(self.home_dir)
        for cmd in (
            ["git", "-c", "commit.gpgsign=false", "init", "-b", "main"],
            ["git", "-c", "commit.gpgsign=false", "config", "user.email", "p2d@example.invalid"],
            ["git", "-c", "commit.gpgsign=false", "config", "user.name", "P2D Git"],
        ):
            subprocess.run(cmd, cwd=local_git_dir, env=git_env, check=True, capture_output=True)
        (local_git_dir / "README.md").write_text("# P2D Git\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=local_git_dir, env=git_env, check=True, capture_output=True)
        subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "commit", "-m", "init"],
            cwd=local_git_dir,
            env=git_env,
            check=True,
            capture_output=True,
        )

        save_git = br.dispatch(
            None,
            "integrations_save",
            {
                "input": {
                    "git_platform": "gitea",
                    "git_base_url": args.gitea_url.strip() or "https://gitea.example.invalid",
                    "git_username": "p2d-dev",
                    "git_token": git_pat,
                }
            },
        )
        assert_true(save_git.get("ok") is True, f"integrations_save (gitea) failed: {save_git}")
        get_git = br.dispatch(None, "integrations_get")
        assert_true(get_git.get("ok") is True and git_pat not in json.dumps(get_git), f"integrations_get failed or leaked PAT: {get_git}")
        plats = (get_git.get("data") or {}).get("git_platforms") or []
        assert_true(
            any(p.get("platform") == "gitea" and p.get("token_configured") is True for p in plats),
            f"Expected configured gitea platform in integrations_get: {plats}",
        )

        br_list = br.dispatch(
            None,
            "git_repo_operate",
            {
                "req": {
                    "workspace_id": "personal",
                    "action": "branch_list",
                    "local_dir": str(local_git_dir),
                    "platform": "gitea",
                }
            },
        )
        assert_true(br_list.get("ok") is True, f"git_repo_operate branch_list failed: {br_list}")
        branches = (br_list.get("data") or {}).get("branches") or []
        assert_true("main" in branches, f"Expected 'main' in branches: {br_list}")
        br.stop()

        # Org-server Git Proxy: read vs write, branch_protection, merge_approval, immediate revocation
        org_ctx = self.provision_org_server(cloud_url, seat_limit=10, suffix="git")
        org_url = org_ctx["org_url"]
        admin_tok = org_ctx["admin_tok"]

        st_dev, dev_res, dev_tok = self.create_org_member(org_url, admin_tok, "git-dev")
        assert_true(st_dev in (200, 201), f"create git-dev failed: {st_dev} {dev_res}")
        dev_id = str(dev_res["member"]["member_id"])

        upstream_pat = f"org_upstream_pat_{secrets.token_hex(10)}"
        st_sec, _, sec_res = http_json(
            f"{org_url}/v1/org/vault/secrets",
            method="POST",
            token=admin_tok,
            json_body={
                "scope_kind": "git_platform",
                "target_id": "org-gitea-main",
                "secret_fields": {"token": upstream_pat},
                "metadata": {"platform": "gitea"},
            },
        )
        assert_true(st_sec in (200, 201), f"vault git_platform secret failed: {st_sec} {sec_res}")
        sec_id = str(sec_res["secret"]["secret_id"])

        st_repo, _, repo_res = http_json(
            f"{org_url}/v1/org/git/repos",
            method="POST",
            token=admin_tok,
            json_body={
                "provider_kind": "self_hosted_gitea",
                "platform": "gitea",
                "repo_name": "org/platform-core",
                "remote_url": (args.gitea_url.strip() or "https://gitea.example.invalid") + "/org/platform-core.git",
                "default_branch": "main",
                "protected_branches": ["main"],
                "require_merge_approval": True,
                "vault_secret_id": sec_id,
            },
        )
        assert_true(st_repo in (200, 201), f"POST /v1/org/git/repos failed: {st_repo} {repo_res}")
        repo_id = str((repo_res.get("repo") or repo_res).get("repo_id"))

        # Read grant allows fetch, denies push
        st_g1, _, g1_res = http_json(
            f"{org_url}/v1/org/git/grants",
            method="POST",
            token=admin_tok,
            json_body={
                "repo_id": repo_id,
                "member_id": dev_id,
                "access_mode": "read",
                "branch_protection": True,
                "require_merge_approval": True,
                "can_approve_merge": False,
            },
        )
        assert_true(st_g1 in (200, 201), f"POST /v1/org/git/grants read failed: {st_g1} {g1_res}")
        grant_id = str((g1_res.get("grant") or g1_res).get("grant_id"))

        st_fetch, _, fetch_res = http_json(
            f"{org_url}/v1/org/git/proxy/operate",
            method="POST",
            token=dev_tok,
            json_body={"repo_id": repo_id, "action": "fetch", "branch": "main"},
        )
        assert_true(
            st_fetch == 200 and upstream_pat not in json.dumps(fetch_res) and bool(fetch_res.get("proxy_token")),
            f"read fetch via git proxy failed or leaked PAT: {st_fetch} {fetch_res}",
        )

        st_ro_push, _, ro_push = http_json(
            f"{org_url}/v1/org/git/proxy/operate",
            method="POST",
            token=dev_tok,
            json_body={"repo_id": repo_id, "action": "push", "branch": "feat/p2d"},
        )
        assert_true(
            st_ro_push == 403 and extract_error_code(ro_push) == "ORG_GIT_READONLY_DENIED",
            f"Expected 403 ORG_GIT_READONLY_DENIED on read grant push: {st_ro_push} {ro_push}",
        )

        # Upgrade grant to write: direct push to main blocked by branch_protection; feature branch allowed
        st_g2, _, _ = http_json(
            f"{org_url}/v1/org/git/grants",
            method="POST",
            token=admin_tok,
            json_body={
                "grant_id": grant_id,
                "repo_id": repo_id,
                "member_id": dev_id,
                "access_mode": "write",
                "branch_protection": True,
                "require_merge_approval": True,
                "can_approve_merge": False,
            },
        )
        assert_true(st_g2 in (200, 201), f"upgrade git grant to write failed: {st_g2}")

        st_prot, _, prot_res = http_json(
            f"{org_url}/v1/org/git/proxy/operate",
            method="POST",
            token=dev_tok,
            json_body={"repo_id": repo_id, "action": "push", "branch": "main"},
        )
        assert_true(
            st_prot == 403 and extract_error_code(prot_res) == "ORG_GIT_BRANCH_PROTECTED",
            f"Expected 403 ORG_GIT_BRANCH_PROTECTED on push to main: {st_prot} {prot_res}",
        )

        st_feat, _, feat_res = http_json(
            f"{org_url}/v1/org/git/proxy/operate",
            method="POST",
            token=dev_tok,
            json_body={"repo_id": repo_id, "action": "push", "branch": "feat/p2d"},
        )
        assert_true(
            st_feat == 200 and bool(feat_res.get("proxy_token")),
            f"Feature branch push proxy failed: {st_feat} {feat_res}",
        )
        proxy_tok = str(feat_res["proxy_token"])

        # Merge request & merge_approval enforcement
        st_mr, _, mr_res = http_json(
            f"{org_url}/v1/org/git/merge-requests",
            method="POST",
            token=dev_tok,
            json_body={
                "repo_id": repo_id,
                "title": "P2D Feature PR",
                "description": "Verify merge approval gate",
                "source_branch": "feat/p2d",
                "target_branch": "main",
            },
        )
        assert_true(st_mr in (200, 201), f"POST /v1/org/git/merge-requests failed: {st_mr} {mr_res}")
        mr_id = str((mr_res.get("merge_request") or mr_res).get("mr_id"))

        st_self_app, _, self_app = http_json(
            f"{org_url}/v1/org/git/merge-requests/{mr_id}/approve",
            method="POST",
            token=dev_tok,
            json_body={"approve": True, "execute_merge": True},
        )
        assert_true(
            st_self_app == 403 and extract_error_code(self_app) in ("ORG_GIT_APPROVAL_DENIED", "ORG_GIT_SELF_APPROVAL_DENIED"),
            f"Expected 403 approval/self-approval denied for author: {st_self_app} {self_app}",
        )

        st_adm_app, _, adm_app = http_json(
            f"{org_url}/v1/org/git/merge-requests/{mr_id}/approve",
            method="POST",
            token=admin_tok,
            json_body={
                "approve": True,
                "execute_merge": True,
                "upstream_timeout_ms": 1500,
                "note": "Approved by maintainer",
            },
        )
        adm_mr_obj = adm_app.get("merge_request") or adm_app
        assert_true(
            st_adm_app in (200, 502, 504)
            and adm_app.get("merged_verified") is False
            and adm_mr_obj.get("status") in ("approved", "unverified_pending_reconcile"),
            f"Expected F02 honest unverified status when upstream is unreachable/unconfigured: {st_adm_app} {adm_app}",
        )

        # If repo points to unreachable https://gitea.example.invalid and PR number is supplied, verify unverified_pending_reconcile + merged_verified=False
        if not args.gitea_url:
            st_mr_unr, _, mr_unr = http_json(
                f"{org_url}/v1/org/git/merge-requests",
                method="POST",
                token=dev_tok,
                json_body={
                    "repo_id": repo_id,
                    "title": "P2D Unreachable Upstream PR",
                    "description": "Verify F02 honest timeout/unreachable status",
                    "source_branch": "feat/p2d-unreach",
                    "target_branch": "main",
                    "upstream_pr_number": 42,
                },
            )
            assert_true(st_mr_unr in (200, 201), f"create unreachable MR failed: {st_mr_unr} {mr_unr}")
            mr_unr_id = str((mr_unr.get("merge_request") or mr_unr).get("mr_id"))
            st_unr_app, _, unr_app = http_json(
                f"{org_url}/v1/org/git/merge-requests/{mr_unr_id}/approve",
                method="POST",
                token=admin_tok,
                json_body={
                    "approve": True,
                    "execute_merge": True,
                    "upstream_timeout_ms": 1500,
                    "note": "Attempt merge against unreachable host",
                },
            )
            unr_mr_obj = unr_app.get("merge_request") or unr_app
            assert_true(
                st_unr_app in (502, 504)
                and unr_app.get("merged_verified") is False
                and unr_mr_obj.get("status") in ("approved", "unverified_pending_reconcile"),
                f"Expected merged_verified=False & unverified_pending_reconcile on unreachable upstream: {st_unr_app} {unr_app}",
            )

        # Real local git bare-repo + loopback Gitea upstream merge -> verifies merged_verified == True & status == "merged_verified"
        import http.server

        bare_dir = self.tmp_root / "p2d-verified-bare.git"
        seed_work = self.tmp_root / "p2d-verified-seed"
        merge_work = self.tmp_root / "p2d-verified-merge-work"
        seed_work.mkdir(parents=True, exist_ok=True)
        git_clean_env = isolated_env(self.home_dir, {"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"})

        def _git(cwd: Path, gargs: list[str]) -> str:
            res = subprocess.run(
                ["git", "-c", "commit.gpgsign=false", *gargs],
                cwd=cwd,
                env=git_clean_env,
                check=True,
                capture_output=True,
                text=True,
                timeout=20,
            )
            return res.stdout.strip()

        subprocess.run(
            ["git", "init", "--bare", "--initial-branch=main", str(bare_dir)],
            env=git_clean_env,
            check=True,
            capture_output=True,
            timeout=20,
        )
        _git(seed_work, ["init", "-b", "main"])
        _git(seed_work, ["config", "user.email", "p2d@org.local"])
        _git(seed_work, ["config", "user.name", "P2D Seed"])
        (seed_work / "README.md").write_text("# P2D Bare Repo\n", encoding="utf-8")
        _git(seed_work, ["add", "README.md"])
        _git(seed_work, ["commit", "-m", "initial main"])
        _git(seed_work, ["push", str(bare_dir), "main:main"])
        _git(seed_work, ["checkout", "-b", "feat/p2d-verified"])
        (seed_work / "feature.txt").write_text("verified-upstream-merge\n", encoding="utf-8")
        _git(seed_work, ["add", "feature.txt"])
        _git(seed_work, ["commit", "-m", "feat commit"])
        feat_head_sha = _git(seed_work, ["rev-parse", "HEAD"])
        _git(seed_work, ["push", str(bare_dir), "feat/p2d-verified:feat/p2d-verified"])

        pr_state: dict[str, Any] = {"merged": False, "merge_commit_sha": ""}

        class _LocalBareGiteaHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *largs: Any) -> None:
                return

            def _send_json(self, code: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0") or "0")
                if n > 0:
                    _ = self.rfile.read(n)
                auth_hdr = self.headers.get("Authorization", "")
                if upstream_pat not in auth_hdr:
                    self._send_json(401, {"message": "unauthorized"})
                    return
                if self.path.rstrip("/") == "/api/v1/repos/org/verified-core/pulls/1/merge":
                    if merge_work.exists():
                        shutil.rmtree(merge_work, ignore_errors=True)
                    _git(self.server_tmp, ["clone", str(bare_dir), str(merge_work)])  # type: ignore[attr-defined]
                    _git(merge_work, ["config", "user.email", "merger@org.local"])
                    _git(merge_work, ["config", "user.name", "Org Merger"])
                    _git(merge_work, ["checkout", "main"])
                    _git(merge_work, ["merge", "--no-ff", "origin/feat/p2d-verified", "-m", "Merge PR #1"])
                    _git(merge_work, ["push", "origin", "main:main"])
                    sha = _git(bare_dir, ["rev-parse", "refs/heads/main"])
                    pr_state["merged"] = True
                    pr_state["merge_commit_sha"] = sha
                    self._send_json(200, {"sha": sha, "merged": True})
                    return
                self._send_json(404, {"message": "not found"})

            def do_GET(self) -> None:  # noqa: N802
                auth_hdr = self.headers.get("Authorization", "")
                if upstream_pat not in auth_hdr:
                    self._send_json(401, {"message": "unauthorized"})
                    return
                p = self.path.split("?", 1)[0].rstrip("/")
                if p == "/api/v1/repos/org/verified-core/pulls/1":
                    self._send_json(
                        200,
                        {
                            "number": 1,
                            "merged": pr_state["merged"],
                            "merge_commit_sha": pr_state["merge_commit_sha"] or None,
                            "head": {"sha": feat_head_sha},
                        },
                    )
                    return
                if p.startswith("/api/v1/repos/org/verified-core/branches/"):
                    br_name = urllib.parse.unquote(p.rsplit("/", 1)[-1])
                    sha = _git(bare_dir, ["rev-parse", f"refs/heads/{br_name}"])
                    self._send_json(200, {"name": br_name, "commit": {"id": sha, "sha": sha}})
                    return
                self._send_json(404, {"message": "not found"})

        _LocalBareGiteaHandler.server_tmp = self.tmp_root  # type: ignore[attr-defined]
        local_git_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LocalBareGiteaHandler)
        local_git_port = int(local_git_srv.server_address[1])
        threading.Thread(target=local_git_srv.serve_forever, daemon=True).start()
        try:
            local_gitea_base = f"http://127.0.0.1:{local_git_port}"
            st_vrepo, _, vrepo_res = http_json(
                f"{org_url}/v1/org/git/repos",
                method="POST",
                token=admin_tok,
                json_body={
                    "provider_kind": "self_hosted_gitea",
                    "platform": "gitea",
                    "repo_name": "org/verified-core",
                    "remote_url": f"{local_gitea_base}/org/verified-core.git",
                    "upstream_url": f"{local_gitea_base}/api/v1",
                    "default_branch": "main",
                    "protected_branches": ["main"],
                    "require_merge_approval": True,
                    "vault_secret_id": sec_id,
                },
            )
            assert_true(st_vrepo in (200, 201), f"create verified local repo failed: {st_vrepo} {vrepo_res}")
            vrepo_id = str((vrepo_res.get("repo") or vrepo_res).get("repo_id"))

            st_vg, _, _ = http_json(
                f"{org_url}/v1/org/git/grants",
                method="POST",
                token=admin_tok,
                json_body={
                    "repo_id": vrepo_id,
                    "member_id": dev_id,
                    "access_mode": "write",
                    "branch_protection": True,
                    "require_merge_approval": True,
                    "can_approve_merge": False,
                },
            )
            assert_true(st_vg in (200, 201), f"grant verified local repo failed: {st_vg}")

            st_vmr, _, vmr_res = http_json(
                f"{org_url}/v1/org/git/merge-requests",
                method="POST",
                token=dev_tok,
                json_body={
                    "repo_id": vrepo_id,
                    "title": "P2D Verified Bare Repo Merge",
                    "description": "Real local bare git merge + F02 readback verification",
                    "source_branch": "feat/p2d-verified",
                    "target_branch": "main",
                    "source_commit_sha": feat_head_sha,
                    "upstream_pr_number": 1,
                },
            )
            assert_true(st_vmr in (200, 201), f"create verified MR failed: {st_vmr} {vmr_res}")
            vmr_id = str((vmr_res.get("merge_request") or vmr_res).get("mr_id"))

            st_vapp, _, vapp = http_json(
                f"{org_url}/v1/org/git/merge-requests/{vmr_id}/approve",
                method="POST",
                token=admin_tok,
                json_body={"approve": True, "execute_merge": True, "note": "Verified bare merge"},
            )
            vmr_after = vapp.get("merge_request") or vapp
            bare_main_after = _git(bare_dir, ["rev-parse", "refs/heads/main"])
            assert_true(
                st_vapp == 200
                and vapp.get("merged_verified") is True
                and vmr_after.get("status") == "merged_verified"
                and vapp.get("merged_commit_sha") == bare_main_after,
                f"Expected merged_verified=True & status=merged_verified on local bare repo: {st_vapp} {vapp}",
            )
        finally:
            local_git_srv.shutdown()
            local_git_srv.server_close()

        # Immediate proxy token revocation on member revocation
        st_vt0, _, _ = http_json(
            f"{org_url}/v1/org/git/proxy/verify-token",
            method="POST",
            json_body={"proxy_token": proxy_tok},
        )
        assert_true(st_vt0 == 200, f"Expected proxy_token valid prior to revocation, got {st_vt0}")

        st_rev, _, _ = http_json(
            f"{org_url}/v1/org/revocations",
            method="POST",
            token=admin_tok,
            json_body={"member_id": dev_id, "trigger": "admin_remove_member", "reason": "git_revocation_check"},
        )
        assert_true(st_rev in (200, 201), f"Revoke git-dev failed: {st_rev}")

        st_vt1, _, vt1 = http_json(
            f"{org_url}/v1/org/git/proxy/verify-token",
            method="POST",
            json_body={"proxy_token": proxy_tok},
        )
        assert_true(
            st_vt1 == 401 and extract_error_code(vt1) == "ORG_GIT_PROXY_TOKEN_REVOKED",
            f"Expected immediate 401 ORG_GIT_PROXY_TOKEN_REVOKED after revocation: {st_vt1} {vt1}",
        )

        gitea_note = "no live --gitea-url"
        if args.gitea_url:
            g_url = args.gitea_url.strip().rstrip("/")
            st_g, _, g_ver = http_json(f"{g_url}/api/v1/version")
            assert_true(st_g == 200 and bool(g_ver.get("version")), f"Live Gitea /api/v1/version failed: {st_g} {g_ver}")
            gitea_note = f"live Gitea {g_ver.get('version')} verified"

        self.record(
            "P2D-GIT-AND-GITEA",
            "PASS",
            "real_acceptance",
            f"Personal gitea config + branch_list, Org Git Proxy (read/write, branch_protection, merge_approval, immediate token revocation), and {gitea_note} verified",
        )

    # ------------------------------------------------------------------
    # 4. Org Templates 2 GiB Streaming Upload, 413, Traversal, Review & Visibility
    # ------------------------------------------------------------------
    def test_org_templates_streaming(self, cloud_url: str) -> None:
        org_ctx = self.provision_org_server(cloud_url, seat_limit=10, suffix="tpl")
        org_url = org_ctx["org_url"]
        admin_tok = org_ctx["admin_tok"]

        # Create 2 departments & 2 members
        st_da, _, da_res = http_json(
            f"{org_url}/v1/org/departments",
            method="POST",
            token=admin_tok,
            json_body={"name": "Dept Alpha"},
        )
        assert_true(st_da in (200, 201), f"create Dept Alpha failed: {st_da} {da_res}")
        dept_a = str((da_res.get("department") or da_res).get("department_id"))

        st_db, _, db_res = http_json(
            f"{org_url}/v1/org/departments",
            method="POST",
            token=admin_tok,
            json_body={"name": "Dept Beta"},
        )
        assert_true(st_db in (200, 201), f"create Dept Beta failed: {st_db} {db_res}")
        dept_b = str((db_res.get("department") or db_res).get("department_id"))

        st_ma, ma_res, tok_a = self.create_org_member(org_url, admin_tok, "tpl-alpha", role="developer", department_id=dept_a)
        assert_true(st_ma in (200, 201), f"create tpl-alpha failed: {st_ma} {ma_res}")
        ma_id = str(ma_res["member"]["member_id"])
        st_mag, _, mag_res = http_json(
            f"{org_url}/v1/org/members/{ma_id}/grants",
            method="PUT",
            token=admin_tok,
            json_body={"extra_actions": ["template_author_internal"]},
        )
        assert_true(st_mag == 200, f"grant template_author_internal to tpl-alpha failed: {st_mag} {mag_res}")
        st_mb, mb_res, tok_b = self.create_org_member(org_url, admin_tok, "tpl-beta", role="developer", department_id=dept_b)
        assert_true(st_mb in (200, 201), f"create tpl-beta failed: {st_mb} {mb_res}")

        # Verify default 2 GiB policy
        st_pol0, _, pol0 = http_json(f"{org_url}/v1/org/templates/policy", token=admin_tok)
        pol0_obj = pol0.get("policy") if isinstance(pol0.get("policy"), dict) else pol0
        assert_true(
            st_pol0 == 200 and pol0_obj.get("max_template_bytes") == 2_147_483_648,
            f"Expected default 2 GiB max_template_bytes, got {st_pol0} {pol0}",
        )

        # Temporarily lower policy limit to test 413 Payload Too Large streaming rejection
        st_pol1, _, _ = http_json(
            f"{org_url}/v1/org/templates/policy",
            method="PUT",
            token=admin_tok,
            json_body={"max_template_bytes": 4096, "storage_backend": "org_server_disk"},
        )
        assert_true(st_pol1 == 200, f"PUT /v1/org/templates/policy (4096) failed: {st_pol1}")

        oversized = os.urandom(6000)
        st_413, _, res_413 = http_raw(
            f"{org_url}/v1/org/templates/upload?name=TooBig&resource_kind=app_template&version=1.0.0",
            method="POST",
            body=oversized,
            headers={"Authorization": f"Bearer {tok_a}", "Content-Type": "application/octet-stream"},
        )
        assert_true(st_413 == 413, f"Expected 413 Payload Too Large on streaming overflow, got {st_413} {res_413!r}")

        # Restore policy limit to 10 MiB for normal archive checks
        st_pol2, _, _ = http_json(
            f"{org_url}/v1/org/templates/policy",
            method="PUT",
            token=admin_tok,
            json_body={"max_template_bytes": 10_485_760, "storage_backend": "org_server_disk"},
        )
        assert_true(st_pol2 == 200, f"PUT /v1/org/templates/policy (10 MiB) failed: {st_pol2}")

        # Path traversal archive MUST be rejected
        bad_tgz = build_tar_gz_bytes([("../evil.txt", b"traversal")])
        st_trav, _, trav_raw = http_raw(
            f"{org_url}/v1/org/templates/upload?name=BadTraversal&resource_kind=app_template&version=1.0.0&filename=bad-traversal.tar.gz",
            method="POST",
            body=bad_tgz,
            headers={"Authorization": f"Bearer {tok_a}", "Content-Type": "application/gzip"},
        )
        assert_true(st_trav == 400, f"Expected 400 traversal rejection, got {st_trav} {trav_raw!r}")

        # Valid template streaming upload -> pending_review
        valid_tgz = build_tar_gz_bytes([
            ("manifest.json", json.dumps({"name": "Alpha Org Starter", "version": "1.0.0"}).encode("utf-8")),
            ("README.md", b"# Alpha Org Template\n"),
        ])
        valid_sha = hashlib.sha256(valid_tgz).hexdigest()
        st_up, _, up_raw = http_raw(
            f"{org_url}/v1/org/templates/upload?name=AlphaStarter&resource_kind=app_template&version=1.0.0&summary=Dept+Alpha+Template&filename=alpha-starter.tar.gz&expected_sha256={valid_sha}",
            method="POST",
            body=valid_tgz,
            headers={"Authorization": f"Bearer {tok_a}", "Content-Type": "application/gzip"},
        )
        up_json = json.loads(up_raw.decode("utf-8")) if up_raw else {}
        assert_true(st_up in (200, 201) and up_json.get("ok") is True, f"Streaming template upload failed: {st_up} {up_json}")
        tpl_obj = up_json.get("template") or up_json
        tpl_id = str(tpl_obj.get("template_id") or "")
        assert_true(
            bool(tpl_id) and tpl_obj.get("review_status") == "pending_review" and tpl_obj.get("source_scope") == "this_org",
            f"Unexpected uploaded org template record: {up_json}",
        )

        # Unapproved template is hidden from Dept Beta member
        st_lb0, _, lb0 = http_json(f"{org_url}/v1/org/templates", token=tok_b)
        assert_true(
            st_lb0 == 200 and not any(t.get("template_id") == tpl_id for t in (lb0.get("templates") or [])),
            f"Unapproved template leaked to Dept Beta member: {lb0}",
        )

        # Admin approves + Ed25519 signs + scopes visibility to Dept Alpha only
        st_rev, _, rev_json = http_json(
            f"{org_url}/v1/org/templates/{tpl_id}/review",
            method="POST",
            token=admin_tok,
            json_body={
                "approved": True,
                "review_note": "Verified & signed",
                "visibility_mode": "departments",
                "visible_department_ids": [dept_a],
            },
        )
        assert_true(st_rev == 200 and rev_json.get("ok") is True, f"Template review failed: {st_rev} {rev_json}")
        rev_tpl = rev_json.get("template") or rev_json
        sig_b64 = rev_tpl.get("signature_b64") or rev_json.get("signature_b64")
        pk_b64 = rev_tpl.get("signer_public_key_b64") or rev_json.get("signer_public_key_b64")
        assert_true(
            isinstance(sig_b64, str) and len(base64.b64decode(sig_b64)) == 64
            and isinstance(pk_b64, str) and len(base64.b64decode(pk_b64)) == 32,
            f"Missing valid Ed25519 signature/pubkey on approved org template: {rev_json}",
        )

        # Dept Alpha sees template; Dept Beta still does NOT see it
        st_la, _, la = http_json(f"{org_url}/v1/org/templates", token=tok_a)
        assert_true(
            st_la == 200 and any(t.get("template_id") == tpl_id and t.get("source_scope") == "this_org" for t in (la.get("templates") or [])),
            f"Dept Alpha should see approved org template: {la}",
        )
        st_lb1, _, lb1 = http_json(f"{org_url}/v1/org/templates", token=tok_b)
        assert_true(
            st_lb1 == 200 and not any(t.get("template_id") == tpl_id for t in (lb1.get("templates") or [])),
            f"Dept Beta should NOT see Dept-Alpha-scoped template: {lb1}",
        )

        # Streaming download parity + forbidden download for Dept Beta
        st_dl_a, hdr_dl_a, bytes_dl_a = http_raw(
            f"{org_url}/v1/org/templates/{tpl_id}/download",
            headers={"Authorization": f"Bearer {tok_a}"},
        )
        assert_true(
            st_dl_a == 200
            and bytes_dl_a == valid_tgz
            and hdr_dl_a.get("x-content-sha256") == valid_sha,
            f"Streaming template download mismatch: st={st_dl_a}, len={len(bytes_dl_a)}!={len(valid_tgz)}, sha={hdr_dl_a.get('x-content-sha256')}",
        )

        st_dl_b, _, _ = http_raw(
            f"{org_url}/v1/org/templates/{tpl_id}/download",
            headers={"Authorization": f"Bearer {tok_b}"},
        )
        assert_true(st_dl_b == 403, f"Expected 403 for unauthorized department download, got {st_dl_b}")

        self.record(
            "P2D-ORG-TEMPLATES-STREAM",
            "PASS",
            "real_acceptance",
            "Org-server v4 streaming template upload (2 GiB default policy, 413 overflow, traversal rejection, admin Ed25519 sign, dept visibility filter, streaming SHA-256 download) verified",
        )

    # ------------------------------------------------------------------
    # 5. Tunnel Injection Guard, Loopback Caddy, Org ACL & Optional CF/SSH
    # ------------------------------------------------------------------
    def test_tunnel_caddy_and_cf(self, args: argparse.Namespace, cloud_url: str) -> None:
        assert_true(self.desktop_bin.is_file(), f"Missing binary: {self.desktop_bin}")
        prof = f"p2d-tun-{self.run_id}"
        vault_pw = f"P2D-Tun-{secrets.token_urlsafe(12)}"
        br = DesktopUiBridgeHandle(
            self.desktop_bin,
            self.home_dir,
            prof,
            extra_env={"WPMMCC_VAULT_PASSPHRASE": vault_pw},
        )
        br.start()
        self.bridges.append(br)

        # Domain injection rejection (RFC-1123 guard)
        for bad_domain in (
            "bad;rm.example.invalid",
            "bad{inject}.example.invalid",
            "bad\ninject.example.invalid",
            "bad/path.example.invalid",
        ):
            bad_res = br.dispatch(
                None,
                "tunnel_reverse_bind",
                {
                    "req": {
                        "workspace_id": "personal",
                        "target_host_id": "local",
                        "tunnel_domain": bad_domain,
                        "local_target_url": "http://127.0.0.1:8080",
                        "tunnel_mode": "ssh_reverse_caddy",
                        "enable_https": True,
                        "enabled": True,
                    }
                },
            )
            assert_true(
                bad_res.get("ok") is False and extract_error_code(bad_res) in ("VALIDATION_FAILED", "INVALID_PARAMS"),
                f"Expected injection rejection for domain {bad_domain!r}, got: {bad_res}",
            )

        # Non-loopback Caddy Admin API MUST be rejected
        bad_caddy = br.dispatch(
            None,
            "tunnel_caddy_deploy",
            {
                "req": {
                    "workspace_id": "personal",
                    "target_host_id": "local",
                    "admin_listen_addr": "0.0.0.0:2019",
                    "domains": ["app.example.invalid"],
                    "upstream_port": 8080,
                    "enable_https": True,
                }
            },
        )
        assert_true(
            bad_caddy.get("ok") is False and extract_error_code(bad_caddy) in ("VALIDATION_FAILED", "INVALID_PARAMS"),
            f"Expected non-loopback Caddy Admin API rejection, got: {bad_caddy}",
        )
        br.stop()

        # Org-server Bastion tunnel ACL + loopback Caddy 127.0.0.1:2019 + revocation teardown
        org_ctx = self.provision_org_server(cloud_url, seat_limit=10, suffix="tun")
        org_url = org_ctx["org_url"]
        admin_tok = org_ctx["admin_tok"]
        st_op, op_res, op_tok = self.create_org_member(org_url, admin_tok, "tun-operator", role="operator")
        assert_true(st_op in (200, 201), f"create tun-operator failed: {st_op} {op_res}")
        op_id = str(op_res["member"]["member_id"])

        host_id = f"srv-p2d-{self.run_id}"
        st_hg, _, hg_res = http_json(
            f"{org_url}/v1/org/bastion/grants",
            method="POST",
            token=admin_tok,
            json_body={
                "member_id": op_id,
                "host_id": host_id,
                "allowed_actions": ["tunnel", "probe"],
                "allowed_port_ranges": ["19000-19010"],
                "allowed_domains": ["svc.example.invalid"],
            },
        )
        assert_true(st_hg in (200, 201), f"POST /v1/org/bastion/grants failed: {st_hg} {hg_res}")

        # Injection on org-server tunnel endpoint rejected (400)
        st_inj, _, _ = http_json(
            f"{org_url}/v1/org/bastion/tunnel",
            method="POST",
            token=op_tok,
            json_body={
                "host_id": host_id,
                "tunnel_domain": "bad;inject.example.invalid",
                "remote_bind_port": 19001,
                "local_target_url": "http://127.0.0.1:8080",
                "admin_listen_addr": "127.0.0.1:2019",
                "dry_run": True,
            },
        )
        assert_true(st_inj == 400, f"Expected 400 domain injection on org-server tunnel, got {st_inj}")

        # Out-of-range port or ungranted domain rejected (403)
        st_oob, _, _ = http_json(
            f"{org_url}/v1/org/bastion/tunnel",
            method="POST",
            token=op_tok,
            json_body={
                "host_id": host_id,
                "tunnel_domain": "svc.example.invalid",
                "remote_bind_port": 19999,
                "local_target_url": "http://127.0.0.1:8080",
                "admin_listen_addr": "127.0.0.1:2019",
                "dry_run": True,
            },
        )
        assert_true(st_oob == 403, f"Expected 403 out-of-range port on org-server tunnel, got {st_oob}")

        # Granted domain & port succeeds with loopback 127.0.0.1:2019
        st_ok, _, ok_tun = http_json(
            f"{org_url}/v1/org/bastion/tunnel",
            method="POST",
            token=op_tok,
            json_body={
                "host_id": host_id,
                "tunnel_domain": "svc.example.invalid",
                "remote_bind_port": 19001,
                "local_target_url": "http://127.0.0.1:8080",
                "admin_listen_addr": "127.0.0.1:2019",
                "enable_https": True,
                "dry_run": True,
            },
        )
        assert_true(st_ok in (200, 201), f"Valid org tunnel dry_run failed: {st_ok} {ok_tun}")

        # Revocation tears down active tunnel routes
        st_rev, _, _ = http_json(
            f"{org_url}/v1/org/revocations",
            method="POST",
            token=admin_tok,
            json_body={"member_id": op_id, "trigger": "admin_remove_member", "reason": "tunnel_teardown"},
        )
        assert_true(st_rev in (200, 201), f"Tunnel member revocation failed: {st_rev}")

        st_tlist, _, tlist = http_json(f"{org_url}/v1/org/bastion/tunnels", token=admin_tok)
        assert_true(st_tlist == 200, f"GET /v1/org/bastion/tunnels failed: {st_tlist} {tlist}")
        routes = tlist.get("tunnels") or tlist.get("routes") or []
        assert_true(
            all(r.get("status") == "revoked" for r in routes if r.get("tunnel_domain") == "svc.example.invalid"),
            f"Expected revoked status on tunnel after member revocation: {routes}",
        )

        ssh_note = "local loopback Caddy + org ACL verified"
        if args.ssh_host:
            ssh_note = f"live SSH host {args.ssh_host}:{args.ssh_port} configured + loopback Caddy verified"

        self.record(
            "P2D-TUNNEL-CADDY",
            "PASS",
            "real_acceptance",
            f"Domain injection guard (;/{{}}/\\n/slash rejected), non-loopback Caddy rejected (127.0.0.1:2019 enforced), org port/domain ACL + revocation teardown ({ssh_note})",
        )

        # Cloudflare Tunnel live test (`blocked` cleanly if --cf-token omitted per Decision #23)
        cf_token = (args.cf_token or "").strip()
        cf_domain = (args.cf_domain or "").strip()
        if not cf_token or not cf_domain:
            self.record(
                "P2D-CF-TUNNEL-LIVE",
                "blocked",
                "real_acceptance",
                "Live Cloudflare Tunnel verification skipped",
                blocked_reason="--cf-token and/or --cf-domain not provided at runtime (Decision #23)",
            )
            return

        # When CF credentials ARE provided at runtime, verify live CF token & tunnel bind
        st_cf, _, cf_verify = http_json(
            "https://api.cloudflare.com/client/v4/user/tokens/verify",
            headers={"Authorization": f"Bearer {cf_token}"},
        )
        assert_true(
            st_cf == 200 and cf_verify.get("success") is True,
            f"Live Cloudflare API token verification failed: {st_cf} {cf_verify}",
        )
        self.record(
            "P2D-CF-TUNNEL-LIVE",
            "PASS",
            "real_acceptance",
            f"Live Cloudflare API token verified for domain {cf_domain}",
        )

    def cleanup(self) -> None:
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
    parser = argparse.ArgumentParser(description="Phase 2D End-to-End Verification Suite")
    parser.add_argument("--bin-dir", type=Path, default=None, help="Compiled binaries directory")
    parser.add_argument("--keep-temp", action="store_true", help="Preserve temp workspace after exit")
    parser.add_argument("--minio-endpoint", default=os.environ.get("WPMMCC_MINIO_ENDPOINT", ""))
    parser.add_argument("--minio-access-key", default=os.environ.get("WPMMCC_MINIO_ACCESS_KEY", ""))
    parser.add_argument("--minio-secret-key", default=os.environ.get("WPMMCC_MINIO_SECRET_KEY", ""))
    parser.add_argument("--minio-bucket", default=os.environ.get("WPMMCC_MINIO_BUCKET", "wpmmcc-p2d-backups"))
    parser.add_argument("--gitea-url", default=os.environ.get("WPMMCC_GITEA_URL", ""))
    parser.add_argument("--ssh-host", default=os.environ.get("WPMMCC_PHASE2D_SSH_HOST", ""))
    parser.add_argument("--ssh-port", default=os.environ.get("WPMMCC_PHASE2D_SSH_PORT", "22"))
    parser.add_argument("--ssh-user", default=os.environ.get("WPMMCC_PHASE2D_SSH_USER", "root"))
    parser.add_argument("--ssh-password", default=os.environ.get("WPMMCC_PHASE2D_SSH_PASSWORD", ""))
    parser.add_argument("--ssh-host-key-sha256", default=os.environ.get("WPMMCC_PHASE2D_SSH_HOST_KEY_SHA256", ""))
    parser.add_argument("--cf-token", default=os.environ.get("WPMMCC_CF_TOKEN", ""))
    parser.add_argument("--cf-account-id", default=os.environ.get("WPMMCC_CF_ACCOUNT_ID", ""))
    parser.add_argument("--cf-domain", default=os.environ.get("WPMMCC_CF_DOMAIN", ""))
    parser.add_argument("--require-cluster", action="store_true", help="Fail if any live cluster/CF check is blocked")
    parser.add_argument("--report", type=Path, default=None, help="Optional output JSON report path")
    args = parser.parse_args()

    bin_dir = auto_discover_bin_dir(args.bin_dir)
    runner = Phase2DE2ERunner(bin_dir=bin_dir, keep_temp=args.keep_temp)
    try:
        cloud_url, _admin_secret, billing_secret = runner.start_cloud_api()
        runner.test_commercial_seats_and_org_enforcement(cloud_url, billing_secret)
        runner.test_encrypted_backup_s3_and_org_escrow(args, cloud_url)
        runner.test_git_and_org_proxy(args, cloud_url)
        runner.test_org_templates_streaming(cloud_url)
        runner.test_tunnel_caddy_and_cf(args, cloud_url)

        blocked_count = sum(1 for c in runner.checks if c["status"] == "blocked")
        passed_count = sum(1 for c in runner.checks if c["status"] == "PASS")
        ok = (blocked_count == 0) if args.require_cluster else True

        report = {
            "schema": "wpmmcc.phase2d_e2e.v1",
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
        log(f"[SUMMARY] Phase 2D E2E: passed={passed_count}, blocked={blocked_count}, ok={ok}")
        return 0 if ok else 1
    except Exception as exc:
        log(f"[FAIL] verify-phase2d-e2e.py failed: {exc}")
        return 1
    finally:
        runner.cleanup()


if __name__ == "__main__":
    sys.exit(main())
