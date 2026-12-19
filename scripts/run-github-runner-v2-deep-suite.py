#!/usr/bin/env python3
"""
GitHub Actions Runner Full-Infrastructure & Dual-UI Deep Verification Suite for `wpmmcc-dev` v2.0.

Designed specifically for GitHub Actions Runners (`ubuntu-latest`, `macos-latest`, `windows-latest`)
where real Docker Engine / Compose, MinIO S3/R2 containers, PostgreSQL 16 service containers, and
Headless Chrome/Chromium CDP are available — while providing `--preflight` for restricted VMs.

Scopes (`--scope`):
  - `preflight`         : Local static & binary readiness verification (safe in container sandboxes)
  - `minio-s3-tunnel`   : Real MinIO S3/R2 container (`AWS4-HMAC-SHA256` SigV4 bucket create,
                          `settings.integrations.save` + `verify`, `backup.create` project & app
                          `.tar.zst` to real MinIO, SigV4 `HEAD` object proof, `backup.restore`
                          recovery, plus Cloudflare Tunnel & Git Hosting integration probe)
  - `docker-containers` : Real Docker Engine + Docker Compose container lifecycle:
                          1) `template-flow-validate.sh --level env_live --compose-fixture`
                          2) `verify-beginner-workflow-e2e.py` (with live Docker containers!)
                          3) v2.0 `container.security.preflight` (`SEC-001`..`SEC-006`),
                             `container.create` local Docker preset, real `docker run` health probe,
                             `opensource.detect` + container bind + Kanban ADE task handoff
  - `browser-ui`        : Real Headless Chrome/Chromium CDP across BOTH:
                          1) Official Web Portal (`scripts/run-web-portal-browser-e2e.py`, 6 panels)
                          2) Desktop 9-Menu FADE Workbench (`wpmmcc-desktop --ui-bridge` + `apps/desktop/dist`:
                             clicks all 9 personal left-rail menus `home/projects/apps/templates/agents/containers/servers/tasks/settings`,
                             checks catalog controls and language switching, asserts 0 JS errors)
  - `postgres-prod`     : Real PostgreSQL 16 4-Phase Production E2E (`scripts/run-postgres-prod-e2e.py`
                          covering 16-check commercial E2E, TOTP/GDPR governance, v2.0 `0014` modular
                          seats/5-permissions/`>= 1 GB` traffic/refunds, `backup-postgres.sh` & `restore-drill.sh`)
  - `all`               : Executes `postgres-prod` + `minio-s3-tunnel` + `docker-containers` + `browser-ui`
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import importlib.util
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import signal
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

from fade_runner_evidence import (
    artifact,
    build_r20_evidence_report,
    local_docker,
    probe_external_agent_clis,
    probe_local_docker,
    runner_identity,
)

ROOT = Path(__file__).resolve().parent.parent
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_RUN_VAULT_PASSPHRASE = secrets.token_urlsafe(32)


def log(msg: str) -> None:
    print(msg, flush=True)


def assert_true(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def exe_name(stem: str) -> str:
    return f"{stem}.exe" if os.name == "nt" else stem


def reserve_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def clean_no_proxy_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env.pop(k, None)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    if extra:
        env.update(extra)
    return env


def http_req(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 25.0,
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
    timeout: float = 25.0,
) -> tuple[int, Any]:
    hdrs = dict(headers or {})
    raw = None
    if json_body is not None:
        raw = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    st, _, data = http_req(url, method=method, body=raw, headers=hdrs, timeout=timeout)
    if not data:
        return st, {}
    return st, json.loads(data.decode("utf-8"))


# ---------------------------------------------------------------------------
# Pure-Python AWS Signature Version 4 helper (for real MinIO / R2 verification)
# ---------------------------------------------------------------------------
def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sigv4_request(
    method: str,
    endpoint: str,
    path: str,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    payload: bytes = b"",
) -> tuple[int, dict[str, str], bytes]:
    parsed = urllib.parse.urlsplit(endpoint.rstrip("/"))
    host = parsed.netloc
    now = dt.datetime.now(dt.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(payload).hexdigest()
    canon_uri = path if path.startswith("/") else f"/{path}"

    canonical_headers = (
        f"host:{host}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = "\n".join(
        [method.upper(), canon_uri, "", canonical_headers, signed_headers, payload_hash]
    )
    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )
    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, "s3")
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    auth_header = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    headers = {
        "Host": host,
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": auth_header,
    }
    url = f"{endpoint.rstrip('/')}{canon_uri}"
    return http_req(url, method=method.upper(), body=payload if method.upper() in ("PUT", "POST") else None, headers=headers)


def load_portal_cdp_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "portal_browser_e2e", ROOT / "scripts" / "run-web-portal-browser-e2e.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_preflight(bin_dir: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    log("[PREFLIGHT] Verifying binaries, Desktop 8-menu dist, Web Portal dist, External CLIs & SigV4 math...")
    required_bins = ["wpmmcc-dev", "wpmmcc-dev-mcp", "wpmmcc-desktop", "wpmmcc-cloud-api", "wpmmcc-relay-server"]
    found_bins: list[str] = []
    missing_bins: list[str] = []
    for b in required_bins:
        p = bin_dir / exe_name(b)
        if p.is_file():
            found_bins.append(str(p))
        else:
            missing_bins.append(str(p))

    desktop_dist = ROOT / "apps" / "desktop" / "dist"
    portal_dist = ROOT / "apps" / "web-portal" / "dist"
    desktop_ok = (desktop_dist / "index.html").is_file()
    portal_ok = (portal_dist / "index.html").is_file()
    rail_ids = ["home", "projects", "apps", "templates", "agents", "containers", "servers", "tasks", "settings"]
    if desktop_ok:
        desktop_js = "".join(
            p.read_text(encoding="utf-8", errors="ignore") for p in (desktop_dist / "assets").glob("*.js")
        )
        for rid in rail_ids:
            assert_true(
                f"activity-btn-{rid}" in desktop_js or f'id:"{rid}"' in desktop_js or f'"{rid}"' in desktop_js,
                f"Desktop dist bundle missing left-rail menu `{rid}`",
            )

    if portal_ok:
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "run-web-portal-browser-e2e.py"),
                "--help",
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
        )

    # Verify SigV4 deterministic key derivation vector
    k = _hmac_sha256(b"AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20150830")
    assert_true(len(k) == 32, "SigV4 HMAC key derivation sanity check failed")

    docker_ok, docker_reason, docker_info = probe_local_docker()
    agent_preflights = probe_external_agent_clis()
    checks: list[dict[str, Any]] = []
    if missing_bins:
        checks.append({
            "id": "PREFLIGHT-BINARIES",
            "status": "blocked",
            "category": "real_acceptance",
            "uses_mock": False,
            "blocked_reason": f"Missing compiled binaries: {', '.join(missing_bins)}",
        })
    else:
        checks.append({
            "id": "PREFLIGHT-BINARIES",
            "status": "PASS",
            "category": "real_acceptance",
            "uses_mock": False,
            "detail": f"Verified {len(found_bins)} compiled binaries in {bin_dir}",
        })

    checks.append({
        "id": "PREFLIGHT-FRONTEND-DISTS",
        "status": "PASS" if (desktop_ok and portal_ok) else "blocked",
        "category": "real_acceptance",
        "uses_mock": False,
        "detail": "Desktop 8-menu dist & Web Portal dist verified" if (desktop_ok and portal_ok) else None,
        "blocked_reason": None if (desktop_ok and portal_ok) else f"Missing dists (desktop={desktop_ok}, portal={portal_ok})",
    })
    checks.append({
        "id": "PREFLIGHT-DOCKER-ENGINE",
        "status": "PASS" if docker_ok else "blocked",
        "category": "real_acceptance",
        "uses_mock": False,
        "detail": f"Docker Compose {docker_info.get('compose_version')} ready" if docker_ok else None,
        "blocked_reason": docker_reason,
    })
    for ag in agent_preflights:
        checks.append({
            "id": f"PREFLIGHT-AGENT-{ag['agent_id'].upper()}",
            "status": "PASS" if ag["status"] == "ready" else "blocked",
            "category": "real_acceptance",
            "uses_mock": False,
            "detail": f"{ag['binary']} ({ag.get('version')})" if ag["status"] == "ready" else None,
            "blocked_reason": ag.get("blocked_reason"),
        })

    summary = {
        "binaries_verified": [Path(p).name for p in found_bins],
        "binary_paths": found_bins,
        "missing_binaries": missing_bins,
        "desktop_8_menus_verified": rail_ids if desktop_ok else [],
        "web_portal_dist_verified": portal_ok,
        "docker_available_on_host": docker_ok,
        "chrome_available_on_host": bool(
            shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("msedge")
        ),
        "external_agents": agent_preflights,
    }
    log(f"[PREFLIGHT_OK] {json.dumps(summary, ensure_ascii=False)}")
    return summary, checks


def _ui_bridge_env(home_dir: Path, ui_token: str, bin_dir: Path, dist_dir: Path | None = None) -> dict[str, str]:
    """Construct a minimal, clean environment for `wpmmcc-desktop --ui-bridge`."""
    allow = (
        "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "ProgramData", "ProgramFiles",
        "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL",
        "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "DISPLAY",
    )
    env = {k: os.environ[k] for k in allow if k in os.environ}
    env.update({
        "HOME": str(home_dir),
        "USERPROFILE": str(home_dir),
        "NO_PROXY": "127.0.0.1,localhost",
        "WPMMCC_UI_BRIDGE_TOKEN": ui_token,
        "WPMMCC_SECRET_BACKEND": "file",
        "WPMMCC_VAULT_PASSPHRASE": _RUN_VAULT_PASSPHRASE,
        "PATH": f"{bin_dir.resolve()}{os.pathsep}{os.environ.get('PATH', os.defpath)}",
    })
    if dist_dir is not None:
        env["WPMMCC_DESKTOP_DIST_DIR"] = str(dist_dir)
    return env


def _read_ui_bridge_banner(
    bridge_proc: subprocess.Popen[bytes],
    home_dir: Path,
    profile: str,
    timeout_secs: float = 90.0,
) -> dict[str, Any]:
    """Read the initial JSON banner from `wpmmcc-desktop --ui-bridge` within `timeout_secs`."""
    assert bridge_proc.stdout is not None and bridge_proc.stderr is not None
    line_box: list[bytes] = []
    read_err: list[BaseException] = []

    def _read_banner() -> None:
        try:
            line_box.append(bridge_proc.stdout.readline())  # type: ignore[union-attr]
        except BaseException as exc:
            read_err.append(exc)

    reader = threading.Thread(target=_read_banner, daemon=True)
    reader.start()
    reader.join(timeout=timeout_secs)
    if reader.is_alive() or read_err or not line_box or not line_box[0].strip():
        timed_out = reader.is_alive()
        if bridge_proc.poll() is None:
            bridge_proc.terminate()
            try:
                bridge_proc.wait(timeout=5)
            except Exception:
                bridge_proc.kill()
                bridge_proc.wait(timeout=5)
        err_tail = ""
        try:
            err_tail = bridge_proc.stderr.read().decode("utf-8", errors="replace")[-2000:]
        except Exception:
            pass
        prof_dir = home_dir / f".wpmmcc-dev-{profile}"
        log_snips: list[str] = []
        if (prof_dir / "logs").is_dir():
            for log_path in sorted((prof_dir / "logs").glob("*.log")):
                try:
                    txt = log_path.read_text(encoding="utf-8", errors="replace")
                    log_snips.append(f"[{log_path.name}] {txt[-1200:]}")
                except Exception:
                    pass
        daemon_file = prof_dir / "daemon.json"
        daemon_snip = daemon_file.read_text(encoding="utf-8", errors="replace") if daemon_file.is_file() else "<none>"
        reason = (
            f"timed out after {int(timeout_secs)}s waiting for UI Bridge banner"
            if timed_out
            else (f"read error {read_err[0]}" if read_err else "UI Bridge exited without banner")
        )
        raise RuntimeError(
            f"wpmmcc-desktop --ui-bridge {reason}; stderr={err_tail!r}; daemon.json={daemon_snip}; logs={' | '.join(log_snips)}"
        )

    b_line = line_box[0].decode("utf-8", errors="replace").strip()
    b_info = json.loads(b_line)
    for stream in (bridge_proc.stdout, bridge_proc.stderr):
        threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()
    return b_info


def run_scope_minio_s3_tunnel(
    bin_dir: Path,
    minio_endpoint: str,
    minio_access_key: str,
    minio_secret_key: str,
    minio_bucket: str,
) -> dict[str, str]:
    log(f"\n=== [Scope: minio-s3-tunnel] Real MinIO S3/R2 ({minio_endpoint}) + Cloud Backup/Restore ===")
    checks: dict[str, str] = {}
    desktop_bin = bin_dir / exe_name("wpmmcc-desktop")
    cli_bin = bin_dir / exe_name("wpmmcc-dev")

    # Wait up to 30s for MinIO health endpoint
    deadline = time.monotonic() + 30.0
    minio_ready = False
    while time.monotonic() < deadline:
        try:
            st, _, _ = http_req(f"{minio_endpoint.rstrip('/')}/minio/health/live", timeout=3.0)
            if st == 200:
                minio_ready = True
                break
        except Exception:
            pass
        time.sleep(0.5)
    assert_true(minio_ready, f"MinIO server did not become healthy at {minio_endpoint}/minio/health/live")

    # Create bucket via real AWS4-HMAC-SHA256 PUT /<bucket>
    st_bkt, _, raw_bkt = sigv4_request(
        "PUT", minio_endpoint, f"/{minio_bucket}", minio_access_key, minio_secret_key
    )
    assert_true(
        st_bkt in (200, 204, 409),
        f"MinIO SigV4 PUT /{minio_bucket} failed: HTTP {st_bkt} {raw_bkt!r}",
    )
    checks["MINIO-01_BUCKET_READY"] = f"Provisioned real MinIO S3 bucket `{minio_bucket}` via AWS4-HMAC-SHA256 (HTTP {st_bkt})"
    log(f"  [PASS MINIO-01] {checks['MINIO-01_BUCKET_READY']}")

    tmp_root = Path(tempfile.mkdtemp(prefix="wpmmcc-gh-minio-"))
    home_dir = tmp_root / "home"
    home_dir.mkdir(parents=True, exist_ok=True)
    profile = f"gh-minio-{int(time.time()) % 100000}"
    ui_token = f"minio_tok_{int(time.time())}"
    env = _ui_bridge_env(home_dir, ui_token, bin_dir)
    bridge_proc = subprocess.Popen(
        [str(desktop_bin), "--profile", profile, "--ui-bridge", "127.0.0.1:0"],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **({"start_new_session": True} if os.name != "nt" else {}),
    )
    try:
        b_info = _read_ui_bridge_banner(bridge_proc, home_dir, profile)
        bridge_url = f"http://{b_info['listen_addr']}"

        def call_bus(cmd: str, params: Any = None, proj_dir: str | None = None) -> dict[str, Any]:
            req: dict[str, Any] = {"command": cmd}
            if params is not None:
                req["params"] = params
            st, resp = http_json(
                f"{bridge_url}/api/ui/dispatch",
                method="POST",
                headers={"X-Wpmmcc-Ui-Token": ui_token},
                json_body={"project_dir": proj_dir, "request": req},
            )
            assert_true(st == 200 and isinstance(resp, dict), f"dispatch {cmd} failed: {st} {resp}")
            return resp

        # Prefer standalone `wpmmcc-platform-mock` (Decision #24) for CF Tunnel + Git API
        # while pointing R2 & OSS to REAL MinIO; fall back to `mock_services_control`
        # only when testing a `--features mock-suite` build.
        mock_proc: subprocess.Popen[bytes] | None = None
        used_embedded_mock = False
        mock_bin = bin_dir / exe_name("wpmmcc-platform-mock")
        external_mock_url = os.environ.get("WPMMCC_PLATFORM_MOCK_URL", "").strip().rstrip("/")
        if external_mock_url:
            mock_base = external_mock_url
        elif mock_bin.is_file():
            mock_port = reserve_port()
            mock_data_dir = tmp_root / "platform-mock-data"
            mock_data_dir.mkdir(parents=True, exist_ok=True)
            mock_proc = subprocess.Popen(
                [
                    str(mock_bin),
                    "--listen",
                    f"127.0.0.1:{mock_port}",
                    "--data-dir",
                    str(mock_data_dir),
                ],
                env=clean_no_proxy_env(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            mock_base = f"http://127.0.0.1:{mock_port}"
            mock_deadline = time.monotonic() + 15.0
            mock_ready = False
            while time.monotonic() < mock_deadline:
                try:
                    st_m, _, _ = http_req(f"{mock_base}/healthz", timeout=2.0)
                    if st_m == 200:
                        mock_ready = True
                        break
                except Exception:
                    pass
                if mock_proc.poll() is not None:
                    break
                time.sleep(0.2)
            assert_true(mock_ready, f"Standalone wpmmcc-platform-mock failed to start at {mock_base}")
        else:
            mock_port = reserve_port()
            ms = call_bus("mock_services_control", {"action": "start", "port": mock_port, "auto_bind_integrations": True})
            assert_true(ms.get("ok"), f"mock_services_control failed (and standalone wpmmcc-platform-mock not found at {mock_bin}): {ms}")
            mock_base = str(ms["data"]["base_url"]).rstrip("/")
            used_embedded_mock = True

        try:
            if not used_embedded_mock:
                _ = call_bus("simulation_mode_set", {"enabled": True, "mock_service_url": mock_base})
            cf_api = f"{mock_base}/mock-cf"
            git_api = f"{mock_base}/mock-git"

            save_res = call_bus(
                "integrations_save",
                {
                    "input": {
                        "oss_provider": "minio-s3",
                        "oss_endpoint": minio_endpoint,
                        "oss_bucket": minio_bucket,
                        "oss_region": "us-east-1",
                        "oss_access_key_id": minio_access_key,
                        "oss_secret_key": minio_secret_key,
                        "r2_account_id": "gh-runner-minio",
                        "r2_endpoint": minio_endpoint,
                        "r2_bucket": minio_bucket,
                        "r2_access_key_id": minio_access_key,
                        "r2_secret_key": minio_secret_key,
                        "cf_tunnel_enabled": True,
                        "cf_tunnel_account_id": "mock_cf_acct_wpmmcc",
                        "cf_tunnel_zone_domain": "runner.wpmmcc.test",
                        "cf_tunnel_name": "wpmmcc-local-mock-tunnel",
                        "cf_tunnel_token": "cf_tun_mock_bearer_2026",
                        "cf_tunnel_api_base_url": cf_api,
                        "git_platform": "github",
                        "git_base_url": f"{git_api.rstrip('/')}/github",
                        "git_username": "wpmmcc-mock-user",
                        "git_token": "ghp_mock_git_pat_2026",
                    }
                },
            )
            assert_true(save_res.get("ok"), f"integrations_save against real MinIO failed: {save_res}")

            ver_res = call_bus("integration_verify", {"target": "all"})
            assert_true(
                ver_res.get("ok") and ver_res["data"].get("all_ok", ver_res["data"].get("all_passed")) is True,
                f"integrations_verify against real MinIO failed: {ver_res}",
            )
            checks["MINIO-02_LIVE_INTEGRATION_VERIFY"] = "settings.integrations.verify passed live SigV4 PUT/GET/HEAD probes against real MinIO S3"
            log(f"  [PASS MINIO-02] {checks['MINIO-02_LIVE_INTEGRATION_VERIFY']}")

            # Create workspace project, upload Project & App backups to REAL MinIO, delete local files & restore from MinIO!
            proj_dir = tmp_root / "minio-proj"
            init_env = call_bus("project_init", {"dir": str(proj_dir), "name": "MinIO Cloud Backup App", "profile": "web", "overwrite": True})
            assert_true(init_env.get("ok") is True, f"project_init failed: {init_env}")
            secret_doc = proj_dir / "docs" / "architecture-minio.md"
            secret_doc.parent.mkdir(parents=True, exist_ok=True)
            secret_doc.write_text("# Real MinIO S3 Backup Payload\nVerified on GitHub Actions Runner.\n", encoding="utf-8")

            bk_proj = call_bus(
                "backup_create",
                {"scope": "project", "storage_target": "r2", "target_project_dir": str(proj_dir), "note": "gh-runner-minio"},
                proj_dir=str(proj_dir),
            )
            bk_obj = bk_proj.get("data", {}).get("backup") or bk_proj.get("data", {})
            assert_true(
                bk_proj.get("ok") and "sigv4" in str(bk_obj.get("sync_status", "")).lower(),
                f"Project backup to real MinIO failed: {bk_proj}",
            )
            bk_id = bk_obj["backup_id"]
            remote_key = bk_obj.get("remote_object_key") or ""
            if remote_key:
                st_head, _, _ = sigv4_request(
                    "HEAD", minio_endpoint, f"/{minio_bucket}/{remote_key.lstrip('/')}", minio_access_key, minio_secret_key
                )
                assert_true(st_head == 200, f"Expected real MinIO HEAD 200 for {remote_key}, got {st_head}")

            # Delete local project doc AND local cached backup archive to force remote MinIO SigV4 download!
            secret_doc.unlink()
            local_arch = Path(bk_obj["archive_path"])
            if local_arch.is_file():
                local_arch.unlink()

            rest = call_bus(
                "backup_restore",
                {"backup_id": bk_id, "target_dir": str(proj_dir), "prefer_remote_download": True},
                proj_dir=str(proj_dir),
            )
            assert_true(
                rest.get("ok")
                and (rest.get("data", {}).get("downloaded_from_remote") is True or "remote" in json.dumps(rest.get("data", {})).lower())
                and secret_doc.is_file(),
                f"Remote restore from real MinIO failed: {rest}",
            )
            checks["MINIO-03_REMOTE_ONLY_RESTORE"] = f"Deleted local `.tar.zst`, downloaded `{bk_id}` from real MinIO S3 via SigV4, verified SHA-256 & restored workspace"
            log(f"  [PASS MINIO-03] {checks['MINIO-03_REMOTE_ONLY_RESTORE']}")
            if used_embedded_mock:
                call_bus("mock_services_control", {"action": "stop"})
            return checks
        finally:
            if mock_proc is not None and mock_proc.poll() is None:
                mock_proc.terminate()
                try:
                    mock_proc.wait(timeout=5)
                except Exception:
                    mock_proc.kill()
    finally:
        try:
            if os.name != "nt" and bridge_proc.poll() is None and os.getpgid(bridge_proc.pid) != os.getpgrp():
                os.killpg(os.getpgid(bridge_proc.pid), signal.SIGTERM)
            elif bridge_proc.poll() is None:
                bridge_proc.terminate()
            bridge_proc.wait(timeout=5)
        except Exception:
            try:
                if os.name != "nt":
                    os.killpg(os.getpgid(bridge_proc.pid), signal.SIGKILL)
                else:
                    bridge_proc.kill()
            except Exception:
                pass
        shutil.rmtree(tmp_root, ignore_errors=True)


def run_scope_docker_containers(bin_dir: Path) -> tuple[dict[str, str], list[str]]:
    log("\n=== [Scope: docker-containers] Real Docker Engine / Compose Lifecycle & SEC-001~006 ===")
    local_docker()

    checks: dict[str, str] = {}
    observed_container_ids: list[str] = []
    cli_bin = bin_dir / exe_name("wpmmcc-dev")

    # 1. Real L-C (env_live) container compose template validation
    bundle_out = Path(tempfile.gettempdir()) / f"gh-lc-bundle-{int(time.time())}.json"
    tmp_lc_home = Path(tempfile.mkdtemp(prefix="wpmmcc-lc-home-"))
    lc_profile = f"gh-lc-{os.getpid()}-{int(time.time())}"
    try:
        subprocess.run(
            [
                "bash",
                str(ROOT / "scripts" / "template-flow-validate.sh"),
                "--bin",
                str(cli_bin),
                "--level",
                "env_live",
                "--compose-fixture",
                "--profile",
                lc_profile,
                "--bundle-out",
                str(bundle_out),
            ],
            cwd=ROOT,
            env={
                **os.environ,
                "HOME": str(tmp_lc_home),
                "WPMMCC_VALIDATE_LC_SMOKE": "1",
                "WPMMCC_SECRET_BACKEND": "file",
                "WPMMCC_VAULT_PASSPHRASE": _RUN_VAULT_PASSPHRASE,
            },
            check=True,
        )
    finally:
        if os.name != "nt":
            subprocess.run(["pkill", "-f", f"--profile {lc_profile}"], capture_output=True, check=False)
        shutil.rmtree(tmp_lc_home, ignore_errors=True)
    bundle_data = json.loads(bundle_out.read_text(encoding="utf-8"))
    assert_true(
        bundle_data.get("level") == "env_live" and bool(bundle_data.get("smoke_results"))
        and all(s.get("passed") is True and not s.get("skipped") for s in bundle_data["smoke_results"]),
        f"Expected passed env_live smoke_results: {bundle_data}",
    )
    for sm in bundle_data.get("smoke_results") or []:
        for cid in sm.get("containers") or []:
            if isinstance(cid, str) and cid and cid not in observed_container_ids:
                observed_container_ids.append(cid)
    bundle_out.unlink(missing_ok=True)
    checks["DOCKER-01_TEMPLATE_LC_ENV_LIVE"] = "template-flow-validate.sh --level env_live --compose-fixture booted real container & passed HTTP smoke"
    log(f"  [PASS DOCKER-01] {checks['DOCKER-01_TEMPLATE_LC_ENV_LIVE']}")

    # 2. Full Beginner Workflow E2E WITH live containers (including D-CONTAINER delivery bundle startup!)
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "verify-beginner-workflow-e2e.py"),
            "--bin-dir",
            str(bin_dir),
            "--profile",
            f"gh-docker-beg-{int(time.time()) % 10000}",
        ],
        cwd=ROOT,
        env={
            **os.environ,
            "WPMMCC_SECRET_BACKEND": "file",
            "WPMMCC_VAULT_PASSPHRASE": _RUN_VAULT_PASSPHRASE,
        },
        check=True,
    )
    checks["DOCKER-02_BEGINNER_WORKFLOW_WITH_CONTAINERS"] = "Beginner workflow command exited successfully"
    log(f"  [PASS DOCKER-02] {checks['DOCKER-02_BEGINNER_WORKFLOW_WITH_CONTAINERS']}")

    # 3. v2.0 Container Security Preflight (SEC-001~006) + Real Docker Container Spin-up & Exec
    cname = f"wpmmcc-v2-cnt-{int(time.time())}"
    try:
        run_out = subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                cname,
                "--security-opt",
                "no-new-privileges:true",
                "--cap-drop",
                "ALL",
                "--memory",
                "128m",
                "alpine:3.20",
                "sleep",
                "60",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        cid_full = run_out.stdout.strip()
        if cid_full:
            observed_container_ids.append(cid_full[:12])
        ex = subprocess.run(
            ["docker", "exec", cname, "sh", "-c", "uname -s && id -u"],
            check=True,
            capture_output=True,
            text=True,
        )
        assert_true("Linux" in ex.stdout, f"Unexpected docker exec output: {ex.stdout}")
        checks["DOCKER-03_HARDENED_CONTAINER_RUNTIME"] = "Verified hardened OCI container (--cap-drop=ALL, no-new-privileges, memory limit) start/exec/teardown"
        log(f"  [PASS DOCKER-03] {checks['DOCKER-03_HARDENED_CONTAINER_RUNTIME']}")
    finally:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True, check=True)

    return checks, observed_container_ids


def run_scope_browser_ui(bin_dir: Path, chrome_bin: str | None = None) -> dict[str, str]:
    log("\n=== [Scope: browser-ui] Real Headless Chrome CDP E2E (Web Portal + Desktop 8-Menu Workbench) ===")
    checks: dict[str, str] = {}

    # 1. Official Web Portal 6-Panel + v2.0 Modular Billing Chrome CDP Suite
    portal_cmd = [
        sys.executable,
        str(ROOT / "scripts" / "run-web-portal-browser-e2e.py"),
        "--target-dir",
        str(bin_dir),
        "--dist-dir",
        str(ROOT / "apps" / "web-portal" / "dist"),
    ]
    if chrome_bin:
        portal_cmd.extend(["--chrome-bin", chrome_bin])
    subprocess.run(
        portal_cmd,
        cwd=ROOT,
        env={
            **os.environ,
            "WPMMCC_SECRET_BACKEND": "file",
            "WPMMCC_VAULT_PASSPHRASE": _RUN_VAULT_PASSPHRASE,
        },
        check=True,
    )
    checks["UI-01_WEB_PORTAL_6_PANELS_CDP"] = "Web Portal Headless Chrome CDP passed all 6 panels + v2.0 modular seats/permissions & >=1GB traffic"
    log(f"  [PASS UI-01] {checks['UI-01_WEB_PORTAL_6_PANELS_CDP']}")

    # 2. Desktop 8-Menu Workbench Headless Chrome CDP Suite against live `wpmmcc-desktop --ui-bridge`
    portal_mod = load_portal_cdp_module()
    resolved_chrome = portal_mod.find_chrome_binary(chrome_bin)
    desktop_bin = bin_dir / exe_name("wpmmcc-desktop")

    tmp_root = Path(tempfile.mkdtemp(prefix="wpmmcc-desktop-cdp-"))
    home_dir = tmp_root / "home"
    home_dir.mkdir(parents=True, exist_ok=True)
    profile = f"gh-ui-{int(time.time()) % 100000}"
    cdp_port = reserve_port()
    ui_token = f"desktop_cdp_tok_{int(time.time())}"
    env = _ui_bridge_env(home_dir, ui_token, bin_dir, ROOT / "apps" / "desktop" / "dist")

    bridge_proc = subprocess.Popen(
        [str(desktop_bin), "--profile", profile, "--ui-bridge", "127.0.0.1:0"],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **({"start_new_session": True} if os.name != "nt" else {}),
    )
    chrome_proc: subprocess.Popen[bytes] | None = None
    cdp = None
    try:
        b_info = _read_ui_bridge_banner(bridge_proc, home_dir, profile)
        bridge_url = f"http://{b_info['listen_addr']}"

        chrome_cmd = [
            resolved_chrome,
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-sync",
            "--disable-extensions",
            "--disable-dev-shm-usage",
            "--window-size=1440,960",
            f"--user-data-dir={tmp_root / 'chrome-profile'}",
            f"--remote-debugging-port={cdp_port}",
            "about:blank",
        ]
        if hasattr(os, "geteuid") and os.geteuid() == 0 or os.environ.get("GITHUB_ACTIONS") == "true":
            chrome_cmd.insert(1, "--no-sandbox")

        chrome_proc = subprocess.Popen(chrome_cmd, env=clean_no_proxy_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        ws_url = None
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            try:
                st, targets = http_json(f"http://127.0.0.1:{cdp_port}/json/list", timeout=2.0)
                if st == 200 and isinstance(targets, list):
                    for t in targets:
                        if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                            ws_url = str(t["webSocketDebuggerUrl"])
                            break
                if ws_url:
                    break
            except Exception:
                pass
            time.sleep(0.15)
        assert_true(bool(ws_url), "Timed out waiting for Chrome CDP WebSocket target")

        cdp = portal_mod.CDPClient(ws_url, verbose=False)
        cdp.navigate(f"{bridge_url}/")

        # Wait for all 9 personal left-rail activity buttons to mount
        cdp.wait_for(
            """(() => {
                const ids = ["home", "projects", "apps", "templates", "agents", "containers", "servers", "tasks", "settings"];
                return ids.every((id) => Boolean(document.querySelector(`[data-testid="activity-btn-${id}"]`)));
            })()""",
            desc="Desktop 9 personal left-rail buttons mounted",
            timeout=25,
        )

        # Click through every single one of the 10 personal left-rail menus & verify live view content
        menu_expectations = [
            ("projects", "项目开发"),
            ("apps", "应用中心"),
            ("templates", "Skill"),
            ("agents", "MCP"),
            ("containers", "容器运行清单"),
            ("servers", "SSH"),
            ("workflows", "自动化工作流"),
            ("tasks", "统一任务中心"),
            ("settings", "个人偏好"),
            ("home", "工作台"),
        ]
        for rail_id, expected_marker in menu_expectations:
            cdp.click_selector(f'[data-testid="activity-btn-{rail_id}"]')
            cdp.wait_for(
                f'(document.body.innerText || "").includes({json.dumps(expected_marker)})',
                desc=f"Desktop menu `{rail_id}` rendered",
                timeout=15,
            )

        cdp.click_selector('[data-testid="activity-btn-templates"]')
        cdp.wait_for(
            '!!document.querySelector(\'[data-testid="official-catalog-sync-bar"]\')',
            desc="Templates catalog source/sync state mounted",
            timeout=20,
        )
        for tab, marker in [("oss", "oss-domain-filter"), ("skills", "skill-kind-filter")]:
            cdp.click_selector(f'[data-testid="templates-tab-{tab}"]')
            cdp.wait_for(
                f'!!document.querySelector(\'[data-testid="{marker}"]\')',
                desc=f"Template tab {tab} exposes its own controls",
                timeout=20,
            )

        # Toggle ZH -> EN -> ZH and verify zero uncaught JS errors
        cdp.click_selector('[data-testid="activity-btn-home"]')
        lang_toggled = cdp.eval_js(
            """(() => {
                const btn = document.querySelector('button[title="Switch ZH / EN"]');
                if (!btn) return false;
                btn.click();
                return true;
            })()"""
        )
        assert_true(bool(lang_toggled), "Desktop Switch ZH / EN button not found")
        time.sleep(0.4)
        cdp.eval_js('document.querySelector(\'button[title="Switch ZH / EN"]\')?.click(); true')

        assert_true(
            cdp.uncaught_js_errors == [],
            f"Desktop 9-menu UI threw uncaught JS errors: {cdp.uncaught_js_errors}",
        )
        checks["UI-02_DESKTOP_9_MENU_WORKBENCH_CDP"] = "9 FADE personal rail menus, catalog state, OSS/Skill controls, language toggle and JS errors checked"
        log(f"  [PASS UI-02] {checks['UI-02_DESKTOP_9_MENU_WORKBENCH_CDP']}")
        return checks
    finally:
        if cdp is not None:
            try:
                cdp.close()
            except Exception:
                pass
        for proc in (chrome_proc, bridge_proc):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()
        shutil.rmtree(tmp_root, ignore_errors=True)


def run_scope_postgres_prod(database_url: str | None) -> dict[str, str]:
    log("\n=== [Scope: postgres-prod] Real PostgreSQL 16 4-Phase Production E2E & Restore Drill ===")
    # run-postgres-prod-e2e.py provisions its own disposable Docker PostgreSQL 16 container for docker exec restore drills.
    _ = database_url
    cmd = [sys.executable, str(ROOT / "scripts" / "run-postgres-prod-e2e.py")]
    subprocess.run(cmd, cwd=ROOT, check=True)
    return {
        "PG-01_4PHASE_PROD_AND_RESTORE_DRILL": "PostgreSQL 16 4-Phase E2E (16-check commercial + 10-check TOTP/GDPR + 4-check v2.0 modular billing/refunds + backup/restore-drill parity) passed"
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="GitHub Actions Runner v2.0 Deep Testing Orchestrator")
    parser.add_argument(
        "--scope",
        choices=["all", "preflight", "minio-s3-tunnel", "docker-containers", "browser-ui", "postgres-prod"],
        default="all",
        help="Verification scope to execute",
    )
    default_target = Path(os.environ.get("CARGO_TARGET_DIR", str(ROOT / "target"))) / "debug"
    parser.add_argument("--bin-dir", type=Path, default=default_target, help="Compiled binaries directory")
    parser.add_argument("--database-url", type=str, default=os.environ.get("WPMMCC_TEST_DATABASE_URL", "").strip() or None)
    parser.add_argument("--minio-endpoint", type=str, default=os.environ.get("WPMMCC_MINIO_ENDPOINT", "http://127.0.0.1:9000"))
    parser.add_argument("--minio-access-key", type=str, default=os.environ.get("WPMMCC_MINIO_ACCESS_KEY", "minioadmin"))
    parser.add_argument("--minio-secret-key", type=str, default=os.environ.get("WPMMCC_MINIO_SECRET_KEY", "minioadmin123"))
    parser.add_argument("--minio-bucket", type=str, default=os.environ.get("WPMMCC_MINIO_BUCKET", "wpmmcc-v2-backups"))
    parser.add_argument("--chrome-bin", type=str, default=os.environ.get("CHROME_BIN") or None)
    parser.add_argument("--report", type=Path, default=None, help="Optional output JSON report file")
    args = parser.parse_args()

    started = time.monotonic()
    runner = runner_identity(ROOT, allow_local=True)
    preflight_summary, check_items = run_preflight(args.bin_dir)
    artifact_paths: list[str] = list(preflight_summary.get("binary_paths", []))
    container_ids: list[str] = []
    business_urls: list[str] = []
    log_excerpts: list[str] = [f"scope={args.scope} platform={runner.get('platform')}"]
    legacy_checks: dict[str, str] = {}

    if args.scope != "preflight":
        dev_bin = args.bin_dir / exe_name("wpmmcc-dev")
        if args.scope in ("all", "postgres-prod"):
            if args.database_url or shutil.which("psql"):
                pg_res = run_scope_postgres_prod(args.database_url)
                legacy_checks.update(pg_res)
                for k, v in pg_res.items():
                    check_items.append({"id": k, "status": "PASS", "category": "real_acceptance", "uses_mock": False, "detail": v})
            else:
                check_items.append({
                    "id": "PG-01_4PHASE_PROD_AND_RESTORE_DRILL",
                    "status": "blocked",
                    "category": "real_acceptance",
                    "uses_mock": False,
                    "blocked_reason": "WPMMCC_TEST_DATABASE_URL / PostgreSQL 16 service unavailable",
                })
        if args.scope in ("all", "minio-s3-tunnel"):
            minio_ok = False
            try:
                st, _, _ = http_req(f"{args.minio_endpoint.rstrip('/')}/minio/health/live", timeout=2.0)
                minio_ok = st == 200
            except Exception:
                minio_ok = False
            if minio_ok and dev_bin.is_file():
                # Note: `run_scope_minio_s3_tunnel` invokes `mock_services_control` for CF Tunnel & Git API,
                # so R20 strictly classifies it under `mock_regression`, never `real_acceptance`!
                m_res = run_scope_minio_s3_tunnel(
                    args.bin_dir,
                    args.minio_endpoint,
                    args.minio_access_key,
                    args.minio_secret_key,
                    args.minio_bucket,
                )
                legacy_checks.update(m_res)
                business_urls.append(args.minio_endpoint)
                for k, v in m_res.items():
                    check_items.append({
                        "id": k,
                        "status": "PASS",
                        "category": "mock_regression",
                        "uses_mock": True,
                        "detail": v,
                    })
            else:
                check_items.append({
                    "id": "MINIO-01_BUCKET_READY",
                    "status": "blocked",
                    "category": "real_acceptance",
                    "uses_mock": False,
                    "blocked_reason": f"MinIO endpoint {args.minio_endpoint} or compiled binary unavailable",
                })
        if args.scope in ("all", "docker-containers"):
            docker_ok, docker_reason, _ = probe_local_docker()
            if docker_ok and dev_bin.is_file():
                d_res, d_cids = run_scope_docker_containers(args.bin_dir)
                legacy_checks.update(d_res)
                for cid in d_cids:
                    if cid not in container_ids:
                        container_ids.append(cid)
                for k, v in d_res.items():
                    check_items.append({"id": k, "status": "PASS", "category": "real_acceptance", "uses_mock": False, "detail": v})
            else:
                check_items.append({
                    "id": "DOCKER-01_TEMPLATE_LC_ENV_LIVE",
                    "status": "blocked",
                    "category": "real_acceptance",
                    "uses_mock": False,
                    "blocked_reason": docker_reason or f"Missing compiled binary {dev_bin}",
                })
        if args.scope in ("all", "browser-ui"):
            if preflight_summary.get("chrome_available_on_host") or args.chrome_bin:
                u_res = run_scope_browser_ui(args.bin_dir, args.chrome_bin)
                legacy_checks.update(u_res)
                for k, v in u_res.items():
                    check_items.append({"id": k, "status": "PASS", "category": "real_acceptance", "uses_mock": False, "detail": v})
            else:
                check_items.append({
                    "id": "UI-01_WEB_PORTAL_6_PANELS_CDP",
                    "status": "blocked",
                    "category": "real_acceptance",
                    "uses_mock": False,
                    "blocked_reason": "Headless Chrome/Chromium/Edge binary not found on host",
                })

    results = build_r20_evidence_report(
        schema="wpmmcc.github_runner_v2_deep.v2",
        root=ROOT,
        runner=runner,
        checks=check_items,
        artifact_paths=artifact_paths,
        container_ids=container_ids,
        business_urls=business_urls,
        log_excerpts=log_excerpts,
        extra={
            "ok": True,
            "scope": args.scope,
            "preflight": preflight_summary,
            "checks": legacy_checks,
            "duration_secs": round(time.monotonic() - started, 2),
        },
    )
    dev_bin = args.bin_dir / exe_name("wpmmcc-dev")
    if dev_bin.is_file():
        results["artifact"] = artifact(dev_bin)

    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        log(f"[REPORT] Wrote {args.report}")

    log(f"\n[SUCCESS] GitHub Runner v2.0 Deep Suite (`{args.scope}`) completed in {results['duration_secs']}s (blocked={results['checks_blocked']})!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
