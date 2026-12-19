#!/usr/bin/env python3
"""Standalone Private Organization Deployment Preflight Checker (D05).

Verifies host readiness prior to deploying or upgrading `wpmmcc-org-server`:
  1. Disk free headroom on data and backup directories.
  2. Data directory permissions, symlink safety, and UID 10001 compatibility.
  3. Listen port availability.
  4. `ORG_BOOTSTRAP_TOKEN` minimum length (>= 32) without ever printing secret values.
  5. Exposure warning when binding non-loopback without a TLS reverse proxy.
  6. Independent `ORG_VAULT_MASTER_KEY` separation advisory.
  7. Optional Docker / Docker Compose availability & local offline image check (`--check-docker`).

Zero third-party dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

TARGET_UID = 10001
TARGET_GID = 10001
MIN_BOOTSTRAP_TOKEN_LEN = 32
MACOS_SYSTEM_SYMLINK_ROOTS = {
    Path("/"),
    Path("/var"),
    Path("/tmp"),
    Path("/etc"),
    Path("/private"),
    Path("/private/var"),
    Path("/private/tmp"),
    Path("/private/etc"),
}


def make_result(
    check: str,
    status: str,
    summary: str,
    details: dict[str, Any] | None = None,
    remediation: str | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "check": check,
        "status": status,  # "pass" | "warn" | "fail"
        "summary": summary,
    }
    if details:
        out["details"] = details
    if remediation:
        out["remediation"] = remediation
    return out


def parse_env_file(path: Path) -> tuple[dict[str, str], list[str]]:
    """Safely parses KEY=VALUE lines without executing shell expressions."""
    values: dict[str, str] = {}
    warnings: list[str] = []
    text = path.read_text(encoding="utf-8")
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            warnings.append(f"Line {idx} in env file has no '=' separator and was skipped.")
            continue
        key, raw_val = line.split("=", 1)
        key = key.strip()
        val = raw_val.strip()
        if not key:
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        values[key] = val
    return values, warnings


def _nearest_existing_ancestor(path: Path) -> Path:
    cur = path
    while not cur.exists():
        parent = cur.parent
        if parent == cur:
            return cur
        cur = parent
    return cur


def _find_unsafe_symlink(path: Path) -> Path | None:
    """Checks whether target path or any user-level parent component is a symlink.

    Allows standard OS root symlinks on macOS (`/tmp` -> `/private/tmp`, `/var` -> `/private/var`).
    """
    abs_path = Path(os.path.abspath(str(path)))
    cur = abs_path
    while True:
        if cur in MACOS_SYSTEM_SYMLINK_ROOTS:
            return None
        if cur.is_symlink():
            return cur
        parent = cur.parent
        if parent == cur:
            return None
        cur = parent


def check_disk_headroom(
    data_dir: Path,
    backup_dir: Path,
    min_data_free_mb: int,
    min_backup_free_mb: int,
) -> dict[str, Any]:
    targets = [("data_dir", data_dir, min_data_free_mb)]
    if os.path.abspath(str(backup_dir)) != os.path.abspath(str(data_dir)):
        targets.append(("backup_dir", backup_dir, min_backup_free_mb))

    measured: dict[str, Any] = {}
    failures: list[str] = []

    for label, path, min_mb in targets:
        anchor = _nearest_existing_ancestor(path)
        try:
            usage = shutil.disk_usage(anchor)
        except OSError as exc:
            failures.append(f"{label} ({anchor}): {exc}")
            measured[label] = {"path": str(path), "probe_path": str(anchor), "error": str(exc)}
            continue
        free_mb = usage.free // (1024 * 1024)
        total_mb = usage.total // (1024 * 1024)
        measured[label] = {
            "path": str(path),
            "probe_path": str(anchor),
            "free_mb": free_mb,
            "total_mb": total_mb,
            "min_required_mb": min_mb,
        }
        if free_mb < min_mb:
            failures.append(f"{label} free {free_mb} MiB < required {min_mb} MiB")

    if failures:
        return make_result(
            "disk_headroom",
            "fail",
            "Insufficient free disk space: " + "; ".join(failures),
            details=measured,
            remediation="Free disk space or mount a larger persistent volume for data and Disaster-Recovery Restore Sets.",
        )

    return make_result(
        "disk_headroom",
        "pass",
        "Disk free headroom meets thresholds for data and backup directories.",
        details=measured,
    )


def check_data_dir_safety(data_dir: Path) -> dict[str, Any]:
    unsafe_link = _find_unsafe_symlink(data_dir)
    if unsafe_link is not None:
        return make_result(
            "data_dir_safety",
            "fail",
            f"Refusing symlinked data directory path component: {unsafe_link}",
            details={"data_dir": str(data_dir), "symlink": str(unsafe_link)},
            remediation="Use a real local directory or Docker named volume (`org_data`) instead of a symlink.",
        )

    if data_dir.exists():
        if not data_dir.is_dir():
            return make_result(
                "data_dir_safety",
                "fail",
                f"Data path exists but is not a directory: {data_dir}",
                details={"data_dir": str(data_dir)},
                remediation="Point --data-dir to a dedicated empty or existing organization data directory.",
            )
        st = os.lstat(data_dir)
        mode = stat.S_IMODE(st.st_mode)
        if mode & stat.S_IWOTH:
            return make_result(
                "data_dir_safety",
                "fail",
                f"Data directory {data_dir} is world-writable (mode {oct(mode)}).",
                details={"data_dir": str(data_dir), "mode": oct(mode), "uid": st.st_uid, "gid": st.st_gid},
                remediation=f"Restrict permissions: chmod 0750 {data_dir} && chown -R {TARGET_UID}:{TARGET_GID} {data_dir}",
            )

        writable = os.access(data_dir, os.W_OK | os.X_OK)
        uid_matches = st.st_uid == TARGET_UID
        details = {
            "data_dir": str(data_dir),
            "exists": True,
            "mode": oct(mode),
            "uid": st.st_uid,
            "gid": st.st_gid,
            "expected_container_uid": TARGET_UID,
            "writable_by_current_user": writable,
        }
        if not uid_matches:
            return make_result(
                "data_dir_safety",
                "warn",
                f"Data directory owner UID is {st.st_uid} (container runs as non-root UID {TARGET_UID}).",
                details=details,
                remediation=(
                    f"If bind-mounting into Docker, run `chown -R {TARGET_UID}:{TARGET_GID} {data_dir}`. "
                    "When using the default Docker named volume `org_data`, Docker initializes ownership automatically."
                ),
            )
        return make_result(
            "data_dir_safety",
            "pass",
            f"Data directory permissions ({oct(mode)}) and UID {TARGET_UID} ownership are valid.",
            details=details,
        )

    parent = _nearest_existing_ancestor(data_dir)
    parent_writable = os.access(parent, os.W_OK | os.X_OK)
    details = {
        "data_dir": str(data_dir),
        "exists": False,
        "nearest_parent": str(parent),
        "parent_writable": parent_writable,
        "expected_container_uid": TARGET_UID,
    }
    if not parent_writable:
        return make_result(
            "data_dir_safety",
            "fail",
            f"Data directory {data_dir} does not exist and parent {parent} is not writable.",
            details=details,
            remediation=f"Create {data_dir} with mode 0750 and owner {TARGET_UID}:{TARGET_GID}.",
        )
    return make_result(
        "data_dir_safety",
        "warn",
        f"Data directory {data_dir} does not exist yet (parent {parent} is writable).",
        details=details,
        remediation=(
            f"Pre-create with `mkdir -p {data_dir} && chmod 0750 {data_dir} && chown {TARGET_UID}:{TARGET_GID} {data_dir}` "
            "or rely on the named Docker volume `org_data`."
        ),
    )


def _is_loopback_host(host: str) -> bool:
    cleaned = host.strip().lower()
    if cleaned in ("localhost", "127.0.0.1", "::1", "[::1]"):
        return True
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def check_listen_exposure(listen_bind: str, listen_port: int, tls_proxy: bool) -> dict[str, Any]:
    loopback = _is_loopback_host(listen_bind)
    details = {
        "listen_bind": listen_bind,
        "listen_port": listen_port,
        "is_loopback": loopback,
        "tls_proxy_declared": tls_proxy,
    }
    if loopback:
        return make_result(
            "listen_exposure",
            "pass",
            f"Listen address {listen_bind}:{listen_port} is loopback-scoped (safe default).",
            details=details,
        )
    if not tls_proxy:
        return make_result(
            "listen_exposure",
            "warn",
            f"Listen address {listen_bind}:{listen_port} is non-loopback without a declared TLS proxy.",
            details=details,
            remediation=(
                "Bind ORG_LISTEN_BIND=127.0.0.1 and terminate HTTPS via your corporate reverse proxy "
                "or `--profile tls-proxy` (pass --tls-proxy once TLS termination is configured)."
            ),
        )
    return make_result(
        "listen_exposure",
        "pass",
        f"Listen address {listen_bind}:{listen_port} is non-loopback with TLS proxy explicitly declared.",
        details=details,
    )


def check_port_availability(listen_bind: str, listen_port: int) -> dict[str, Any]:
    if not (1 <= listen_port <= 65535):
        return make_result(
            "port_availability",
            "fail",
            f"Invalid TCP port: {listen_port} (must be 1..65535).",
            details={"listen_bind": listen_bind, "listen_port": listen_port},
            remediation="Set ORG_LISTEN_PORT to a valid TCP port (default 9890).",
        )

    bind_host = listen_bind.strip()
    if bind_host.startswith("[") and bind_host.endswith("]"):
        bind_host = bind_host[1:-1]

    family = socket.AF_INET
    if ":" in bind_host:
        family = socket.AF_INET6

    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        # Intentionally do NOT set SO_REUSEADDR so active listeners fail immediately with EADDRINUSE.
        sock.bind((bind_host, listen_port))
        return make_result(
            "port_availability",
            "pass",
            f"TCP port {listen_bind}:{listen_port} is available.",
            details={"listen_bind": listen_bind, "listen_port": listen_port, "available": True},
        )
    except OSError as exc:
        return make_result(
            "port_availability",
            "fail",
            f"TCP port {listen_bind}:{listen_port} cannot be bound ({exc.strerror or exc}).",
            details={
                "listen_bind": listen_bind,
                "listen_port": listen_port,
                "available": False,
                "errno": exc.errno,
            },
            remediation="Stop the conflicting listener or configure an unused ORG_LISTEN_PORT.",
        )
    finally:
        sock.close()


def check_bootstrap_token(env_map: dict[str, str]) -> dict[str, Any]:
    # NEVER log, print, or serialize the token value or any substring of it!
    primary = env_map.get("ORG_BOOTSTRAP_TOKEN", "")
    alias = env_map.get("WPMMCC_ORG_BOOTSTRAP_TOKEN", "")
    token = primary or alias
    source = "ORG_BOOTSTRAP_TOKEN" if primary else ("WPMMCC_ORG_BOOTSTRAP_TOKEN" if alias else "unset")
    length = len(token)

    details = {
        "env_var": source,
        "present": length > 0,
        "length": length,
        "min_length": MIN_BOOTSTRAP_TOKEN_LEN,
    }
    if length < MIN_BOOTSTRAP_TOKEN_LEN:
        return make_result(
            "bootstrap_token",
            "fail",
            f"ORG_BOOTSTRAP_TOKEN length is {length}; minimum required is {MIN_BOOTSTRAP_TOKEN_LEN} characters.",
            details=details,
            remediation='Generate a random token (>= 32 chars): python3 -c "import secrets; print(secrets.token_hex(32))"',
        )
    if len(set(token)) < 6:
        return make_result(
            "bootstrap_token",
            "fail",
            "ORG_BOOTSTRAP_TOKEN has insufficient character entropy (looks like a repeated placeholder).",
            details=details,
            remediation='Replace with a cryptographically random token: python3 -c "import secrets; print(secrets.token_hex(32))"',
        )
    return make_result(
        "bootstrap_token",
        "pass",
        f"{source} meets minimum length (>= {MIN_BOOTSTRAP_TOKEN_LEN} chars).",
        details=details,
    )


def check_vault_master_key(env_map: dict[str, str]) -> dict[str, Any]:
    # NEVER print or serialize ORG_VAULT_MASTER_KEY!
    raw = env_map.get("ORG_VAULT_MASTER_KEY", "")
    length = len(raw)
    details = {"present": length > 0, "length": length}
    if length == 0:
        return make_result(
            "vault_master_key",
            "warn",
            "ORG_VAULT_MASTER_KEY is not set; node will fall back to local sealed key file inside data_dir.",
            details=details,
            remediation=(
                "For production disaster recovery, set an independent ORG_VAULT_MASTER_KEY and escrow it "
                "separately from data snapshots and restore sets."
            ),
        )
    if length < 16:
        return make_result(
            "vault_master_key",
            "fail",
            f"ORG_VAULT_MASTER_KEY is too short ({length} chars; recommend >= 32 random chars).",
            details=details,
            remediation='Generate strong key material: python3 -c "import secrets; print(secrets.token_urlsafe(48))"',
        )
    return make_result(
        "vault_master_key",
        "pass",
        "ORG_VAULT_MASTER_KEY is configured (ensure it is escrowed separately from ordinary backups).",
        details=details,
    )


def check_env_file_permissions(env_file: Path | None) -> dict[str, Any] | None:
    if env_file is None:
        return None
    if not env_file.exists():
        return make_result(
            "env_file",
            "fail",
            f"Specified env file does not exist: {env_file}",
            details={"env_file": str(env_file)},
            remediation="Copy deploy/org-standalone/.env.example to .env and chmod 600 .env.",
        )
    st = os.lstat(env_file)
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        return make_result(
            "env_file",
            "warn",
            f"Env file {env_file} has broad permissions ({oct(mode)}); restrict to 0600.",
            details={"env_file": str(env_file), "mode": oct(mode)},
            remediation=f"chmod 600 {env_file}",
        )
    return make_result(
        "env_file",
        "pass",
        f"Env file {env_file} exists with restricted permissions ({oct(mode)}).",
        details={"env_file": str(env_file), "mode": oct(mode)},
    )


def check_docker_runtime(image_ref: str | None) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    docker_bin = shutil.which("docker")
    if not docker_bin:
        results.append(
            make_result(
                "docker_cli",
                "fail",
                "Docker CLI (`docker`) not found in PATH.",
                remediation="Install Docker Engine + Docker Compose v2 plugin before container deployment.",
            )
        )
        return results

    compose_proc = subprocess.run(
        [docker_bin, "compose", "version"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if compose_proc.returncode != 0:
        results.append(
            make_result(
                "docker_compose",
                "fail",
                "Docker Compose v2 (`docker compose version`) is unavailable.",
                details={"stderr": compose_proc.stderr.strip()[:240]},
                remediation="Install the docker-compose-plugin package.",
            )
        )
    else:
        results.append(
            make_result(
                "docker_compose",
                "pass",
                f"Docker Compose available: {compose_proc.stdout.strip()}",
                details={"docker_bin": docker_bin, "compose_version": compose_proc.stdout.strip()},
            )
        )

    info_proc = subprocess.run(
        [docker_bin, "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if info_proc.returncode != 0:
        results.append(
            make_result(
                "docker_daemon",
                "fail",
                "Docker daemon is not reachable.",
                details={"stderr": info_proc.stderr.strip()[:240]},
                remediation="Start the Docker daemon and ensure the current operator has permission to access it.",
            )
        )
        return results

    results.append(
        make_result(
            "docker_daemon",
            "pass",
            f"Docker daemon reachable (server {info_proc.stdout.strip()}).",
            details={"server_version": info_proc.stdout.strip()},
        )
    )

    if image_ref:
        img_proc = subprocess.run(
            [docker_bin, "image", "inspect", "--format", "{{.Id}}", image_ref],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if img_proc.returncode == 0:
            results.append(
                make_result(
                    "offline_image",
                    "pass",
                    f"Pinned image `{image_ref}` is already present locally (ready for offline start).",
                    details={"image": image_ref, "image_id": img_proc.stdout.strip()},
                )
            )
        else:
            results.append(
                make_result(
                    "offline_image",
                    "warn",
                    f"Pinned image `{image_ref}` is not loaded locally yet.",
                    details={"image": image_ref},
                    remediation=(
                        f"For air-gapped installs, import verified tarball via `docker load -i <bundle>.tar`; "
                        f"for online installs, pull `{image_ref}` before cutover."
                    ),
                )
            )
    return results


def run_preflight(
    *,
    data_dir: Path,
    backup_dir: Path | None,
    listen_bind: str | None,
    listen_port: int | None,
    env_file: Path | None,
    min_data_free_mb: int = 2048,
    min_backup_free_mb: int = 2048,
    tls_proxy: bool = False,
    check_docker: bool = False,
    image_ref: str | None = None,
    base_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    merged_env: dict[str, str] = dict(os.environ if base_env is None else base_env)
    checks: list[dict[str, Any]] = []

    env_file_check = check_env_file_permissions(env_file)
    if env_file_check is not None:
        checks.append(env_file_check)
    if env_file is not None and env_file.exists():
        parsed_env, parse_warnings = parse_env_file(env_file)
        merged_env.update(parsed_env)
        if parse_warnings:
            checks.append(
                make_result(
                    "env_file_parse",
                    "warn",
                    f"Env file contained {len(parse_warnings)} malformed line(s).",
                    details={"warnings": parse_warnings},
                )
            )

    effective_bind = listen_bind or merged_env.get("ORG_LISTEN_BIND") or "127.0.0.1"
    raw_port = listen_port if listen_port is not None else merged_env.get("ORG_LISTEN_PORT", "9890")
    try:
        effective_port = int(raw_port)
    except (TypeError, ValueError):
        effective_port = -1

    effective_backup_dir = backup_dir if backup_dir is not None else (data_dir / "restore-sets")
    effective_tls = tls_proxy or merged_env.get("ORG_TLS_PROXY", "").strip().lower() in ("1", "true", "yes")
    effective_image = image_ref or merged_env.get("ORG_SERVER_IMAGE") or None

    checks.append(check_disk_headroom(data_dir, effective_backup_dir, min_data_free_mb, min_backup_free_mb))
    checks.append(check_data_dir_safety(data_dir))
    checks.append(check_port_availability(effective_bind, effective_port))
    checks.append(check_bootstrap_token(merged_env))
    checks.append(check_listen_exposure(effective_bind, effective_port, effective_tls))
    checks.append(check_vault_master_key(merged_env))

    if check_docker:
        checks.extend(check_docker_runtime(effective_image))

    pass_count = sum(1 for c in checks if c["status"] == "pass")
    warn_count = sum(1 for c in checks if c["status"] == "warn")
    fail_count = sum(1 for c in checks if c["status"] == "fail")

    return {
        "ok": fail_count == 0,
        "summary": {
            "pass": pass_count,
            "warn": warn_count,
            "fail": fail_count,
            "total": len(checks),
        },
        "target": {
            "data_dir": str(data_dir),
            "backup_dir": str(effective_backup_dir),
            "listen_bind": effective_bind,
            "listen_port": effective_port,
        },
        "checks": checks,
    }


def _find_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def run_self_test() -> dict[str, Any]:
    cases: list[dict[str, Any]] = []

    def record(name: str, passed: bool, detail: str = "") -> None:
        cases.append({"case": name, "passed": passed, "detail": detail})

    with tempfile.TemporaryDirectory(prefix="wpmmcc-org-preflight-selftest-") as tmp:
        root = Path(tmp)
        data_dir = root / "org-data"
        data_dir.mkdir(mode=0o750)
        os.chmod(data_dir, 0o750)

        # Synthetic non-real test tokens to verify length validation + strict non-disclosure!
        valid_token = "TestOnlySyntheticBootstrapToken_Alpha0123456789"
        valid_vault = "TestOnlySyntheticVaultMasterKey_Beta9876543210"
        short_token = "TooShortToken_12345"

        env_file = root / ".env"
        env_file.write_text(
            "\n".join(
                [
                    "# Synthetic test env",
                    "ORG_LISTEN_BIND=127.0.0.1",
                    f"ORG_LISTEN_PORT={_find_free_loopback_port()}",
                    f'ORG_BOOTSTRAP_TOKEN="{valid_token}"',
                    f"ORG_VAULT_MASTER_KEY={valid_vault}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        os.chmod(env_file, 0o600)

        # Case 1: Clean baseline passes & redacts secrets completely
        rep_ok = run_preflight(
            data_dir=data_dir,
            backup_dir=root / "backups",
            listen_bind=None,
            listen_port=None,
            env_file=env_file,
            min_data_free_mb=1,
            min_backup_free_mb=1,
            base_env={},
        )
        serialized_ok = json.dumps(rep_ok)
        checks_by_name = {c["check"]: c for c in rep_ok["checks"]}
        record(
            "baseline_pass_and_secret_redaction",
            rep_ok["ok"] is True
            and checks_by_name["bootstrap_token"]["status"] == "pass"
            and checks_by_name["vault_master_key"]["status"] == "pass"
            and checks_by_name["listen_exposure"]["status"] == "pass"
            and checks_by_name["port_availability"]["status"] == "pass"
            and valid_token not in serialized_ok
            and valid_vault not in serialized_ok,
            "Verified clean config passes and zero secret values leak into report",
        )

        # Case 2: Short ORG_BOOTSTRAP_TOKEN fails AND never leaks value
        rep_short = run_preflight(
            data_dir=data_dir,
            backup_dir=None,
            listen_bind="127.0.0.1",
            listen_port=_find_free_loopback_port(),
            env_file=None,
            min_data_free_mb=1,
            min_backup_free_mb=1,
            base_env={"ORG_BOOTSTRAP_TOKEN": short_token},
        )
        serialized_short = json.dumps(rep_short)
        c_short = {c["check"]: c for c in rep_short["checks"]}
        record(
            "short_bootstrap_token_rejected_without_leak",
            rep_short["ok"] is False
            and c_short["bootstrap_token"]["status"] == "fail"
            and short_token not in serialized_short,
            "Verified <32 char bootstrap token fails without printing secret value",
        )

        # Case 3: Symlink data_dir rejected
        symlink_dir = root / "symlink-data"
        symlink_dir.symlink_to(data_dir)
        rep_sym = check_data_dir_safety(symlink_dir)
        record(
            "symlink_data_dir_rejected",
            rep_sym["status"] == "fail",
            "Verified symlinked data directory is rejected",
        )

        # Case 4: World-writable data_dir rejected
        ww_dir = root / "world-writable-data"
        ww_dir.mkdir()
        os.chmod(ww_dir, 0o777)
        rep_ww = check_data_dir_safety(ww_dir)
        record(
            "world_writable_data_dir_rejected",
            rep_ww["status"] == "fail",
            "Verified world-writable 0o777 data directory is rejected",
        )

        # Case 5: Occupied port detected as fail
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            busy_port = int(listener.getsockname()[1])
            rep_busy = check_port_availability("127.0.0.1", busy_port)
        finally:
            listener.close()
        record(
            "occupied_port_rejected",
            rep_busy["status"] == "fail",
            "Verified active TCP listener port fails availability check",
        )

        # Case 6: Non-loopback bind warns without TLS proxy, passes with TLS proxy
        rep_exposed = check_listen_exposure("0.0.0.0", 9890, tls_proxy=False)
        rep_proxied = check_listen_exposure("0.0.0.0", 9890, tls_proxy=True)
        record(
            "non_loopback_tls_proxy_warning",
            rep_exposed["status"] == "warn" and rep_proxied["status"] == "pass",
            "Verified 0.0.0.0 warns without --tls-proxy and passes with --tls-proxy",
        )

        # Case 7: Insufficient disk headroom fails cleanly
        rep_disk = check_disk_headroom(data_dir, root / "backups", 10**12, 10**12)
        record(
            "insufficient_disk_headroom_fails",
            rep_disk["status"] == "fail",
            "Verified unreachable disk headroom threshold fails cleanly",
        )

    passed_count = sum(1 for c in cases if c["passed"])
    failed_count = len(cases) - passed_count
    return {
        "ok": failed_count == 0,
        "self_test": True,
        "passed": passed_count,
        "failed": failed_count,
        "cases": cases,
    }


def _print_human(report: dict[str, Any]) -> None:
    s = report["summary"]
    print(
        f"Org Deployment Preflight: {'PASS' if report['ok'] else 'FAIL'} "
        f"(pass={s['pass']}, warn={s['warn']}, fail={s['fail']})"
    )
    for item in report["checks"]:
        tag = item["status"].upper().ljust(4)
        print(f"  [{tag}] {item['check']}: {item['summary']}")
        if item.get("remediation") and item["status"] != "pass":
            print(f"         -> {item['remediation']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Preflight verifier for standalone private organization node deployment (D05)."
    )
    parser.add_argument("--data-dir", default="./org-server-data", help="Organization data directory path")
    parser.add_argument("--backup-dir", default=None, help="Backup / restore-set directory path")
    parser.add_argument("--listen-bind", default=None, help="Listen host/IP override (default from env or 127.0.0.1)")
    parser.add_argument("--listen-port", type=int, default=None, help="Listen TCP port override (default from env or 9890)")
    parser.add_argument("--env-file", default=None, help="Optional .env file to load and verify")
    parser.add_argument("--min-data-free-mb", type=int, default=2048, help="Minimum free MiB on data directory")
    parser.add_argument("--min-backup-free-mb", type=int, default=2048, help="Minimum free MiB on backup directory")
    parser.add_argument("--tls-proxy", action="store_true", help="Acknowledge TLS reverse proxy termination")
    parser.add_argument("--check-docker", action="store_true", help="Check Docker CLI, Compose v2, daemon, and offline image")
    parser.add_argument("--image", default=None, help="Pinned OCI image ref to inspect locally when --check-docker is set")
    parser.add_argument("--json", action="store_true", help="Output structured JSON report")
    parser.add_argument("--self-test", action="store_true", help="Run built-in isolated self-test suite and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        result = run_self_test()
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1

    report = run_preflight(
        data_dir=Path(args.data_dir),
        backup_dir=Path(args.backup_dir) if args.backup_dir else None,
        listen_bind=args.listen_bind,
        listen_port=args.listen_port,
        env_file=Path(args.env_file) if args.env_file else None,
        min_data_free_mb=args.min_data_free_mb,
        min_backup_free_mb=args.min_backup_free_mb,
        tls_proxy=args.tls_proxy,
        check_docker=args.check_docker,
        image_ref=args.image,
    )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_human(report)

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
