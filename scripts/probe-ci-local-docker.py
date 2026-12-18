"""Check for a same-host, same-architecture Linux Docker engine and Compose."""

import os
import platform
import re
import shutil
import subprocess
import time


def command_output(*args: str) -> str | None:
    try:
        result = subprocess.run(args, capture_output=True, timeout=15, check=True)
        return result.stdout.decode("utf-8", errors="replace").strip()
    except (OSError, subprocess.SubprocessError):
        return None


def architecture(name: str) -> str:
    return {"amd64": "x64", "x86_64": "x64", "aarch64": "arm64"}.get(name.lower(), name.lower())


def is_local_endpoint(host: str | None) -> bool:
    return bool(host and (
        re.fullmatch(r"unix:///[^/\r\n]+(?:/[^/\r\n]+)*", host)
        or re.fullmatch(r"npipe:////\./pipe/[A-Za-z0-9_.-]+", host, re.IGNORECASE)
    ))


def main() -> int:
    system = platform.system()
    arch = architecture(platform.machine())
    print(f"Runner OS: {system}; architecture: {arch}")
    if system == "Darwin":
        hv = command_output("sysctl", "-n", "kern.hv_support")
        print(f"macOS hypervisor support: {hv if hv in ('0', '1') else 'unknown'}")
        print(f"Local VM tools present: Colima={bool(shutil.which('colima'))}, Lima={bool(shutil.which('limactl'))}")
    if system == "Windows":
        print(f"WSL executable present: {bool(shutil.which('wsl.exe'))}")

    docker = shutil.which("docker")
    if not docker:
        print("[BLOCKED] Docker CLI not installed on this runner")
        return 1

    host = None if os.environ.get("DOCKER_CONTEXT") else os.environ.get("DOCKER_HOST")
    if not host:
        host = command_output(docker, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    if not is_local_endpoint(host):
        print("[BLOCKED] No selected local Docker socket or named pipe; not contacting a remote endpoint")
        return 1

    # Colima can publish its socket before the guest daemon answers Docker requests.
    attempts = 8 if system == "Darwin" and os.getenv("GITHUB_ACTIONS") == "true" else 1
    for attempt in range(attempts):
        if attempt:
            print(f"Waiting for local Docker engine ({attempt + 1}/{attempts})", flush=True)
            time.sleep(5)
        info = command_output(docker, "--host", host, "info", "--format", "{{.OSType}} {{.Architecture}}")
        if info:
            break
    fields = info.split() if info else []
    if len(fields) != 2:
        print("[BLOCKED] Docker engine not responding on the local endpoint")
        return 1
    if fields[0] != "linux":
        print("[BLOCKED] Selected local Docker engine is not a Linux container engine")
        return 1
    if arch not in ("x64", "arm64") or architecture(fields[1]) != arch:
        print("[BLOCKED] Linux Docker engine architecture does not match the native runner")
        return 1
    compose = command_output(docker, "--host", host, "compose", "version", "--short")
    if not compose:
        print("[BLOCKED] Docker Compose unavailable on this runner")
        return 1
    version = compose if re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+", compose) else "available"
    print(f"[PASS] Local Linux Docker engine ({arch}) responds and Compose is ready ({version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
