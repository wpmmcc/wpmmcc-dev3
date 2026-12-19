#!/usr/bin/env python3
"""Per-runner deep gate: desktop client + in-runner portal stack.

Intended for the 6 native GitHub runners. Each runner:
  1) smoke-tests the local desktop binary and runs the CLI product-gap suite,
  2) boots cloud-api + portal/dist and exercises Chrome CDP,
  3) drives the native desktop window using the host's Tauri WebView.

This is the unified client↔portal check — not a substitute for production
signing / real payments / public NAT.

Usage:
  python3 scripts/run-6os-client-portal-deep.py \\
    --bin-dir target/debug \\
    --dist-dir apps/web-portal/dist \\
    --platform darwin-arm64 \\
    --desktop-ui-e2e target/debug/wpmmcc-desktop
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def which_chrome() -> str | None:
    env = os.environ.get("WPMMCC_CHROME_BIN") or os.environ.get("CHROME_BIN")
    if env and Path(env).is_file():
        return env
    candidates = [
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "chrome",
        "msedge",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ]
    for c in candidates:
        if Path(c).is_file():
            return c
        hit = shutil.which(c)
        if hit:
            return hit
    return None


def run(cmd: list[str], *, env: dict[str, str] | None = None, timeout: float | None = None) -> subprocess.CompletedProcess[str]:
    log("RUN " + " ".join(cmd))
    child_env = dict(env or os.environ)
    child_env.setdefault("PYTHONUTF8", "1")
    child_env.setdefault("PYTHONIOENCODING", "utf-8")
    return subprocess.run(
        cmd,
        cwd=str(ROOT),
        env=child_env,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=timeout,
    )


def desktop_bin(bin_dir: Path) -> Path:
    name = "wpmmcc-desktop.exe" if os.name == "nt" else "wpmmcc-desktop"
    return bin_dir / name


def cli_bin(bin_dir: Path) -> Path:
    name = "wpmmcc-dev.exe" if os.name == "nt" else "wpmmcc-dev"
    return bin_dir / name


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin-dir", type=Path, required=True)
    ap.add_argument("--dist-dir", type=Path, default=ROOT / "apps" / "web-portal" / "dist")
    ap.add_argument("--platform", required=True, help="Logical platform id, e.g. darwin-arm64")
    ap.add_argument(
        "--desktop-ui-e2e",
        type=Path,
        required=True,
        help="Desktop binary built with --features ui-e2e",
    )
    ap.add_argument("--validation-fixtures", type=Path, help="Current-run Linux Docker validation artifacts")
    ap.add_argument("--wsl-portal", action="store_true")
    ap.add_argument("--qemu-portal", action="store_true")
    ap.add_argument(
        "--skip-portal",
        action="store_true",
        help="Skip Portal CDP check (used by containerless Cross-OS smoke when Dual-UI job covers Portal)",
    )
    ap.add_argument("--report", type=Path, default=None)
    args = ap.parse_args()
    if args.wsl_portal and (args.platform != "win-x64" or args.validation_fixtures):
        ap.error("WSL Portal requires win-x64 with same-host validation")
    if args.qemu_portal and (args.platform != "win-arm64" or args.validation_fixtures):
        ap.error("QEMU Portal requires win-arm64 with same-host validation")

    bin_dir = args.bin_dir.resolve()
    dist_dir = args.dist_dir.resolve()
    desk = desktop_bin(bin_dir)
    cli = cli_bin(bin_dir)
    report: dict[str, Any] = {
        "ok": True,
        "platform": args.platform,
        "host": {
            "system": platform.system(),
            "machine": platform.machine(),
            "python": sys.version.split()[0],
        },
        "steps": [],
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }

    def add(step_id: str, status: str, detail: str = "") -> None:
        report["steps"].append({"id": step_id, "status": status, "detail": detail[:1500]})
        log(f"  [{status}] {step_id}: {detail[:200]}")
        if status == "FAIL":
            report["ok"] = False

    def streamed(step_id: str, script: str, args: list[str], timeout: int, detail: str = "") -> None:
        cmd = [sys.executable, str(ROOT / "scripts" / script), *args]
        log("RUN " + " ".join(cmd))
        child_env = os.environ.copy()
        child_env.setdefault("PYTHONUTF8", "1")
        child_env.setdefault("PYTHONIOENCODING", "utf-8")
        try:
            result = subprocess.run(cmd, cwd=ROOT, env=child_env, timeout=timeout)
            add(step_id, "PASS" if result.returncode == 0 else "FAIL", f"rc={result.returncode} {detail}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            add(step_id, "FAIL", str(exc))

    if not desk.is_file():
        add("desktop.binary", "FAIL", f"missing {desk}")
    else:
        add("desktop.binary", "PASS", str(desk))

    if not cli.is_file():
        add("cli.binary", "FAIL", f"missing {cli}")
    else:
        add("cli.binary", "PASS", str(cli))

    if desk.is_file():
        try:
            smoke = run(
                [str(desk), "--profile", f"6os-deep-{args.platform}", "--smoke-test"],
                timeout=120,
            )
            body = json.loads((smoke.stdout or "").strip().splitlines()[-1])
            ok = smoke.returncode == 0 and body.get("ok") is True
            add("desktop.smoke", "PASS" if ok else "FAIL", f"rc={smoke.returncode} body={body}")
        except (OSError, subprocess.TimeoutExpired, ValueError, IndexError) as exc:
            add("desktop.smoke", "FAIL", f"No successful desktop smoke report: {exc}")
    else:
        add("desktop.smoke", "FAIL", "Desktop binary missing")

    if cli.is_file():
        streamed("client.gaps.fit_skills", "verify-core-product-gaps-e2e.py",
                 ["--bin-dir", str(bin_dir)], timeout=1800)
    else:
        add("client.gaps.fit_skills", "FAIL", "CLI binary missing")

    if args.skip_portal:
        add("portal.cdp", "SKIP", "--skip-portal (covered by dedicated Dual-UI CDP job)")
    else:
        chrome = which_chrome()
        if not chrome:
            add("portal.cdp", "FAIL", "Chrome/Chromium/Edge not found on this runner")
        elif not (dist_dir / "index.html").is_file():
            add("portal.cdp", "FAIL", f"portal dist missing: {dist_dir}")
        else:
            portal_args = ["--target-dir", str(bin_dir), "--dist-dir", str(dist_dir), "--chrome-bin", chrome]
            if args.validation_fixtures:
                portal_args.extend(["--validation-fixtures", str(args.validation_fixtures.resolve())])
            source = "linux-docker-artifact" if args.validation_fixtures else "local-docker"
            portal_script = "run-web-portal-browser-e2e.py"
            if args.wsl_portal:
                portal_script = "probe-ci-wsl2.py"
                portal_args = ["x86_64", "--docker", "--portal", *portal_args]
                source = "same-host-wsl2"
            if args.qemu_portal:
                portal_script = "probe-ci-arm64-qemu.py"
                portal_args = [os.environ["MSYS_ROOT"], "--docker", "--portal", *portal_args]
                source = "same-host-qemu"
            streamed("portal.cdp", portal_script, portal_args, timeout=3600 if args.qemu_portal else 2400,
                     detail=f"validation_source={source}")

    ui_bin = args.desktop_ui_e2e.resolve()
    if not ui_bin.is_file() or not cli.is_file():
        add("desktop.native_ui", "FAIL", "ui-e2e desktop binary or Owner CLI missing")
    else:
        out = args.report or ROOT / "docs" / f"local-6os-client-portal-{args.platform}.json"
        native_report = out.resolve().with_name(f"local-native-window-e2e-{args.platform}.json")
        streamed("desktop.native_ui", "run-native-window-e2e.py",
                 ["--binary", str(ui_bin), "--cli-bin", str(cli), "--profile",
                  f"6os-native-{args.platform}", "--timeout", "240", "--report-copy", str(native_report)],
                 timeout=600)

    report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    out = args.report or (ROOT / "docs" / f"local-6os-client-portal-{args.platform}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    log(f"Wrote {out} ok={report['ok']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
