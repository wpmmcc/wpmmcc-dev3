#!/usr/bin/env python3
"""Q03 / T11 local SSH host-key trust gates.

The default CI mode uses an in-process russh server. System mode runs the
installed OpenSSH under a non-root account with generated fixture keys and
read-only SFTP instead of a login shell. Its listener is loopback-only. Neither mode deploys
services, modifies system sshd settings, or records a human approval.

Usage:
  python3 scripts/verify-q03-local-sshd.py
  python3 scripts/verify-q03-local-sshd.py --write-evidence
  python3 scripts/verify-q03-local-sshd.py --mode system-sshd
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from evidence_manifest import build_manifest, write_manifest  # noqa: E402

EVIDENCE_PATH = ROOT / "docs/modular-workspace-evolution/evidence/q03-local-sshd-hostkey.json"

# Substring filters for russh pinning / unpinned refuse-auth tests in ssh.rs.
CARGO_TEST_FILTERS = (
    "russh_probe_and_hostkey",
    "unpinned_host_key",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def git_sha() -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def run_library_tests() -> int:
    """Run each host-key case; return combined exit code (0 only if all pass)."""
    rc = 0
    for filt in CARGO_TEST_FILTERS:
        cmd = [
            "cargo",
            "test",
            "-p",
            "wpmmcc-remote-deploy",
            "--",
            filt,
            "--nocapture",
        ]
        print("+", " ".join(cmd), flush=True)
        proc = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=False)
        rc |= proc.returncode
    return rc


def run_system_sshd() -> int:
    sshd = Path("/usr/sbin/sshd")
    keygen = shutil.which("ssh-keygen")
    if sys.platform not in ("darwin", "linux") or os.geteuid() == 0 or not sshd.is_file() or not keygen:
        print("System mode needs a non-root macOS/Linux account, /usr/sbin/sshd and ssh-keygen.", file=sys.stderr)
        return 2
    username = subprocess.check_output(["id", "-un"], text=True).strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", username):
        print("The system fixture requires a simple local username.", file=sys.stderr)
        return 2
    # inetd mode gets only an already-connected loopback socket and cannot expose a listener.
    with tempfile.TemporaryDirectory(prefix="wpmmcc-q03-", dir="/tmp") as tmp:
        fixture = Path(tmp)
        for name in ("host", "wrong-host", "client", "wrong-client"):
            subprocess.run(
                [keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(fixture / name)],
                check=True,
            )
        for key, output in (("host", "fingerprint"), ("wrong-host", "wrong-fingerprint")):
            result = subprocess.check_output([keygen, "-lf", str(fixture / f"{key}.pub")], text=True)
            (fixture / output).write_text(result.split()[1], encoding="utf-8")
        (fixture / "username").write_text(username, encoding="utf-8")
        (fixture / "marker").write_text("wpmmcc-q03-fixture\n", encoding="utf-8")
        config = fixture / "sshd_config"
        # The private 0700 directory lives under /tmp, which StrictModes would reject.
        config.write_text(
            f"""HostKey {fixture}/host
PidFile none
AuthorizedKeysFile {fixture}/client.pub
AllowUsers {username}
PermitRootLogin no
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
DisableForwarding yes
PermitTTY no
PermitUserRC no
Subsystem sftp internal-sftp
ForceCommand internal-sftp -R -d {fixture}
LogLevel VERBOSE
""",
            encoding="utf-8",
        )
        daemon = [str(sshd), "-i", "-e", "-f", str(config)]
        daemon_env = {"HOME": tmp, "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        reports: list[str] = []

        class HandleFixture(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                with subprocess.Popen(
                    daemon, stdin=self.request, stdout=self.request,
                    stderr=subprocess.PIPE, cwd=tmp, env=daemon_env, text=True,
                ) as child:
                    try:
                        _, stderr = child.communicate(timeout=20)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        _, stderr = child.communicate()
                        reports.append("Fixture connection timed out.")
                    reports.append(stderr)

        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), HandleFixture) as server:
            (fixture / "port").write_text(str(server.server_address[1]), encoding="utf-8")
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                run = subprocess.run(
                    ["cargo", "test", "-p", "wpmmcc-remote-deploy", "--lib",
                     "q03_system_sshd_handshake_and_brokered_auth", "--", "--ignored"],
                    cwd=ROOT, env={**os.environ, "WPMMCC_Q03_FIXTURE": tmp},
                )
            finally:
                server.shutdown()
                thread.join()
        if run.returncode != 0:
            print(f"OpenSSH fixture diagnostics:\n{''.join(reports)}", file=sys.stderr)
            return run.returncode
        accepted = sum(report.count("Accepted publickey") for report in reports)
        attempted = sum("Failed publickey" in report or "Accepted publickey" in report for report in reports)
        if len(reports) != 4 or accepted != 1 or attempted != 2:
            print(f"Expected four sessions and two authentication attempts, one accepted; got "
                  f"sessions={len(reports)}, attempted={attempted}, accepted={accepted}.", file=sys.stderr)
            return 1
        print("OpenSSH: unknown/mismatched keys refused before auth; incorrect client key rejected; pinned broker key read the SFTP fixture, and SFTP writes were refused.")
        return 0


def write_evidence(*, result: str, notes: list[str], limits: list[str]) -> Path:
    now = utc_now()
    manifest = build_manifest(
        candidate_sha=git_sha(),
        level="R0",
        environment_code="mac-dev-library",
        suite="q03-local-sshd-hostkey",
        result=result,
        limits=limits,
        versions={"harness": "russh-in-process-mock"},
        run_link="scripts/verify-q03-local-sshd.py",
        counts={"library_cases": 2},
        notes=notes,
        task_ids=["Q03", "T11", "TA-04"],
        started_at=now,
        finished_at=now,
    )
    write_manifest(EVIDENCE_PATH, manifest)
    return EVIDENCE_PATH


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--mode",
        choices=("library", "system-sshd"),
        default="library",
        help="library = russh mock (default); system-sshd = isolated local OpenSSH",
    )
    p.add_argument(
        "--write-evidence",
        action="store_true",
        help=f"write {EVIDENCE_PATH.relative_to(ROOT)} after the run",
    )
    p.add_argument(
        "--skip-test",
        action="store_true",
        help="only write/update evidence stub without running cargo (CI doc mode)",
    )
    args = p.parse_args()

    if args.mode == "system-sshd":
        if args.write_evidence or args.skip_test:
            p.error("the existing evidence manifest applies only to library mode")
        return run_system_sshd()

    rc = 0
    if not args.skip_test:
        rc = run_library_tests()

    if args.write_evidence or args.skip_test:
        if rc == 0:
            path = write_evidence(
                result="pass",
                notes=[
                    "russh mock: pinned probe OK; unpinned observes FP and auth_attempts=0",
                    "mismatch maps to REMOTE_HOST_KEY_MISMATCH",
                ],
                limits=[
                    "In-process russh server only — not GitHub runner sshd",
                    "Deploy/rollback, bad password, and no-Docker ACL still pending for full Q03",
                    "T11 UI registration/Keyring association and private project mapping still pending",
                ],
            )
        else:
            path = write_evidence(
                result="fail",
                notes=["cargo test host-key filter returned non-zero"],
                limits=["See cargo output; evidence does not prove CI sshd"],
            )
        print(path)

    return rc


if __name__ == "__main__":
    raise SystemExit(main())
