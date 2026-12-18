"""Local tests; WSL and Docker commands are simulated."""

import contextlib
import http.server
import importlib.util
import io
import pathlib
import re
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location("probe_ci_wsl2", pathlib.Path(__file__).with_name("probe-ci-wsl2.py"))
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)

KERNEL = "6.6.87.2-microsoft-standard-WSL2"
CONFIG = '{"services":{"fixture":{"ports":[{"host_ip":"127.0.0.1","target":8080,"protocol":"tcp"}]}}}'
BINDINGS = '{"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"45678"}]}'


class ProbeTest(unittest.TestCase):
    def run_probe(self, *, docker=True, networking="nat", binding=BINDINGS, fail=None, fail_http=False, leftover=False):
        stages = []
        calls = {}
        process = Mock()
        process.poll.return_value = None
        process.wait.return_value = 0

        def command(wsl, stage, *args, **options):
            self.assertEqual(wsl, "wsl.exe")
            stages.append(stage)
            calls[stage] = (args, options)
            if stage == fail:
                raise probe.Blocked(stage)
            return {
                "boot WSL2 guest": "x86_64",
                "read WSL2 kernel": KERNEL,
                "read WSL networking mode": networking,
                "read Docker Engine version": "29.5.2",
                "verify Docker Engine platform": "linux/x86_64",
                "verify Docker Compose plugin": "2.40.3",
                "check Compose configuration": CONFIG,
                "identify Compose fixture": "f" * 64,
                "inspect Compose bindings": binding,
                "check Compose containers removed": "stale" if leftover else "",
            }.get(stage, "")

        def start(args, **options):
            stages.append("start daemon")
            calls["start daemon"] = (tuple(args), options)
            return process

        def wait(*, timeout):
            stages.append("wait for daemon exit")
            process.poll.return_value = 0
            return 0

        def http(port, token):
            stages.append("Windows HTTP")
            self.assertEqual(port, 45678)
            self.assertRegex(token, r"^[a-f0-9]{32}$")
            if fail_http:
                raise probe.Blocked("Windows HTTP")

        process.wait.side_effect = wait
        with tempfile.TemporaryDirectory() as path, contextlib.redirect_stdout(io.StringIO()):
            directory = pathlib.Path(path)
            with (patch.object(probe, "command", side_effect=command),
                  patch.object(probe, "download_rootfs", return_value=directory / "rootfs.tar"),
                  patch.object(probe.subprocess, "Popen", side_effect=start),
                  patch.object(probe, "windows_http", side_effect=http)):
                if fail or fail_http or leftover or networking != "nat" or binding != BINDINGS:
                    with self.assertRaises(probe.Blocked):
                        probe.probe("wsl.exe", "x86_64", directory, docker=docker)
                else:
                    self.assertEqual(probe.probe("wsl.exe", "x86_64", directory, docker=docker), KERNEL)

        name = calls["import WSL2 guest"][0][1]
        self.assertRegex(name, r"^wpmmcc-ci-wsl2-[a-f0-9]{32}$")
        self.assertEqual(calls["unregister temporary guest"][0], ("--unregister", name))
        for stage, (args, _) in calls.items():
            if stage in {"import WSL2 guest", "unregister temporary guest"}:
                continue
            scope = args[1:] if stage == "start daemon" else args
            self.assertEqual(scope[:2], ("--distribution", name))
            if stage not in {"boot WSL2 guest", "read WSL2 kernel"}:
                self.assertEqual(scope[7:9], ("/usr/bin/env", "-i"))
        return stages, calls

    def test_default_is_boot_only(self):
        stages, _ = self.run_probe(docker=False)
        self.assertEqual(stages, ["import WSL2 guest", "boot WSL2 guest", "read WSL2 kernel", "unregister temporary guest"])

    def test_arm_pilot_rejected_before_download(self):
        with patch.object(probe, "download_rootfs") as download:
            with self.assertRaisesRegex(probe.Blocked, "only x86_64"):
                probe.probe("wsl.exe", "aarch64", pathlib.Path("."), docker=True)
            download.assert_not_called()

    def test_success_uses_one_guest_and_cleans_up_in_order(self):
        stages, calls = self.run_probe()
        self.assertEqual(stages, [
            "import WSL2 guest", "boot WSL2 guest", "read WSL2 kernel", "read WSL networking mode",
            "prepare pinned BusyBox fixture", "install signed Alpine v3.23 Docker packages",
            "verify scratch httpd", "start daemon",
            "read Docker Engine version", "verify Docker Engine platform", "verify Docker Compose plugin",
            "check Compose configuration", "build pinned scratch fixture", "start loopback fixture",
            "identify Compose fixture", "inspect Compose bindings", "Windows HTTP", "remove Compose fixture",
            "check Compose containers removed", "check Compose networks removed", "stop scoped Docker Engine",
            "wait for daemon exit", "unregister temporary guest",
        ])
        daemon = calls["start daemon"][0]
        self.assertEqual(daemon.count("--host"), 1)
        self.assertEqual(daemon[daemon.index("--host") + 1], "unix:///tmp/wpmmcc-ci-docker/docker.sock")
        self.assertIn("--iptables=false", daemon)
        self.assertIn("--ip-forward=false", daemon)
        fixture = calls["prepare pinned BusyBox fixture"][1]["payload"]
        self.assertIn(b"FROM scratch", fixture)
        self.assertIn(b'host_ip: "127.0.0.1"', fixture)
        self.assertEqual(re.findall(rb"https://[^\n]+", fixture), [
            b"https://dl-cdn.alpinelinux.org/alpine/v3.23/main",
            b"https://dl-cdn.alpinelinux.org/alpine/v3.23/community",
        ])
        self.assertNotIn("--allow-untrusted", calls["install signed Alpine v3.23 Docker packages"][0])
        self.assertIn("busybox-extras", calls["install signed Alpine v3.23 Docker packages"][0])
        self.assertIn(b"grep -qx httpd", calls["verify scratch httpd"][1]["payload"])

    def test_missing_httpd_stops_before_daemon_start(self):
        stages, _ = self.run_probe(fail="verify scratch httpd")
        self.assertEqual(stages[-2:], ["verify scratch httpd", "unregister temporary guest"])

    def test_non_nat_never_installs_docker(self):
        stages, _ = self.run_probe(networking="mirrored")
        self.assertEqual(stages[-2:], ["read WSL networking mode", "unregister temporary guest"])

    def test_failures_still_down_check_stop_and_unregister(self):
        for options in [
            {"fail": "build pinned scratch fixture"},
            {"binding": BINDINGS.replace("127.0.0.1", "0.0.0.0")},
            {"fail_http": True},
            {"fail": "remove Compose fixture"},
            {"leftover": True},
        ]:
            with self.subTest(options=options):
                stages, _ = self.run_probe(**options)
                self.assertEqual(stages[-6:], [
                    "remove Compose fixture", "check Compose containers removed", "check Compose networks removed",
                    "stop scoped Docker Engine", "wait for daemon exit", "unregister temporary guest",
                ])
                if "binding" in options or options.get("fail") == "build pinned scratch fixture":
                    self.assertNotIn("Windows HTTP", stages)

    def test_binding_validation_rejects_wildcard_and_extra_entries(self):
        with self.assertRaises(probe.Blocked):
            probe.check_compose_config(CONFIG.replace("127.0.0.1", "::"))
        for bindings in [
            "null", "{}", '{"8080/tcp":[]}', BINDINGS.replace("45678", "65536"),
            BINDINGS.replace("]}", ' ,{"HostIp":"::","HostPort":"45678"}]}'),
        ]:
            with self.subTest(bindings=bindings), self.assertRaises(probe.Blocked):
                probe.fixture_port(bindings)

    def test_command_failure_only_surfaces_sanitized_codes(self):
        stderr = b"example secret: https://user:password@example.com WSL_E_TEST 0xc0000001"
        with patch.object(probe.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, b"", stderr)):
            with self.assertRaisesRegex(probe.Blocked, r"^stage: exit 1, codes: 0xc0000001, WSL_E_TEST$"):
                probe.command("wsl.exe", "stage", "test")

    def test_local_ipv4_http_ignores_inherited_proxy(self):
        token = "ab" * 16

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200 if self.path == f"/{token}" else 404)
                self.end_headers()
                self.wfile.write(token.encode("ascii"))

            def log_message(self, *_):
                pass

        with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
            server.timeout = 2
            thread = threading.Thread(target=server.handle_request)
            thread.start()
            try:
                with patch.dict("os.environ", {"HTTP_PROXY": "http://127.0.0.1:1", "NO_PROXY": ""}):
                    probe.windows_http(server.server_port, token)
            finally:
                thread.join()


if __name__ == "__main__":
    unittest.main()
