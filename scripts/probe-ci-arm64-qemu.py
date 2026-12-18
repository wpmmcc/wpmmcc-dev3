"""Boot a pinned ARM guest on hosted Windows, optionally exercising native Docker clients."""

import argparse
import contextlib
import hashlib
import http.server
import os
from pathlib import Path
import re
import runpy
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request


URL = "https://dl-cdn.alpinelinux.org/alpine/v3.23/releases/aarch64/alpine-netboot-3.23.2-aarch64.tar.gz"
SHA256 = "a1427c715165877c05bff0c827e6dfcc91d33b581a3ecb52e3e0d20db3ff987c"
ROOT_URL = "https://dl-cdn.alpinelinux.org/alpine/v3.23/releases/aarch64/alpine-minirootfs-3.23.2-aarch64.tar.gz"
ROOT_SHA = "0a6c278a906bb7dc1c14f3dae426b4494280cdc421697977459bd37f91287d09"
IMAGES = ("nginx:1.27-alpine", "python:3.12-slim", "postgres:16-alpine")


def respond(handler: http.server.BaseHTTPRequestHandler, body: bytes, status: int = 200) -> None:
    handler.send_response(status)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class AlpinePackages(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/verify-http":
            try:
                self.server.windows_http(self.server.fixture_port, self.server.token)
            except RuntimeError:
                self.send_error(502)
                return
            self.server.verified = True
            respond(self, b"verified")
            return
        ready = re.fullmatch(r"/native-ready/([a-zA-Z0-9:_-]+)", self.path)
        if ready or self.path == "/native-control":
            if not secrets.compare_digest(self.headers.get("X-CI-Control", ""), self.server.control_key):
                self.send_error(403)
                return
        if ready:
            if self.server.native_action is None or self.server.native_thread is not None:
                self.send_error(409)
                return

            def run_native():
                try:
                    self.server.native_action(ready[1])
                except Exception as exc:
                    self.server.native_error = type(exc).__name__
                finally:
                    self.server.native_done.set()

            self.server.native_thread = threading.Thread(target=run_native, daemon=True)
            self.server.native_thread.start()
            respond(self, b"ready")
            return
        if self.path == "/native-control":
            if self.server.native_thread is None:
                self.send_error(409)
                return
            if not self.server.native_done.is_set():
                respond(self, b"wait")
            elif self.server.native_error:
                respond(self, b"fail")
            else:
                respond(self, b"stop")
            return
        if not re.fullmatch(r"/(main|community)/aarch64/(APKINDEX\.tar\.gz|[A-Za-z0-9_+.-]+\.apk)", self.path):
            self.send_error(404)
            return
        try:
            with urllib.request.urlopen("https://dl-cdn.alpinelinux.org/alpine/v3.23" + self.path,
                                        timeout=60) as source:
                self.send_response(200)
                if source.length is not None:
                    self.send_header("Content-Length", str(source.length))
                self.end_headers()
                shutil.copyfileobj(source, self.wfile)
                self.server.served += 1
        except OSError:
            print("stage:package-transfer-failed", flush=True)
            self.close_connection = True


def free_ports(count: int, used: set[int] | None = None) -> list[int]:
    ports = set(used or ())
    result = []
    while len(result) < count:
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        if port not in ports:
            ports.add(port)
            result.append(port)
    return result


@contextlib.contextmanager
def package_source():
    # The only inbound forwards are runner-loopback HTTP fixtures and the current-user pipe relay.
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), AlpinePackages) as server:
        server.fixture_port, server.docker_port, *server.published_ports = free_ports(10)
        server.windows_http = runpy.run_path(str(Path(__file__).with_name("probe-ci-wsl2.py")))["windows_http"]
        server.token = secrets.token_hex(16)
        server.control_key = secrets.token_hex(32)
        server.pipe_key = secrets.token_hex(32)
        server.verified = False
        server.served = 0
        server.native_action = None
        server.native_thread = None
        server.native_done = threading.Event()
        server.native_error = None
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()
            if server.native_thread is not None:
                server.native_thread.join(timeout=10)
            print(f"Signed Alpine index/package transfers: {server.served}")


def entry(name: bytes, payload: bytes) -> bytes:
    # Linux accepts a second newc archive after the vendor's compressed initramfs.
    fields = (1, 0o100755, 0, 0, 1, 0, len(payload), 0, 0, 0, 0, len(name) + 1, 0)
    header = b"070701" + b"".join(b"%08x" % value for value in fields) + name + b"\0"
    return header + bytes(-len(header) % 4) + payload + bytes(-len(payload) % 4)


def image_disks(work: Path) -> list[str]:
    config = work / "empty-docker-config"
    config.mkdir()
    env = {**os.environ, "DOCKER_CONFIG": str(config)}
    devices = []
    for index, image in enumerate(IMAGES):
        disk = f"image{index}"
        print(f"Preparing public linux/arm64 {image}", flush=True)
        subprocess.run(["crane", "pull", "--platform", "linux/arm64", "docker.io/library/" + image, disk],
                       cwd=work, env=env, check=True, timeout=180)
        if (work / disk).stat().st_size % 512:
            raise RuntimeError("Expected sector-aligned Docker image tar")
        devices.extend(["-drive", f"file={disk},format=raw,readonly=on,if=none,id={disk}",
                        "-device", f"virtio-blk-device,drive={disk},serial={disk}"])
    return devices


def native_checks(server, args, mode: str, engine_id: str) -> None:
    name = "wpmmcc-ci-qemu-" + secrets.token_hex(16)
    scripts = Path(__file__).parent
    pipe = subprocess.Popen(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(scripts / "ci-qemu-docker-pipe.ps1"),
         "-Name", name, "-Port", str(server.docker_port)],
        stdin=subprocess.PIPE,
    )
    env = os.environ.copy()
    env.pop("DOCKER_CONTEXT", None)
    env["DOCKER_HOST"] = f"npipe:////./pipe/{name}"
    env["WPMMCC_CI_QEMU_PORTS"] = ",".join(map(str, server.published_ports))
    try:
        pipe.stdin.write((server.pipe_key + "\n").encode("ascii"))
        pipe.stdin.flush()
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if pipe.poll() is not None:
                raise RuntimeError("QEMU named-pipe relay exited")
            info = subprocess.run(["docker", "info", "--format", "{{.ID}} {{.OSType}}/{{.Architecture}}"],
                                  env=env, capture_output=True, text=True, timeout=15)
            if info.returncode == 0:
                identity = info.stdout.strip()
                if identity != f"{engine_id} linux/aarch64":
                    raise RuntimeError("Native Windows Docker did not reach the ARM64 QEMU guest")
                break
            time.sleep(1)
        else:
            raise RuntimeError("QEMU Docker named pipe unavailable")
        print("[OK] Native Windows Docker matched the guest engine ID and architecture", flush=True)
        subprocess.run([sys.executable, str(scripts / "probe-ci-local-docker.py")],
                       env=env, check=True, timeout=60)
        if mode == "portal":
            command = [sys.executable, str(scripts / "run-web-portal-browser-e2e.py"),
                       "--target-dir", str(args.target_dir), "--dist-dir", str(args.dist_dir)]
            if args.chrome_bin:
                command.extend(["--chrome-bin", args.chrome_bin])
            subprocess.run(command, env=env, check=True, timeout=2400)
        else:
            subprocess.run([sys.executable, str(scripts / "verify-beginner-workflow-e2e.py"),
                            "--bin-dir", str(args.delivery_bin_dir), "--with-containers",
                            "--profile", "qemu-" + server.token[:12]], env=env, check=True, timeout=2400)
    finally:
        if pipe.stdin:
            try:
                pipe.stdin.close()
            except OSError:
                pass
        try:
            if pipe.wait(timeout=20):
                raise RuntimeError("QEMU named-pipe relay failed during shutdown")
        except subprocess.TimeoutExpired:
            pipe.kill()
            pipe.wait(timeout=5)
            raise RuntimeError("QEMU named-pipe relay shutdown timed out") from None


def control_block(server) -> str:
    ports = " ".join(map(str, server.published_ports))
    return f"""
printf '\\nstage:native-control\\n'
control=fail
engine_id=$(docker info --format '{{{{.ID}}}}')
cat > /run/pipe-auth <<'AUTH'
#!/bin/sh
IFS= read -r -t 10 key || exit 1
[ "$key" = "{server.pipe_key}" ] || exit 1
exec socat STDIO UNIX-CONNECT:/run/docker.sock
AUTH
chmod 700 /run/pipe-auth
socat TCP4-LISTEN:2375,bind=10.0.2.15,reuseaddr,fork EXEC:/run/pipe-auth &
relays=$!
for port in {ports}; do
    socat TCP4-LISTEN:$port,bind=10.0.2.15,reuseaddr,fork TCP4:127.0.0.1:$port &
    relays="$relays $!"
done
if response=$(wget --header 'X-CI-Control: {server.control_key}' -T 90 -qO- @REPO@/native-ready/$engine_id) && [ "$response" = ready ]; then
    control=wait
    while [ "$control" = wait ]; do
        sleep 2
        if ! control=$(wget --header 'X-CI-Control: {server.control_key}' -T 15 -qO- @REPO@/native-control); then control=fail; fi
    done
fi
for relay in $relays; do
    if ! kill -TERM "$relay"; then relay_failed=1; fi
done
for relay in $relays; do
    rc=0
    wait "$relay" || rc=$?
    if [ "$rc" != 0 ] && [ "$rc" != 143 ]; then relay_failed=1; fi
done
printf '\\nstage:native-cleanup-check\\n'
containers=$(docker ps -aq)
networks=$(docker network ls -q --filter type=custom)
volumes=$(docker volume ls -q)
test -z "$containers$networks$volumes"
"""


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("msys_root", type=Path)
    parser.add_argument("--docker", action="store_true")
    parser.add_argument("--portal", action="store_true")
    parser.add_argument("--delivery-bin-dir", type=Path)
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--dist-dir", type=Path)
    parser.add_argument("--chrome-bin")
    args = parser.parse_args()
    mode = "portal" if args.portal else "delivery" if args.delivery_bin_dir else "docker" if args.docker else "boot"
    if mode != "boot" and not args.docker:
        parser.error("Docker, Portal and delivery probes require --docker")
    if args.portal and args.delivery_bin_dir:
        parser.error("Portal and delivery are mutually exclusive")
    if mode == "portal" and not (args.target_dir and args.dist_dir):
        parser.error("Portal requires --target-dir and --dist-dir")
    if mode != "portal" and (args.target_dir or args.dist_dir or args.chrome_bin):
        parser.error("Portal options require --portal")
    return args, mode


def main() -> None:
    args, mode = parse_args()
    if os.name != "nt" or os.environ.get("RUNNER_ARCH") != "ARM64" or os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("Expected the Windows ARM64 GitHub runner")
    qemu = args.msys_root / "clangarm64/bin/qemu-system-aarch64.exe"
    docker = mode != "boot"
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as tmp:
        work = Path(tmp)
        bundle = work / "netboot.tar.gz"
        with urllib.request.urlopen(URL, timeout=60) as response, bundle.open("wb") as output:
            while chunk := response.read(1024 * 1024):
                output.write(chunk)
                # Alpine 3.23.2 aarch64 netboot includes 402 MiB of kernel and module archives.
                if output.tell() > 416 * 1024 * 1024:
                    raise RuntimeError("Unexpected netboot archive size")
        with bundle.open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != SHA256:
                raise RuntimeError("Netboot archive checksum mismatch")
        with tarfile.open(bundle, "r:gz") as archive:
            parts = [("vmlinuz", "kernel"), ("initramfs", "initrd")]
            if docker:
                parts.append(("modloop", "modules"))
            for prefix, target in parts:
                member, = [m for m in archive if m.isfile() and Path(m.name).name == prefix + "-lts"]
                (work / target).write_bytes(archive.extractfile(member).read())
        marker = "wpmmcc-boot-" + secrets.token_hex(12)
        init = f"""#!/bin/sh
set -eu
test "$(/bin/busybox uname -m)" = aarch64
echo {marker}
/bin/busybox poweroff -f
"""
        extra = b""
        devices = ["-nic", "none"]
        qemu_env = os.environ.copy()
        qemu_env["PATH"] = (
            f"{qemu.parent}{os.pathsep}{args.msys_root / 'usr' / 'bin'}"
            f"{os.pathsep}{qemu_env.get('PATH', '')}"
        )
        if docker:
            with urllib.request.urlopen(ROOT_URL, timeout=60) as response:
                root = response.read(8 * 1024 * 1024)
            if hashlib.sha256(root).hexdigest() != ROOT_SHA:
                raise RuntimeError("ARM rootfs checksum mismatch")
            extra = entry(b"root.tar.gz", root)
            init = Path(__file__).with_name("ci-arm64-docker.sh").read_text(encoding="utf-8").replace("@MARKER@", marker)
            devices = ["-drive", "file=modules,format=raw,readonly=on,if=none,id=modules",
                       "-device", "virtio-blk-device,drive=modules,serial=modules",
                       *image_disks(work),
                       "-netdev", "user,id=out,ipv6=off", "-device", "virtio-net-device,netdev=out"]
            init = init.replace("@DELIVERY@", "1" if mode == "delivery" else "0")
            if mode == "delivery":
                subprocess.run([qemu.with_name("qemu-img.exe"), "create", "-f", "qcow2",
                                "delivery.qcow2", "12G"], cwd=work, env=qemu_env, check=True, timeout=30)
                devices.extend(["-drive", "file=delivery.qcow2,format=qcow2,if=none,id=delivery",
                                "-device", "virtio-blk-device,drive=delivery,serial=delivery"])
        with (package_source() if docker else contextlib.nullcontext()) as server:
            if docker:
                init = init.replace("@REPO@", f"http://10.0.2.2:{server.server_port}").replace("@TOKEN@", server.token)
                network = devices[devices.index("user,id=out,ipv6=off")]
                network += f",hostfwd=tcp:127.0.0.1:{server.fixture_port}-10.0.2.15:18081"
                if mode in ("portal", "delivery"):
                    network += f",hostfwd=tcp:127.0.0.1:{server.docker_port}-10.0.2.15:2375"
                    for port in server.published_ports:
                        network += f",hostfwd=tcp:127.0.0.1:{port}-10.0.2.15:{port}"
                    init = init.replace("@CONTROL@", control_block(server))
                    server.native_action = lambda engine_id: native_checks(server, args, mode, engine_id)
                else:
                    init = init.replace("@CONTROL@", "")
                devices[devices.index("user,id=out,ipv6=off")] = network
                init = init.replace("@REPO@", f"http://10.0.2.2:{server.server_port}")
            with (work / "initrd").open("ab") as stream:
                stream.write(bytes(-stream.tell() % 4))
                stream.write(extra + entry(b"ci-init", init.encode()) + entry(b"TRAILER!!!", b""))
            result = subprocess.run(
                [qemu, "-machine", "virt,accel=tcg", "-cpu", "max", "-m", "4096" if docker else "1024",
                 "-smp", "2" if mode == "delivery" else "1",
                 "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
                 *devices, "-rtc", "base=utc", "-no-reboot", "-kernel", "kernel", "-initrd", "initrd",
                 "-append", "console=ttyAMA0 rdinit=/ci-init panic=1"],
                cwd=work, env=qemu_env, stdin=subprocess.DEVNULL, capture_output=True,
                timeout=3600 if mode in ("portal", "delivery") else 900 if docker else 240,
            )
        lines = result.stdout.splitlines()
        for line in lines:
            if re.fullmatch(rb"stage:[a-z-]{1,41}|(?:guest|init)-exit:[0-9]{1,3}", line):
                print(line.decode("ascii"))
        required = [marker.encode()]
        if docker:
            required.extend([b"stage:daemon-stopped", b"guest-exit:0", b"init-exit:0"])
        if mode in ("portal", "delivery"):
            required.append(b"stage:native-cleanup-check")
        if mode == "delivery":
            required.extend([b"stage:fixture-exec", b"stage:delivery-unmounted"])
        native_error = server.native_error if docker else None
        if result.returncode or not all(item in lines for item in required) or native_error:
            output = (result.stdout.rsplit(b"stage:", 1)[-1] + result.stderr).lower()
            hints = ("dns", "temporary error", "network unreachable", "bad address", "certificate",
                     "connection refused", "permission denied", "no such package", "no such file",
                     "unable to select packages", "untrusted signature", "no space left", "not found",
                     "operation not permitted", "failed to start daemon", "failed to mount", "timeout",
                     "read-only file system", "not supported", "unable to lock", "cannot connect",
                     "switch_root", "setns", "exec failed", "runc", "cgroup", "namespace", "/proc/",
                     "/dev/fd", "/dev/pts", "chdir", "executable file", "mountpoint")
            print("Guest diagnostics:", [hint for hint in hints if hint.encode() in output])
            for line in lines:
                if re.fullmatch(rb"(?:tmpfs|/dev/vd[a-z]|/delivery)\s+[\d.KMGT\s]+%\s+/(?:var/lib)?", line):
                    print("Guest storage:", line.decode("ascii"))
            detail = f"; native={native_error}" if native_error else ""
            raise RuntimeError(f"ARM64 guest probe incomplete: exit={result.returncode}, "
                               f"kernel_started={b'Linux version' in result.stdout}, "
                               f"init_started={b'Run /ci-init' in result.stdout}{detail}")
        if docker:
            if not server.verified:
                raise RuntimeError("Missing Windows IPv4 loopback fixture verification")
            print("[PASS] Windows ARM64 loopback returned the exact container HTTP response")
            print("[PASS] ARM64 QEMU Docker, Compose scratch build, execution, cleanup and shutdown")
            if mode == "portal":
                print("[PASS] Native Windows ARM64 Portal used the same-host QEMU Docker engine")
            elif mode == "delivery":
                print("[PASS] Native Windows ARM64 Beginner verified both real QEMU Compose deliveries")
        else:
            print("[PASS] Native Windows ARM64 QEMU booted and stopped offline aarch64 Linux; Docker not tested")


if __name__ == "__main__":
    main()
