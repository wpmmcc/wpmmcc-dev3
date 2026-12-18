"""Verify local WSL2 boot on hosted Windows, optionally with Docker on x64."""

import argparse
import gzip
import hashlib
import json
import os
import pathlib
import platform
import re
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid

ALPINE_VERSION = "3.23.2"
ROOTFS_SHA256 = {
    "x86_64": "b50bf42e519420ca2be48dd0efa22aa087c708d0602b67d413406533bef9dab5",
    "aarch64": "0a6c278a906bb7dc1c14f3dae426b4494280cdc421697977459bd37f91287d09",
}
ERROR_CODE = re.compile(r"\b(?:WSL_E_[A-Z0-9_]+|HCS_E_[A-Z0-9_]+|0x[0-9A-Fa-f]{8})\b")
KERNEL_RELEASE = re.compile(r"[0-9][0-9A-Za-z.+_-]*-microsoft-standard-WSL2[0-9A-Za-z.+_-]*")
VERSION = re.compile(r"v?([0-9]{1,3})\.[0-9]{1,3}\.[0-9]{1,3}")
DOCKER_DIR = "/tmp/wpmmcc-ci-docker"
FIXTURE = b"""\
umask 077
base=/tmp/wpmmcc-ci-docker
project="$base/project"
mkdir "$base"
mkdir -p "$base/home" "$base/client" "$project/root/bin" "$project/root/lib" "$project/root/www"
chmod 755 "$project/root" "$project/root/bin" "$project/root/lib" "$project/root/www"
printf '%s' "$1" > "$project/root/www/$1"
chmod 644 "$project/root/www/$1"
cat > "$base/repositories" <<'EOF'
https://dl-cdn.alpinelinux.org/alpine/v3.23/main
https://dl-cdn.alpinelinux.org/alpine/v3.23/community
EOF
printf '{}\\n' > "$base/daemon.json"
cat > "$project/Dockerfile" <<'EOF'
FROM scratch
COPY root/ /
USER 65534:65534
CMD ["/bin/busybox", "httpd", "-f", "-p", "8080", "-h", "/www"]
EOF
cat > "$project/compose.yaml" <<EOF
services:
  fixture:
    build:
      context: .
      network: none
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    ports:
      - target: 8080
        host_ip: "127.0.0.1"
        protocol: tcp
networks:
  default:
    driver_opts:
      com.docker.network.bridge.name: "$2"
      com.docker.network.bridge.enable_ip_masquerade: "false"
EOF
"""
STOP_DAEMON = b"""\
pid=$(cat /tmp/wpmmcc-ci-docker/dockerd.pid)
case "$pid" in ''|*[!0-9]*|0|1) exit 1;; esac
[ "$(readlink "/proc/$pid/exe")" = /usr/bin/dockerd ]
kill -TERM "$pid"
"""


class Blocked(RuntimeError):
    pass


def decode(raw: bytes) -> str:
    return raw.decode("utf-16-le" if b"\x00" in raw else "utf-8", errors="replace").strip("\ufeff \r\n")


def command(wsl: str, stage: str, *args: str, timeout: float = 75, payload: bytes | None = None) -> str:
    try:
        result = subprocess.run([wsl, *args], input=payload, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise Blocked(f"{stage}: WSL command timed out") from None
    except OSError:
        raise Blocked(f"{stage}: could not launch wsl.exe") from None
    output = decode(result.stdout)
    if result.returncode:
        message = output + "\n" + decode(result.stderr)
        codes = sorted({code[:48] for code in ERROR_CODE.findall(message)})[:4]
        if not codes:
            hints = ("virtualization", "virtual machine platform", "not supported", "not installed",
                     "access is denied", "not enabled", "not found", "requires an update", "invalid argument")
            codes = [hint for hint in hints if hint in message.lower()][:3]
        raise Blocked(f"{stage}: exit {result.returncode}, codes: {', '.join(codes) or 'none'}")
    return output


def download_rootfs(arch: str, directory: pathlib.Path) -> pathlib.Path:
    branch = ALPINE_VERSION.rsplit(".", 1)[0]
    url = (f"https://dl-cdn.alpinelinux.org/alpine/v{branch}/releases/{arch}/"
           f"alpine-minirootfs-{ALPINE_VERSION}-{arch}.tar.gz")
    with urllib.request.urlopen(url, timeout=30) as response:
        compressed = response.read(8 * 1024 * 1024)
    if hashlib.sha256(compressed).hexdigest() != ROOTFS_SHA256[arch]:
        raise Blocked("downloaded Linux rootfs did not match the pinned SHA-256")
    archive = directory / "rootfs.tar"
    archive.write_bytes(gzip.decompress(compressed))
    return archive


def check_compose_config(config: str) -> None:
    try:
        services = json.loads(config)["services"]
        port, = services["fixture"]["ports"]
        if (set(services) == {"fixture"} and port["host_ip"] == "127.0.0.1"
                and port["protocol"] == "tcp" and port["target"] == 8080):
            return
    except (ValueError, TypeError, KeyError):
        pass
    raise Blocked("check Compose configuration: expected exactly one IPv4 loopback port")


def fixture_port(bindings: str) -> int:
    try:
        ports = json.loads(bindings)
        entry, = ports["8080/tcp"]
        port = entry["HostPort"]
        if (set(ports) == {"8080/tcp"} and entry["HostIp"] == "127.0.0.1"
                and re.fullmatch("[0-9]{1,5}", port) and 0 < int(port) <= 65535):
            return int(port)
    except (ValueError, TypeError, KeyError):
        pass
    raise Blocked("inspect Compose bindings: expected exactly one IPv4 loopback port")


def windows_http(port: int, token: str) -> None:
    request = f"GET /{token} HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")
    expected = token.encode("ascii")
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        attempt = min(deadline, time.monotonic() + 2)
        try:
            # A direct IPv4 socket cannot use inherited proxy, discovery, or redirect settings.
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
                conn.settimeout(max(0.001, attempt - time.monotonic()))
                conn.connect(("127.0.0.1", port))
                conn.settimeout(max(0.001, attempt - time.monotonic()))
                conn.sendall(request)
                response = bytearray()
                while len(response) < 4096 and time.monotonic() < attempt:
                    conn.settimeout(max(0.001, attempt - time.monotonic()))
                    chunk = conn.recv(4096 - len(response))
                    if not chunk:
                        headers, sep, body = response.partition(b"\r\n\r\n")
                        status = headers.split(b"\r\n", 1)[0]
                        if sep and re.fullmatch(rb"HTTP/1\.[01] 200(?: .*)?", status) and body == expected:
                            return
                        break
                    response.extend(chunk)
        except OSError:
            pass
        time.sleep(0.25)
    raise Blocked("Windows loopback HTTP: did not receive the exact fixture response")


def native_portal(name: str, engine_id: str, args: list[str]) -> None:
    env = os.environ.copy()
    env.pop("DOCKER_CONTEXT", None)
    env["DOCKER_HOST"] = f"npipe:////./pipe/{name}"
    pipe = subprocess.Popen(["pwsh", "-NoProfile", "-NonInteractive", "-File",
                             str(pathlib.Path(__file__).with_name("ci-wsl-docker-pipe.ps1")), name],
                            stdin=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline and pipe.poll() is None:
            info = subprocess.run(["docker", "info", "--format", "{{.ID}}"], env=env,
                                  capture_output=True, text=True, timeout=15)
            if info.returncode == 0:
                if not engine_id or info.stdout.strip() != engine_id:
                    raise Blocked("Native Windows Docker did not reach the verified guest")
                break
            time.sleep(1)
        else:
            raise Blocked("Windows Docker pipe unavailable")
        print("[OK] Native Windows Docker and WSL engine IDs match", flush=True)
        for script, options, timeout in (("probe-ci-local-docker.py", [], 60),
                                         ("run-web-portal-browser-e2e.py", args, 1800)):
            result = subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name(script)), *options],
                                    env=env, timeout=timeout)
            if result.returncode:
                raise Blocked(f"{script} failed on Windows")
    finally:
        pipe.stdin.close()
        try:
            if pipe.wait(timeout=20):
                raise Blocked("Windows Docker pipe failed")
        except subprocess.TimeoutExpired:
            pipe.kill()
            pipe.wait(timeout=5)
            raise Blocked("Windows Docker pipe shutdown timed out") from None


def docker_probe(wsl: str, name: str, delivery: pathlib.Path | None = None,
                 portal: list[str] | None = None) -> None:
    token = uuid.uuid4().hex
    project = f"wpmmcc-{token}"
    scope = ("--distribution", name, "--user", "root", "--cd", "/", "--exec", "/usr/bin/env", "-i",
             "PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"HOME={DOCKER_DIR}/home")
    host = f"unix://{DOCKER_DIR}/docker.sock"

    def guest(stage: str, *args: str, **options) -> str:
        return command(wsl, stage, *scope, *args, **options)

    client = ("/usr/bin/docker", "--config", f"{DOCKER_DIR}/client", "--host", host)

    def docker(stage: str, *args: str, **options) -> str:
        return guest(stage, *client, *args, **options)

    def compose(stage: str, *args: str, **options) -> str:
        return docker(stage, "compose", "--project-name", project, "--file",
                      f"{DOCKER_DIR}/project/compose.yaml", *args, **options)

    # Minimal imported rootfs images may lack the wslinfo link to WSL's multicall init.
    mode = guest("read WSL networking mode", "/bin/sh", "-eu", "-c", """
        for tool in /usr/bin/wslinfo /usr/lib/wsl/wslinfo /usr/lib/wsl/lib/wslinfo; do
            if [ -x "$tool" ]; then exec "$tool" --networking-mode; fi
        done
        test -x /init
        dir=$(mktemp -d)
        ln -s /init "$dir/wslinfo"
        exec "$dir/wslinfo" --networking-mode
    """)
    if mode.lower() != "nat":
        raise Blocked("read WSL networking mode: expected NAT; will not change WSL settings")
    guest("prepare pinned BusyBox fixture", "/bin/sh", "-eu", "-s", "--", token, f"wp{token[:12]}", payload=FIXTURE)
    guest("install signed Alpine v3.23 Docker packages", "/sbin/apk", "add", "--no-cache",
          "--repositories-file", f"{DOCKER_DIR}/repositories", "docker-engine", "docker-cli", "docker-cli-compose",
          "docker-cli-buildx", "busybox-extras", timeout=150)
    # Alpine 3.23 ships httpd only in busybox-extras, not the rootfs BusyBox.
    guest("verify scratch httpd", "/bin/sh", "-eu", "-s", payload=b"""
        root=/tmp/wpmmcc-ci-docker/project/root
        cp -L /bin/busybox-extras "$root/bin/busybox"
        cp -L /lib/ld-musl-x86_64.so.1 "$root/lib/ld-musl-x86_64.so.1"
        chmod 755 "$root/bin/busybox" "$root/lib/ld-musl-x86_64.so.1"
        chroot "$root" /bin/busybox --list | grep -qx httpd
    """)
    print("[OK] Installed Docker packages from signed Alpine v3.23 repositories", flush=True)

    try:
        # Use the loopback userland proxy without touching shared WSL forwarding or firewall policy.
        process = subprocess.Popen(
            [wsl, *scope, "/usr/bin/dockerd", "--config-file", f"{DOCKER_DIR}/daemon.json", "--host", host,
             "--pidfile", f"{DOCKER_DIR}/dockerd.pid", "--data-root", f"{DOCKER_DIR}/data",
             "--exec-root", f"{DOCKER_DIR}/exec", "--bridge=none", "--iptables=false", "--ip6tables=false",
             "--ip-forward=false", "--ip-masq=false", "--userland-proxy=true"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except OSError:
        raise Blocked("start Docker Engine: could not start scoped WSL process") from None

    touched_project = False
    verified = False
    try:
        deadline = time.monotonic() + 30
        while True:
            if process.poll() is not None:
                raise Blocked(f"start Docker Engine: scoped process exited ({process.returncode})")
            try:
                engine = docker("read Docker Engine version", "version", "--format", "{{.Server.Version}}",
                                timeout=max(0.001, min(5, deadline - time.monotonic())))
                break
            except Blocked:
                if time.monotonic() >= deadline:
                    raise Blocked("start Docker Engine: guest Unix socket did not become ready") from None
                time.sleep(0.5)

        version = VERSION.fullmatch(engine)
        if not version or int(version[1]) < 28:
            raise Blocked("verify Docker Engine version: expected a stable release >= 28 for loopback isolation")
        if docker("verify Docker Engine platform", "info", "--format", "{{.OSType}}/{{.Architecture}}") != "linux/x86_64":
            raise Blocked("verify Docker Engine platform: expected linux/x86_64")
        plugin = docker("verify Docker Compose plugin", "compose", "version", "--short")
        if not VERSION.fullmatch(plugin):
            raise Blocked("verify Docker Compose plugin: expected a stable Compose version")
        print(f"[OK] Docker Engine {engine} (linux/x86_64); Docker Compose {plugin}", flush=True)

        check_compose_config(compose("check Compose configuration", "config", "--format", "json"))
        touched_project = True
        compose("build pinned scratch fixture", "build", timeout=120)
        compose("start loopback fixture", "up", "--detach", "--no-build", "--pull", "never")
        container = compose("identify Compose fixture", "ps", "--quiet", "--no-trunc", "fixture")
        if not re.fullmatch(r"[0-9a-f]{64}", container):
            raise Blocked("identify Compose fixture: expected a single running container")
        port = fixture_port(docker("inspect Compose bindings", "inspect", "--format",
                                   "{{json .NetworkSettings.Ports}}", container))
        windows_http(port, token)
        print("[OK] Compose fixture responded on Windows IPv4 loopback", flush=True)
        verified = True
        if portal is not None:
            native_portal(name, docker("identify guest engine", "info", "--format", "{{.ID}}"), portal)
        if delivery is not None:
            def delivery_command(directory: pathlib.Path) -> list[str]:
                # wsl.exe translates an absolute Windows --cd path before exec.
                return [wsl, "--distribution", name, "--user", "root", "--cd", str(directory.resolve()),
                        "--exec", "/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                        f"HOME={DOCKER_DIR}/home", *client]

            beginner = runpy.run_path(str(pathlib.Path(__file__).with_name("verify-beginner-workflow-e2e.py")))
            if beginner["main"](["--bin-dir", str(delivery), "--profile", f"wsl-{token[:12]}",
                                 "--with-containers"], guest_docker=delivery_command):
                raise Blocked("Windows Beginner delivery failed")
    finally:
        try:
            if touched_project:
                try:
                    compose("remove Compose fixture", "down", "--timeout", "5", "--remove-orphans", "--volumes",
                            "--rmi", "local", timeout=25)
                finally:
                    label = f"label=com.docker.compose.project={project}"
                    remaining = [
                        docker("check Compose containers removed", "ps", "--all", "--quiet", "--filter", label, timeout=10),
                        docker("check Compose networks removed", "network", "ls", "--quiet", "--filter", label, timeout=10),
                    ]
                    if any(remaining):
                        raise Blocked("check Compose cleanup: project containers or networks remain")
        finally:
            if process.poll() is None:
                try:
                    guest("stop scoped Docker Engine", "/bin/sh", "-eu", "-s", payload=STOP_DAEMON, timeout=10)
                    if process.wait(timeout=15) != 0:
                        raise Blocked("stop scoped Docker Engine: daemon exited unsuccessfully")
                except subprocess.TimeoutExpired:
                    raise Blocked("stop scoped Docker Engine: daemon did not exit") from None
                finally:
                    if process.poll() is None:
                        try:
                            process.kill()
                            process.wait(timeout=5)
                        except (OSError, subprocess.TimeoutExpired):
                            raise Blocked("stop scoped Docker Engine: could not reap WSL process") from None
            elif verified:
                raise Blocked("stop scoped Docker Engine: daemon exited before orderly shutdown")


def probe(wsl: str, arch: str, directory: pathlib.Path, *, docker: bool = False,
          delivery: pathlib.Path | None = None, portal: list[str] | None = None) -> str:
    if docker and arch != "x86_64":
        raise Blocked("Docker pilot supports only x86_64 Windows runners")
    archive = download_rootfs(arch, directory)
    name = f"wpmmcc-ci-wsl2-{uuid.uuid4().hex}"
    guest = directory / "guest"
    guest.mkdir()
    imported = False
    try:
        command(wsl, "import WSL2 guest", "--import", name, str(guest), str(archive), "--version", "2")
        imported = True
        machine = command(wsl, "boot WSL2 guest", "--distribution", name, "--exec", "/bin/busybox", "uname", "-m")
        kernel = command(wsl, "read WSL2 kernel", "--distribution", name, "--exec", "/bin/busybox", "uname", "-r")
        if machine != arch or not KERNEL_RELEASE.fullmatch(kernel):
            raise Blocked("booted guest did not report the matching architecture and a WSL2 kernel")
        if docker:
            docker_probe(wsl, name, delivery, portal)
        return kernel
    finally:
        try:
            command(wsl, "unregister temporary guest", "--unregister", name)
        except Blocked as error:
            if imported or "WSL_E_DISTRO_NOT_FOUND" not in str(error):
                print(f"[BLOCKED] {error}", flush=True)
            if imported:
                raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("architecture", choices=ROOTFS_SHA256)
    parser.add_argument("--docker", action="store_true", help="also verify Docker, Compose, and Windows loopback (x86_64 only)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--delivery-bin-dir", type=pathlib.Path, help="run native Windows Beginner in the verified guest lifetime")
    mode.add_argument("--portal", nargs=argparse.REMAINDER, help="run Windows Portal against the guest engine")
    args = parser.parse_args()
    expected = args.architecture
    if args.portal is not None and (not args.docker or "--target-dir" not in args.portal
                                    or any(arg.startswith("--validation-fixtures") for arg in args.portal)):
        parser.error("--portal requires --docker and a native target directory without borrowed evidence")
    if args.delivery_bin_dir and not args.docker:
        parser.error("--delivery-bin-dir requires --docker")
    if args.docker and expected != "x86_64":
        parser.error("--docker requires x86_64")
    actual = {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(), platform.machine().lower())
    wsl = shutil.which("wsl.exe")
    if os.name != "nt" or actual != expected or not wsl:
        print("[BLOCKED] Windows runner architecture mismatch or wsl.exe unavailable")
        return 1
    try:
        with tempfile.TemporaryDirectory(prefix="wpmmcc-ci-wsl2-") as path:
            release = probe(wsl, expected, pathlib.Path(path), docker=args.docker,
                            delivery=args.delivery_bin_dir, portal=args.portal)
    except Blocked as error:
        print(f"[BLOCKED] {error}")
        return 1
    except (OSError, EOFError):
        print("[BLOCKED] Could not acquire or clean up the temporary Linux rootfs")
        return 1
    result = "Docker, Compose, and Windows loopback verified" if args.docker else "Docker not tested"
    print(f"[PASS] Local WSL2 guest booted ({expected}, {release}) and was unregistered; {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
