"""Install this hosted job's unsigned package and exercise its installed executables."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def install(bundle: Path, work: Path) -> Path:
    if sys.platform == "win32":
        setup, = bundle.glob("nsis/*-setup.exe")
        dest = work / "installed"
        subprocess.run([str(setup), "/S", f"/D={dest}"], check=True, timeout=240)
        return dest
    if sys.platform == "darwin":
        dmg, = bundle.glob("dmg/*.dmg")
        mount = work / "volume"
        subprocess.run(["hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", mount, dmg],
                       check=True, timeout=120)
        try:
            app, = mount.glob("*.app")
            dest = Path.home() / "Applications" / app.name
            dest.parent.mkdir(exist_ok=True)
            if dest.exists():
                raise RuntimeError("Refusing to overwrite an existing application")
            subprocess.run(["ditto", app, dest], check=True, timeout=120)
        finally:
            subprocess.run(["hdiutil", "detach", mount], check=True, timeout=60)
        return dest / "Contents" / "MacOS"
    if sys.platform == "linux":
        deb, = bundle.glob("deb/*.deb")
        subprocess.run(["sudo", "-n", "dpkg", "-i", deb], check=True, timeout=180)
        package = subprocess.check_output(["dpkg-deb", "--field", deb, "Package"], text=True).strip()
        files = subprocess.check_output(["dpkg-query", "--listfiles", package], text=True).splitlines()
        print("Installed commands:", [p for p in files if p.startswith("/usr/bin/")], flush=True)
        for name in ("wpmmcc-desktop", "wpmmcc-dev", "wpmmcc-dev-mcp"):
            if f"/usr/bin/{name}" not in files or not os.access(f"/usr/bin/{name}", os.X_OK):
                raise RuntimeError(f"Missing packaged executable: {name}")
        return Path("/usr/bin")
    raise RuntimeError("Unexpected hosted OS")


def main() -> None:
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise RuntimeError("Installation requires a disposable GitHub-hosted runner")
    work = Path(tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"]))
    installed = install(Path(sys.argv[1]).resolve() / "bundle", work)
    suffix = ".exe" if os.name == "nt" else ""
    for name, args in (
        ("wpmmcc-dev", ["--version"]),
        ("wpmmcc-dev-mcp", ["--self-check"]),
        ("wpmmcc-desktop", ["--profile", "ci-installed", "--smoke-test"]),
    ):
        result = subprocess.run([str(installed / (name + suffix)), *args], cwd=work, check=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=120)
        if name == "wpmmcc-desktop" and json.loads(result.stdout.splitlines()[-1]).get("ok") is not True:
            raise RuntimeError("Installed desktop smoke failed")
        print(f"[PASS] Installed {name} {args[-1]}", flush=True)


if __name__ == "__main__":
    main()
