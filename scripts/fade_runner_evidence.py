"""Evidence & R20 gate helpers for single-host/runner verification, never a six-platform verdict."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def require(condition: bool, detail: str) -> None:
    if not condition:
        raise RuntimeError(detail)


def command(*args: str, timeout: int = 40) -> str:
    return subprocess.run(args, capture_output=True, text=True, check=True, timeout=timeout).stdout.strip()


def host_platform_slug() -> str:
    system = {"Windows": "windows", "Darwin": "macos", "Linux": "linux"}.get(
        platform.system(), platform.system().lower()
    )
    machine = platform.machine().lower()
    arch = {
        "amd64": "x64",
        "x86_64": "x64",
        "aarch64": "arm64",
        "arm64": "arm64",
    }.get(machine, machine)
    return f"{system}-{arch}"


def git_head_sha(root: Path) -> str:
    return command("git", "-C", str(root), "rev-parse", "HEAD")


def runner_identity(root: Path, *, allow_local: bool = False) -> dict[str, Any]:
    require(__debug__, "optimized Python disables mandatory regression assertions")
    sha = git_head_sha(root)
    plat = host_platform_slug()
    system, arch = plat.split("-", 1)
    is_gh = (
        os.getenv("GITHUB_ACTIONS") == "true"
        and os.getenv("RUNNER_ENVIRONMENT") == "github-hosted"
    )
    if not is_gh:
        if not allow_local and os.getenv("WPMMCC_ALLOW_LOCAL_EVIDENCE", "") != "1":
            raise RuntimeError("BLOCKED: only GitHub-hosted runners may run these checks")
        return {
            "git_sha": sha,
            "sha": sha,
            "platform": plat,
            "runner_environment": "local-workstation",
            "github_hosted": False,
            "scope": "targeted_regression",
            "business_acceptance": False,
        }

    require(sha == os.environ["GITHUB_SHA"], "checkout SHA differs from the workflow candidate")
    require(
        os.environ["RUNNER_OS"].lower() == system
        and os.environ["RUNNER_ARCH"].lower() == arch,
        "runner OS/architecture does not match the executing process",
    )
    return {
        "git_sha": sha,
        "sha": sha,
        "platform": plat,
        "runner_environment": "github-hosted",
        "github_hosted": True,
        "run_id": os.environ["GITHUB_RUN_ID"],
        "attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "job": os.environ["GITHUB_JOB"],
        "log": (
            f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}"
            f"/actions/runs/{os.environ['GITHUB_RUN_ID']}"
        ),
        "scope": "targeted_regression",
        "business_acceptance": False,
    }


def artifact(path: Path) -> dict[str, Any]:
    digest = hashlib.sha256()
    with path.open("rb") as binary:
        for chunk in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(chunk)
    return {"name": path.name, "path": str(path), "sha256": digest.hexdigest()}


def probe_local_docker() -> tuple[bool, str | None, dict[str, str]]:
    if not shutil.which("docker"):
        return False, "BLOCKED: docker CLI is not installed on PATH", {}
    try:
        endpoint = os.getenv("DOCKER_HOST") or command(
            "docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}", timeout=10
        )
        if not endpoint.startswith(("unix://", "npipe://")):
            return False, f"BLOCKED: remote Docker ({endpoint}) is not local runner evidence", {}
        compose_ver = command("docker", "compose", "version", "--short", timeout=10)
        major_str = compose_ver.lstrip("v").split(".", 1)[0]
        if not major_str.isdigit() or int(major_str) < 2:
            return False, f"BLOCKED: Docker Compose v2+ required (found {compose_ver})", {}
        daemon_id = command("docker", "info", "--format", "{{.ID}}", timeout=10)
        return True, None, {"endpoint": endpoint, "compose_version": compose_ver, "daemon_id": daemon_id}
    except Exception as exc:
        return False, f"BLOCKED: local Docker daemon unavailable ({exc})", {}


def local_docker() -> None:
    ok, reason, _ = probe_local_docker()
    require(ok, reason or "BLOCKED: local Docker unavailable")


def _resolve_bin(name: str) -> Path | None:
    hit = shutil.which(name)
    if hit:
        return Path(hit)
    for extra in (
        Path.home() / ".local" / "bin" / name,
        Path("/opt/homebrew/bin") / name,
        Path("/usr/local/bin") / name,
    ):
        if extra.is_file() and os.access(extra, os.X_OK):
            return extra
    return None


def _is_cursor_shim(path: Path) -> bool:
    try:
        if path.stat().st_size > 8192:
            return False
        raw = path.read_text(encoding="utf-8", errors="ignore")
        return raw.startswith("#!") and (
            "No Cursor IDE installation found" in raw
            or ("find_cursor" in raw and "cursor-agent" in raw)
        )
    except OSError:
        return False


def _strip_jsonc(raw: str) -> str:
    out: list[str] = []
    i = 0
    n = len(raw)
    in_str = False
    escape = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    no_comments = "".join(out)
    import re
    return re.sub(r",(\s*[}\]])", r"\1", no_comments)


def _load_jsonc(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(_strip_jsonc(path.read_text(encoding="utf-8")))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _has_factory_custom_models(path: Path) -> bool:
    data = _load_jsonc(path)
    if not data:
        return False
    models = data.get("customModels")
    if not isinstance(models, list):
        return False
    return any(
        isinstance(m, dict)
        and str(m.get("baseUrl", "")).strip()
        and str(m.get("model", "")).strip()
        for m in models
    )


def _has_claude_settings_auth(path: Path) -> bool:
    data = _load_jsonc(path)
    if not data:
        return False
    env_obj = data.get("env")
    if isinstance(env_obj, dict) and (
        str(env_obj.get("ANTHROPIC_API_KEY", "")).strip()
        or str(env_obj.get("ANTHROPIC_AUTH_TOKEN", "")).strip()
    ):
        return True
    return bool(str(data.get("apiKeyHelper", "")).strip())


def _has_codex_custom_provider_auth(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        import tomllib
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        mp = data.get("model_providers")
        return isinstance(mp, dict) and len(mp) > 0
    except Exception:
        return False


def _has_opencode_provider_auth(path: Path) -> bool:
    data = _load_jsonc(path)
    if not data:
        return False
    prov = data.get("provider")
    return isinstance(prov, dict) and len(prov) > 0


def probe_external_agent_clis() -> list[dict[str, Any]]:
    """Probe real local external Agent CLIs, separating version presence from ready execution."""
    home = Path.home()
    specs = [
        ("antigravity", "agy"),
        ("factory-droid", "droid"),
        ("grok", "grok"),
        ("cursor", "cursor"),
        ("claude-code", "claude"),
        ("codex", "codex"),
        ("opencode", "opencode"),
    ]
    results: list[dict[str, Any]] = []
    for agent_id, binary in specs:
        p = _resolve_bin(binary)
        if p is None:
            results.append({
                "agent_id": agent_id,
                "binary": binary,
                "installed": False,
                "version": None,
                "task_execution_supported": False,
                "status": "blocked",
                "blocked_reason": f"CLI binary `{binary}` is not installed on this host",
            })
            continue

        if agent_id == "cursor" and _is_cursor_shim(p) and not Path("/Applications/Cursor.app").exists():
            results.append({
                "agent_id": agent_id,
                "binary": str(p),
                "installed": False,
                "version": None,
                "is_wrapper_shim": True,
                "task_execution_supported": False,
                "status": "blocked",
                "blocked_reason": "cursor CLI is a 1.3KB wrapper script and Cursor IDE is not installed",
            })
            continue

        ver = None
        try:
            ver = subprocess.run(
                [str(p), "--version"],
                capture_output=True,
                text=True,
                timeout=8,
            ).stdout.strip().splitlines()[0]
        except Exception:
            ver = None

        auth_ok = False
        blocked_reason = None
        if agent_id == "antigravity":
            has_env = any(os.getenv(k, "").strip() for k in ("ANTIGRAVITY_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"))
            has_state = (home / ".gemini" / "antigravity-cli" / "settings.json").is_file() and (
                home / ".gemini" / "antigravity-cli" / "installation_id"
            ).is_file()
            auth_ok = bool(ver) and (has_env or has_state)
            if not auth_ok:
                blocked_reason = "agy CLI missing login state or API key"
        elif agent_id == "factory-droid":
            auth_ok = (
                bool(os.getenv("FACTORY_API_KEY", "").strip())
                or (home / ".factory" / "auth.json").is_file()
                or (home / ".factory" / "credentials.json").is_file()
                or _has_factory_custom_models(home / ".factory" / "settings.json")
            )
            if not auth_ok:
                blocked_reason = "droid CLI missing FACTORY_API_KEY, auth.json, or ~/.factory/settings.json customModels"
        elif agent_id == "grok":
            if os.getenv("XAI_API_KEY", "").strip() or os.getenv("GROK_API_KEY", "").strip():
                auth_ok = True
            else:
                try:
                    w = subprocess.run([str(p), "whoami"], capture_output=True, text=True, timeout=6)
                    combined = f"{w.stdout}\n{w.stderr}".lower()
                    auth_ok = w.returncode == 0 and "not logged in" not in combined and "not signed in" not in combined
                except Exception:
                    auth_ok = False
                if not auth_ok:
                    blocked_reason = "grok CLI is installed but not logged in (`grok whoami`: Not logged in)"
        elif agent_id == "claude-code":
            auth_ok = (
                bool(os.getenv("ANTHROPIC_API_KEY", "").strip())
                or (home / ".claude" / ".credentials.json").is_file()
                or _has_claude_settings_auth(home / ".claude" / "settings.json")
            )
            if not auth_ok:
                blocked_reason = "claude CLI missing ANTHROPIC_API_KEY, credentials, or ~/.claude/settings.json env/apiKeyHelper"
        elif agent_id == "codex":
            auth_ok = (
                bool(os.getenv("OPENAI_API_KEY", "").strip())
                or bool(os.getenv("CODEX_API_KEY", "").strip())
                or (home / ".codex" / "auth.json").is_file()
                or _has_codex_custom_provider_auth(home / ".codex" / "config.toml")
            )
            if not auth_ok:
                blocked_reason = "codex CLI missing OPENAI_API_KEY, ~/.codex/auth.json, or ~/.codex/config.toml model_providers"
        elif agent_id == "opencode":
            auth_ok = (
                bool(os.getenv("OPENAI_API_KEY", "").strip())
                or bool(os.getenv("ANTHROPIC_API_KEY", "").strip())
                or bool(os.getenv("OPENROUTER_API_KEY", "").strip())
                or (home / ".local" / "share" / "opencode" / "auth.json").is_file()
                or _has_opencode_provider_auth(home / ".config" / "opencode" / "opencode.jsonc")
                or _has_opencode_provider_auth(home / ".config" / "opencode" / "opencode.json")
            )
            if not auth_ok:
                blocked_reason = "opencode CLI missing provider config (~/.config/opencode/opencode.jsonc|json) or API key"

        results.append({
            "agent_id": agent_id,
            "binary": str(p),
            "installed": True,
            "version": ver,
            "task_execution_supported": auth_ok,
            "status": "ready" if auth_ok else "blocked",
            "blocked_reason": blocked_reason,
        })
    return results


def build_r20_evidence_report(
    *,
    schema: str,
    root: Path,
    runner: dict[str, Any],
    checks: list[dict[str, Any]],
    artifact_paths: list[str],
    container_ids: list[str],
    business_urls: list[str],
    log_excerpts: list[str],
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an R20-compliant evidence report strictly separating mock_regression vs real_acceptance."""
    mock_checks = [c for c in checks if c.get("category") == "mock_regression" or c.get("uses_mock")]
    real_checks = [c for c in checks if c not in mock_checks]
    blocked_items = [
        {
            "id": c.get("id", "unknown"),
            "status": "blocked",
            "blocked_reason": c.get("blocked_reason") or c.get("detail") or "Missing external prerequisite",
        }
        for c in checks
        if str(c.get("status", "")).lower() == "blocked"
    ]
    uses_mock = any(bool(c.get("uses_mock")) for c in checks)
    payload: dict[str, Any] = {
        "schema": schema,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "git_sha": runner.get("git_sha") or git_head_sha(root),
        "platform": runner.get("platform") or host_platform_slug(),
        "runner": runner,
        "artifact_paths": sorted(set(artifact_paths)),
        "container_ids": sorted(set(cid for cid in container_ids if cid)),
        "business_urls": sorted(set(u for u in business_urls if u)),
        "log_excerpts": [line[:500] for line in log_excerpts if line][:50],
        "mock_regression": {
            "checks_total": len(mock_checks),
            "checks_passed": sum(1 for c in mock_checks if str(c.get("status", "")).upper() == "PASS"),
            "checks_blocked": sum(1 for c in mock_checks if str(c.get("status", "")).lower() == "blocked"),
            "checks": mock_checks,
        },
        "real_acceptance": {
            "checks_total": len(real_checks),
            "checks_passed": sum(1 for c in real_checks if str(c.get("status", "")).upper() == "PASS"),
            "checks_blocked": sum(1 for c in real_checks if str(c.get("status", "")).lower() == "blocked"),
            "checks_failed": sum(1 for c in real_checks if str(c.get("status", "")).upper() == "FAIL"),
            "uses_mock_services_or_mock_agent": False,
            "checks": real_checks,
        },
        "blocked_items": blocked_items,
        "uses_mock_services": uses_mock,
        "checks_total": len(checks),
        "checks_passed": sum(1 for c in checks if str(c.get("status", "")).upper() == "PASS"),
        "checks_blocked": len(blocked_items),
        "results": checks,
    }
    if extra:
        payload.update(extra)
    return payload


def verify_compose(deployment: dict, service: str, port: int) -> dict:
    cid = deployment["container_id"]
    require(
        deployment["driver_kind"] == "docker_compose"
        and deployment["target_host_id"] == "local"
        and re.fullmatch("[0-9a-f]{12,64}", cid or "") is not None,
        "expected a real local Compose container",
    )
    fmt = '{{.Id}}|{{.State.Running}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}'
    full_id, running, project, observed = command("docker", "inspect", "--format", fmt, cid).split("|")
    require(
        full_id.startswith(cid)
        and running == "true"
        and observed == service
        and project.startswith("wpmmcc-"),
        "Compose identity or running state mismatch",
    )
    inner = "80/tcp" if service == "wordpress" else "5678/tcp"
    require(
        f"127.0.0.1:{port}" in command("docker", "port", cid, inner).splitlines(),
        "port belongs to another service",
    )
    volumes = command("docker", "volume", "ls", "--format", "{{.Name}}").splitlines()
    expected = {
        f"{project}_{name}"
        for name in (["wp_content", "mariadb_data"] if service == "wordpress" else ["n8n_data"])
    }
    require(
        expected == set(deployment["attached_volume_ids"]) and expected.issubset(volumes),
        "required application volumes are missing",
    )
    if service == "wordpress":
        db = command(
            "docker",
            "ps",
            "--filter",
            f"label=com.docker.compose.project={project}",
            "--filter",
            "label=com.docker.compose.service=mariadb",
            "--quiet",
            "--no-trunc",
        )
        require(re.fullmatch("[a-f0-9]{64}", db) is not None, "missing unique running MariaDB container")
    path = "/wp-login.php" if service == "wordpress" else "/healthz"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = f"http://127.0.0.1:{port}{path}"
    with opener.open(url, timeout=10) as response:
        body = response.read(1024 * 1024)
        require(
            response.status == 200 and response.url.startswith(f"http://127.0.0.1:{port}/"),
            "unexpected service URL",
        )
        if service == "wordpress":
            require(
                b"loginform" in body or ("/wp-admin/install.php" in response.url and b"WordPress" in body),
                "missing WordPress login or installation form",
            )
        else:
            require(json.loads(body).get("status") == "ok", "n8n did not report healthy")
    return {
        "container_id": full_id,
        "project": project,
        "volumes": sorted(expected),
        "service": service,
        "port": port,
        "url": url,
    }


def verify_down(observation: dict) -> None:
    project = observation["project"]
    require(
        not command(
            "docker", "ps", "--all", "--quiet", "--filter", f"label=com.docker.compose.project={project}"
        ),
        "Compose containers remain after uninstall",
    )
    volumes = command("docker", "volume", "ls", "--format", "{{.Name}}").splitlines()
    require(set(observation["volumes"]).issubset(volumes), "uninstall removed retained data")
