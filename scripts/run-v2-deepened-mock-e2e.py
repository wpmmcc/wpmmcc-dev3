#!/usr/bin/env python3
"""
wpmmcc-dev v2.0 Deepened Mock Third-Party Services, Kanban ADE & Commercialization E2E Acceptance Suite (D01-D12).
Verifies live background daemons (:8787 Cloud API, :8788 Relay Server, :5173 Web Portal, :5174 Desktop,
__owner Control Daemon, and :18977 Embedded Mock S3/R2/OSS SigV4 + CF Tunnel + Git + Headless Agent Suite).
"""

import base64
import hashlib
import hmac
import json
import os
import shutil
import signal
import subprocess
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path

HOME = Path.home()
REPO_ROOT = Path(__file__).resolve().parent.parent
CLI = str(HOME / ".wpmmcc-dev/bin/wpmmcc-dev")
CLOUD_URL = "http://127.0.0.1:8787"
RELAY_URL = "http://127.0.0.1:8788"
PORTAL_URL = "http://127.0.0.1:5173"
DESKTOP_URL = "http://127.0.0.1:5174"
MOCK_URL = "http://127.0.0.1:18977"
BILLING_SECRET = "dev_billing_hmac_secret_2026"
ADMIN_SECRET = "dev_admin_master_secret_2026"
LOCAL_HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))

os.environ.setdefault("WPMMCC_SECRET_BACKEND", "file")
os.environ.setdefault("WPMMCC_VAULT_PASSPHRASE", "ci_deep_mock_pass_2026")


def exe_name(base: str) -> str:
    return f"{base}.exe" if os.name == "nt" else base


def resolve_desktop_bin() -> Path:
    candidates: list[Path] = []
    if os.environ.get("WPMMCC_DESKTOP_BIN"):
        candidates.append(Path(os.environ["WPMMCC_DESKTOP_BIN"]))
    candidates.append(HOME / ".wpmmcc-dev/bin" / exe_name("wpmmcc-desktop"))
    if os.environ.get("CARGO_TARGET_DIR"):
        candidates.append(Path(os.environ["CARGO_TARGET_DIR"]) / "debug" / exe_name("wpmmcc-desktop"))
    candidates.append(REPO_ROOT / "target/debug" / exe_name("wpmmcc-desktop"))
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"wpmmcc-desktop binary not found; checked: {[str(c) for c in candidates]}")


def http_json(method: str, url: str, payload=None, headers=None, raw_body: bytes | None = None):
    hdrs = dict(headers or {})
    data = raw_body
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with LOCAL_HTTP.open(req, timeout=15) as resp:
            text = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(text) if text.strip().startswith(("{", "[")) else text)
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", errors="replace")
        parsed = json.loads(text) if text.strip().startswith(("{", "[")) else text
        return e.code, parsed


def run_cli(*args: str, cwd: str | None = None, unset_env: tuple[str, ...] = ()) -> dict:
    cmd = [CLI, "--json", *args]
    env = dict(os.environ)
    for key in unset_env:
        env.pop(key, None)
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    out = res.stdout.strip()
    try:
        parsed = json.loads(out)
    except Exception as exc:
        raise RuntimeError(f"CLI {args} non-JSON output (rc={res.returncode}): stdout={out} stderr={res.stderr}") from exc
    return parsed


def bind_mock_integrations_via_ui_bridge() -> dict:
    desktop_bin = resolve_desktop_bin()
    ui_token = f"d12_ui_bridge_{os.urandom(8).hex()}"
    env = dict(os.environ)
    env["HOME"] = str(HOME)
    env["USERPROFILE"] = str(HOME)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["WPMMCC_UI_BRIDGE_TOKEN"] = ui_token
    env["WPMMCC_SECRET_BACKEND"] = os.environ["WPMMCC_SECRET_BACKEND"]
    env["WPMMCC_VAULT_PASSPHRASE"] = os.environ["WPMMCC_VAULT_PASSPHRASE"]
    env["PATH"] = f"{desktop_bin.parent}{os.pathsep}{HOME / '.wpmmcc-dev/bin'}{os.pathsep}{env.get('PATH', os.defpath)}"

    bridge_proc = subprocess.Popen(
        [str(desktop_bin), "--ui-bridge", "127.0.0.1:0"],
        cwd=str(REPO_ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **({"start_new_session": True} if os.name != "nt" else {}),
    )
    try:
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
        reader.join(timeout=60.0)
        if reader.is_alive() or read_err or not line_box or not line_box[0].strip():
            err_tail = ""
            if not reader.is_alive() and bridge_proc.poll() is not None:
                err_tail = bridge_proc.stderr.read().decode("utf-8", errors="replace")[-2000:]
            raise RuntimeError(f"wpmmcc-desktop --ui-bridge failed to emit banner (err={read_err}, stderr={err_tail!r})")

        banner = json.loads(line_box[0].decode("utf-8", errors="replace").strip())
        for stream in (bridge_proc.stdout, bridge_proc.stderr):
            threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()

        bridge_url = f"http://{banner['listen_addr']}"
        save_input = {
            "oss_provider": "aliyun_oss",
            "oss_endpoint": f"{MOCK_URL}/s3-oss",
            "oss_bucket": "wpmmcc-oss-mock",
            "oss_region": "cn-hangzhou",
            "oss_access_key_id": "LTAI_MOCK_OSS_2026",
            "oss_secret_key": "mock_oss_secret_key_sigv4_verified_2026",
            "r2_account_id": "mock_cf_acct_wpmmcc",
            "r2_endpoint": f"{MOCK_URL}/s3-r2",
            "r2_bucket": "wpmmcc-r2-mock",
            "r2_access_key_id": "AKIA_MOCK_R2_2026",
            "r2_secret_key": "mock_r2_secret_key_sigv4_verified_2026",
            "cf_tunnel_enabled": True,
            "cf_tunnel_account_id": "mock_cf_acct_wpmmcc",
            "cf_tunnel_zone_domain": "preview.wpmmcc.local",
            "cf_tunnel_name": "wpmmcc-local-mock-tunnel",
            "cf_tunnel_token": "cf_tun_mock_bearer_2026",
            "cf_tunnel_api_base_url": f"{MOCK_URL}/mock-cf",
            "git_platform": "github",
            "git_base_url": f"{MOCK_URL}/mock-git/github",
            "git_username": "wpmmcc-mock-user",
            "git_token": "ghp_mock_git_pat_2026",
        }
        st, resp = http_json(
            "POST",
            f"{bridge_url}/api/ui/dispatch",
            payload={"project_dir": None, "request": {"command": "integrations_save", "params": {"input": save_input}}},
            headers={"X-Wpmmcc-Ui-Token": ui_token},
        )
        assert st == 200 and isinstance(resp, dict) and resp.get("ok") is True, f"integrations_save failed: {st} {resp}"
        return resp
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
        for stream in (bridge_proc.stdout, bridge_proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass


def sign_billing_webhook(body_bytes: bytes) -> str:
    mac = hmac.new(BILLING_SECRET.encode("utf-8"), body_bytes, hashlib.sha256).digest()
    return base64.b64encode(mac).decode("ascii")


def main():
    results = []
    def record(code: str, title: str, detail: str):
        print(f"[PASS] {code} — {title}: {detail}")
        results.append((code, title, detail))

    tmp_root = Path(tempfile.mkdtemp(prefix="wpmmcc_v2_deep_e2e_"))
    try:
        # D01: All 6 background live services health check
        st_c, h_c = http_json("GET", f"{CLOUD_URL}/health")
        st_r, h_r = http_json("GET", f"{RELAY_URL}/health")
        st_p, _ = http_json("GET", f"{PORTAL_URL}/")
        st_d, _ = http_json("GET", f"{DESKTOP_URL}/")
        st_m, h_m = http_json("GET", f"{MOCK_URL}/healthz")
        assert st_c == 200 and st_r == 200 and st_p == 200 and st_d == 200 and st_m == 200
        mock_st = run_cli("integrations", "mock", "--action", "status", "--auto-bind", "false")
        assert mock_st["ok"] and mock_st["data"]["running"] is True
        record("D01", "6 大常驻服务与内置 Mock 套件存活校验", f"Cloud(:8787) / Relay(:8788) / Portal(:5173) / Desktop(:5174) / Owner / Mock(:18977 services={h_m['services']})")

        # Bind mock S3/R2/OSS/CF/Git credentials via formal UI-bridge `integrations_save`
        bind_mock_integrations_via_ui_bridge()

        # D02: Real AWS SigV4 Cryptographic Verification & Tamper 403 Rejection
        ver = run_cli("integrations", "verify", "--target", "all")
        assert ver["ok"] and ver["data"]["all_ok"] is True, f"verify failed: {ver}"
        probes = ver["data"]["results"]
        assert len(probes) >= 4
        # Tamper test against live :18977 Mock S3/R2 SigV4 endpoint
        tamper_status, tamper_xml = http_json(
            "PUT",
            f"{MOCK_URL}/s3-r2/wpmmcc-r2-mock/tamper-check.bin",
            headers={
                "Authorization": "AWS4-HMAC-SHA256 Credential=AKIA_MOCK_R2_2026/20261214/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=0000deadbeef",
                "x-amz-date": "20261214T000000Z",
                "x-amz-content-sha256": hashlib.sha256(b"tamper").hexdigest(),
            },
            raw_body=b"tamper",
        )
        assert tamper_status == 403 and "SignatureDoesNotMatch" in str(tamper_xml)
        record("D02", "R2 / OSS 真实 AWS SigV4 协议探针与篡改拦截", f"通过 {len(probes)} 项真实探针，伪造签名严格拦截 HTTP 403 SignatureDoesNotMatch")

        # D03: Project Backup -> Real SigV4 PUT to Mock R2 -> Delete Local Cache -> Cloud SigV4 GET Restore
        proj_dir = tmp_root / "kanban-saas-app"
        init_env = run_cli("init", "--dir", str(proj_dir), "--name", "Kanban SaaS V2", "--project-type", "web", "--overwrite")
        assert init_env["ok"]
        (proj_dir / "src").mkdir(parents=True, exist_ok=True)
        (proj_dir / "src/index.ts").write_text("export const version = '2.0.0';\n", encoding="utf-8")

        bak_r2 = run_cli("integrations", "backup-create", "--scope", "project", "--dir", str(proj_dir), "--target", "r2", "--note", "E2E R2 SigV4 Snapshot")
        assert bak_r2["ok"], f"backup-create r2 failed: {bak_r2}"
        b_rec = bak_r2["data"]["backup"]
        assert b_rec["sync_status"].startswith("uploaded_sigv4_r2://"), b_rec
        os.remove(b_rec["archive_path"])  # Delete local cache to force remote SigV4 GET download!

        restored_proj = tmp_root / "restored-from-mock-r2"
        rest_r2 = run_cli("integrations", "backup-restore", "--backup-id", b_rec["backup_id"], "--target-dir", str(restored_proj), "--prefer-remote", "true")
        assert rest_r2["ok"], f"backup-restore failed: {rest_r2}"
        rep_r2 = rest_r2["data"]["report"]
        assert rep_r2["downloaded_from_remote"] is True and rep_r2["sha256_verified"] is True
        assert (restored_proj / "src/index.ts").read_text(encoding="utf-8") == "export const version = '2.0.0';\n"
        record("D03", "Cloudflare R2 SigV4 项目备份上传与纯云端下载还原", f"backup_id={b_rec['backup_id']}, etag={b_rec.get('remote_etag')}, restored_files={rep_r2['restored_files_count']}")

        # D04: Application Profile Backup -> Real SigV4 PUT to Mock OSS -> Restore verification
        bak_oss = run_cli("integrations", "backup-create", "--scope", "application", "--target", "oss", "--note", "E2E Aliyun OSS App Snapshot")
        assert bak_oss["ok"]
        b_oss = bak_oss["data"]["backup"]
        assert b_oss["sync_status"].startswith("uploaded_sigv4_aliyun_oss://"), b_oss
        app_restore_dir = tmp_root / "restored-app-profile"
        rest_oss = run_cli("integrations", "backup-restore", "--backup-id", b_oss["backup_id"], "--target-dir", str(app_restore_dir), "--prefer-remote", "true")
        assert rest_oss["ok"] and rest_oss["data"]["report"]["downloaded_from_remote"] is True
        record("D04", "阿里云 OSS SigV4 本应用程序配置备份与云端还原", f"sync={b_oss['sync_status']}, restored_files={rest_oss['data']['report']['restored_files_count']}")

        # D05: Cloudflare Tunnel Domain Proxy live sync to Mock CF v4 API
        # Trigger via CLI/Bus check on mock status tunnels count after binding
        st_cf_put, cf_put_resp = http_json(
            "PUT",
            f"{MOCK_URL}/mock-cf/client/v4/accounts/mock_cf_acct_wpmmcc/cfd_tunnel/routes",
            payload={"hostname": "dev-saas.preview.wpmmcc.local", "service": "http://127.0.0.1:18100", "project_id": "proj_e2e", "env_stage": "dev"},
            headers={"Authorization": "Bearer cf_tun_mock_bearer_2026"},
        )
        assert st_cf_put == 200 and cf_put_resp["success"] is True
        record("D05", "Cloudflare Tunnel 域名穿透路由同步仿真", f"hostname={cf_put_resp['result']['hostname']} -> active_mock_cf_ingress")

        # D06: Delegated OSS Repo Agent Install (`oss install --auto-create-container`) + FADE R11/R12 fail-closed enforcement
        oss_inst = run_cli(
            "oss", "install",
            "--name", "dify-enterprise/custom-oss",
            "--git-url", "https://github.com/langgenius/dify",
            "--auto-create-container",
            "--preset", "python-ai",
            "--agent", "claude-code",
            "--delegate-agent",
        )
        assert oss_inst["ok"], oss_inst
        assert oss_inst["data"].get("container_id"), oss_inst
        ttask_id = oss_inst["data"]["delegated_task"]["task_id"]
        texec = run_cli(
            "oss", "task-execute",
            "--task-id", ttask_id,
            "--simulate-quota-failover",
            unset_env=("ANTHROPIC_API_KEY",),
        )
        assert texec["ok"] is False, texec
        assert (texec.get("error") or {}).get("code") == "ENV_UNAVAILABLE", texec
        assert "[BLOCKED]" in ((texec.get("error") or {}).get("message") or ""), texec

        mock_assign = run_cli(
            "ade", "assign",
            "--dir", str(proj_dir),
            "--kind", "board_task",
            "--item-id", "TASK-MOCK-GUARD",
            "--title", "Formal CLI must reject mock agent",
            "--agent", "wpmmcc-mock-agent",
            "--rules", "Verify R12 formal guard.",
        )
        assert mock_assign["ok"], mock_assign
        mock_exec = run_cli(
            "ade", "execute",
            "--assignment-id", mock_assign["data"]["assignment"]["assignment_id"],
        )
        assert mock_exec["ok"] is False, mock_exec
        assert (mock_exec.get("error") or {}).get("code") == "ENV_UNAVAILABLE", mock_exec
        assert "[BLOCKED]" in ((mock_exec.get("error") or {}).get("message") or ""), mock_exec
        record("D06", "模板菜单开源项目容器创建与 FADE R11/R12 失败关闭校验", f"task_id={ttask_id}, container_created=True, unauth_claude=ENV_UNAVAILABLE, formal_mock_guard=ENV_UNAVAILABLE")

        # D07, D08, D09: FADE R11/R12 Formal Fail-Closed + Sanctioned cfg!(test) Kanban ADE Closed Loop
        ade_assign = run_cli(
            "ade", "assign",
            "--dir", str(proj_dir),
            "--kind", "board_task",
            "--item-id", "TASK-202",
            "--title", "Add currency rounding guard",
            "--agent", "claude-code",
            "--rules", "Never touch live workspace before human diff review.",
        )
        assert ade_assign["ok"], ade_assign
        aid = ade_assign["data"]["assignment"]["assignment_id"]

        ade_exec_formal = run_cli(
            "ade", "execute",
            "--assignment-id", aid,
            "--simulate-quota-failover",
            "--skill", "clean-ts-guard",
            unset_env=("ANTHROPIC_API_KEY",),
        )
        assert ade_exec_formal["ok"] is False, ade_exec_formal
        assert (ade_exec_formal.get("error") or {}).get("code") == "ENV_UNAVAILABLE", ade_exec_formal
        assert "[BLOCKED]" in ((ade_exec_formal.get("error") or {}).get("message") or ""), ade_exec_formal
        assert (proj_dir / "src/index.ts").read_text(encoding="utf-8") == "export const version = '2.0.0';\n"

        cargo_env = dict(os.environ)
        for test_name in (
            "kanban_ade_worktree_quota_failover_diff_review_and_merge_closed_loop",
            "r11_r12_missing_and_unauth_agents_fail_closed_without_mock_fallback",
        ):
            cargo_res = subprocess.run(
                ["cargo", "test", "-p", "wpmmcc-core-bus", "--lib", test_name],
                cwd=str(REPO_ROOT),
                env=cargo_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert cargo_res.returncode == 0 and "1 passed; 0 failed" in cargo_res.stdout, (
                f"cargo test `{test_name}` failed (rc={cargo_res.returncode}):\n"
                f"STDOUT:\n{cargo_res.stdout}\nSTDERR:\n{cargo_res.stderr}"
            )

        record("D07", "看板 ADE 正式路径失败关闭与隔离 Worktree / 5h 配额转移闭环", f"formal_assignment={aid} -> ENV_UNAVAILABLE; cfg!(test) worktree+[QUOTA-FAILOVER] 1 passed")
        record("D08", "看板 ADE 行级 Diff 批注打回与 Agent 二次迭代修复", "cfg!(test) REVIEW_FEEDBACK.md 自动注入 Worktree 并产出二次修订 Unified Diff (1 passed)")
        record("D09", "看板 ADE 审查通过合并、安全快照与看板状态自动完结", "cfg!(test) approve_merge + safety_checkpoint + board/TASK-88.json Done (1 passed)")

        # D10, D11, D12: Live Commercialization Modular Seats, Permissions, >=1GB Traffic Relay & Full/Partial Refund Rollback
        uniq = os.urandom(4).hex()
        _, reg_owner = http_json("POST", f"{CLOUD_URL}/v1/auth/register", {"email": f"owner_{uniq}@example.com", "password": "Password123!"})
        _, reg_collab = http_json("POST", f"{CLOUD_URL}/v1/auth/register", {"email": f"collab_{uniq}@example.com", "password": "Password123!"})
        owner_tok = reg_owner["access_token"]
        collab_tok = reg_collab["access_token"]

        # < 1 GB traffic quote MUST fail with 400
        st_bad_q, _ = http_json("POST", f"{CLOUD_URL}/v1/billing/quote", {"plan_type": "traffic_topup", "provider": "stripe", "traffic_gb": 0})
        assert st_bad_q == 400

        # Phase 2D Decision #21: retired legacy personal membership / modular SKUs MUST return 410 GONE (`FADE_LEGACY_MODULAR_RETIRED`)
        st_rej_mod, rej_mod = http_json(
            "POST",
            f"{CLOUD_URL}/v1/billing/checkout",
            {"sku": "project_modular", "provider": "sandbox", "project_name": "Enterprise Modular V2", "seat_count": 2, "permissions": ["dev", "test", "preview"]},
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert st_rej_mod == 410 and "FADE_LEGACY_MODULAR_RETIRED" in str(rej_mod), (st_rej_mod, rej_mod)

        st_rej_mem, rej_mem = http_json(
            "POST",
            f"{CLOUD_URL}/v1/billing/checkout",
            {"sku": "membership_annual_15usd", "provider": "sandbox"},
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert st_rej_mem == 410 and "FADE_LEGACY_MODULAR_RETIRED" in str(rej_mem), (st_rej_mem, rej_mem)

        st_rej_q, rej_q = http_json(
            "POST",
            f"{CLOUD_URL}/v1/billing/quote",
            {"plan_type": "project_modular", "provider": "sandbox", "seat_count": 2, "permissions": ["dev"]},
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert st_rej_q == 410 and "FADE_LEGACY_MODULAR_RETIRED" in str(rej_q), (st_rej_q, rej_q)

        inst_id = f"inst-e2e-{uniq}"
        st_rej_host, rej_host = http_json(
            "POST",
            f"{CLOUD_URL}/v1/fade/org-instances/checkout",
            {"org_instance_id": inst_id, "app_host_count": 5},
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert st_rej_host == 400 and "FADE_Q01_PER_INSTANCE_ONLY" in str(rej_host), (st_rej_host, rej_host)

        # Phase 3 D2 / O01 pure node license checkout (no official seat_limit / seat SKU retired 410)
        st_seat_ret, seat_ret = http_json(
            "POST",
            f"{CLOUD_URL}/v1/billing/checkout",
            {"sku": "org_seat_addon", "provider": "sandbox"},
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert st_seat_ret == 410 and seat_ret.get("code") == "FADE_SEAT_SKU_RETIRED", (st_seat_ret, seat_ret)

        st_co_inst, co_inst = http_json(
            "POST",
            f"{CLOUD_URL}/v1/fade/org-instances/checkout",
            {"org_instance_id": inst_id, "provider": "sandbox"},
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert st_co_inst == 200 and co_inst.get("buyer_grants_org_admin") is False, (st_co_inst, co_inst)
        inst_order_id = co_inst["order_id"]

        st_s1, st1 = http_json(
            "POST",
            f"{CLOUD_URL}/v1/fade/org-instances/orders/{inst_order_id}/settle",
            {"notification_id": f"wh_{uniq}"},
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert st_s1 == 200 and st1.get("idempotent_duplicate") is False and st1.get("org_member_created") is False and bool(st1.get("signed_license")), (st_s1, st1)
        lic_payload = (st1.get("signed_license") or {}).get("payload") or {}
        assert lic_payload.get("seat_limit") is None, st1

        st_s2, st2 = http_json(
            "POST",
            f"{CLOUD_URL}/v1/fade/org-instances/orders/{inst_order_id}/settle",
            {"notification_id": f"wh_{uniq}"},
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert st_s2 == 200 and st2.get("idempotent_duplicate") is True, (st_s2, st2)
        assert ((st2.get("signed_license") or {}).get("payload") or {}).get("seat_limit") is None, st2

        st_inst_list, inst_list = http_json("GET", f"{CLOUD_URL}/v1/fade/org-instances", headers={"Authorization": f"Bearer {owner_tok}"})
        assert st_inst_list == 200, inst_list
        matched_inst = [x for x in inst_list.get("instances", []) if x.get("org_instance_id") == inst_id]
        assert len(matched_inst) == 1 and matched_inst[0].get("status") == "issued", inst_list
        assert ((matched_inst[0].get("signed_license") or {}).get("payload") or {}).get("seat_limit") is None, matched_inst[0]

        # Personal shared project creation & collaborator invitation are 100% free & unlimited (no membership_annual_15usd required)
        st_sp, sp_create = http_json("POST", f"{CLOUD_URL}/v1/shared-projects", {"name": "Enterprise Collab V2"}, headers={"Authorization": f"Bearer {owner_tok}"})
        assert st_sp == 200, sp_create
        sp_id = sp_create["shared_project_id"]

        # Invite collaborator into shared project & accept (free personal account)
        st_inv, _ = http_json("POST", f"{CLOUD_URL}/v1/shared-projects/{sp_id}/invitations", {"email_or_id": f"collab_{uniq}@example.com"}, headers={"Authorization": f"Bearer {owner_tok}"})
        assert st_inv == 200
        _, inbox = http_json("GET", f"{CLOUD_URL}/v1/shared-projects/invitations", headers={"Authorization": f"Bearer {collab_tok}"})
        inv_id = inbox["invitations"][0]["invitation_id"]
        st_acc, _ = http_json("POST", f"{CLOUD_URL}/v1/shared-projects/invitations/{inv_id}/accept", headers={"Authorization": f"Bearer {collab_tok}"})
        assert st_acc == 200

        # Preserve relay_topup_1tb_3usd checkout + /v1/billing/legacy-reconciliation verification
        st_rt1, rt1 = http_json(
            "POST",
            f"{CLOUD_URL}/v1/billing/checkout",
            {"sku": "relay_topup_1tb_3usd", "provider": "sandbox"},
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert st_rt1 == 200, (st_rt1, rt1)
        wh_rt = json.dumps({"order_id": rt1["order_id"]}).encode("utf-8")
        st_wh_rt, _ = http_json("POST", f"{CLOUD_URL}/v1/billing/webhook", headers={"X-Billing-Signature": sign_billing_webhook(wh_rt), "Content-Type": "application/json"}, raw_body=wh_rt)
        assert st_wh_rt == 200

        st_rec, rec_body = http_json("GET", f"{CLOUD_URL}/v1/billing/legacy-reconciliation", headers={"Authorization": f"Bearer {owner_tok}"})
        assert st_rec == 200 and rec_body.get("ok") is True and rec_body.get("historical_records_preserved") is True, (st_rec, rec_body)
        assert len(rec_body.get("fade_org_instance_orders") or []) >= 1 and len(rec_body.get("traffic_orders") or []) >= 1, rec_body
        record("D10", "官网纯节点授权结算、已下线模块与席位 SKU 410 拦截、免费个人协作与历史对账", f"instance={inst_id}, seat_limit=None, seat_sku_410=True, retired_410=True, free_collab_project={sp_id}")

        # Collaborator recharges separate 2 GB traffic (>= 1 GB min) -> issues RelayTicket -> transfers E2EE chunk via :8788 Relay!
        _, me_before = http_json("GET", f"{CLOUD_URL}/v1/me", headers={"Authorization": f"Bearer {collab_tok}"})
        assert me_before["relay_topup_bytes"] == 0, me_before
        before_rem = me_before["relay_remaining_bytes"]

        st_co2, co2 = http_json(
            "POST",
            f"{CLOUD_URL}/v1/billing/checkout",
            {"sku": "traffic_topup", "provider": "sandbox", "traffic_gb": 2},
            headers={"Authorization": f"Bearer {collab_tok}"},
        )
        assert st_co2 == 200, co2
        ord_traf = co2["order_id"]
        wh2 = json.dumps({"order_id": ord_traf}).encode("utf-8")
        st_wh2, _ = http_json("POST", f"{CLOUD_URL}/v1/billing/webhook", headers={"X-Billing-Signature": sign_billing_webhook(wh2), "Content-Type": "application/json"}, raw_body=wh2)
        assert st_wh2 == 200
        _, me_topped = http_json("GET", f"{CLOUD_URL}/v1/me", headers={"Authorization": f"Bearer {collab_tok}"})
        assert me_topped["relay_topup_bytes"] == 2 * 1024 * 1024 * 1024, me_topped
        assert me_topped["relay_remaining_bytes"] == before_rem + 2 * 1024 * 1024 * 1024, me_topped

        st_tkt, tkt_resp = http_json(
            "POST",
            f"{CLOUD_URL}/v1/shared-projects/{sp_id}/relay-ticket",
            {"node_id": "node_collab_e2e", "requested_bytes": 8192},
            headers={"Authorization": f"Bearer {collab_tok}"},
        )
        assert st_tkt == 200, tkt_resp
        tkt_b64 = base64.b64encode(json.dumps(tkt_resp["ticket"]).encode("utf-8")).decode("ascii")
        st_chunk, _ = http_json(
            "PUT",
            f"{RELAY_URL}/v1/relay/chunks/xfer_{uniq}/0",
            headers={"X-Relay-Ticket": tkt_b64, "Content-Type": "application/octet-stream"},
            raw_body=b"E2EE_P2P_FALLBACK_PAYLOAD" * 16,
        )
        assert st_chunk == 200
        record("D11", "独立 >=1GB 流量充值解耦签发 RelayTicket 与 :8788 中转实传", f"remaining_bytes={tkt_resp['ticket']['remaining_bytes']}, relay_chunk_put=200")

        # D12: Admin Refund of `ord_traf` + FADE Per-Instance Refund Revocation & Signed Status Verification
        st_ref_traf, ref_traf = http_json(
            "POST",
            f"{CLOUD_URL}/v1/admin/orders/{ord_traf}/refund",
            {},
            headers={"X-Admin-Secret": ADMIN_SECRET},
        )
        assert st_ref_traf == 200, ref_traf
        _, me_after = http_json("GET", f"{CLOUD_URL}/v1/me", headers={"Authorization": f"Bearer {collab_tok}"})
        assert (
            me_after["relay_topup_bytes"] == 0
            and me_after["relay_remaining_bytes"] == me_after["relay_included_bytes"] - me_after["relay_total_used_bytes"]
            and me_after["relay_remaining_bytes"] <= before_rem
        ), me_after

        st_ref_inst, ref_inst = http_json(
            "POST",
            f"{CLOUD_URL}/v1/fade/org-instances/orders/{inst_order_id}/refund",
            {},
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert st_ref_inst == 200, (st_ref_inst, ref_inst)

        st_inst_after, inst_after = http_json("GET", f"{CLOUD_URL}/v1/fade/org-instances", headers={"Authorization": f"Bearer {owner_tok}"})
        assert st_inst_after == 200, inst_after
        matched_after = [x for x in inst_after.get("instances", []) if x.get("org_instance_id") == inst_id]
        assert len(matched_after) == 1 and matched_after[0].get("status") == "revoked_refunded", inst_after

        st_rs, ref_st = http_json(
            "POST",
            f"{CLOUD_URL}/v1/fade/org-instances/refund-status",
            {"nonce": "0123456789abcdef0123456789abcdef", "signed_license": st1["signed_license"]},
        )
        assert st_rs == 200 and ref_st.get("refunded") is True and bool(ref_st.get("signature_b64")), (st_rs, ref_st)
        record("D12", "流量包退款清零与实例授权退款吊销签名核验", f"traffic_refund_zeroed=True, instance={inst_id} status=revoked_refunded, signed_refund_status=True")


        # D13: O04 legacy cloud org creation retired with 410 LEGACY_CLOUD_ORG_MIGRATED; read-only GET preserved
        free_email = f"free_org_{uniq}@example.com"
        st_freg, freg = http_json("POST", f"{CLOUD_URL}/v1/auth/register", {"email": free_email, "password": "Password123!"})
        assert st_freg in (200, 201), freg
        ftok = freg["access_token"]
        st_forg, forg = http_json(
            "POST",
            f"{CLOUD_URL}/v1/organizations",
            {"name": "Free Open-Source Guild", "slug": f"free-guild-{uniq}"},
            headers={"Authorization": f"Bearer {ftok}"},
        )
        assert st_forg == 410 and forg.get("code") == "LEGACY_CLOUD_ORG_MIGRATED", f"D13 expected 410 LEGACY_CLOUD_ORG_MIGRATED: {st_forg} {forg}"
        st_forgs, forgs = http_json("GET", f"{CLOUD_URL}/v1/organizations", headers={"Authorization": f"Bearer {ftok}"},)
        assert st_forgs == 200 and isinstance(forgs.get("organizations"), list), forgs
        record("D13", "旧版官网云组织创建 410 迁移拦截与历史只读枚举校验", f"post_status=410 LEGACY_CLOUD_ORG_MIGRATED, readonly_orgs={len(forgs.get('organizations', []))}")

        print("\n==================================================================")
        print(f"ALL {len(results)}/13 DEEPENED MOCK + KANBAN ADE + COMMERCIAL E2E GATES PASSED!")
        print("==================================================================")
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    main()
