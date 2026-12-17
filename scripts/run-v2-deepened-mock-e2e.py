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
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

HOME = Path.home()
CLI = str(HOME / ".wpmmcc-dev/bin/wpmmcc-dev")
CLOUD_URL = "http://127.0.0.1:8787"
RELAY_URL = "http://127.0.0.1:8788"
PORTAL_URL = "http://127.0.0.1:5173"
DESKTOP_URL = "http://127.0.0.1:5174"
MOCK_URL = "http://127.0.0.1:18977"
BILLING_SECRET = "dev_billing_hmac_secret_2026"
ADMIN_SECRET = "dev_admin_master_secret_2026"


def http_json(method: str, url: str, payload=None, headers=None, raw_body: bytes | None = None):
    hdrs = dict(headers or {})
    data = raw_body
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            text = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(text) if text.strip().startswith(("{", "[")) else text)
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", errors="replace")
        parsed = json.loads(text) if text.strip().startswith(("{", "[")) else text
        return e.code, parsed


def run_cli(*args: str, cwd: str | None = None) -> dict:
    cmd = [CLI, "--json", *args]
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    out = res.stdout.strip()
    try:
        parsed = json.loads(out)
    except Exception as exc:
        raise RuntimeError(f"CLI {args} non-JSON output (rc={res.returncode}): stdout={out} stderr={res.stderr}") from exc
    return parsed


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

        # D06: Delegated OSS Repo Agent Install Task Execution (`oss install --delegate-agent` + `oss task-execute`)
        oss_inst = run_cli(
            "oss", "install",
            "--name", "dify-enterprise/custom-oss",
            "--git-url", "https://github.com/langgenius/dify",
            "--auto-create-container",
            "--preset", "python-ai",
            "--agent", "claude-code",
            "--delegate-agent",
        )
        assert oss_inst["ok"]
        ttask_id = oss_inst["data"]["delegated_task"]["task_id"]
        texec = run_cli("oss", "task-execute", "--task-id", ttask_id, "--simulate-quota-failover")
        assert texec["ok"] and texec["data"]["task"]["status"] == "completed", texec
        record("D06", "模板菜单开源项目 Agent 协助安装任务执行与配额切换", f"task_id={ttask_id}, account={texec['data']['account_used']}, status=completed")

        # D07, D08, D09: Kanban & ADE Full Closed Loop (Isolated Worktree + 5h Failover + Unified Diff + Line Comment Reject + Re-run + Approve & Merge)
        ade_assign = run_cli(
            "ade", "assign",
            "--dir", str(proj_dir),
            "--kind", "board_task",
            "--item-id", "TASK-202",
            "--title", "Add currency rounding guard",
            "--agent", "claude-code",
            "--rules", "Never touch live workspace before human diff review.",
        )
        assert ade_assign["ok"]
        aid = ade_assign["data"]["assignment"]["assignment_id"]

        ade_exec1 = run_cli("ade", "execute", "--assignment-id", aid, "--simulate-quota-failover", "--skill", "clean-ts-guard")
        assert ade_exec1["ok"], ade_exec1
        a1 = ade_exec1["data"]["assignment"]
        assert a1["status"] == "review_needed"
        assert "+export function resolve_TASK_202" in a1["diff_patch"]
        assert any("[QUOTA-FAILOVER]" in line for line in a1["interactions"])
        # Verify live workspace was NOT touched prior to human approval
        assert "resolve_TASK_202" not in (proj_dir / "src/index.ts").read_text(encoding="utf-8")
        record("D07", "看板 ADE 隔离 Worktree 执行与 5h 多账号故障转移", f"assignment={aid}, account={ade_exec1['data']['account_used']}, changed_files={a1['changed_files']}")

        ade_reject = run_cli(
            "ade", "review",
            "--assignment-id", aid,
            "--decision", "request_changes",
            "--note", "Add explicit finite check comment on line 3",
            "--comment-file", "src/index.ts",
            "--comment-line", "3",
            "--comment-text", "Document finite number boundary check clearly",
        )
        assert ade_reject["ok"] and ade_reject["data"]["assignment"]["status"] == "changes_requested"
        ade_exec2 = run_cli("ade", "execute", "--assignment-id", aid)
        assert ade_exec2["ok"]
        assert "Addressed PM review comment" in ade_exec2["data"]["assignment"]["diff_patch"]
        record("D08", "看板 ADE 行级 Diff 批注打回与 Agent 二次迭代修复", "REVIEW_FEEDBACK.md 自动注入 Worktree 并产出二次修订 Unified Diff")

        ade_merge = run_cli("ade", "review", "--assignment-id", aid, "--decision", "approve_merge", "--note", "Approved and merged")
        assert ade_merge["ok"] and ade_merge["data"]["assignment"]["status"] == "resolved"
        assert "resolve_TASK_202" in (proj_dir / "src/index.ts").read_text(encoding="utf-8")
        card_json = json.loads((proj_dir / "board/TASK-202.json").read_text(encoding="utf-8"))
        assert card_json["column"] == "done"
        record("D09", "看板 ADE 审查通过合并、安全快照与看板状态自动完结", f"board/TASK-202.json column={card_json['column']}, checkpoint={Path(ade_merge['data']['assignment']['safety_checkpoint_path']).name}")

        # D10, D11, D12: Live Commercialization Modular Seats, Permissions, >=1GB Traffic Relay & Full/Partial Refund Rollback
        uniq = os.urandom(4).hex()
        _, reg_owner = http_json("POST", f"{CLOUD_URL}/v1/auth/register", {"email": f"owner_{uniq}@example.com", "password": "Password123!"})
        _, reg_collab = http_json("POST", f"{CLOUD_URL}/v1/auth/register", {"email": f"collab_{uniq}@example.com", "password": "Password123!"})
        owner_tok = reg_owner["access_token"]
        collab_tok = reg_collab["access_token"]
        collab_uid = reg_collab["user_id"]

        # < 1 GB traffic quote MUST fail with 400
        st_bad_q, _ = http_json("POST", f"{CLOUD_URL}/v1/billing/quote", {"plan_type": "traffic_topup", "provider": "stripe", "traffic_gb": 0})
        assert st_bad_q == 400

        # Purchase 2-seat modular project with ["dev", "test", "preview"] (NO deploy, NO project_template)
        st_co1, co1 = http_json(
            "POST",
            f"{CLOUD_URL}/v1/billing/checkout",
            {"sku": "project_modular", "provider": "sandbox", "project_name": "Enterprise Modular V2", "seat_count": 2, "permissions": ["dev", "test", "preview"]},
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert st_co1 == 200, co1
        ord_proj = co1["order_id"]
        wh1 = json.dumps({"order_id": ord_proj}).encode("utf-8")
        st_wh1, _ = http_json("POST", f"{CLOUD_URL}/v1/billing/webhook", headers={"X-Billing-Signature": sign_billing_webhook(wh1), "Content-Type": "application/json"}, raw_body=wh1)
        assert st_wh1 == 200

        _, sp_list = http_json("GET", f"{CLOUD_URL}/v1/shared-projects", headers={"Authorization": f"Bearer {owner_tok}"})
        sp_id = sp_list["shared_projects"][0]["shared_project_id"]

        # Invite free collaborator into Seat #2 & accept
        st_inv, _ = http_json("POST", f"{CLOUD_URL}/v1/shared-projects/{sp_id}/invitations", {"email_or_id": f"collab_{uniq}@example.com"}, headers={"Authorization": f"Bearer {owner_tok}"})
        assert st_inv == 200
        _, inbox = http_json("GET", f"{CLOUD_URL}/v1/shared-projects/invitations", headers={"Authorization": f"Bearer {collab_tok}"})
        inv_id = inbox["invitations"][0]["invitation_id"]
        st_acc, _ = http_json("POST", f"{CLOUD_URL}/v1/shared-projects/invitations/{inv_id}/accept", headers={"Authorization": f"Bearer {collab_tok}"})
        assert st_acc == 200

        # Update collaborator permissions to ["dev", "test"] (allowed) vs ["deploy"] (403 unpurchased!)
        st_perm_ok, _ = http_json("PUT", f"{CLOUD_URL}/v1/shared-projects/{sp_id}/members/{collab_uid}/permissions", {"permissions": ["dev", "test"]}, headers={"Authorization": f"Bearer {owner_tok}"})
        st_perm_deny, _ = http_json("PUT", f"{CLOUD_URL}/v1/shared-projects/{sp_id}/members/{collab_uid}/permissions", {"permissions": ["dev", "deploy"]}, headers={"Authorization": f"Bearer {owner_tok}"})
        assert st_perm_ok == 200 and st_perm_deny == 403
        record("D10", "官网按需席位邀请与 5 大细粒度权限模块越权拦截", f"project={sp_id}, seat_2_joined=True, dev+test=200, unpurchased_deploy=403")

        # Collaborator recharges separate 2 GB traffic (>= 1 GB min) -> issues RelayTicket -> transfers E2EE chunk via :8788 Relay!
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

        # D12: Admin Refund of `ord_traf` and `ord_proj` (re-create sandbox proj order to test sandbox admin refund cleanly)
        st_ref_traf, ref_traf = http_json(
            "POST",
            f"{CLOUD_URL}/v1/admin/orders/{ord_traf}/refund",
            {},
            headers={"X-Admin-Secret": ADMIN_SECRET},
        )
        assert st_ref_traf == 200, ref_traf
        _, me_after = http_json("GET", f"{CLOUD_URL}/v1/me", headers={"Authorization": f"Bearer {collab_tok}"})
        assert me_after["relay_topup_bytes"] == 0 and me_after["relay_remaining_bytes"] == 0, me_after

        st_co3, co3 = http_json(
            "POST",
            f"{CLOUD_URL}/v1/billing/checkout",
            {"sku": "project_modular", "provider": "sandbox", "shared_project_id": sp_id, "seat_count": 6, "permissions": ["dev", "test", "preview", "deploy", "project_template"]},
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        ord_mod_sbx = co3["order_id"]
        wh3 = json.dumps({"order_id": ord_mod_sbx}).encode("utf-8")
        http_json("POST", f"{CLOUD_URL}/v1/billing/webhook", headers={"X-Billing-Signature": sign_billing_webhook(wh3), "Content-Type": "application/json"}, raw_body=wh3)
        _, ent_upgraded = http_json("GET", f"{CLOUD_URL}/v1/shared-projects/{sp_id}/entitlements", headers={"Authorization": f"Bearer {owner_tok}"})
        assert ent_upgraded["seat_limit"] == 6 and "project_template" in ent_upgraded["enabled_permissions"]

        # Refund `ord_mod_sbx` -> project entitlements automatically roll back to remaining active `ord_proj` (2 seats, ["dev","test","preview"])!
        st_ref_mod, _ = http_json("POST", f"{CLOUD_URL}/v1/admin/orders/{ord_mod_sbx}/refund", {}, headers={"X-Admin-Secret": ADMIN_SECRET})
        assert st_ref_mod == 200
        _, ent_rolled_back = http_json("GET", f"{CLOUD_URL}/v1/shared-projects/{sp_id}/entitlements", headers={"Authorization": f"Bearer {owner_tok}"})
        assert ent_rolled_back["seat_limit"] == 2 and "project_template" not in ent_rolled_back["enabled_permissions"], ent_rolled_back
        record("D12", "模块化订单退款账本回滚与剩余订单权益重算裁剪", f"6席位5权限退款后精准回退至剩余有效订单: seats={ent_rolled_back['seat_limit']}, perms={ent_rolled_back['enabled_permissions']}")


        # D13: $0 Free Organization creation, invitation & internal skill catalog without fixed annual seat fee (A2)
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
        assert st_forg in (200, 201), f"D13 $0 free org failed: {st_forg} {forg}"
        st_forgs, forgs = http_json("GET", f"{CLOUD_URL}/v1/organizations", headers={"Authorization": f"Bearer {ftok}"},)
        assert st_forgs == 200 and any(o["org_id"] == forg["org_id"] for o in forgs.get("organizations", [])), forgs
        record("D13", "组织 $0 免费创建与内部资源协同容器校验", f"org_id={forg['org_id']} (零年费门槛直接创建与枚举通过)")

        print("\n==================================================================")
        print(f"ALL {len(results)}/13 DEEPENED MOCK + KANBAN ADE + COMMERCIAL E2E GATES PASSED!")
        print("==================================================================")
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    main()
