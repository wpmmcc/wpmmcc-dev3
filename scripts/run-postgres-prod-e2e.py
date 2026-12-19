#!/usr/bin/env python3
"""
Production PostgreSQL 16 end-to-end verification suite for `wpmmcc-dev`.

Spins up a real ephemeral `postgres:16-alpine` container (bootstrapping Colima on macOS
when Docker is inactive, and stopping Colima cleanly on exit if started by this script):
  Phase 1: Full 5-scenario (16-checkpoint) commercial E2E via `scripts/run-local-mock-e2e.py --database-url ...`
  Phase 2: Live governance & security routes on PostgreSQL 16 with TOTP MFA enabled:
           - 5-device session cap & per-device revoke
           - Billing orders & electronic receipt verification
           - Third-party auto-grant webhook HMAC + signed CDN download & tamper guard
           - Admin TOTP MFA (RFC 6238), membership grant, template suspend & user ban enforcement
           - Email verification & password reset lifecycle
  Phase 3: Real populated database backup (`scripts/backup-postgres.sh`), tampered checksum rejection,
           restore drill (`scripts/restore-drill.sh`), and cross-database row count/content parity.
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import os
import runpy
import secrets
import sqlite3
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from validation_attestation_fixture import (
    generate_keypair,
    isolated_fixture_env,
    local_docker_host,
    public_key_b64,
    stop_fixture_owners,
    validate_package,
    validation_header,
    write_live_probe,
)


ROOT = Path(__file__).resolve().parent.parent
POSTGRES_IMAGE = "docker.io/library/postgres:16-alpine"
PG_USER = "wpmmcc"
PG_PASS = "pg_e2e_secret_2026"
PG_DB = "wpmmcc_cloud"
DRILL_DB = "wpmmcc_restore_drill"

BILLING_HMAC_SECRET = "pg-e2e-billing-hmac-secret"
GRANT_WEBHOOK_HMAC_SECRET = "pg-e2e-grant-webhook-hmac-secret"
INTERNAL_HMAC_SECRET = "pg-e2e-internal-hmac-secret"
CDN_HMAC_SECRET = "pg-e2e-cdn-hmac-secret"
ADMIN_SECRET = "pg-e2e-admin-secret"
ADMIN_TOTP_SECRET = "JBSWY3DPEHPK3PXP"
ONE_TB_BYTES = 1_099_511_627_776
LOCAL_HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def log(msg: str) -> None:
    print(msg, flush=True)


def assert_true(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def reserve_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def sign_hmac_b64(secret: str, data: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), data, hashlib.sha256).digest()
    return base64.b64encode(mac).decode("ascii")


def compute_totp(secret_b32: str, unix_secs: int | None = None) -> str:
    t = int(time.time()) if unix_secs is None else unix_secs
    clean = "".join(ch for ch in secret_b32.strip().upper() if ch not in " =")
    pad = (-len(clean)) % 8
    key = base64.b32decode(clean + ("=" * pad))
    counter = struct.pack(">Q", t // 30)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def pack_web_fixture(cli: Path, root: Path, template_id: str, level: str, keypair: tuple) -> tuple[bytes, dict]:
    project = root / template_id
    package = root / f"{template_id}.tplpkg"
    env = isolated_fixture_env(root / "packer-home")
    base = [str(cli), "--json", "--profile", "pg-packer"]
    subprocess.run(
        [*base, "init", "--dir", str(project), "--name", template_id, "--project-type", "web"],
        env=env, cwd=root, stdout=subprocess.DEVNULL, check=True, timeout=30,
    )
    if level == "env_live":
        write_live_probe(project, "web")
    subprocess.run(
        [*base, "--project-dir", str(project), "template", "pack", "--output", str(package),
         "--id", template_id, "--name", template_id, "--version", "1.0.0"],
        env=env, cwd=root, stdout=subprocess.DEVNULL, check=True, timeout=30,
    )
    return package.read_bytes(), validation_header(validate_package(cli, package, level, keypair))


def http_req(
    url: str,
    method: str = "GET",
    json_body: Any = None,
    raw_body: bytes | None = None,
    headers: dict[str, str] | None = None,
    token: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = dict(headers or {})
    body: bytes | None = raw_body
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    if token:
        hdrs["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with LOCAL_HTTP.open(req, timeout=20) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def http_json(
    url: str,
    method: str = "GET",
    json_body: Any = None,
    raw_body: bytes | None = None,
    headers: dict[str, str] | None = None,
    token: str | None = None,
) -> tuple[int, dict[str, Any]]:
    status, _, data = http_req(
        url,
        method=method,
        json_body=json_body,
        raw_body=raw_body,
        headers=headers,
        token=token,
    )
    if not data:
        return status, {}
    try:
        return status, json.loads(data.decode("utf-8"))
    except Exception as exc:
        raise AssertionError(
            f"Expected JSON from {method} {url} (HTTP {status}), got: {data[:300]!r}"
        ) from exc


def wait_for_cloud_health(url: str, proc: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(
                f"wpmmcc-cloud-api exited early ({proc.returncode}):\n"
                f"STDOUT:\n{out.decode(errors='replace')}\n"
                f"STDERR:\n{err.decode(errors='replace')}"
            )
        try:
            st, body = http_json(f"{url}/health")
            if st == 200 and body.get("ok"):
                assert_true(
                    body.get("storage_backend") == "postgres",
                    f"Expected storage_backend='postgres', got: {body}",
                )
                return
        except Exception:
            pass
        time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for wpmmcc-cloud-api /health at {url}")


def ensure_docker_ready() -> bool:
    """Ensure Docker daemon is reachable. Starts Colima if needed; returns True if we started Colima."""
    if not shutil.which("docker"):
        raise RuntimeError("Required 'docker' CLI not found in PATH.")

    probe = subprocess.run(["docker", "info"], capture_output=True, text=True)
    if probe.returncode == 0:
        log("[INFO] Docker daemon is already active.")
        return False

    if not shutil.which("colima"):
        raise RuntimeError(
            f"Docker daemon is not running and 'colima' is not installed.\ndocker info stderr: {probe.stderr.strip()}"
        )

    log("[INFO] Docker daemon inactive; starting Colima...")
    subprocess.run(["colima", "start"], check=True)
    verify = subprocess.run(["docker", "info"], capture_output=True, text=True)
    if verify.returncode != 0:
        raise RuntimeError(f"Docker still unreachable after 'colima start': {verify.stderr.strip()}")
    log("[INFO] Colima started and Docker daemon is ready.")
    return True


def start_postgres_container(container_name: str, host_port: int, cidfile: Path) -> None:
    log(f"[INFO] Starting ephemeral PostgreSQL 16 container '{container_name}' on 127.0.0.1:{host_port}...")
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--cidfile",
            str(cidfile),
            "--name",
            container_name,
            "-e",
            f"POSTGRES_USER={PG_USER}",
            "-e",
            f"POSTGRES_PASSWORD={PG_PASS}",
            "-e",
            f"POSTGRES_DB={PG_DB}",
            "-p",
            f"127.0.0.1:{host_port}:5432",
            POSTGRES_IMAGE,
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=90,
    )


def wait_for_postgres(container_name: str) -> None:
    deadline = time.monotonic() + 60.0
    consecutive_ok = 0
    while time.monotonic() < deadline:
        ready = subprocess.run(
            ["docker", "exec", container_name, "pg_isready", "-U", PG_USER, "-d", PG_DB],
            capture_output=True,
            text=True,
        )
        if ready.returncode == 0:
            probe_sql = subprocess.run(
                [
                    "docker",
                    "exec",
                    container_name,
                    "psql",
                    "-U",
                    PG_USER,
                    "-d",
                    PG_DB,
                    "-t",
                    "-A",
                    "-c",
                    "SELECT current_setting('server_version_num')::int / 10000;",
                ],
                capture_output=True,
                text=True,
            )
            if probe_sql.returncode == 0 and probe_sql.stdout.strip() == "16":
                consecutive_ok += 1
                # Require two consecutive checks 0.5s apart so postgres initdb restart has completed
                if consecutive_ok >= 2:
                    log(f"[INFO] PostgreSQL 16 container '{container_name}' is ready.")
                    return
            else:
                consecutive_ok = 0
        else:
            consecutive_ok = 0
        time.sleep(0.5)

    logs = subprocess.run(["docker", "logs", container_name], capture_output=True, text=True)
    raise RuntimeError(
        f"PostgreSQL container '{container_name}' did not become ready within 60s.\nLogs:\n{logs.stdout}\n{logs.stderr}"
    )


def verify_instance_transactions(container_name: str, harness: Any) -> None:
    base = f"{harness.cloud_url}/v1/fade/org-instances"
    tokens = [harness.register_user(f"ledger-{n}@pg-e2e.local")[1] for n in range(2)]

    def sql(statement: str) -> str:
        return subprocess.run(
            ["docker", "exec", "-i", container_name, "psql", "-XqAt", "-U", PG_USER,
             "-d", PG_DB, "-v", "ON_ERROR_STOP=1"],
            input=statement, text=True, capture_output=True, check=True, timeout=30,
        ).stdout.strip()

    def post(token: str, path: str, body: dict) -> tuple[int, dict]:
        return http_json(f"{base}/{path}", method="POST", json_body=body, token=token)

    def checkout(token: str) -> str:
        code, data = post(token, "checkout", {"org_instance_id": "pg-race", "provider": "sandbox"})
        assert_true(code == 200 and data["amount_cents"] == 100, "Instance checkout failed")
        return data["order_id"]

    orders = [checkout(token) for token in tokens]

    def settle(index: int) -> tuple[int, dict]:
        return post(tokens[index], f"orders/{orders[index]}/settle", {"notification_id": "first"})

    sql("""ALTER TABLE fade_org_instance_audit_events ADD CONSTRAINT fixture_reject_issue
           CHECK (org_instance_id <> 'pg-race');""")
    try:
        assert_true(settle(0)[0] == 500, "Audit failure must abort settlement")
        snapshot = sql("""SELECT count(*) FILTER (WHERE status='pending'),
                    (SELECT count(*) FROM fade_org_instance_licenses WHERE org_instance_id='pg-race'),
                    (SELECT count(*) FROM fade_payment_notification_nonces n JOIN billing_orders b
                     ON b.order_id=n.order_id WHERE b.sku='org_instance_annual:pg-race')
                    FROM billing_orders WHERE sku='org_instance_annual:pg-race';""")
        assert_true(snapshot == "2|0|0", "Failed audit left a partial order, license or nonce")
    finally:
        sql("ALTER TABLE fade_org_instance_audit_events DROP CONSTRAINT fixture_reject_issue;")

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(settle, [0, 1]))
        codes = [code for code, _ in results]
        assert_true(sorted(codes) == [200, 403], "Only one buyer may bind the instance")
        winner = codes.index(200)
        first = results[winner][1]
        owner = tokens[winner]
        retries = list(pool.map(settle, [winner, winner]))
        assert_true(all(code == 200 and row["idempotent_duplicate"]
                        and row["signed_license"] == first["signed_license"] for code, row in retries),
                    "Concurrent retries changed the grant")
        seed, _, public = generate_keypair()
        message = f"wpmmcc-activate-v1:{first['license_id']}:pg-race".encode()
        signature, _ = runpy.run_path(str(ROOT / "scripts/verify-release-signing.py"))["ed25519_sign"](seed, message)
        proof = {"org_instance_id": "pg-race", "license_id": first["license_id"],
                 "org_public_key_b64": public_key_b64(public),
                 "activation_signature_b64": base64.b64encode(signature).decode("ascii")}
        activations = list(pool.map(lambda _: post(owner, "activate", proof), range(2)))
        assert_true(all(code == 200 for code, _ in activations)
                    and len({row["activated_at"] for _, row in activations}) == 1
                    and sum(row["idempotent_duplicate"] for _, row in activations) == 1,
                    "Concurrent activations must preserve the first binding")
        renewal = checkout(owner)
        code, renewed = post(owner, f"orders/{renewal}/settle", {"notification_id": "renew"})
        assert_true(code == 200 and renewed["renewed_count"] == 1
                    and renewed["license_id"] == first["license_id"], "Renewal mismatch")
        assert_true(post(owner, f"orders/{orders[winner]}/refund", {})[0] == 409,
                    "Historical refund must not revoke a newer order")
        # Phase 3 D3 / T09: org-to-official public template submission & admin approval are permanently disabled (410 ORG_PUBLIC_SUBMISSION_DISABLED).
        submissions = f"{harness.cloud_url}/v1/org-templates/public-submissions"
        sign = runpy.run_path(str(ROOT / "scripts/verify-release-signing.py"))["ed25519_sign"]

        def submit(version: str, license_id: str) -> tuple[int, dict]:
            bundle = {"license_id": license_id, "org_instance_id": "pg-race",
                      "source_org_template_id": "pg-template", "name": "PG starter",
                      "resource_kind": "dev_template", "version": version,
                      "sanitized_no_private_secrets": True}
            message = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()
            sig, _ = sign(seed, message)
            return http_json(submissions, method="POST", json_body={
                "public_submission_bundle": dict(sorted(bundle.items())),
                "org_public_key_b64": proof["org_public_key_b64"],
                "org_approval_signature_b64": base64.b64encode(sig).decode("ascii")})

        def decide(sub_id: str, approved: bool) -> tuple[int, dict]:
            url = f"{harness.cloud_url}/v1/admin/org-templates/public-submissions/{sub_id}/decide"
            return http_json(url, method="POST", headers=harness.admin_headers(),
                             json_body={"approved": approved})

        sub_attempts = list(pool.map(lambda _: submit("1.0.0", first["license_id"]), range(2)))
        assert_true(
            all(code == 410 and row.get("code") == "ORG_PUBLIC_SUBMISSION_DISABLED" for code, row in sub_attempts),
            f"T09 org public submission must return 410 ORG_PUBLIC_SUBMISSION_DISABLED: {sub_attempts}",
        )
        dec_code, dec_body = decide("legacy-sub-001", True)
        assert_true(
            dec_code == 410 and dec_body.get("code") == "ORG_PUBLIC_SUBMISSION_DISABLED",
            f"T09 admin public-submission decide must return 410 ORG_PUBLIC_SUBMISSION_DISABLED: {dec_code} {dec_body}",
        )
        refunds = list(pool.map(lambda _: post(owner, f"orders/{renewal}/refund", {}), range(2)))
        assert_true(all(code == 200 for code, _ in refunds)
                    and sum(row["idempotent_duplicate"] for _, row in refunds) == 1,
                    "Concurrent refunds were not idempotent")
    code, catalog = http_json(submissions)
    assert_true(code == 200 and catalog.get("public_templates") == [],
                f"T09 read-only historical archive should expose zero live public_templates: {code} {catalog}")
    events = sql("""SELECT string_agg(event_kind, ',' ORDER BY event_kind)
                    FROM fade_org_instance_audit_events WHERE org_instance_id='pg-race';""")
    assert_true(events == "activated,issued,refunded,renewed", "Missing or duplicate audit event")
    code, result = post("", "refund-status", {"signed_license": first["signed_license"],
                                              "nonce": secrets.token_hex(16)})
    assert_true(code == 200 and result["refunded"] is True, "Original grant survived renewal refund")


LEDGER_COLUMNS = {
    "billing_orders": (
        "order_id,user_id,sku,amount_cents,currency,refunded_amount_cents,status,provider,"
        "checkout_url,qr_code_url,paid_at,refunded_at,provider_trade_no,refund_request_id,"
        "refund_channel_status,refund_provider_id,refund_attempt_id,created_at"
    ),
    "billing_refund_events": "refund_key,order_id,amount_cents,created_at",
    "fade_org_instance_licenses": (
        "license_id,order_id,buyer_user_id,org_instance_id,plan_sku,status,seat_limit,signed_license_json,"
        "activated_at,activated_org_pubkey_b64,expires_at,renewed_count,created_at,updated_at"
    ),
    "fade_org_instance_audit_events": "event_id,license_id,org_instance_id,event_kind,detail_json,created_at",
    "fade_payment_notification_nonces": "notification_key,order_id,processed_at",
}


def copy_ledger_fixture(source: sqlite3.Connection, container_name: str) -> None:
    statements = ["BEGIN;", "SET LOCAL TIME ZONE 'UTC';", "SET LOCAL lock_timeout = '5s';"]
    for table, columns in LEDGER_COLUMNS.items():
        names = columns.split(",")
        rows = [dict(zip(names, row)) for row in source.execute(f"SELECT {columns} FROM {table}")]
        # Only fixture rows travel on stdin. Never interpolate raw SQLite values into psql commands.
        encoded = base64.b64encode(json.dumps(rows).encode()).decode("ascii")
        statements.append(f"""
            CREATE TEMP TABLE staged_{table} ON COMMIT DROP AS
                SELECT {columns} FROM jsonb_populate_recordset(
                    NULL::{table}, convert_from(decode('{encoded}','base64'),'UTF8')::jsonb);
            INSERT INTO {table} ({columns}) SELECT {columns} FROM staged_{table}
                ON CONFLICT DO NOTHING;
            DO $verify$
            BEGIN
                IF EXISTS (SELECT {columns} FROM staged_{table}
                           EXCEPT ALL SELECT {columns} FROM {table}) THEN
                    RAISE EXCEPTION 'conflicting fixture row in {table}';
                END IF;
            END;
            $verify$;
        """)
    statements.append("COMMIT;")
    result = subprocess.run(
        ["docker", "exec", "-i", container_name, "psql", "-Xq", "-U", PG_USER, "-d", PG_DB,
         "-v", "ON_ERROR_STOP=1"],
        input="\n".join(statements), text=True, capture_output=True, timeout=30,
    )
    if result.returncode:
        if "conflicting fixture row in fade_org_instance_licenses" in result.stderr:
            raise ValueError("Conflicting license history")
        raise AssertionError("SQLite to PostgreSQL ledger fixture import failed")


def verify_ledger_copy(container_name: str, schema_path: Path, uid: str) -> None:
    source = sqlite3.connect(":memory:", uri=True)
    try:
        source.execute("ATTACH DATABASE ? AS layout", (schema_path.as_uri() + "?mode=ro",))
        for table, columns in LEDGER_COLUMNS.items():
            actual = {row[1] for row in source.execute(f"PRAGMA layout.table_info({table})")}
            assert_true(actual == set(columns.split(",")), f"Review SQLite column drift in {table}")
            source.execute(f"CREATE TABLE {table} AS SELECT {columns} FROM layout.{table} WHERE 0")
        source.execute("DETACH DATABASE layout")
        created, refunded = "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"
        source.executemany("""
            INSERT INTO billing_orders (order_id,user_id,sku,amount_cents,currency,refunded_amount_cents,
                                        status,provider,paid_at,refunded_at,created_at)
            VALUES (?,?,?,?,'USD',?,'refunded','sandbox',?,?,?)
        """, [
            ("fixture_instance", uid, "org_instance_annual:fixture", 100, 100, created, refunded, created),
            ("fixture_legacy", uid, "project_modular:fixture", 75, 75, created, refunded, created),
        ])
        source.execute("INSERT INTO billing_refund_events VALUES (?,?,?,?)",
                       ("fixture_refund", "fixture_legacy", 75, refunded))
        source.execute("""
            INSERT INTO fade_org_instance_licenses
                (license_id,order_id,buyer_user_id,org_instance_id,plan_sku,status,seat_limit,signed_license_json,
                 activated_at,activated_org_pubkey_b64,expires_at,renewed_count,created_at,updated_at)
            VALUES ('fixture_license','fixture_instance',?,'fixture','org_instance_annual','revoked_refunded',
                    NULL,'not-distributable',?,'fixture-pin','2027-01-01T00:00:00Z',0,?,?)
        """, (uid, created, created, refunded))
        source.execute("INSERT INTO fade_org_instance_audit_events VALUES (?,?,?,?,?,?)",
                       ("fixture_event", "fixture_license", "fixture", "refunded", "{}", refunded))
        source.execute("INSERT INTO fade_payment_notification_nonces VALUES (?,?,?)",
                       ("fixture_instance:paid", "fixture_instance", created))
        source.commit()
        copy_ledger_fixture(source, container_name)
        baseline = {table: query_row_hashes(container_name, PG_DB, table) for table in LEDGER_COLUMNS}
        copy_ledger_fixture(source, container_name)
        source.execute("UPDATE fade_org_instance_licenses SET activated_org_pubkey_b64=NULL")
        source.execute("""
            INSERT INTO billing_orders (order_id,user_id,sku,amount_cents,currency,refunded_amount_cents,
                                        status,provider,created_at)
            VALUES ('fixture_rollback',?,'project_modular',50,'USD',0,'pending','sandbox',?)
        """, (uid, created))
        try:
            copy_ledger_fixture(source, container_name)
        except ValueError:
            pass
        else:
            raise AssertionError("Conflicting activation pin accepted")
        for table, expected in baseline.items():
            assert_true(query_row_hashes(container_name, PG_DB, table) == expected,
                        f"Replay or failed import mutated {table}")
    finally:
        source.close()


def verify_instance_ledger(container_name: str, cloud_url: str, uid: str, owner: str, other: str,
                           schema_path: Path) -> None:
    verify_ledger_copy(container_name, schema_path, uid)
    sql = ""
    migrations = ROOT / "apps/cloud-api/migrations"
    for filename in ("0021_v2_project_modular_entitlements.sql", "0022_fade_org_instance_licensing.sql",
                     "0023_official_curated_catalog_and_license_pin.sql", "0025_org_instance_seats_commercial.sql"):
        sql += "\n" + (migrations / filename).read_text(encoding="utf-8")
    subprocess.run(
        ["docker", "exec", "-i", container_name, "psql", "-Xq", "-U", PG_USER, "-d", PG_DB,
         "-v", "ON_ERROR_STOP=1"],
        input=sql, text=True, capture_output=True, check=True, timeout=30,
    )
    for token, owned in ((owner, True), (other, False)):
        status, data = http_json(f"{cloud_url}/v1/fade/org-instances", token=token)
        assert_true(status == 200 and isinstance(data.get("instances"), list), "Instance lookup failed")
        records = data["instances"]
        assert_true(len(records) == int(owned), "Incorrect instance buyer scope")
        if owned:
            assert_true(records[0]["license_id"] == "fixture_license"
                        and records[0]["status"] == "revoked_refunded"
                        and records[0]["signed_license"] is None, "Refunded license must not be distributed")
        status, invoice = http_json(f"{cloud_url}/v1/billing/orders/fixture_instance/invoice", token=token)
        assert_true(status == (200 if owned else 403), "Incorrect invoice buyer scope")
        if owned:
            assert_true(invoice["net_cents"] == 0 and invoice["refunded_amount_cents"] == 100,
                        "Refunded invoice mismatch")
        status, ledger = http_json(f"{cloud_url}/v1/billing/legacy-reconciliation", token=token)
        assert_true(status == 200 and [o["order_id"] for o in ledger["fade_org_instance_orders"]]
                    == (["fixture_instance"] if owned else []), "Incorrect instance ledger scope")
        legacy = [row for row in ledger["legacy_seat_or_module_orders"] if row["order_id"] == "fixture_legacy"]
        assert_true(len(legacy) == int(owned), "Incorrect historical order ownership")
        if owned:
            assert_true(legacy[0]["amount_cents"] == legacy[0]["refunded_amount_cents"] == 75
                        and legacy[0]["net_cents"] == 0 and legacy[0]["currency"] == "USD",
                        "Historical refund amounts changed during migration")


def run_phase2_governance_and_security(cloud_url: str, cli: Path, root: Path, keypair: tuple,
                                       container_name: str) -> int:
    log("\n=====================================================================")
    log("[Phase 2] Governance, TOTP MFA, Webhook Grants, CDN & Ban Enforcement")
    log("=====================================================================")
    passed = 0

    def pass_check(msg: str) -> None:
        nonlocal passed
        passed += 1
        log(f"  [PASS P2-#{passed:02d}] {msg}")

    def register_user(email: str, password: str = "Pass123456!", device_id: str = "dev-0") -> tuple[str, str]:
        st, resp = http_json(
            f"{cloud_url}/v1/auth/register",
            method="POST",
            json_body={"email": email, "password": password, "device_id": device_id},
        )
        assert_true(st == 200 and resp.get("ok"), f"register {email} failed: {st} {resp}")
        return resp["user_id"], resp["access_token"]

    def checkout_and_pay(token: str, sku: str = "relay_topup_1tb_3usd") -> str:
        st, co = http_json(
            f"{cloud_url}/v1/billing/checkout",
            method="POST",
            token=token,
            json_body={"sku": sku, "provider": "custom_hmac_proxy"},
        )
        assert_true(st == 200 and co.get("ok"), f"checkout failed: {st} {co}")
        order_id = co["order_id"]
        wh_body = json.dumps({"order_id": order_id}).encode("utf-8")
        sig = sign_hmac_b64(BILLING_HMAC_SECRET, wh_body)
        wh_st, wh_data = http_json(
            f"{cloud_url}/v1/billing/webhook",
            method="POST",
            raw_body=wh_body,
            headers={"Content-Type": "application/json", "X-Billing-Signature": sig},
        )
        assert_true(wh_st == 200 and wh_data.get("ok"), f"billing webhook failed: {wh_st} {wh_data}")
        return order_id

    def admin_headers(totp_code: str | None = None) -> dict[str, str]:
        hdrs = {
            "X-Admin-Secret": ADMIN_SECRET,
            "X-Admin-Actor": "pg-e2e-admin",
        }
        if totp_code is not None:
            hdrs["X-Admin-Totp"] = totp_code
        return hdrs

    # -------------------------------------------------------------------------
    # 2.1: 5-Device Session Cap & Revoke
    # -------------------------------------------------------------------------
    cap_email = "session_cap@pg-e2e.local"
    cap_pass = "CapPass2026!"
    cap_uid, _ = register_user(cap_email, cap_pass, device_id="dev-0")

    dev_tokens: dict[str, str] = {}
    for i in range(1, 7):
        dev_id = f"dev-{i}"
        st, resp = http_json(
            f"{cloud_url}/v1/auth/login",
            method="POST",
            json_body={"email": cap_email, "password": cap_pass, "device_id": dev_id},
        )
        assert_true(st == 200 and resp.get("ok"), f"login {dev_id} failed: {st} {resp}")
        dev_tokens[dev_id] = resp["access_token"]

    st, sess_resp = http_json(f"{cloud_url}/v1/auth/sessions", token=dev_tokens["dev-6"])
    assert_true(st == 200 and sess_resp.get("ok"), f"list sessions failed: {st} {sess_resp}")
    sessions = sess_resp.get("sessions", [])
    dev_ids = {s["device_id"] for s in sessions}
    assert_true(
        len(sessions) == 5 and dev_ids == {"dev-2", "dev-3", "dev-4", "dev-5", "dev-6"},
        f"Expected 5 active sessions dev-2..dev-6, got: {sessions}",
    )
    assert_true(
        any(s["device_id"] == "dev-6" and s["is_current"] is True for s in sessions),
        f"Expected dev-6 marked is_current=True: {sessions}",
    )

    st_evicted, _ = http_json(f"{cloud_url}/v1/me", token=dev_tokens["dev-1"])
    assert_true(st_evicted == 401, f"Expected evicted dev-1 token to get 401, got {st_evicted}")

    st_rev, rev_resp = http_json(
        f"{cloud_url}/v1/auth/sessions/dev-2",
        method="DELETE",
        token=dev_tokens["dev-6"],
    )
    assert_true(
        st_rev == 200 and rev_resp.get("ok") and rev_resp.get("revoked_count") == 1,
        f"Revoke dev-2 failed: {st_rev} {rev_resp}",
    )
    st_dev2_after, _ = http_json(f"{cloud_url}/v1/me", token=dev_tokens["dev-2"])
    assert_true(st_dev2_after == 401, f"Expected revoked dev-2 token to get 401, got {st_dev2_after}")
    pass_check("5-device session cap evicted oldest (dev-1 -> 401) & DELETE /v1/auth/sessions/dev-2 revoked dev-2 (401)")

    creator_tok = dev_tokens["dev-6"]
    st_retired_co, retired_co = http_json(
        f"{cloud_url}/v1/billing/checkout",
        method="POST",
        token=creator_tok,
        json_body={"sku": "membership_annual_15usd", "provider": "stripe"},
    )
    assert_true(
        st_retired_co == 410 and retired_co.get("code") == "FADE_LEGACY_MODULAR_RETIRED",
        f"Expected retired membership_annual_15usd checkout to return 410 FADE_LEGACY_MODULAR_RETIRED, got {st_retired_co} {retired_co}",
    )
    st_retired_qt, retired_qt = http_json(
        f"{cloud_url}/v1/billing/quote",
        method="POST",
        json_body={"plan_type": "membership_annual_15usd", "provider": "stripe"},
    )
    assert_true(
        st_retired_qt == 410 and retired_qt.get("code") == "FADE_LEGACY_MODULAR_RETIRED",
        f"Expected retired membership_annual_15usd quote to return 410 FADE_LEGACY_MODULAR_RETIRED, got {st_retired_qt} {retired_qt}",
    )

    st_disabled, _ = http_json(
        f"{cloud_url}/v1/billing/checkout", method="POST", token=creator_tok,
        json_body={"sku": "relay_topup_1tb_3usd", "provider": "sandbox"},
    )
    assert_true(st_disabled == 403, "Disabled sandbox checkout must be rejected")

    # -------------------------------------------------------------------------
    # 2.2: Billing Orders, Unconfigured Live Provider 502 Guard & Electronic Receipt
    # -------------------------------------------------------------------------
    st_unconf, unconf_resp = http_json(
        f"{cloud_url}/v1/billing/checkout",
        method="POST",
        token=creator_tok,
        json_body={"sku": "relay_topup_1tb_3usd", "provider": "stripe"},
    )
    assert_true(
        st_unconf == 502 and "checkout_url" not in unconf_resp,
        f"Expected unconfigured stripe checkout to fail closed with HTTP 502 (no fake URL), got {st_unconf} {unconf_resp}",
    )

    order_id = checkout_and_pay(creator_tok, "relay_topup_1tb_3usd")
    st, orders_resp = http_json(f"{cloud_url}/v1/billing/orders", token=creator_tok)
    assert_true(st == 200 and orders_resp.get("ok"), f"list orders failed: {st} {orders_resp}")
    matched_orders = [o for o in orders_resp.get("orders", []) if o["order_id"] == order_id]
    assert_true(
        len(matched_orders) == 1
        and matched_orders[0]["status"] == "paid"
        and matched_orders[0]["amount_cents"] == 300
        and bool(matched_orders[0].get("paid_at")),
        f"Paid order mismatch in /v1/billing/orders: {matched_orders}",
    )

    st, rcp_resp = http_json(f"{cloud_url}/v1/billing/orders/{order_id}/receipt", token=creator_tok)
    assert_true(st == 200 and rcp_resp.get("ok"), f"order receipt failed: {st} {rcp_resp}")
    rcp_num = str(rcp_resp.get("receipt_number", ""))
    assert_true(
        rcp_num.startswith(("RCPT-", "RCP-"))
        and rcp_resp.get("amount_cents") == 300
        and rcp_resp.get("email") == cap_email
        and rcp_resp.get("status") == "paid",
        f"Electronic receipt assertion failed: {rcp_resp}",
    )
    pass_check(f"Billing orders & electronic receipt verified ({rcp_num}, amount_cents=300, email={cap_email})")

    # -------------------------------------------------------------------------
    # 2.3: Third-Party Auto-Grant Webhook + Signed CDN Download & Tamper Guard
    # -------------------------------------------------------------------------
    paid_tpl_bytes, paid_evidence = pack_web_fixture(cli, root, "pg-webhook-paid", "env_live", keypair)
    st, up_resp = http_json(
        f"{cloud_url}/v1/templates/upload",
        method="POST",
        token=creator_tok,
        raw_body=paid_tpl_bytes,
        headers={
            **paid_evidence,
            "Content-Type": "application/octet-stream",
            "X-Template-Slug": "pg-webhook-paid",
            "X-Template-Name": "PG Webhook Paid Template",
            "X-Template-Profile": "web",
            "X-Template-Visibility": "designated_paid",
            "X-Template-Category": "fullstack",
            "X-Template-Version": "1.0.0",
        },
    )
    assert_true(st == 200 and up_resp.get("ok"), f"designated_paid upload failed: {st} {up_resp}")
    wh_tpl_id = up_resp["template_id"]

    buyer_email = "webhook_buyer@pg-e2e.local"
    buyer_pass = "BuyerPass2026!"
    buyer_uid, buyer_tok = register_user(buyer_email, buyer_pass, device_id="buyer-1")
    verify_instance_ledger(container_name, cloud_url, cap_uid, creator_tok, buyer_tok,
                           root / "cloud-data" / "cloud.sqlite")
    checkout_and_pay(buyer_tok, "relay_topup_1tb_3usd")

    # Cross-account receipt protection check
    st_other_rcp, _ = http_json(f"{cloud_url}/v1/billing/orders/{order_id}/receipt", token=buyer_tok)
    assert_true(st_other_rcp == 401, f"Expected 401 for cross-account receipt read, got {st_other_rcp}")

    # Before grant -> 403
    st_pre, _ = http_json(f"{cloud_url}/v1/templates/{wh_tpl_id}/acquire", method="POST", token=buyer_tok)
    assert_true(st_pre == 403, f"Expected 403 before webhook grant, got {st_pre}")

    # K03: Grant webhook requires dedicated WPMMCC_GRANT_WEBHOOK_HMAC_SECRET & canonical "{template_id}\n{timestamp}\n{nonce}\n" + body
    grant_payload = json.dumps({"grantee_email_or_id": buyer_email}).encode("utf-8")

    def grant_webhook_headers(template_id: str, secret: str, nonce: str, ts: int | None = None) -> dict[str, str]:
        ts_val = int(time.time()) if ts is None else ts
        canonical = f"{template_id}\n{ts_val}\n{nonce}\n".encode("utf-8") + grant_payload
        return {
            "Content-Type": "application/json",
            "X-Wpmmcc-Timestamp": str(ts_val),
            "X-Wpmmcc-Nonce": nonce,
            "X-Wpmmcc-Signature": sign_hmac_b64(secret, canonical),
        }

    # Bad signature & reusing BILLING_HMAC_SECRET -> 401
    st_bad_sig, _ = http_json(
        f"{cloud_url}/v1/templates/{wh_tpl_id}/grants/webhook",
        method="POST",
        raw_body=grant_payload,
        headers={
            "Content-Type": "application/json",
            "X-Wpmmcc-Timestamp": str(int(time.time())),
            "X-Wpmmcc-Nonce": f"nonce_bad_{secrets.token_hex(6)}",
            "X-Wpmmcc-Signature": "invalid-b64-signature",
        },
    )
    assert_true(st_bad_sig == 401, f"Expected 401 for bad X-Wpmmcc-Signature, got {st_bad_sig}")

    st_bill_sec, _ = http_json(
        f"{cloud_url}/v1/templates/{wh_tpl_id}/grants/webhook",
        method="POST",
        raw_body=grant_payload,
        headers=grant_webhook_headers(wh_tpl_id, BILLING_HMAC_SECRET, f"nonce_bill_{secrets.token_hex(6)}"),
    )
    assert_true(st_bill_sec == 401, f"K03 expected 401 when signing grant webhook with BILLING_HMAC_SECRET, got {st_bill_sec}")

    # Valid signature on nonexistent template -> 404 (not 500 FK error)
    st_missing_tpl, _ = http_json(
        f"{cloud_url}/v1/templates/tpl_does_not_exist/grants/webhook",
        method="POST",
        raw_body=grant_payload,
        headers=grant_webhook_headers("tpl_does_not_exist", GRANT_WEBHOOK_HMAC_SECRET, f"nonce_miss_{secrets.token_hex(6)}"),
    )
    assert_true(st_missing_tpl == 404, f"Expected 404 for webhook grant on missing template, got {st_missing_tpl}")

    # Valid signature -> 200, and replay of same nonce -> 409 Conflict
    valid_nonce = f"nonce_ok_{secrets.token_hex(8)}"
    valid_hdrs = grant_webhook_headers(wh_tpl_id, GRANT_WEBHOOK_HMAC_SECRET, valid_nonce)
    st_grant, grant_resp = http_json(
        f"{cloud_url}/v1/templates/{wh_tpl_id}/grants/webhook",
        method="POST",
        raw_body=grant_payload,
        headers=valid_hdrs,
    )
    assert_true(
        st_grant == 200 and grant_resp.get("ok") and grant_resp.get("grantee_user_id") == buyer_uid,
        f"Webhook grant failed: {st_grant} {grant_resp}",
    )
    st_replay, _ = http_json(
        f"{cloud_url}/v1/templates/{wh_tpl_id}/grants/webhook",
        method="POST",
        raw_body=grant_payload,
        headers=valid_hdrs,
    )
    assert_true(st_replay == 409, f"K03 expected 409 Conflict on grant webhook nonce replay, got {st_replay}")

    # Acquire -> 200 with signed CDN URL
    st_acq, acq_resp = http_json(f"{cloud_url}/v1/templates/{wh_tpl_id}/acquire", method="POST", token=buyer_tok)
    assert_true(
        st_acq == 200 and acq_resp.get("ok") and acq_resp.get("version") == "1.0.0",
        f"Acquire after webhook grant failed: {st_acq} {acq_resp}",
    )
    dl_path = str(acq_resp["download_url"])
    assert_true(
        dl_path.startswith(f"/v1/cdn/templates/{wh_tpl_id}/1.0.0?"),
        f"Unexpected signed CDN download_url: {dl_path}",
    )

    # Tampered signature -> 401/403
    parsed_dl = urllib.parse.urlsplit(dl_path)
    qs = urllib.parse.parse_qsl(parsed_dl.query, keep_blank_values=True)
    orig_sig = dict(qs)["sig"]
    tampered_sig = ("A" if orig_sig[0] != "A" else "B") + orig_sig[1:]
    tampered_query = urllib.parse.urlencode([(k, tampered_sig if k == "sig" else v) for k, v in qs])
    tampered_url = f"{cloud_url}{parsed_dl.path}?{tampered_query}"
    st_tamp, _, _ = http_req(tampered_url)
    assert_true(st_tamp in (401, 403), f"Expected 401/403 for tampered CDN sig, got {st_tamp}")

    # Valid signed URL -> exact .tplpkg bytes
    st_dl, _, dl_bytes = http_req(f"{cloud_url}{dl_path}")
    assert_true(st_dl == 200 and dl_bytes == paid_tpl_bytes, f"Valid CDN download failed or bytes mismatch: st={st_dl}")
    pass_check("Webhook auto-grant HMAC verified (bad=401, valid=200), tampered CDN sig blocked & valid CDN returned exact bytes")

    # -------------------------------------------------------------------------
    # 2.4: Admin TOTP MFA + Membership Grant + Template Suspend + User Ban
    # -------------------------------------------------------------------------
    # Missing TOTP -> 401
    st_no_totp, _ = http_json(f"{cloud_url}/v1/admin/overview", headers=admin_headers(None))
    assert_true(st_no_totp == 401, f"Expected 401 without X-Admin-Totp, got {st_no_totp}")

    # Wrong TOTP -> 401
    live_totp = compute_totp(ADMIN_TOTP_SECRET)
    wrong_totp = "000000" if live_totp != "000000" else "111111"
    st_wrong_totp, _ = http_json(f"{cloud_url}/v1/admin/overview", headers=admin_headers(wrong_totp))
    assert_true(st_wrong_totp == 401, f"Expected 401 with wrong X-Admin-Totp, got {st_wrong_totp}")

    # Valid TOTP -> overview & users 200
    st_ov, ov_resp = http_json(
        f"{cloud_url}/v1/admin/overview",
        headers=admin_headers(compute_totp(ADMIN_TOTP_SECRET)),
    )
    assert_true(
        st_ov == 200 and ov_resp.get("ok") and ov_resp.get("users_total", 0) >= 2 and ov_resp.get("orders_paid", 0) >= 2,
        f"Admin overview with valid TOTP failed: {st_ov} {ov_resp}",
    )

    st_us, us_resp = http_json(
        f"{cloud_url}/v1/admin/users",
        headers=admin_headers(compute_totp(ADMIN_TOTP_SECRET)),
    )
    assert_true(
        st_us == 200 and us_resp.get("ok") and len(us_resp.get("users", [])) >= 2,
        f"Admin list users with valid TOTP failed: {st_us} {us_resp}",
    )
    pass_check("Admin TOTP MFA enforced (missing/wrong=401) & valid RFC 6238 TOTP passed /v1/admin/overview + /v1/admin/users")

    # Admin membership grant to free user -> paid + 1TB quota
    free_email = "free_grant_target@pg-e2e.local"
    free_uid, free_tok = register_user(free_email, "FreePass2026!", device_id="free-1")
    st_me_before, me_before = http_json(f"{cloud_url}/v1/me", token=free_tok)
    assert_true(
        st_me_before == 200 and me_before.get("is_paid_member") is False and me_before.get("relay_remaining_bytes") == 0,
        f"Expected unpaid /v1/me before grant: {me_before}",
    )

    st_mg, mg_resp = http_json(
        f"{cloud_url}/v1/admin/users/{free_uid}/membership-grant",
        method="POST",
        headers=admin_headers(compute_totp(ADMIN_TOTP_SECRET)),
        json_body={"days": 365, "reason": "PostgreSQL E2E admin grant"},
    )
    assert_true(
        st_mg == 200 and mg_resp.get("ok") and mg_resp.get("days") == 365 and bool(mg_resp.get("membership_expires_at")),
        f"Admin membership-grant failed: {st_mg} {mg_resp}",
    )
    st_me_after, me_after = http_json(f"{cloud_url}/v1/me", token=free_tok)
    assert_true(
        st_me_after == 200
        and me_after.get("is_paid_member") is True
        and me_after.get("relay_included_bytes") == ONE_TB_BYTES
        and me_after.get("relay_remaining_bytes") == ONE_TB_BYTES,
        f"Expected paid + 1TB after admin grant: {me_after}",
    )
    pass_check("Admin membership-grant (365d) activated paid membership & provisioned 1TB relay quota")

    # Admin template suspend -> removed from public GET /v1/templates
    pub_tpl_bytes, pub_evidence = pack_web_fixture(cli, root, "pg-public-suspend", "instantiate", keypair)
    st_pub, pub_resp = http_json(
        f"{cloud_url}/v1/templates/upload",
        method="POST",
        token=creator_tok,
        raw_body=pub_tpl_bytes,
        headers={
            **pub_evidence,
            "Content-Type": "application/octet-stream",
            "X-Template-Slug": "pg-public-suspend",
            "X-Template-Name": "PG Public Suspendable Template",
            "X-Template-Profile": "web",
            "X-Template-Visibility": "free_public",
            "X-Template-Category": "general",
            "X-Template-Version": "1.0.0",
        },
    )
    assert_true(st_pub == 200 and pub_resp.get("ok"), f"public template upload failed: {st_pub} {pub_resp}")
    suspend_tpl_id = pub_resp["template_id"]

    st_cat1, cat1 = http_json(f"{cloud_url}/v1/templates")
    assert_true(
        st_cat1 == 200 and any(t["id"] == suspend_tpl_id for t in cat1.get("templates", [])),
        "Uploaded free_public template not visible in public GET /v1/templates before suspend",
    )

    st_susp, susp_resp = http_json(
        f"{cloud_url}/v1/admin/templates/{suspend_tpl_id}/suspend",
        method="POST",
        headers=admin_headers(compute_totp(ADMIN_TOTP_SECRET)),
    )
    assert_true(
        st_susp == 200 and susp_resp.get("ok") and susp_resp.get("status") == "suspended",
        f"Admin template suspend failed: {st_susp} {susp_resp}",
    )
    st_cat2, cat2 = http_json(f"{cloud_url}/v1/templates")
    assert_true(
        st_cat2 == 200 and all(t["id"] != suspend_tpl_id for t in cat2.get("templates", [])),
        f"Suspended template {suspend_tpl_id} still visible in public GET /v1/templates!",
    )
    pass_check("Admin template suspend immediately hid template from public GET /v1/templates")

    # Admin user ban enforcement -> active token rejected (403) on /v1/me & relay-ticket, login rejected (403)
    st_sp, sp_resp = http_json(
        f"{cloud_url}/v1/shared-projects",
        method="POST",
        token=buyer_tok,
        json_body={"name": "Buyer Ban Test Project"},
    )
    assert_true(st_sp == 200 and sp_resp.get("ok"), f"create shared project for ban test failed: {st_sp} {sp_resp}")
    ban_proj_id = sp_resp["shared_project_id"]

    st_tkt_pre, tkt_pre = http_json(
        f"{cloud_url}/v1/shared-projects/{ban_proj_id}/relay-ticket",
        method="POST",
        token=buyer_tok,
        json_body={"node_id": "nd_buyer_pre_ban"},
    )
    assert_true(st_tkt_pre == 200 and tkt_pre.get("ok"), f"relay-ticket before ban failed: {st_tkt_pre} {tkt_pre}")

    st_ban, ban_resp = http_json(
        f"{cloud_url}/v1/admin/users/{buyer_uid}/status",
        method="POST",
        headers=admin_headers(compute_totp(ADMIN_TOTP_SECRET)),
        json_body={"status": "banned", "reason": "PostgreSQL E2E ban enforcement"},
    )
    assert_true(st_ban == 200 and ban_resp.get("status") == "banned", f"admin ban failed: {st_ban} {ban_resp}")

    st_ban_me, _ = http_json(f"{cloud_url}/v1/me", token=buyer_tok)
    assert_true(st_ban_me == 403, f"Expected 403 on /v1/me for banned user, got {st_ban_me}")

    st_ban_tkt, _ = http_json(
        f"{cloud_url}/v1/shared-projects/{ban_proj_id}/relay-ticket",
        method="POST",
        token=buyer_tok,
        json_body={"node_id": "nd_buyer_post_ban"},
    )
    assert_true(st_ban_tkt == 403, f"Expected 403 on relay-ticket for banned user, got {st_ban_tkt}")

    st_ban_login, _ = http_json(
        f"{cloud_url}/v1/auth/login",
        method="POST",
        json_body={"email": buyer_email, "password": buyer_pass, "device_id": "buyer-2"},
    )
    assert_true(st_ban_login == 403, f"Expected 403 on /v1/auth/login for banned user, got {st_ban_login}")
    pass_check("Admin user ban immediately blocked active token on /v1/me (403), relay-ticket (403) & login (403)")

    # -------------------------------------------------------------------------
    # 2.5: Email Verification & Password Reset Lifecycle on PostgreSQL 16
    # -------------------------------------------------------------------------
    st_ev_req, ev_req = http_json(f"{cloud_url}/v1/auth/request-email-verify", method="POST", token=free_tok)
    assert_true(st_ev_req == 200 and bool(ev_req.get("verify_token")), f"request-email-verify failed: {st_ev_req} {ev_req}")
    st_ev_ok, ev_ok = http_json(
        f"{cloud_url}/v1/auth/verify-email",
        method="POST",
        json_body={"token": ev_req["verify_token"]},
    )
    assert_true(st_ev_ok == 200 and ev_ok.get("email_verified") is True, f"verify-email failed: {st_ev_ok} {ev_ok}")

    st_pr_req, pr_req = http_json(
        f"{cloud_url}/v1/auth/password-reset/request",
        method="POST",
        json_body={"email": free_email},
    )
    assert_true(st_pr_req == 200 and bool(pr_req.get("reset_token")), f"password-reset/request failed: {st_pr_req} {pr_req}")
    new_free_pass = "NewFreePass2026!"
    st_pr_cfm, pr_cfm = http_json(
        f"{cloud_url}/v1/auth/password-reset/confirm",
        method="POST",
        json_body={"token": pr_req["reset_token"], "new_password": new_free_pass},
    )
    assert_true(st_pr_cfm == 200 and pr_cfm.get("ok"), f"password-reset/confirm failed: {st_pr_cfm} {pr_cfm}")

    # Old session invalidated; login with new password succeeds
    st_old_sess, _ = http_json(f"{cloud_url}/v1/me", token=free_tok)
    assert_true(st_old_sess == 401, f"Expected old session 401 after password reset, got {st_old_sess}")
    st_new_login, new_login = http_json(
        f"{cloud_url}/v1/auth/login",
        method="POST",
        json_body={"email": free_email, "password": new_free_pass, "device_id": "free-2"},
    )
    assert_true(st_new_login == 200 and new_login.get("ok"), f"login with reset password failed: {st_new_login} {new_login}")
    st_me_v, me_v = http_json(f"{cloud_url}/v1/me", token=new_login["access_token"])
    assert_true(st_me_v == 200 and me_v.get("email_verified") is True, f"Expected email_verified=True: {me_v}")
    pass_check("Email verification & password reset lifecycle verified cleanly on PostgreSQL 16")

    # -------------------------------------------------------------------------
    # 2.6: Full Remaining PG Query Coverage (ILIKE search, top-up + refund,
    #      admin/orders, admin/templates, shared-projects list + rendezvous)
    # -------------------------------------------------------------------------
    st_q, q_resp = http_json(
        f"{cloud_url}/v1/templates?q=WordPress&category=cms&visibility=free_public&source=official"
    )
    wordpress = next((t for t in q_resp.get("templates", []) if t.get("slug") == "official-cloud-wp-cms"), None)
    assert_true(
        st_q == 200 and wordpress is not None,
        f"ILIKE/category/visibility template search failed on PG: {st_q} {q_resp}",
    )
    # Phase 2 restarted Cloud with the same storage; metadata alone is not enough.
    st_wp, wp = http_json(f"{cloud_url}/v1/templates/{wordpress['id']}/acquire", method="POST")
    assert_true(st_wp == 200 and wp.get("version") == "1.1.0", "official template not acquirable after restart")
    wp_path = wp.get("download_url", "")
    assert_true(wp_path.startswith("/v1/cdn/templates/"), "official download must stay on loopback")
    st_wp_download, _, wp_bytes = http_req(f"{cloud_url}{wp_path}")
    assert_true(
        st_wp_download == 200 and hashlib.sha256(wp_bytes).hexdigest() == wp.get("package_sha256"),
        "official archive missing or changed after restart",
    )

    st_ao, ao_resp = http_json(
        f"{cloud_url}/v1/admin/orders",
        headers=admin_headers(compute_totp(ADMIN_TOTP_SECRET)),
    )
    assert_true(st_ao == 200 and len(ao_resp.get("orders", [])) >= 2, f"admin/orders failed: {st_ao} {ao_resp}")

    st_at, at_resp = http_json(
        f"{cloud_url}/v1/admin/templates",
        headers=admin_headers(compute_totp(ADMIN_TOTP_SECRET)),
    )
    assert_true(st_at == 200 and len(at_resp.get("templates", [])) >= 2, f"admin/templates failed: {st_at} {at_resp}")

    # $3/1TB relay top-up checkout -> pay -> Stripe provider webhook refund
    topup_ord = checkout_and_pay(creator_tok, "relay_topup_1tb_3usd")
    st_me_top, me_top = http_json(f"{cloud_url}/v1/me", token=creator_tok)
    assert_true(
        st_me_top == 200 and me_top.get("relay_topup_bytes") == 2 * ONE_TB_BYTES,
        f"Expected 2TB total topup after second settle: {me_top}",
    )
    stripe_ts = int(time.time())
    stripe_body = json.dumps(
        {
            "id": "evt_pg_ref_01",
            "type": "charge.refunded",
            "data": {
                "object": {
                    "id": "ch_pg_01",
                    "amount": 300,
                    "amount_refunded": 300,
                    "currency": "usd",
                    "refunded": True,
                    "metadata": {"order_id": topup_ord},
                }
            },
        }
    ).encode("utf-8")
    stripe_sig_hex = hmac.new(
        BILLING_HMAC_SECRET.encode("utf-8"),
        f"{stripe_ts}.".encode("utf-8") + stripe_body,
        hashlib.sha256,
    ).hexdigest()
    st_ref, ref_resp = http_json(
        f"{cloud_url}/v1/billing/webhook/stripe",
        method="POST",
        raw_body=stripe_body,
        headers={
            "Content-Type": "application/json",
            "Stripe-Signature": f"t={stripe_ts},v1={stripe_sig_hex}",
        },
    )
    assert_true(st_ref == 200 and ref_resp.get("action") == "refunded", f"Stripe topup refund failed: {st_ref} {ref_resp}")
    ledger_status, ledger = http_json(f"{cloud_url}/v1/billing/legacy-reconciliation", token=creator_tok)
    legacy_ids = [o["order_id"] for o in ledger["legacy_seat_or_module_orders"]]
    assert_true(
        ledger_status == 200
        and set(legacy_ids) == {"fixture_legacy"}
        and order_id not in legacy_ids
        and topup_ord not in legacy_ids
        and "fixture_instance" not in legacy_ids,
        f"Traffic and instance orders must not count as legacy membership: {ledger}",
    )
    traffic_pairs = {(o["order_id"], o["net_cents"]) for o in ledger["traffic_orders"]}
    assert_true(
        traffic_pairs == {(order_id, 300), (topup_ord, 0)},
        f"Traffic ledger mismatch: {ledger}",
    )
    st_me_post_ref, me_post_ref = http_json(f"{cloud_url}/v1/me", token=creator_tok)
    assert_true(
        st_me_post_ref == 200 and me_post_ref.get("relay_topup_bytes") == ONE_TB_BYTES,
        f"Expected 1TB remaining topup bytes after refund: {me_post_ref}",
    )

    # Shared projects list + rendezvous + non-null last_seen_at in list_members
    st_csp, csp_resp = http_json(
        f"{cloud_url}/v1/shared-projects",
        method="POST",
        token=creator_tok,
        json_body={"name": "Creator PG Rendezvous Project"},
    )
    assert_true(st_csp == 200 and csp_resp.get("ok"), f"create shared project failed: {st_csp} {csp_resp}")
    rv_proj_id = csp_resp["shared_project_id"]

    st_lsp, lsp_resp = http_json(f"{cloud_url}/v1/shared-projects", token=creator_tok)
    assert_true(
        st_lsp == 200 and any(p["shared_project_id"] == rv_proj_id for p in lsp_resp.get("shared_projects", [])),
        f"list shared projects missing {rv_proj_id}: {lsp_resp}",
    )

    st_rv, rv_resp = http_json(
        f"{cloud_url}/v1/shared-projects/{rv_proj_id}/rendezvous",
        method="POST",
        token=creator_tok,
        json_body={"node_id": "nd_pg_creator", "direct_addrs": ["127.0.0.1:49999"]},
    )
    assert_true(
        st_rv == 200 and any(p["node_id"] == "nd_pg_creator" and p["last_seen_at"] for p in rv_resp.get("peers", [])),
        f"rendezvous failed: {st_rv} {rv_resp}",
    )

    st_lm, lm_resp = http_json(f"{cloud_url}/v1/shared-projects/{rv_proj_id}/members", token=creator_tok)
    assert_true(
        st_lm == 200 and any(m["node_id"] == "nd_pg_creator" and m["last_seen_at"] for m in lm_resp.get("members", [])),
        f"list members with non-null last_seen_at failed: {st_lm} {lm_resp}",
    )
    pass_check("Remaining PG paths verified: ILIKE search, $3/1TB topup+Stripe refund, admin/orders+templates, shared-projects+rendezvous")

    # -------------------------------------------------------------------------
    # 2.7: P0 #12 GDPR/PIPL Self-Service Data Export & Account Deletion on PostgreSQL 16
    # -------------------------------------------------------------------------
    gdpr_email = "gdpr_throwaway@pg-e2e.local"
    gdpr_pass = "GdprPass2026!"
    gdpr_uid, gdpr_tok = register_user(gdpr_email, gdpr_pass, device_id="gdpr-dev-1")
    gdpr_order_id = checkout_and_pay(gdpr_tok, "relay_topup_1tb_3usd")

    st_exp, exp_resp = http_json(f"{cloud_url}/v1/account/export", token=gdpr_tok)
    assert_true(
        st_exp == 200
        and exp_resp.get("ok") is True
        and isinstance(exp_resp.get("profile"), dict)
        and exp_resp["profile"].get("id") == gdpr_uid
        and exp_resp["profile"].get("email") == gdpr_email
        and any(o.get("order_id") == gdpr_order_id for o in exp_resp.get("billing_orders", [])),
        f"P0 #12 PG16 /v1/account/export failed or missing profile/orders: {st_exp} {exp_resp}",
    )

    st_del_bad, _ = http_json(
        f"{cloud_url}/v1/account/delete",
        method="POST",
        token=gdpr_tok,
        json_body={"password": "WrongPassword!999"},
    )
    assert_true(st_del_bad == 401, f"Expected 401 for wrong password on /v1/account/delete, got {st_del_bad}")

    st_del, del_resp = http_json(
        f"{cloud_url}/v1/account/delete",
        method="POST",
        token=gdpr_tok,
        json_body={"password": gdpr_pass, "confirm": "DELETE"},
    )
    assert_true(
        st_del == 200 and del_resp.get("ok") is True and del_resp.get("deleted") is True,
        f"P0 #12 PG16 /v1/account/delete failed: {st_del} {del_resp}",
    )

    st_gdpr_me, _ = http_json(f"{cloud_url}/v1/me", token=gdpr_tok)
    assert_true(st_gdpr_me == 401, f"Expected old session to return 401 after GDPR deletion, got {st_gdpr_me}")

    st_gdpr_login, _ = http_json(
        f"{cloud_url}/v1/auth/login",
        method="POST",
        json_body={"email": gdpr_email, "password": gdpr_pass, "device_id": "gdpr-dev-2"},
    )
    assert_true(st_gdpr_login == 401, f"Expected re-login to return 401 after GDPR deletion, got {st_gdpr_login}")
    pass_check("P0 #12 GDPR export (/v1/account/export) & delete (/v1/account/delete -> 401 session & login) verified on PostgreSQL 16")

    return passed


def query_row_hashes(container_name: str, db_name: str, table: str) -> list[str]:
    # Compare full rows irrespective of physical order, preserving duplicates.
    # Only hashes are returned by psql; never emit row contents or hashes in logs.
    proc = subprocess.run(
        [
            "docker",
            "exec",
            container_name,
            "psql",
            "-U",
            PG_USER,
            "-d",
            db_name,
            "-XqAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            "SET TIME ZONE 'UTC'; "
            f"SELECT encode(sha256(convert_to(to_jsonb(row_data)::text, 'UTF8')), 'hex') "
            f"FROM {table} AS row_data ORDER BY 1;",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return proc.stdout.splitlines()


def run_phase3_backup_and_restore_drill(
    container_name: str,
    database_url: str,
    backup_dir: Path,
    *,
    include_instance_ledger: bool = False,
) -> dict[str, int]:
    log("\n=====================================================================")
    log("[Phase 3] Real Populated PostgreSQL Backup & Restore Drill")
    log("=====================================================================")

    env = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR", "LANG", "DOCKER_HOST", "DOCKER_CONTEXT")
           if key in os.environ}
    env["POSTGRES_IMAGE"] = POSTGRES_IMAGE

    # 3.1: Backup
    backup_proc = subprocess.run(
        ["bash", str(ROOT / "scripts" / "backup-postgres.sh"), database_url, str(backup_dir)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    assert_true(
        backup_proc.returncode == 0 and "BACKUP_OK" in backup_proc.stdout,
        f"backup-postgres.sh failed (rc={backup_proc.returncode}):\nSTDOUT:\n{backup_proc.stdout}\nSTDERR:\n{backup_proc.stderr}",
    )

    backup_file = ""
    checksum_file = ""
    for line in backup_proc.stdout.splitlines():
        if line.startswith("BACKUP_FILE="):
            backup_file = line.split("=", 1)[1].strip()
        elif line.startswith("CHECKSUM_FILE="):
            checksum_file = line.split("=", 1)[1].strip()
    assert_true(
        bool(backup_file) and Path(backup_file).is_file() and Path(backup_file).stat().st_size > 0,
        f"Invalid BACKUP_FILE parsed from output: {backup_proc.stdout}",
    )
    assert_true(
        bool(checksum_file) and Path(checksum_file).is_file(),
        f"Invalid CHECKSUM_FILE parsed from output: {backup_proc.stdout}",
    )
    log(f"  [PASS P3-#01] backup-postgres.sh succeeded: {Path(backup_file).name}")

    # 3.2: Tampered SHA-256 rejection
    orig_sha_line = Path(checksum_file).read_text(encoding="utf-8").strip()
    first_hex = orig_sha_line[0].lower()
    flipped_hex = "0" if first_hex != "0" else "1"
    tampered_sha_path = backup_dir / "tampered.sha256"
    tampered_sha_path.write_text(flipped_hex + orig_sha_line[1:] + "\n", encoding="utf-8")

    tampered_proc = subprocess.run(
        ["bash", str(ROOT / "scripts" / "restore-drill.sh"), backup_file, str(tampered_sha_path)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    assert_true(
        tampered_proc.returncode != 0 and "SHA-256 checksum mismatch" in tampered_proc.stderr,
        f"Expected explicit checksum mismatch, got rc={tampered_proc.returncode}:\n{tampered_proc.stderr}",
    )
    log("  [PASS P3-#02] restore-drill.sh rejected tampered .sha256 checksum (non-zero exit)")

    # 3.3: Full restore drill into wpmmcc_restore_drill (KEEP_DRILL_DB=1, MIN_USERS=1)
    drill_env = env.copy()
    drill_env["DATABASE_URL"] = database_url
    drill_env["KEEP_DRILL_DB"] = "1"
    drill_env["DRILL_DB_NAME"] = DRILL_DB
    drill_env["MIN_USERS"] = "1"
    drill_proc = subprocess.run(
        ["bash", str(ROOT / "scripts" / "restore-drill.sh"), backup_file, checksum_file],
        cwd=ROOT,
        env=drill_env,
        capture_output=True,
        text=True,
    )
    assert_true(
        drill_proc.returncode == 0 and "RESTORE_DRILL_OK" in drill_proc.stdout,
        f"restore-drill.sh failed (rc={drill_proc.returncode}):\nSTDOUT:\n{drill_proc.stdout}\nSTDERR:\n{drill_proc.stderr}",
    )
    log(f"  [PASS P3-#03] restore-drill.sh passed (RESTORE_DRILL_OK) into '{DRILL_DB}'")

    # 3.4: Full row comparison across populated tables (including 0005 migration tables)
    tables = [
        "users",
        "sessions",
        "memberships",
        "relay_quotas",
        "billing_orders",
        "membership_grants",
        "quota_topup_batches",
        "billing_refund_events",
        "templates",
        "template_grants",
        "shared_projects",
        "admin_audit_logs",
    ]
    counts: dict[str, int] = {}
    if include_instance_ledger:
        tables.extend(["fade_org_instance_licenses", "fade_org_instance_audit_events",
                       "fade_payment_notification_nonces"])
    for tbl in tables:
        source = query_row_hashes(container_name, PG_DB, tbl)
        restored = query_row_hashes(container_name, DRILL_DB, tbl)
        src_count, dst_count = len(source), len(restored)
        assert_true(
            src_count > 0 and src_count == dst_count,
            f"Row count mismatch or empty table '{tbl}': {PG_DB}={src_count}, {DRILL_DB}={dst_count}",
        )
        assert_true(source == restored, f"Restored row contents differ for '{tbl}'")
        counts[tbl] = src_count
    if include_instance_ledger:
        # T09: fade_public_template_submissions is permanently closed to new inserts; verify schema & row parity (0==0).
        pub_src = query_row_hashes(container_name, PG_DB, "fade_public_template_submissions")
        pub_dst = query_row_hashes(container_name, DRILL_DB, "fade_public_template_submissions")
        assert_true(
            pub_src == pub_dst and len(pub_src) == 0,
            f"T09 archived table parity failed: {PG_DB}={len(pub_src)}, {DRILL_DB}={len(pub_dst)}",
        )
        counts["fade_public_template_submissions"] = len(pub_src)
    counts_str = ", ".join(f"{k}={v}" for k, v in counts.items())
    log(f"  [PASS P3-#04] Row counts and full-row SHA-256 fingerprints match: {counts_str}")
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description="Run full PostgreSQL 16 production E2E verification")
    parser.add_argument(
        "--build",
        action="store_true",
        help="Run cargo build for cloud-api, relay-server & app-cli before tests",
    )
    parser.add_argument(
        "--portal-restore", action="store_true",
        help="Populate disposable PostgreSQL via the Chromium Portal suite, then run the 12-table restore drill",
    )
    args = parser.parse_args()

    target_dir = ROOT / "target" / "debug"
    cloud_bin = target_dir / "wpmmcc-cloud-api"
    relay_bin = target_dir / "wpmmcc-relay-server"
    cli_bin = target_dir / "wpmmcc-dev"
    desktop_bin = target_dir / "wpmmcc-desktop"

    if args.build or not (
        cloud_bin.is_file() and relay_bin.is_file() and cli_bin.is_file() and desktop_bin.is_file()
    ):
        log("[INFO] Building wpmmcc-cloud-api, wpmmcc-relay-server, wpmmcc-app-cli, and wpmmcc-desktop...")
        subprocess.run(
            [
                "cargo",
                "build",
                "--bins",
                "-p",
                "wpmmcc-cloud-api",
                "-p",
                "wpmmcc-relay-server",
                "-p",
                "wpmmcc-app-cli",
                "-p",
                "wpmmcc-desktop",
            ],
            cwd=ROOT,
            check=True,
        )

    started_colima = False
    container_name = f"wpmmcc-pg-e2e-{secrets.token_hex(4)}"
    cloud_proc: subprocess.Popen[bytes] | None = None
    tmp_root = Path(tempfile.mkdtemp(prefix="wpmmcc-pg-prod-e2e-"))
    cidfile = tmp_root / "postgres.cid"

    try:
        local_docker_host()
        started_colima = ensure_docker_ready()
        local_docker_host()
        pg_port = reserve_loopback_port()
        start_postgres_container(container_name, pg_port, cidfile)
        wait_for_postgres(container_name)
        database_url = f"postgres://{PG_USER}:{PG_PASS}@127.0.0.1:{pg_port}/{PG_DB}"

        if args.portal_restore:
            portal_class = runpy.run_path(str(ROOT / "scripts/run-web-portal-browser-e2e.py"))["PortalBrowserE2E"]
            portal = portal_class(
                target_dir=target_dir, dist_dir=ROOT / "apps/web-portal/dist",
                fixture_database_url=database_url,
            )
            try:
                portal.start()
                portal.run_all_panels()
                log(f"[PASS] PostgreSQL-backed Portal: {portal.checks_passed} live browser assertions")
            finally:
                portal.cleanup()
            backup_dir = tmp_root / "portal-restore-backups"
            backup_dir.mkdir(mode=0o700)
            counts = run_phase3_backup_and_restore_drill(container_name, database_url, backup_dir)
            log(f"POSTGRESQL PORTAL RESTORE PASSED: {len(counts)} populated tables match by count and row content")
            return 0

        # Phase 1: Full 5-Scenario Commercial E2E on Real PostgreSQL 16
        log("\n=====================================================================")
        log("[Phase 1] Full 5-Scenario (16-Checkpoint) Commercial E2E on Postgres 16")
        log("=====================================================================")
        commercial = runpy.run_path(str(ROOT / "scripts/run-local-mock-e2e.py"))
        cloud_data = tmp_root / "cloud-data"
        harness = commercial["LocalMockHarness"](
            target_dir=target_dir, database_url=database_url, cloud_data_dir=cloud_data,
        )
        try:
            harness.start_servers()
            commercial["run_all_scenarios"](harness)
            p1_passed = harness.checks_passed
            assert_true(p1_passed == 16, f"Expected 16 commercial checkpoints, got {p1_passed}")
            verify_instance_transactions(container_name, harness)
        finally:
            harness.stop_servers()

        # Phase 2: Governance & Security Routes with TOTP MFA on Real PostgreSQL 16
        cloud_port = reserve_loopback_port()
        cloud_url = f"http://127.0.0.1:{cloud_port}"
        keypair = generate_keypair()
        cloud_env = isolated_fixture_env(tmp_root / "cloud-home")
        cloud_env["WPMMCC_TEMPLATE_VALIDATION_PUBLIC_KEYS_B64"] = public_key_b64(keypair[2])
        cloud_env["WPMMCC_ADMIN_TOTP_SECRET"] = ADMIN_TOTP_SECRET
        cloud_env["WPMMCC_GRANT_WEBHOOK_HMAC_SECRET"] = GRANT_WEBHOOK_HMAC_SECRET
        cloud_env["WPMMCC_EXPOSE_DEV_TOKENS"] = "1"
        cloud_env["WPMMCC_RATE_LIMIT_PER_MIN"] = "300"

        cloud_proc = subprocess.Popen(
            [
                str(cloud_bin),
                "--listen",
                f"127.0.0.1:{cloud_port}",
                "--data-dir",
                str(cloud_data),
                "--database-url",
                database_url,
                "--billing-hmac-secret",
                BILLING_HMAC_SECRET,
                "--internal-hmac-secret",
                INTERNAL_HMAC_SECRET,
                "--cdn-hmac-secret",
                CDN_HMAC_SECRET,
                "--admin-secret",
                ADMIN_SECRET,
            ],
            env=cloud_env,
            cwd=tmp_root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        wait_for_cloud_health(cloud_url, cloud_proc)
        p2_passed = run_phase2_governance_and_security(cloud_url, cli_bin, tmp_root, keypair, container_name)

        # Stop Phase 2 cloud-api cleanly before Phase 3 backup & restore drill
        cloud_proc.terminate()
        try:
            cloud_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cloud_proc.kill()
            cloud_proc.wait(timeout=5)
        cloud_proc = None

        # Phase 3: Real Populated Database Backup & Restore Drill
        backup_dir = tmp_root / "pg-backups"
        backup_dir.mkdir(parents=True, exist_ok=True)
        counts = run_phase3_backup_and_restore_drill(container_name, database_url, backup_dir,
                                                   include_instance_ledger=True)

        log("\n=====================================================================")
        log(
            f"ALL LOCAL POSTGRESQL 16 E2E PHASES PASSED! "
            f"(Phase 1: {p1_passed} checks, Phase 2: {p2_passed} checks, "
            f"Phase 3: 4/4 checks, restored tables={counts})"
        )
        log("=====================================================================")
        return 0
    finally:
        if cloud_proc and cloud_proc.poll() is None:
            cloud_proc.terminate()
            try:
                cloud_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cloud_proc.kill()
                cloud_proc.wait(timeout=5)
        try:
            stop_fixture_owners(tmp_root / "packer-home")
        finally:
            if cidfile.is_file():
                log(f"[CLEANUP] Removing temporary PostgreSQL container '{container_name}'...")
                container_id = cidfile.read_text(encoding="ascii").strip()
                subprocess.run(["docker", "rm", "-fv", container_id], capture_output=True, check=True, timeout=30)
            shutil.rmtree(tmp_root)
            if started_colima:
                log("[CLEANUP] Stopping Colima (started by this script)...")
                subprocess.run(["colima", "stop"], capture_output=True, check=True)


if __name__ == "__main__":
    sys.exit(main())
