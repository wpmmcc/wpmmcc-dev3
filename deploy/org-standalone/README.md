# Standalone Private Organization Node Deployment Guide (D05 / D06)

This directory is the **independent delivery bundle** for deploying a private organization node (`wpmmcc-org-server` + embedded `/console`).

> **CRITICAL BOUNDARY — DO NOT CONFUSE DEPLOYMENT STACKS**
> Never deploy `deploy/docker-compose.prod.yml` as a customer organization node. `deploy/docker-compose.prod.yml` is the **official vendor control plane** (`cloud-api`, `postgres`, `relay-server`, `web-portal`, `prometheus`, `grafana`). A private organization node runs **only** `wpmmcc-org-server` (plus an optional TLS reverse proxy) with its own isolated SQLite database, private template/artifact store, audit ledger, and local identity authority.

---

## 1. Choosing the Right Deployment Unit

| Deployment Unit | Where It Runs | Purpose | Lifecycle Independence |
|---|---|---|---|
| **Desktop Client (`wpmmcc-dev`)** | Individual developer / operator workstation (Windows, macOS, Linux) | Free personal workspace; optionally connects to one or more private Org Nodes via independent org accounts | Closing Desktop does not affect Org Node or deployed business apps |
| **Private Org Node (`deploy/org-standalone/`)** | Organization-controlled VM / server (single `wpmmcc-org-server` container, UID `10001`) | Organization identity, departments, asset grants, device revocation, private templates, MCP gateway, audit logs, and Disaster-Recovery Restore Sets | Zero dependency on official `cloud-api` / `postgres`; supports full air-gapped offline operation |
| **Workload / Business Execution Hosts** | Organization SSH / Docker / Compose target servers | Runs the organization's actual applications and workflows | Stopping the Org Node or `/console` **never** stops already-running business applications |

---

## 2. Online & Air-Gapped Offline Deployment

### Step 2.1 — Prepare `.env` and Run Preflight Verification

1. Copy `.env.example` to `.env` with restricted permissions:
   ```bash
   cd deploy/org-standalone
   cp .env.example .env
   chmod 600 .env
   ```
2. Generate strong independent secrets (never reuse values across environments):
   ```bash
   python3 -c "import secrets; print('ORG_BOOTSTRAP_TOKEN=' + secrets.token_hex(32))"
   python3 -c "import secrets; print('ORG_VAULT_MASTER_KEY=' + secrets.token_urlsafe(48))"
   ```
   Store `ORG_VAULT_MASTER_KEY` in your corporate secret vault / offline recovery escrow **separately** from data backups.
3. Run the preflight verification script **before** starting the container:
   ```bash
   python3 ../../scripts/verify-org-deploy-preflight.py \
     --env-file .env \
     --data-dir /var/lib/wpmmcc-org \
     --listen-port 9890 \
     --check-docker
   ```
   Fix every `FAIL` item (and review all `WARN` items such as non-loopback exposure without a TLS proxy or host bind-mount UID `10001:10001` ownership) before continuing.

### Step 2.2 — Online Deployment

```bash
# Minimal loopback-only bring-up (127.0.0.1:9890):
docker compose -f docker-compose.org.yml up -d

# Production hardened bring-up (restart policy, log rotation, resource limits, internal network):
docker compose -f docker-compose.org.yml -f docker-compose.prod.override.yml up -d

# Production hardened + built-in Caddy TLS reverse proxy (set ORG_PUBLIC_DOMAIN in .env first):
docker compose -f docker-compose.org.yml -f docker-compose.prod.override.yml --profile tls-proxy up -d
```

Verify container health:
```bash
docker compose -f docker-compose.org.yml ps
curl -fsS http://127.0.0.1:9890/health
```

### Step 2.3 — Air-Gapped / Offline Deployment

1. Obtain the official offline release bundle on a staging transfer host:
   - Pinned OCI container image tarball (`wpmmcc-org-server-<version>-<arch>.tar`)
   - Checksum manifest (`SHA256SUMS`) and release signature
   - Signed Ed25519 node license JSON and official `ORG_LICENSE_PUBKEY_B64`
2. Verify SHA-256 digests on the air-gapped host before importing:
   ```bash
   sha256sum -c SHA256SUMS
   ```
3. Import the pinned OCI image locally:
   ```bash
   docker load -i wpmmcc-org-server-<version>-<arch>.tar
   ```
4. Configure `.env`:
   - Set `ORG_SERVER_IMAGE` to the exact imported image tag/digest.
   - Set `ORG_LICENSE_PUBKEY_B64` to the verified official license public key.
   - Leave `ORG_LICENSE_ORIGIN=` **empty** so the node initiates zero outbound internet traffic.
5. Run preflight with offline image verification:
   ```bash
   python3 ../../scripts/verify-org-deploy-preflight.py \
     --env-file .env \
     --data-dir /var/lib/wpmmcc-org \
     --check-docker \
     --image "$(grep '^ORG_SERVER_IMAGE=' .env | cut -d= -f2-)"
   ```
6. Start the service using `docker-compose.org.yml` + `docker-compose.prod.override.yml`.

---

## 3. First-Time Activation & `#setup` Wizard

1. Open the setup wizard over loopback or your corporate TLS reverse proxy:
   - `http://127.0.0.1:9890/console#setup` (or `https://<ORG_PUBLIC_DOMAIN>/console#setup`)
2. **Step 1 — Inspect Local Node Identity**:
   - Record the locally generated `org_instance_id` and Ed25519 instance public key fingerprint.
   - Persist this identity inside the `org_data` volume (restarts must keep the same identity).
3. **Step 2 — Activate Signed Node License**:
   - Paste the official signed node license JSON and provide the one-time `ORG_BOOTSTRAP_TOKEN` (length >= 32, sent via `x-org-bootstrap-token` to `POST /v1/org/license/activate`).
   - On the official portal, the buyer can independently verify the instance public key and binding proof.
   - **Separation of Roles**: The license buyer account on the official portal **never** substitutes for the first organization admin and cannot log in to `/console`, browse private repos/templates, or reset organization member passwords.
4. **Step 3 — Create Independent First Admin (`POST /v1/org/bootstrap`)**:
   - Create the independent first organization administrator login, display name, strong password, and initial department.
   - If activation or validation fails, fix the input and retry safely — initialization is idempotent and will not create duplicate organizations.
5. **Step 4 — Close Setup & Verify Persistence**:
   - Log in to `/console` with the new first administrator credentials.
   - Confirm `/console#setup` is locked after initialization.
   - Clear or rotate `ORG_BOOTSTRAP_TOKEN` in `.env` and restart the container once to confirm the node identity, license binding, and admin login persist intact.

---

## 4. Safe Upgrade, Verification & Rollback Procedure

Never infer compatibility solely from version numbers, and never equate a DB-only snapshot with full disaster recovery.

1. **Upgrade Path & Compatibility Check**:
   - Review the official compatibility matrix for `org_server`, embedded `/console`, client protocol version, and required intermediate stepping versions (`min_compatible_protocol`, `rollback_to_version`).
2. **Create & Verify a Full Disaster-Recovery Restore Set**:
   - In `/console#backups`, create a **Disaster-Recovery Restore Set** (`POST /v1/org/backups/restore-sets`), which captures the consistent SQLite snapshot, instance/license proof, revocation/policy state, and independent copies of external template/artifact objects with checksums.
   - Run **Isolated Restore Verification** (`POST /v1/org/backups/restore-sets/{set_id}/restore-isolated`) into a clean target directory (no original directories or active sessions) and verify:
     - Zero missing external template/artifact objects,
     - `ORG_VAULT_MASTER_KEY` unwrap succeeds,
     - Organization/instance IDs and checksums match.
   - Missing objects, vault unwrap failures, or identity mismatches **MUST block the upgrade**.
3. **Maintenance Window**:
   - Check for active workflows/jobs, notify organization members, pause new writes, and drain in-flight tasks.
4. **Verify Release Artifact & Migrate**:
   - Verify the target container image digest (or offline tarball SHA-256).
   - Update `ORG_SERVER_IMAGE` in `.env` and restart:
     ```bash
     docker compose -f docker-compose.org.yml -f docker-compose.prod.override.yml up -d
     ```
   - Wait for `/health` (`200 OK`) and confirm schema/background migrations finish cleanly in container logs.
5. **Post-Upgrade Acceptance Verification**:
   - Verify admin and standard member login,
   - Verify **negative/denied** authorization paths (e.g., revoked member rejected, unauthorized asset grant blocked),
   - Verify private template download and workflow inspection,
   - Confirm independent workload hosts and running business apps were unaffected.
6. **Cutover or Rollback**:
   - **Cutover**: Re-open writes only after all acceptance checks pass.
   - **Rollback (backward-readable schema)**: If the target release supports binary rollback, switch `ORG_SERVER_IMAGE` back to the pinned previous digest and verify `/health`.
   - **Rollback (irreversible migration failure)**: **Preserve the failed data directory for forensics**; restore the verified Disaster-Recovery Restore Set into a clean directory running the previous binary version, reconcile any post-cutoff deltas, and **NEVER** force an older binary to open an upgraded incompatible database.

---

## 5. Safe 3-Step Decommission

Always separate uninstalling the server binary/container from deleting organization data so backups and unrelated workspaces are never accidentally destroyed.

1. **Step 1 — Lock Writes & Complete Handover**:
   - Freeze new writes, complete handover of unsynced member workspaces and pending revocations, and confirm independent workload apps have an owner/runbook outside this node.
2. **Step 2 — Export Approved Final Backup & License Unbind**:
   - Create and isolated-verify a final Disaster-Recovery Restore Set + audit log export.
   - Archive the restore set off-host alongside separate escrow verification of `ORG_VAULT_MASTER_KEY`.
   - Complete license unbind / node rebind according to your node license lifecycle rules.
3. **Step 3 — Uninstall Container Preserving Volumes & Backups by Default**:
   - Stop and remove only the container (intentionally **omitting `-v`** so `org_data` and all local snapshots/restore-sets are preserved):
     ```bash
     docker compose -f docker-compose.org.yml -f docker-compose.prod.override.yml down
     ```
   - Only after off-host backup restoration has been verified and an operator explicitly lists every volume/directory to remove should managed copies and volumes (`docker volume rm ...`) be purged as a separate, auditable final step.
