# `wpmmcc-release-worker` — Private R2 Release Distribution Worker (D02 / D04)

Production Cloudflare Worker mediating official release manifests, desktop updater checks, download redirects, and immutable artifact byte delivery backed by a **private** Cloudflare R2 bucket.

## Security & Architecture Invariants

1. **Private R2 Only (NO `r2.dev`)**
   - The R2 bucket (`wpmmcc-releases-prod`) MUST remain strictly private with public `r2.dev` access disabled.
   - Candidate/staging objects belong in an isolated bucket/prefix; this Worker only reads objects whose exact `object_key` is returned by the official release control plane (`CONTROL_PLANE_ORIGIN`) with `status == "published"`.
   - Arbitrary bucket key paths, `..` traversal, encoded slashes, and mismatched filenames are rejected with `400` / `404`.
   - Revoked revisions and artifacts immediately return `410 Gone` and are never masked as `204 No Content`.

2. **Endpoints**

| Route | Purpose | Cache Policy | Delivery Telemetry |
|---|---|---|---|
| `GET /manifest.json` | Active `channel_revision` manifest for `desktop_client` / `org_server` | `public, max-age=60, must-revalidate` (or `private, no-store` if authorized/restricted) | Never |
| `GET /desktop/:target/:arch/:current` | Tauri desktop updater check (strict target/arch allowlist; `204` ONLY when up-to-date, `400` unknown target, `410` revoked, `503` upstream unavailable) | `public, max-age=60, must-revalidate` (or `private, no-store` if authorized/restricted) | Never |
| `GET /download/:artifactId` | Verifies published status, mints short-lived random `sid`, returns `302` to same-origin `/files/:artifactId/:filename?sid=...` | `no-store` | Never (redirect is not file delivery) |
| `GET/HEAD /files/:artifactId/:filename` | Streams verified bytes from private R2 with RFC 9110 `Content-Length`, `Content-Type`, safe `Content-Disposition`, strong `ETag` (`"<sha256>"`), `Accept-Ranges: bytes`, single-range `206`, `416`, `If-Range` fallback to `200`, `If-None-Match` `304` | Public immutable bytes: `public, max-age=31536000, immutable` keyed strictly by `(artifactId, sha256)` (**`sid` stripped**). Restricted/authorized: `private, no-store` (never cached publicly). | Asynchronous `ctx.waitUntil(...)` ONLY on `GET` `200`/`206`, excluding `HEAD`, `304`, prefetch, and bots/probes |

3. **CORS Policy**
   - Exact-origin matching against `ALLOWED_CORS_ORIGINS` only.
   - Wildcard (`*`) and `*.r2.dev` origins are rejected at config parse time.
   - Disallowed `OPTIONS` preflight requests return `403 Forbidden`.

4. **Delivery Observation & Availability Isolation (D04)**
   - Emits `{ event_id, session_id, artifact_id, entity_etag, source, status, range_start, range_end, total_bytes, observed_at }` asynchronously to `${CONTROL_PLANE_ORIGIN}${TELEMETRY_INGEST_PATH}`.
   - Cache hits still execute the observation point so CDN hits are not blind spots.
   - Telemetry ingest errors/timeouts are swallowed inside `ctx.waitUntil(...)` and NEVER degrade download availability.
   - Exports `mergeIntervals`, `computeCompletedCoverage`, and `DeliveryCoverageTracker` implementing D04 byte-range completion semantics (e.g., `0-59` + retry `0-59` + `50-99` on 100 bytes => 100 bytes covered, counted complete exactly once).

## Provisioning & Deployment

1. Create the private R2 bucket (keep `r2.dev` **disabled**):
   ```bash
   wrangler r2 bucket create wpmmcc-releases-prod
   ```
2. Configure secrets (never commit tokens to `wrangler.toml`):
   ```bash
   wrangler secret put TELEMETRY_INGEST_TOKEN
   # Optional if control plane enforces internal Worker auth:
   wrangler secret put CONTROL_PLANE_INTERNAL_TOKEN
   ```
3. Run unit tests (zero external dependencies, Node >= 22):
   ```bash
   node --test deploy/release-worker/tests/worker.test.mjs
   ```
4. Deploy to production custom domain (`releases.wpmmcc.dev`):
   ```bash
   cd deploy/release-worker && wrangler deploy
   ```
