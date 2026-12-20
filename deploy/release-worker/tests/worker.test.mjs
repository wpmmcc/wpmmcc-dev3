import assert from "node:assert/strict";
import test from "node:test";
import worker, {
  DeliveryCoverageTracker,
  buildPublicBytesCacheKey,
  computeCompletedCoverage,
  mergeIntervals,
  parseAllowedCorsOrigins,
  shouldEmitDeliveryTelemetry,
} from "../src/index.ts";

const SHA_WIN_X64 = "a".repeat(64);
const SHA_RESTRICTED = "b".repeat(64);
const SHA_REVOKED = "c".repeat(64);

function makeBytes(length) {
  const buf = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) {
    buf[i] = i % 256;
  }
  return buf;
}

function streamFromBytes(bytes) {
  return new ReadableStream({
    start(controller) {
      controller.enqueue(bytes.slice());
      controller.close();
    },
  });
}

class MockR2Bucket {
  constructor(initialObjects = {}) {
    this.objects = new Map(Object.entries(initialObjects));
    this.getCalls = [];
    this.headCalls = [];
  }

  async head(key) {
    this.headCalls.push(key);
    const data = this.objects.get(key);
    if (!data) {
      return null;
    }
    return {
      key,
      size: data.byteLength,
      etag: `r2-${key.length}`,
    };
  }

  async get(key, options = {}) {
    this.getCalls.push({ key, options });
    const data = this.objects.get(key);
    if (!data) {
      return null;
    }
    let slice = data;
    if (options && options.range) {
      const offset = options.range.offset ?? 0;
      const length = options.range.length ?? data.byteLength - offset;
      slice = data.slice(offset, offset + length);
    }
    return {
      key,
      size: data.byteLength,
      etag: `r2-${key.length}`,
      body: streamFromBytes(slice),
      async arrayBuffer() {
        return slice.slice().buffer;
      },
    };
  }
}

class MockEdgeCache {
  constructor() {
    this.store = new Map();
    this.matchKeys = [];
    this.putKeys = [];
  }

  async match(requestOrUrl) {
    const key = typeof requestOrUrl === "string" ? requestOrUrl : requestOrUrl.url;
    this.matchKeys.push(key);
    const entry = this.store.get(key);
    if (!entry) {
      return undefined;
    }
    return new Response(streamFromBytes(entry.bytes), {
      status: entry.status,
      headers: new Headers(entry.headers),
    });
  }

  async put(requestOrUrl, response) {
    const key = typeof requestOrUrl === "string" ? requestOrUrl : requestOrUrl.url;
    this.putKeys.push(key);
    const bytes = new Uint8Array(await response.arrayBuffer());
    const headers = [];
    response.headers.forEach((v, k) => headers.push([k, v]));
    this.store.set(key, { status: response.status, headers, bytes });
  }
}

function createExecutionContext() {
  const pending = [];
  return {
    ctx: {
      waitUntil(promise) {
        pending.push(Promise.resolve(promise));
      },
    },
    async flush() {
      await Promise.allSettled(pending.splice(0, pending.length));
    },
  };
}

function createHarness(overrides = {}) {
  const payload100 = makeBytes(100);
  const restrictedBytes = makeBytes(64);
  const bucket = new MockR2Bucket({
    [`artifacts/desktop_client/1.4.2/b17/windows/x64/installer/${SHA_WIN_X64}/wpmmcc-dev_win-x64.exe`]:
      payload100,
    [`artifacts/org_server/0.3.0/b2/linux/x64/bundle/${SHA_RESTRICTED}/wpmmcc-org-offline.tar.gz`]:
      restrictedBytes,
    [`artifacts/desktop_client/1.4.1/b15/windows/x64/installer/${SHA_REVOKED}/wpmmcc-dev_win-x64.exe`]:
      payload100,
    "internal/secret-unapproved.bin": makeBytes(32),
  });

  const cache = new MockEdgeCache();
  const telemetryEvents = [];
  const telemetryHeaders = [];
  let idCounter = 0;

  const artifacts = {
    "art-win-x64-142": {
      artifact_id: "art-win-x64-142",
      status: "published",
      object_key: `artifacts/desktop_client/1.4.2/b17/windows/x64/installer/${SHA_WIN_X64}/wpmmcc-dev_win-x64.exe`,
      filename: "wpmmcc-dev_win-x64.exe",
      sha256: SHA_WIN_X64,
      size_bytes: 100,
      published_at: "2026-12-19T18:00:00.000Z",
      visibility: "public",
    },
    "art-org-restricted": {
      artifact_id: "art-org-restricted",
      status: "published",
      object_key: `artifacts/org_server/0.3.0/b2/linux/x64/bundle/${SHA_RESTRICTED}/wpmmcc-org-offline.tar.gz`,
      filename: "wpmmcc-org-offline.tar.gz",
      sha256: SHA_RESTRICTED,
      size_bytes: 64,
      published_at: "2026-12-19T18:00:00.000Z",
      visibility: "restricted",
      restricted: true,
    },
    "art-revoked-141": {
      artifact_id: "art-revoked-141",
      status: "revoked",
      revoked_reason: "critical installer signing regression",
      object_key: `artifacts/desktop_client/1.4.1/b15/windows/x64/installer/${SHA_REVOKED}/wpmmcc-dev_win-x64.exe`,
      filename: "wpmmcc-dev_win-x64.exe",
      sha256: SHA_REVOKED,
      size_bytes: 100,
    },
    "art-candidate-draft": {
      artifact_id: "art-candidate-draft",
      status: "candidate",
      object_key: `artifacts/desktop_client/1.5.0/b1/windows/x64/installer/${SHA_WIN_X64}/wpmmcc-dev_win-x64.exe`,
      filename: "wpmmcc-dev_win-x64.exe",
      sha256: SHA_WIN_X64,
      size_bytes: 100,
    },
  };

  const state = {
    manifestMode: "ok", // ok | revoked | unavailable | restricted
    updaterMode: "update", // update | up_to_date | revoked | unavailable
    telemetryDown: false,
    ...overrides,
  };

  const mockFetch = async (input, init = {}) => {
    const reqUrl = typeof input === "string" ? input : input.url;
    const url = new URL(reqUrl);
    const headers = new Headers(init.headers);

    if (url.pathname === "/v1/releases/telemetry/delivery" && init.method === "POST") {
      if (state.telemetryDown) {
        throw new Error("ECONNREFUSED telemetry ingest offline");
      }
      telemetryHeaders.push(headers.get("authorization"));
      telemetryEvents.push(JSON.parse(String(init.body)));
      return new Response(JSON.stringify({ ok: true }), {
        status: 202,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (url.pathname === "/v1/releases/channel-revision") {
      if (state.manifestMode === "unavailable") {
        return new Response("upstream error", { status: 502 });
      }
      if (state.manifestMode === "revoked") {
        return new Response(
          JSON.stringify({ status: "revoked", revoked_reason: "channel rolled back", channel_revision: 41 }),
          { status: 410, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({
          channel_revision: 42,
          version: "1.4.2",
          publisher: "wpmmcc-dev",
          restricted: state.manifestMode === "restricted",
          artifacts: [
            {
              id: "win-x64",
              artifact_id: "art-win-x64-142",
              filename: "wpmmcc-dev_win-x64.exe",
              sha256: SHA_WIN_X64,
              size_bytes: 100,
              available: true,
              object_key: "artifacts/should-be-stripped",
              url: "https://pub-12345.r2.dev/should-be-stripped.exe",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.pathname.startsWith("/v1/releases/updater/desktop/")) {
      if (state.updaterMode === "unavailable") {
        throw new Error("control plane timeout");
      }
      if (state.updaterMode === "up_to_date") {
        return new Response(null, { status: 204 });
      }
      if (state.updaterMode === "revoked") {
        return new Response(
          JSON.stringify({ status: "revoked", revoked_reason: "retracted build" }),
          { status: 410, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({
          version: "1.4.2",
          artifact_id: "art-win-x64-142",
          signature: "dW50cnVzdGVkIGNvbW1lbnQ6IHRlc3Q=",
          sha256: SHA_WIN_X64,
          pub_date: "2026-12-19T18:00:00Z",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.pathname.startsWith("/v1/releases/artifacts/")) {
      const id = decodeURIComponent(url.pathname.slice("/v1/releases/artifacts/".length));
      const meta = artifacts[id];
      if (!meta) {
        return new Response(JSON.stringify({ error: "not_found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (meta.restricted && headers.get("authorization") !== "Bearer org-buyer-ticket") {
        return new Response(JSON.stringify({ error: "unauthorized" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify(meta), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    return new Response("not found", { status: 404 });
  };

  const env = {
    RELEASES_BUCKET: bucket,
    CONTROL_PLANE_ORIGIN: "https://api.wpmmcc.dev",
    ALLOWED_CORS_ORIGINS: "https://wpmmcc.dev,https://www.wpmmcc.dev,*,https://pub-bad.r2.dev",
    TELEMETRY_INGEST_TOKEN: "test-ingest-bearer-token-placeholder",
    FETCH_IMPL: mockFetch,
    CACHE_STORAGE: { default: cache },
    NOW_MS: () => Date.parse("2026-12-19T19:15:00.000Z"),
    RANDOM_ID: () => {
      idCounter += 1;
      return `rand-id-${String(idCounter).padStart(8, "0")}`;
    },
  };

  return { env, bucket, cache, telemetryEvents, telemetryHeaders, state, payload100, restrictedBytes };
}

test("GET /manifest.json returns 200 with short revalidated cache, strips object_key/r2.dev, and never emits download telemetry", async () => {
  const h = createHarness();
  const ec = createExecutionContext();
  const req = new Request("https://releases.wpmmcc.dev/manifest.json", {
    headers: { Origin: "https://wpmmcc.dev" },
  });
  const res = await worker.fetch(req, h.env, ec.ctx);
  await ec.flush();

  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "public, max-age=60, must-revalidate");
  assert.equal(res.headers.get("etag"), '"rev-42"');
  assert.equal(res.headers.get("access-control-allow-origin"), "https://wpmmcc.dev");
  const body = await res.json();
  assert.equal(body.channel_revision, 42);
  assert.equal(body.artifacts[0].object_key, undefined);
  assert.equal(body.artifacts[0].url, undefined);
  assert.equal(body.artifacts[0].download_path, "/download/art-win-x64-142");
  assert.equal(h.telemetryEvents.length, 0);
});

test("GET /manifest.json enforces private, no-store on authorized requests and rejects unknown component/target with 400", async () => {
  const h = createHarness();
  const authRes = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/manifest.json", {
      headers: { Authorization: "Bearer user-session-placeholder" },
    }),
    h.env,
  );
  assert.equal(authRes.status, 200);
  assert.equal(authRes.headers.get("cache-control"), "private, no-store");
  assert.match(authRes.headers.get("vary") || "", /Authorization/i);

  const badComp = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/manifest.json?component=evil_bin"),
    h.env,
  );
  assert.equal(badComp.status, 400);

  const badTarget = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/manifest.json?target=solaris-sparc"),
    h.env,
  );
  assert.equal(badTarget.status, 400);
});

test("GET /manifest.json distinguishes 410 revoked and 503 upstream unavailable (never fake 204)", async () => {
  const revokedHarness = createHarness({ manifestMode: "revoked" });
  const r1 = await worker.fetch(new Request("https://releases.wpmmcc.dev/manifest.json"), revokedHarness.env);
  assert.equal(r1.status, 410);
  assert.equal(r1.headers.get("cache-control"), "no-store");

  const downHarness = createHarness({ manifestMode: "unavailable" });
  const r2 = await worker.fetch(new Request("https://releases.wpmmcc.dev/manifest.json"), downHarness.env);
  assert.equal(r2.status, 503);
  assert.equal(r2.headers.get("cache-control"), "no-store");
});

test("GET /desktop/:target/:arch/:current handles 200 update, 204 up-to-date, 400 unknown target, 410 revoked, and 503 upstream error", async () => {
  const h200 = createHarness({ updaterMode: "update" });
  const ec = createExecutionContext();
  const res200 = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/desktop/windows/x86_64/1.4.0"),
    h200.env,
    ec.ctx,
  );
  await ec.flush();
  assert.equal(res200.status, 200);
  assert.equal(res200.headers.get("cache-control"), "public, max-age=60, must-revalidate");
  const updateBody = await res200.json();
  assert.equal(updateBody.version, "1.4.2");
  assert.equal(updateBody.url, "https://releases.wpmmcc.dev/download/art-win-x64-142?source=updater");
  assert.equal(h200.telemetryEvents.length, 0);

  const h204 = createHarness({ updaterMode: "up_to_date" });
  const res204 = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/desktop/darwin/aarch64/1.4.2"),
    h204.env,
  );
  assert.equal(res204.status, 204);

  const res400Target = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/desktop/freebsd/mips64/1.4.0"),
    h200.env,
  );
  assert.equal(res400Target.status, 400);

  const res400Ver = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/desktop/linux/x86_64/not-a-semver"),
    h200.env,
  );
  assert.equal(res400Ver.status, 400);

  const h410 = createHarness({ updaterMode: "revoked" });
  const res410 = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/desktop/linux/x86_64/1.4.0"),
    h410.env,
  );
  assert.equal(res410.status, 410);

  const h503 = createHarness({ updaterMode: "unavailable" });
  const res503 = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/desktop/windows/x86_64/1.4.0"),
    h503.env,
  );
  assert.equal(res503.status, 503);
});

test("GET /download/:artifactId returns 302 with no-store, rejects non-published/revoked, never counts as delivery, and survives telemetry outage", async () => {
  const h = createHarness({ telemetryDown: true });
  const ec = createExecutionContext();

  const res = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/download/art-win-x64-142?source=portal"),
    h.env,
    ec.ctx,
  );
  await ec.flush();
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("cache-control"), "no-store");
  const loc = res.headers.get("location");
  assert.ok(loc && loc.startsWith("/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=rand-id-"));
  assert.match(loc, /source=portal/);
  assert.equal(h.telemetryEvents.length, 0);

  const revoked = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/download/art-revoked-141"),
    h.env,
  );
  assert.equal(revoked.status, 410);

  const candidate = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/download/art-candidate-draft"),
    h.env,
  );
  assert.equal(candidate.status, 404);
});

test("GET /files/:artifactId/:filename serves full 200 with RFC 9110 headers, strips sid from cache key, reuses edge cache across sessions, and emits telemetry on cache hit too", async () => {
  const h = createHarness();
  const ec = createExecutionContext();

  const req1 = new Request(
    "https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=session-alpha-001&source=portal",
    { headers: { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" } },
  );
  const res1 = await worker.fetch(req1, h.env, ec.ctx);
  const body1 = new Uint8Array(await res1.arrayBuffer());
  await ec.flush();

  assert.equal(res1.status, 200);
  assert.equal(res1.headers.get("content-length"), "100");
  assert.equal(res1.headers.get("content-type"), "application/vnd.microsoft.portable-executable");
  assert.equal(res1.headers.get("etag"), `"${SHA_WIN_X64}"`);
  assert.equal(res1.headers.get("accept-ranges"), "bytes");
  assert.match(res1.headers.get("content-disposition") || "", /attachment; filename="wpmmcc-dev_win-x64\.exe"/);
  assert.equal(res1.headers.get("cache-control"), "public, max-age=31536000, immutable");
  assert.equal(res1.headers.get("x-edge-cache"), "MISS");
  assert.deepEqual(body1, h.payload100);
  assert.equal(h.bucket.getCalls.length, 1);

  // Verify cache key strips `sid` and `source` completely!
  const expectedKey = buildPublicBytesCacheKey("art-win-x64-142", SHA_WIN_X64);
  assert.equal(h.cache.putKeys[0], expectedKey);
  assert.ok(!h.cache.putKeys[0].includes("session-alpha-001"));

  // Second request with a DIFFERENT `sid` must HIT cache (zero extra R2 GET!) and still emit telemetry.
  const req2 = new Request(
    "https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=session-beta-002&source=portal",
    { headers: { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" } },
  );
  const res2 = await worker.fetch(req2, h.env, ec.ctx);
  const body2 = new Uint8Array(await res2.arrayBuffer());
  await ec.flush();

  assert.equal(res2.status, 200);
  assert.equal(res2.headers.get("x-edge-cache"), "HIT");
  assert.deepEqual(body2, h.payload100);
  assert.equal(h.bucket.getCalls.length, 1, "cache hit must not re-read R2");

  assert.equal(h.telemetryEvents.length, 2);
  assert.equal(h.telemetryEvents[0].session_id, "session-alpha-001");
  assert.equal(h.telemetryEvents[1].session_id, "session-beta-002");
  assert.equal(h.telemetryEvents[0].status, 200);
  assert.equal(h.telemetryEvents[0].range_start, 0);
  assert.equal(h.telemetryEvents[0].range_end, 99);
  assert.equal(h.telemetryEvents[0].total_bytes, 100);
  assert.equal(h.telemetryEvents[0].entity_etag, `"${SHA_WIN_X64}"`);
  assert.equal(h.telemetryHeaders[0], "Bearer test-ingest-bearer-token-placeholder");
});

test("GET /files/:artifactId/:filename supports single-range 206, 416 out-of-bounds, If-Range mismatch -> 200, and rejects multi-range/malformed ranges", async () => {
  const h = createHarness();
  const ec = createExecutionContext();

  // Valid single range 0-59
  const r206 = await worker.fetch(
    new Request(
      "https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=sess-range-01",
      {
        headers: {
          Range: "bytes=0-59",
          "If-Range": `"${SHA_WIN_X64}"`,
          "User-Agent": "wpmmcc-desktop/1.4.0",
        },
      },
    ),
    h.env,
    ec.ctx,
  );
  const chunk = new Uint8Array(await r206.arrayBuffer());
  await ec.flush();
  assert.equal(r206.status, 206);
  assert.equal(r206.headers.get("content-range"), "bytes 0-59/100");
  assert.equal(r206.headers.get("content-length"), "60");
  assert.deepEqual(chunk, h.payload100.slice(0, 60));

  // Out-of-bounds range -> 416
  const r416 = await worker.fetch(
    new Request(
      "https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=sess-range-01",
      { headers: { Range: "bytes=100-150" } },
    ),
    h.env,
    ec.ctx,
  );
  await ec.flush();
  assert.equal(r416.status, 416);
  assert.equal(r416.headers.get("content-range"), "bytes */100");

  // If-Range mismatch (different ETag or weak ETag) -> fallback to full 200
  const rMismatch = await worker.fetch(
    new Request(
      "https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=sess-range-02",
      {
        headers: {
          Range: "bytes=0-19",
          "If-Range": `"${"f".repeat(64)}"`,
          "User-Agent": "wpmmcc-desktop/1.4.0",
        },
      },
    ),
    h.env,
    ec.ctx,
  );
  const fullBytes = new Uint8Array(await rMismatch.arrayBuffer());
  await ec.flush();
  assert.equal(rMismatch.status, 200);
  assert.equal(rMismatch.headers.get("content-length"), "100");
  assert.equal(rMismatch.headers.get("content-range"), null);
  assert.deepEqual(fullBytes, h.payload100);

  // Weak ETag in If-Range MUST also fall back to 200 per RFC 9110 §13.1.5
  const rWeakIfRange = await worker.fetch(
    new Request(
      "https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=sess-range-03",
      {
        headers: {
          Range: "bytes=0-19",
          "If-Range": `W/"${SHA_WIN_X64}"`,
        },
      },
    ),
    h.env,
    ec.ctx,
  );
  assert.equal(rWeakIfRange.status, 200);
  await rWeakIfRange.arrayBuffer();
  await ec.flush();

  // Multi-range rejected cleanly with 400
  const rMulti = await worker.fetch(
    new Request(
      "https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe",
      { headers: { Range: "bytes=0-10, 20-30" } },
    ),
    h.env,
  );
  assert.equal(rMulti.status, 400);

  // Malformed range rejected cleanly with 400
  const rMalformed = await worker.fetch(
    new Request(
      "https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe",
      { headers: { Range: "bytes=abc-def" } },
    ),
    h.env,
  );
  assert.equal(rMalformed.status, 400);
});

test("HEAD, 304 If-None-Match, prefetch headers, and bot User-Agents are excluded from delivery telemetry", async () => {
  const h = createHarness();
  const ec = createExecutionContext();

  // HEAD
  const resHead = await worker.fetch(
    new Request(
      "https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=sess-head-01",
      { method: "HEAD" },
    ),
    h.env,
    ec.ctx,
  );
  assert.equal(resHead.status, 200);
  assert.equal(resHead.headers.get("content-length"), "100");
  assert.equal(resHead.body, null);

  // 304 Not Modified
  const res304 = await worker.fetch(
    new Request(
      "https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=sess-304-01",
      { headers: { "If-None-Match": `"${SHA_WIN_X64}"` } },
    ),
    h.env,
    ec.ctx,
  );
  assert.equal(res304.status, 304);

  // Purpose: prefetch
  const resPrefetch1 = await worker.fetch(
    new Request(
      "https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=sess-pf-01",
      { headers: { Purpose: "prefetch", "User-Agent": "Mozilla/5.0" } },
    ),
    h.env,
    ec.ctx,
  );
  assert.equal(resPrefetch1.status, 200);
  await resPrefetch1.arrayBuffer();

  // Sec-Purpose: prefetch
  const resPrefetch2 = await worker.fetch(
    new Request(
      "https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=sess-pf-02",
      { headers: { "Sec-Purpose": "prefetch;anonymous-client-ip", "User-Agent": "Mozilla/5.0" } },
    ),
    h.env,
    ec.ctx,
  );
  assert.equal(resPrefetch2.status, 200);
  await resPrefetch2.arrayBuffer();

  // Bot User-Agent
  const resBot = await worker.fetch(
    new Request(
      "https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=sess-bot-01",
      { headers: { "User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" } },
    ),
    h.env,
    ec.ctx,
  );
  assert.equal(resBot.status, 200);
  await resBot.arrayBuffer();

  await ec.flush();
  assert.equal(h.telemetryEvents.length, 0, "HEAD, 304, prefetch, and bot requests must never emit telemetry");
  assert.equal(
    shouldEmitDeliveryTelemetry(
      new Request("https://releases.wpmmcc.dev/files/a/b", { headers: { "User-Agent": "curl/8.7.1" } }),
    ),
    true,
  );
});

test("Security invariants: arbitrary bucket keys, path traversal, mismatched filenames, and revoked artifacts are blocked; restricted artifacts are never publicly cached", async () => {
  const h = createHarness();
  const ec = createExecutionContext();

  // Arbitrary bucket key path (multi-segment)
  const rArbKey = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/files/internal/secret-unapproved.bin/extra"),
    h.env,
  );
  assert.equal(rArbKey.status, 400);

  // Encoded traversal
  const rTrav = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/files/art-win-x64-142/%2e%2e%2fsecret.bin"),
    h.env,
  );
  assert.equal(rTrav.status, 400);

  // Mismatched filename against approved catalog metadata
  const rMismatch = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/files/art-win-x64-142/wrong-name.exe"),
    h.env,
  );
  assert.equal(rMismatch.status, 404);

  // Revoked artifact blocked with 410
  const rRevoked = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/files/art-revoked-141/wpmmcc-dev_win-x64.exe"),
    h.env,
  );
  assert.equal(rRevoked.status, 410);

  // Restricted artifact without token -> 401 private, no-store
  const rUnauth = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/files/art-org-restricted/wpmmcc-org-offline.tar.gz"),
    h.env,
  );
  assert.equal(rUnauth.status, 401);
  assert.equal(rUnauth.headers.get("cache-control"), "private, no-store");

  // Restricted artifact WITH token -> 200 private, no-store and NEVER written to public edge cache!
  const rAuth = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/files/art-org-restricted/wpmmcc-org-offline.tar.gz?sid=sess-org-01", {
      headers: { Authorization: "Bearer org-buyer-ticket" },
    }),
    h.env,
    ec.ctx,
  );
  const orgBytes = new Uint8Array(await rAuth.arrayBuffer());
  await ec.flush();
  assert.equal(rAuth.status, 200);
  assert.equal(rAuth.headers.get("cache-control"), "private, no-store");
  assert.deepEqual(orgBytes, h.restrictedBytes);
  assert.equal(h.cache.putKeys.length, 0, "restricted artifacts must NEVER be written to public cache");
});

test("CORS allows exact configured origins only and rejects wildcards, unknown origins, and r2.dev", async () => {
  const allowed = parseAllowedCorsOrigins("https://wpmmcc.dev, *, https://pub-abc.r2.dev, https://www.wpmmcc.dev");
  assert.deepEqual([...allowed].sort(), ["https://wpmmcc.dev", "https://www.wpmmcc.dev"]);

  const h = createHarness();
  const okPreflight = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/manifest.json", {
      method: "OPTIONS",
      headers: { Origin: "https://wpmmcc.dev" },
    }),
    h.env,
  );
  assert.equal(okPreflight.status, 204);
  assert.equal(okPreflight.headers.get("access-control-allow-origin"), "https://wpmmcc.dev");

  const r2Preflight = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/manifest.json", {
      method: "OPTIONS",
      headers: { Origin: "https://pub-bad.r2.dev" },
    }),
    h.env,
  );
  assert.equal(r2Preflight.status, 403);
  assert.equal(r2Preflight.headers.get("access-control-allow-origin"), null);

  const evilPreflight = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/manifest.json", {
      method: "OPTIONS",
      headers: { Origin: "https://evil.example" },
    }),
    h.env,
  );
  assert.equal(evilPreflight.status, 403);
});

test("Download delivery survives telemetry ingest outage without breaking bytes or status", async () => {
  const h = createHarness({ telemetryDown: true });
  const ec = createExecutionContext();

  const res = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=sess-resilient-01"),
    h.env,
    ec.ctx,
  );
  const bytes = new Uint8Array(await res.arrayBuffer());
  await ec.flush();

  assert.equal(res.status, 200);
  assert.deepEqual(bytes, h.payload100);
});

test("D04 byte-range interval merger & coverage tracker: 0-59 + retry 0-59 + 50-99 on 100B merges to 100B complete exactly once", async () => {
  // Direct pure helper assertions
  assert.deepEqual(
    mergeIntervals([
      { start: 0, end: 59 },
      { start: 0, end: 59 },
      { start: 50, end: 99 },
    ]),
    [{ start: 0, end: 99 }],
  );
  const partialCov = computeCompletedCoverage([{ start: 0, end: 59 }], 100);
  assert.equal(partialCov.coveredBytes, 60);
  assert.equal(partialCov.complete, false);

  const fullCov = computeCompletedCoverage(
    [
      { start: 0, end: 59 },
      { start: 0, end: 59 },
      { start: 50, end: 99 },
    ],
    100,
  );
  assert.equal(fullCov.coveredBytes, 100);
  assert.equal(fullCov.complete, true);

  // End-to-end ranged GETs through Worker -> DeliveryCoverageTracker
  const h = createHarness();
  const ec = createExecutionContext();
  const sid = "sess-d04-merge-001";

  const sendRange = async (rangeHeader) => {
    const res = await worker.fetch(
      new Request(
        `https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=${sid}&source=portal`,
        { headers: { Range: rangeHeader, "User-Agent": "wpmmcc-desktop/1.4.2" } },
      ),
      h.env,
      ec.ctx,
    );
    assert.equal(res.status, 206);
    await res.arrayBuffer();
    await ec.flush();
  };

  await sendRange("bytes=0-59");
  await sendRange("bytes=0-59");
  await sendRange("bytes=50-99");
  await sendRange("bytes=0-99"); // extra redownload inside same session after already complete

  assert.equal(h.telemetryEvents.length, 4);

  const tracker = new DeliveryCoverageTracker();
  const r1 = tracker.ingest(h.telemetryEvents[0]);
  assert.equal(r1.coverage.coveredBytes, 60);
  assert.equal(r1.coverage.complete, false);
  assert.equal(r1.newlyCompleted, false);
  assert.equal(r1.completedCount, 0);

  // Duplicate event_id replay must be idempotent
  const r1Dup = tracker.ingest(h.telemetryEvents[0]);
  assert.equal(r1Dup.duplicateEvent, true);
  assert.equal(r1Dup.completedCount, 0);

  // Retry 0-59 with new event_id -> still 60 bytes covered, NOT complete
  const r2 = tracker.ingest(h.telemetryEvents[1]);
  assert.equal(r2.coverage.coveredBytes, 60);
  assert.equal(r2.coverage.complete, false);
  assert.equal(r2.newlyCompleted, false);
  assert.equal(r2.completedCount, 0);

  // Tail 50-99 -> reaches 100 bytes covered, newlyCompleted=true, completedCount=1
  const r3 = tracker.ingest(h.telemetryEvents[2]);
  assert.equal(r3.coverage.coveredBytes, 100);
  assert.equal(r3.coverage.complete, true);
  assert.equal(r3.newlyCompleted, true);
  assert.equal(r3.completedCount, 1);

  // Extra 0-99 in same session -> STILL counted complete ONLY ONCE!
  const r4 = tracker.ingest(h.telemetryEvents[3]);
  assert.equal(r4.coverage.coveredBytes, 100);
  assert.equal(r4.coverage.complete, true);
  assert.equal(r4.newlyCompleted, false);
  assert.equal(r4.completedCount, 1);

  // Different entity_etag under same session does NOT merge with prior entity's intervals
  const rOtherEntity = tracker.ingest({
    ...h.telemetryEvents[0],
    event_id: "evt-new-entity-01",
    entity_etag: `"${"d".repeat(64)}"`,
  });
  assert.equal(rOtherEntity.coverage.coveredBytes, 60);
  assert.equal(rOtherEntity.coverage.complete, false);
  assert.equal(rOtherEntity.completedCount, 0);
});

test("RFC 9110 suffix, open-ended, clamped, and inverted byte ranges plus r2.dev control-plane guard", async () => {
  const h = createHarness();
  const ec = createExecutionContext();

  // Suffix range: last 20 bytes -> 80-99/100
  const rSuffix = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=sess-suf-01", {
      headers: { Range: "bytes=-20" },
    }),
    h.env,
    ec.ctx,
  );
  assert.equal(rSuffix.status, 206);
  assert.equal(rSuffix.headers.get("content-range"), "bytes 80-99/100");
  assert.deepEqual(new Uint8Array(await rSuffix.arrayBuffer()), h.payload100.slice(80, 100));

  // Open-ended range: 60- -> 60-99/100
  const rOpen = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=sess-open-01", {
      headers: { Range: "bytes=60-" },
    }),
    h.env,
    ec.ctx,
  );
  assert.equal(rOpen.status, 206);
  assert.equal(rOpen.headers.get("content-range"), "bytes 60-99/100");
  assert.equal(rOpen.headers.get("content-length"), "40");
  await rOpen.arrayBuffer();

  // End past EOF clamped per RFC 9110 §14.1.2: 80-999 -> 80-99/100
  const rClamp = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?sid=sess-clmp-01", {
      headers: { Range: "bytes=80-999" },
    }),
    h.env,
    ec.ctx,
  );
  assert.equal(rClamp.status, 206);
  assert.equal(rClamp.headers.get("content-range"), "bytes 80-99/100");
  await rClamp.arrayBuffer();

  // Inverted range 80-20 -> 416
  const rInv = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe", {
      headers: { Range: "bytes=80-20" },
    }),
    h.env,
  );
  assert.equal(rInv.status, 416);
  assert.equal(rInv.headers.get("content-range"), "bytes */100");

  // Zero suffix bytes=-0 -> 416
  const rZeroSuffix = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe", {
      headers: { Range: "bytes=-0" },
    }),
    h.env,
  );
  assert.equal(rZeroSuffix.status, 416);

  // CONTROL_PLANE_ORIGIN pointing at r2.dev is rejected fail-closed with 503
  const rBadOrigin = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/manifest.json"),
    { ...h.env, CONTROL_PLANE_ORIGIN: "https://pub-12345.r2.dev" },
  );
  assert.equal(rBadOrigin.status, 503);

  await ec.flush();
});

test("W-02 Contract: release-worker upstream paths, channels, sources, and telemetry schema align 1:1 with cloud-api", async () => {
  const { readFileSync } = await import("node:fs");
  const { dirname, join } = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "../../..");

  const cloudLibSrc = readFileSync(join(repoRoot, "apps/cloud-api/src/lib.rs"), "utf8");
  const cloudRelSrc = readFileSync(
    join(repoRoot, "apps/cloud-api/src/release_distribution.rs"),
    "utf8",
  );
  const workerSrc = readFileSync(
    join(repoRoot, "deploy/release-worker/src/index.ts"),
    "utf8",
  );

  // 1. All 4 Worker upstream endpoints must be mounted in cloud-api Axum router
  for (const route of [
    '"/v1/releases/channel-revision"',
    '"/v1/releases/artifacts/{artifact_id}"',
    '"/v1/releases/updater/desktop/{target}/{arch}/{current_version}"',
    '"/v1/releases/telemetry/delivery"',
  ]) {
    assert.ok(
      cloudLibSrc.includes(route),
      `cloud-api router missing Worker upstream route ${route}`,
    );
  }

  // 2. DeliveryEventReq in cloud-api accepts both status_code and status alias + optional session_id
  assert.match(cloudRelSrc, /#\[serde\(alias\s*=\s*"status"\)\]/);
  assert.match(cloudRelSrc, /pub session_id:\s*Option<String>/);
  assert.match(cloudRelSrc, /"offline"\s*\|\s*"offline_bundle"/);
  assert.match(cloudRelSrc, /"preview"\s*\|\s*"beta"\s*=>\s*Ok\("preview"\)/);
  assert.match(cloudRelSrc, /"lts"\s*=>\s*Ok\("lts"\)/);
  assert.match(workerSrc, /status_code\?:\s*200\s*\|\s*206/);

  // 3. Runtime verification: preview & lts channels, offline_bundle source, and direct /files without ?sid=
  const h = createHarness();
  const ec = createExecutionContext();

  const previewManifest = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/manifest.json?channel=preview&component=org_server"),
    h.env,
    ec.ctx,
  );
  assert.equal(previewManifest.status, 200);

  const ltsManifest = await worker.fetch(
    new Request("https://releases.wpmmcc.dev/manifest.json?channel=lts"),
    h.env,
    ec.ctx,
  );
  assert.equal(ltsManifest.status, 200);

  // Direct /files/... request omitting ?sid= and using source=offline_bundle
  const directFileRes = await worker.fetch(
    new Request(
      "https://releases.wpmmcc.dev/files/art-win-x64-142/wpmmcc-dev_win-x64.exe?source=offline_bundle",
      { headers: { "User-Agent": "curl/8.7.1" } },
    ),
    h.env,
    ec.ctx,
  );
  assert.equal(directFileRes.status, 200);
  await directFileRes.arrayBuffer();
  await ec.flush();

  assert.equal(h.telemetryEvents.length, 1);
  const ev = h.telemetryEvents[0];
  assert.equal(ev.status, 200);
  assert.equal(ev.status_code, 200);
  assert.equal(ev.source, "offline_bundle");
  assert.ok(
    typeof ev.session_id === "string" && ev.session_id.startsWith("direct_"),
    `Expected fallback direct_ session_id, got ${ev.session_id}`,
  );
});
