/**
 * Production Cloudflare Worker for Private R2 Release Distribution & Delivery Observation (D02 / D04).
 *
 * Design & Security Invariants:
 * - Pure ES Module / erasable TypeScript with ZERO external runtime dependencies
 *   (runs natively in Cloudflare Workers / workerd AND Node >= 22 `--test` harness).
 * - Private R2 bucket binding ONLY (`env.RELEASES_BUCKET`); never exposes `r2.dev` or
 *   raw bucket keys. Every object key is resolved strictly from approved control-plane metadata.
 * - Separates control-plane release authority (`/manifest.json`, `/desktop/:target/:arch/:current`),
 *   download session minting (`/download/:artifactId`), and immutable byte delivery (`/files/:artifactId/:filename`).
 * - Public immutable bytes cache is keyed strictly by `(artifactId, sha256[, range])` — stripping `sid`
 *   so download sessions never fragment CDN cache. Restricted/authorized responses ALWAYS set
 *   `Cache-Control: private, no-store` and never touch public cache.
 * - Delivery telemetry is emitted asynchronously via `ctx.waitUntil(...)` ONLY for real `GET` `200`/`206`
 *   deliveries (excluding `HEAD`, `304`, prefetch requests, and bots/probes), and NEVER degrades download
 *   availability when the telemetry ingest endpoint is unreachable.
 */

export interface R2Range {
  offset?: number;
  length?: number;
  suffix?: number;
}

export interface R2HTTPMetadata {
  contentType?: string;
  contentDisposition?: string;
  cacheControl?: string;
  contentEncoding?: string;
  contentLanguage?: string;
}

export interface R2ObjectLike {
  key: string;
  size: number;
  etag?: string;
  httpEtag?: string;
  httpMetadata?: R2HTTPMetadata;
  customMetadata?: Record<string, string>;
}

export interface R2ObjectBodyLike extends R2ObjectLike {
  body: ReadableStream<Uint8Array> | null;
  arrayBuffer?: () => Promise<ArrayBuffer>;
}

export interface R2GetOptions {
  range?: R2Range;
}

export interface R2BucketLike {
  head(key: string): Promise<R2ObjectLike | null>;
  get(key: string, options?: R2GetOptions): Promise<R2ObjectBodyLike | null>;
}

export interface EdgeCacheLike {
  match(request: Request | string): Promise<Response | undefined>;
  put(request: Request | string, response: Response): Promise<void>;
}

export interface CacheStorageLike {
  default: EdgeCacheLike;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException?(): void;
}

export interface WorkerEnv {
  RELEASES_BUCKET: R2BucketLike;
  CONTROL_PLANE_ORIGIN: string;
  ALLOWED_CORS_ORIGINS?: string;
  TELEMETRY_INGEST_TOKEN?: string;
  CONTROL_PLANE_INTERNAL_TOKEN?: string;
  TELEMETRY_INGEST_PATH?: string;
  RELEASE_CATALOG_PATH_PREFIX?: string;
  PUBLIC_MANIFEST_MAX_AGE_SECONDS?: string;
  IMMUTABLE_BYTES_MAX_AGE_SECONDS?: string;
  /** Optional deterministic hooks for test harnesses (unused in production). */
  FETCH_IMPL?: typeof fetch;
  CACHE_STORAGE?: CacheStorageLike;
  NOW_MS?: () => number;
  RANDOM_ID?: () => string;
}

export interface ByteInterval {
  start: number;
  end: number;
}

export interface CoverageResult {
  merged: ByteInterval[];
  coveredBytes: number;
  totalBytes: number;
  complete: boolean;
}

export interface DeliveryObservation {
  event_id: string;
  session_id: string | null;
  artifact_id: string;
  entity_etag: string;
  source: string;
  status: 200 | 206;
  status_code?: 200 | 206;
  range_start: number;
  range_end: number;
  total_bytes: number;
  observed_at: string;
}

export interface ArtifactMetadata {
  artifact_id: string;
  status: string;
  object_key: string;
  filename: string;
  sha256: string;
  size_bytes?: number;
  content_type?: string;
  published_at?: string;
  revoked_reason?: string;
  visibility?: "public" | "restricted" | string;
  restricted?: boolean;
  component?: string;
  version?: string;
}

interface NormalizedTarget {
  platform_os: "windows" | "macos" | "linux";
  arch: "x64" | "arm64";
  manifest_id: "win-x64" | "win-arm64" | "darwin-x64" | "darwin-arm64" | "linux-x64" | "linux-arm64";
}

interface ParsedSingleRange {
  kind: "range";
  start: number | null;
  end: number | null;
  suffix: number | null;
}

interface ResolvedByteRange {
  start: number;
  end: number;
  length: number;
}

const ALLOWED_COMPONENTS = new Set(["desktop_client", "org_server"]);
const ALLOWED_CHANNELS = new Set(["stable", "preview", "beta", "lts"]);
const ALLOWED_MANIFEST_TARGETS = new Set([
  "win-x64",
  "win-arm64",
  "darwin-x64",
  "darwin-arm64",
  "linux-x64",
  "linux-arm64",
]);
const ALLOWED_SOURCES = new Set([
  "portal",
  "updater",
  "mirror",
  "offline",
  "offline_bundle",
  "direct",
]);

/** Explicit target/arch allowlist table (D02): unknown combinations are rejected with 400. */
const DESKTOP_TARGET_MAP: Record<string, NormalizedTarget> = {
  "windows:x86_64": { platform_os: "windows", arch: "x64", manifest_id: "win-x64" },
  "windows:x64": { platform_os: "windows", arch: "x64", manifest_id: "win-x64" },
  "windows:aarch64": { platform_os: "windows", arch: "arm64", manifest_id: "win-arm64" },
  "windows:arm64": { platform_os: "windows", arch: "arm64", manifest_id: "win-arm64" },
  "darwin:x86_64": { platform_os: "macos", arch: "x64", manifest_id: "darwin-x64" },
  "darwin:x64": { platform_os: "macos", arch: "x64", manifest_id: "darwin-x64" },
  "darwin:aarch64": { platform_os: "macos", arch: "arm64", manifest_id: "darwin-arm64" },
  "darwin:arm64": { platform_os: "macos", arch: "arm64", manifest_id: "darwin-arm64" },
  "macos:x86_64": { platform_os: "macos", arch: "x64", manifest_id: "darwin-x64" },
  "macos:x64": { platform_os: "macos", arch: "x64", manifest_id: "darwin-x64" },
  "macos:aarch64": { platform_os: "macos", arch: "arm64", manifest_id: "darwin-arm64" },
  "macos:arm64": { platform_os: "macos", arch: "arm64", manifest_id: "darwin-arm64" },
  "linux:x86_64": { platform_os: "linux", arch: "x64", manifest_id: "linux-x64" },
  "linux:x64": { platform_os: "linux", arch: "x64", manifest_id: "linux-x64" },
  "linux:aarch64": { platform_os: "linux", arch: "arm64", manifest_id: "linux-arm64" },
  "linux:arm64": { platform_os: "linux", arch: "arm64", manifest_id: "linux-arm64" },
};

const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const ARTIFACT_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const SAFE_FILENAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const APPROVED_OBJECT_KEY_RE = /^artifacts\/[A-Za-z0-9._/-]{1,512}$/;

const BOT_UA_PATTERNS: readonly RegExp[] = [
  /\bbot\b/i,
  /crawler/i,
  /spider/i,
  /googlebot/i,
  /bingbot/i,
  /baiduspider/i,
  /yandex/i,
  /duckduckbot/i,
  /slurp/i,
  /facebookexternalhit/i,
  /twitterbot/i,
  /linkedinbot/i,
  /whatsapp/i,
  /telegrambot/i,
  /discordbot/i,
  /applebot/i,
  /semrush/i,
  /ahrefs/i,
  /mj12bot/i,
  /petalbot/i,
  /bytespider/i,
  /uptimerobot/i,
  /pingdom/i,
  /datadog/i,
  /kube-probe/i,
  /statuscake/i,
  /headlesschrome/i,
  /lighthouse/i,
  /monitoring/i,
  /healthcheck/i,
];

const EXTENSION_CONTENT_TYPES: ReadonlyArray<readonly [string, string]> = [
  [".tar.gz", "application/gzip"],
  [".tar.zst", "application/zstd"],
  [".nsis.zip", "application/zip"],
  [".app.tar.gz", "application/gzip"],
  [".tgz", "application/gzip"],
  [".exe", "application/vnd.microsoft.portable-executable"],
  [".msi", "application/x-msi"],
  [".dmg", "application/x-apple-diskimage"],
  [".deb", "application/vnd.debian.binary-package"],
  [".rpm", "application/x-rpm"],
  [".appimage", "application/octet-stream"],
  [".zip", "application/zip"],
  [".tar", "application/x-tar"],
  [".sig", "text/plain; charset=utf-8"],
  [".sha256", "text/plain; charset=utf-8"],
  [".json", "application/json; charset=utf-8"],
];

/**
 * Merges overlapping or adjacent inclusive byte intervals `[start, end]`.
 * Matches `cloud-api` D04 delivery coverage semantics:
 * e.g. `0-59`, `0-59`, `50-99` -> `[{ start: 0, end: 99 }]`.
 */
export function mergeIntervals(intervals: readonly ByteInterval[]): ByteInterval[] {
  const normalized: ByteInterval[] = [];
  for (const item of intervals) {
    if (!item || !Number.isFinite(item.start) || !Number.isFinite(item.end)) {
      continue;
    }
    const start = Math.floor(item.start);
    const end = Math.floor(item.end);
    if (start < 0 || end < start) {
      continue;
    }
    normalized.push({ start, end });
  }
  if (normalized.length === 0) {
    return [];
  }
  normalized.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
  const merged: ByteInterval[] = [{ start: normalized[0].start, end: normalized[0].end }];
  for (let i = 1; i < normalized.length; i += 1) {
    const next = normalized[i];
    const current = merged[merged.length - 1];
    if (next.start <= current.end + 1) {
      if (next.end > current.end) {
        current.end = next.end;
      }
    } else {
      merged.push({ start: next.start, end: next.end });
    }
  }
  return merged;
}

/**
 * Computes deduplicated byte coverage for an artifact of `totalBytes` bytes.
 * Only marks `complete: true` when `[0, totalBytes - 1]` is fully covered.
 */
export function computeCompletedCoverage(
  intervals: readonly ByteInterval[],
  totalBytes: number,
): CoverageResult {
  const safeTotal = Number.isFinite(totalBytes) ? Math.max(0, Math.floor(totalBytes)) : 0;
  if (safeTotal === 0) {
    return { merged: [], coveredBytes: 0, totalBytes: 0, complete: false };
  }
  const maxIndex = safeTotal - 1;
  const clamped: ByteInterval[] = [];
  for (const item of intervals) {
    if (!item || !Number.isFinite(item.start) || !Number.isFinite(item.end)) {
      continue;
    }
    const start = Math.max(0, Math.floor(item.start));
    const end = Math.min(maxIndex, Math.floor(item.end));
    if (start <= end) {
      clamped.push({ start, end });
    }
  }
  const merged = mergeIntervals(clamped);
  let coveredBytes = 0;
  for (const seg of merged) {
    coveredBytes += seg.end - seg.start + 1;
  }
  const complete =
    merged.length === 1 &&
    merged[0].start === 0 &&
    merged[0].end === maxIndex &&
    coveredBytes === safeTotal;
  return { merged, coveredBytes, totalBytes: safeTotal, complete };
}

export interface SessionCoverageRecord {
  intervals: ByteInterval[];
  totalBytes: number;
  completedCount: number;
  completedAt: string | null;
}

/**
 * In-memory reference aggregator mirroring `cloud-api` D04 consumer semantics:
 * - Idempotent on `event_id`
 * - Scoped by `(session_id, artifact_id, entity_etag)`
 * - Increments completion count at most ONCE when full `[0, total_bytes - 1]` coverage is reached.
 */
export class DeliveryCoverageTracker {
  private seenEvents: Set<string>;
  private sessions: Map<string, SessionCoverageRecord>;

  constructor() {
    this.seenEvents = new Set<string>();
    this.sessions = new Map<string, SessionCoverageRecord>();
  }

  ingest(obs: DeliveryObservation): {
    accepted: boolean;
    duplicateEvent: boolean;
    newlyCompleted: boolean;
    coverage: CoverageResult;
    completedCount: number;
  } {
    if (this.seenEvents.has(obs.event_id)) {
      const existing = this.getRecord(obs);
      const coverage = computeCompletedCoverage(existing?.intervals ?? [], obs.total_bytes);
      return {
        accepted: false,
        duplicateEvent: true,
        newlyCompleted: false,
        coverage,
        completedCount: existing?.completedCount ?? 0,
      };
    }
    this.seenEvents.add(obs.event_id);

    const key = this.sessionKey(obs);
    let rec = this.sessions.get(key);
    if (!rec) {
      rec = {
        intervals: [],
        totalBytes: obs.total_bytes,
        completedCount: 0,
        completedAt: null,
      };
      this.sessions.set(key, rec);
    }

    const wasComplete = rec.completedCount > 0;
    const coverage = computeCompletedCoverage(
      [...rec.intervals, { start: obs.range_start, end: obs.range_end }],
      rec.totalBytes,
    );
    rec.intervals = coverage.merged;

    let newlyCompleted = false;
    if (!wasComplete && coverage.complete) {
      rec.completedCount = 1;
      rec.completedAt = obs.observed_at;
      newlyCompleted = true;
    }

    return {
      accepted: true,
      duplicateEvent: false,
      newlyCompleted,
      coverage,
      completedCount: rec.completedCount,
    };
  }

  getSessionKey(sessionId: string | null, artifactId: string, entityEtag: string): string {
    return `${sessionId ?? "anonymous"}::${artifactId}::${entityEtag}`;
  }

  private sessionKey(obs: DeliveryObservation): string {
    return this.getSessionKey(obs.session_id, obs.artifact_id, obs.entity_etag);
  }

  private getRecord(obs: DeliveryObservation): SessionCoverageRecord | undefined {
    return this.sessions.get(this.sessionKey(obs));
  }
}

/**
 * Builds the canonical CDN/edge cache key for public immutable artifact bytes.
 * Intentionally excludes `sid`, `source`, and any query/auth parameters so sessions
 * never fragment public byte caching.
 */
export function buildPublicBytesCacheKey(
  artifactId: string,
  sha256: string,
  range?: { start: number; end: number },
): string {
  const base = `https://r2-cache.internal/v1/immutable-bytes/${encodeURIComponent(artifactId)}/${sha256.toLowerCase()}`;
  if (range) {
    return `${base}?range=${range.start}-${range.end}`;
  }
  return base;
}

/** Parses exact allowed CORS origins, rejecting wildcards (`*`) and `r2.dev` origins. */
export function parseAllowedCorsOrigins(raw: string | undefined): Set<string> {
  const allowed = new Set<string>();
  if (!raw) {
    return allowed;
  }
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (!trimmed || trimmed === "*" || trimmed.includes("*")) {
      continue;
    }
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== "https:" && !isLoopbackOrigin(parsed)) {
        continue;
      }
      if (isR2DevHost(parsed.hostname)) {
        continue;
      }
      allowed.add(parsed.origin);
    } catch {
      // Ignore malformed configured origin entries.
    }
  }
  return allowed;
}

function isLoopbackOrigin(url: URL): boolean {
  return (
    url.protocol === "http:" &&
    (url.hostname === "127.0.0.1" || url.hostname === "localhost" || url.hostname === "[::1]")
  );
}

function isR2DevHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "r2.dev" || lower.endsWith(".r2.dev");
}

function parseControlPlaneOrigin(env: WorkerEnv): string | null {
  const raw = env.CONTROL_PLANE_ORIGIN?.trim();
  if (!raw) {
    return null;
  }
  try {
    const parsed = new URL(raw);
    if (isR2DevHost(parsed.hostname)) {
      return null;
    }
    if (parsed.protocol !== "https:" && !isLoopbackOrigin(parsed)) {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

function normalizePathPrefix(raw: string | undefined, fallback: string): string {
  const v = (raw || fallback).trim();
  if (!v.startsWith("/")) {
    return fallback;
  }
  return v.endsWith("/") ? v.slice(0, -1) : v;
}

function parsePositiveInt(raw: string | undefined, fallback: number, max: number): number {
  if (!raw) {
    return fallback;
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 0) {
    return fallback;
  }
  return Math.min(parsed, max);
}

export function inferContentType(filename: string, explicit?: string): string {
  if (explicit && /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+(?:\s*;\s*charset=[A-Za-z0-9._-]+)?$/i.test(explicit.trim())) {
    return explicit.trim();
  }
  const lower = filename.toLowerCase();
  for (const [ext, mime] of EXTENSION_CONTENT_TYPES) {
    if (lower.endsWith(ext)) {
      return mime;
    }
  }
  return "application/octet-stream";
}

export function buildSafeContentDisposition(filename: string): string {
  const safeAscii = filename.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "_") || "artifact.bin";
  const encoded = encodeURIComponent(safeAscii);
  return `attachment; filename="${safeAscii}"; filename*=UTF-8''${encoded}`;
}

export function isValidObjectKey(objectKey: string): boolean {
  if (!objectKey || objectKey.includes("..") || objectKey.includes("\\") || objectKey.includes("\0")) {
    return false;
  }
  if (objectKey.includes("//") || objectKey.endsWith("/")) {
    return false;
  }
  return APPROVED_OBJECT_KEY_RE.test(objectKey);
}

export function isValidFilename(filename: string): boolean {
  if (!filename || filename === "." || filename === ".." || filename.includes("..")) {
    return false;
  }
  return SAFE_FILENAME_RE.test(filename);
}

export function isValidArtifactId(artifactId: string): boolean {
  if (!artifactId || artifactId === "." || artifactId === ".." || artifactId.includes("..")) {
    return false;
  }
  return ARTIFACT_ID_RE.test(artifactId);
}

/**
 * Checks whether a `GET` `200`/`206` delivery should emit a telemetry observation.
 * Excludes non-GET methods, prefetch/prerender requests, and known bots/crawlers/probes.
 */
export function shouldEmitDeliveryTelemetry(request: Request): boolean {
  if (request.method !== "GET") {
    return false;
  }
  const purpose = (request.headers.get("purpose") || "").toLowerCase();
  if (purpose.includes("prefetch") || purpose.includes("preview") || purpose.includes("prerender")) {
    return false;
  }
  const secPurpose = (request.headers.get("sec-purpose") || "").toLowerCase();
  if (secPurpose.includes("prefetch") || secPurpose.includes("preview") || secPurpose.includes("prerender")) {
    return false;
  }
  const xPurpose = (request.headers.get("x-purpose") || "").toLowerCase();
  const xMoz = (request.headers.get("x-moz") || "").toLowerCase();
  if (xPurpose.includes("prefetch") || xMoz.includes("prefetch")) {
    return false;
  }
  const ua = request.headers.get("user-agent") || "";
  for (const pattern of BOT_UA_PATTERNS) {
    if (pattern.test(ua)) {
      return false;
    }
  }
  return true;
}

/**
 * RFC 9110 §13.1.2 weak ETag comparison for `If-None-Match`.
 */
function matchesIfNoneMatch(headerValue: string, strongEtag: string): boolean {
  const trimmed = headerValue.trim();
  if (!trimmed) {
    return false;
  }
  if (trimmed === "*") {
    return true;
  }
  const stripWeak = (tag: string): string => (tag.startsWith("W/") ? tag.slice(2).trim() : tag.trim());
  const targetOpaque = stripWeak(strongEtag);
  for (const candidate of trimmed.split(",")) {
    const clean = stripWeak(candidate.trim());
    if (clean === targetOpaque) {
      return true;
    }
  }
  return false;
}

/**
 * RFC 9110 §13.1.5 strong comparison for `If-Range`.
 * Weak ETags MUST NOT match `If-Range`. Returns `true` if Range should be honored,
 * or `false` if the response MUST fall back to a full `200 OK`.
 */
function matchesIfRange(headerValue: string, strongEtag: string, publishedAt?: string): boolean {
  const trimmed = headerValue.trim();
  if (!trimmed) {
    return true;
  }
  if (trimmed.startsWith("W/")) {
    // Weak entity tags never satisfy If-Range strong comparison.
    return false;
  }
  if (trimmed.startsWith('"')) {
    return trimmed === strongEtag;
  }
  const ifRangeTime = Date.parse(trimmed);
  if (!Number.isFinite(ifRangeTime) || !publishedAt) {
    return false;
  }
  const publishedTime = Date.parse(publishedAt);
  if (!Number.isFinite(publishedTime)) {
    return false;
  }
  return Math.floor(publishedTime / 1000) <= Math.floor(ifRangeTime / 1000);
}

/**
 * Strict RFC 9110 single byte-range parser.
 * Rejects multi-range (`bytes=0-10,20-30`), unsupported units, and malformed syntax.
 */
function parseSingleByteRange(
  headerValue: string,
): ParsedSingleRange | { kind: "error"; status: 400; code: string; message: string } {
  const trimmed = headerValue.trim();
  if (!trimmed) {
    return { kind: "error", status: 400, code: "invalid_range", message: "Empty Range header" };
  }
  const eqIdx = trimmed.indexOf("=");
  if (eqIdx === -1) {
    return { kind: "error", status: 400, code: "invalid_range", message: "Malformed Range header" };
  }
  const unit = trimmed.slice(0, eqIdx).trim().toLowerCase();
  if (unit !== "bytes") {
    return {
      kind: "error",
      status: 400,
      code: "unsupported_range_unit",
      message: "Only bytes Range unit is supported",
    };
  }
  const spec = trimmed.slice(eqIdx + 1).trim();
  if (!spec || spec.includes(",")) {
    return {
      kind: "error",
      status: 400,
      code: spec.includes(",") ? "multi_range_not_supported" : "invalid_range",
      message: spec.includes(",")
        ? "Multi-range requests are not supported"
        : "Malformed Range specification",
    };
  }
  const match = /^(\d*)-(\d*)$/.exec(spec);
  if (!match) {
    return { kind: "error", status: 400, code: "invalid_range", message: "Malformed byte range syntax" };
  }
  const [, rawStart, rawEnd] = match;
  if (!rawStart && !rawEnd) {
    return { kind: "error", status: 400, code: "invalid_range", message: "Empty byte range bounds" };
  }
  if (!rawStart && rawEnd) {
    const suffix = Number.parseInt(rawEnd, 10);
    if (!Number.isSafeInteger(suffix)) {
      return { kind: "error", status: 400, code: "invalid_range", message: "Invalid suffix byte range" };
    }
    return { kind: "range", start: null, end: null, suffix };
  }
  const start = Number.parseInt(rawStart, 10);
  const end = rawEnd ? Number.parseInt(rawEnd, 10) : null;
  if (!Number.isSafeInteger(start) || (end !== null && !Number.isSafeInteger(end))) {
    return { kind: "error", status: 400, code: "invalid_range", message: "Range offset out of safe bounds" };
  }
  return { kind: "range", start, end, suffix: null };
}

function resolveByteRange(parsed: ParsedSingleRange, totalSize: number): ResolvedByteRange | null {
  if (!Number.isSafeInteger(totalSize) || totalSize <= 0) {
    return null;
  }
  if (parsed.suffix !== null) {
    if (parsed.suffix <= 0) {
      return null;
    }
    const start = Math.max(0, totalSize - parsed.suffix);
    const end = totalSize - 1;
    return { start, end, length: end - start + 1 };
  }
  const start = parsed.start as number;
  if (start < 0 || start >= totalSize) {
    return null;
  }
  const rawEnd = parsed.end === null ? totalSize - 1 : parsed.end;
  if (rawEnd < start) {
    return null;
  }
  const end = Math.min(rawEnd, totalSize - 1);
  return { start, end, length: end - start + 1 };
}

function appendVary(headers: Headers, value: string): void {
  const existing = headers.get("Vary");
  if (!existing) {
    headers.set("Vary", value);
    return;
  }
  const parts = existing
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  if (!parts.some((p) => p.toLowerCase() === value.toLowerCase())) {
    parts.push(value);
    headers.set("Vary", parts.join(", "));
  }
}

function applyCorsHeaders(headers: Headers, request: Request, allowedOrigins: Set<string>): void {
  const origin = request.headers.get("origin");
  appendVary(headers, "Origin");
  if (!origin) {
    return;
  }
  if (allowedOrigins.has(origin)) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set(
      "Access-Control-Expose-Headers",
      "Content-Length, Content-Range, Content-Disposition, ETag, Accept-Ranges, X-Artifact-Sha256",
    );
  }
}

function jsonResponse(
  body: Record<string, unknown>,
  status: number,
  request: Request,
  allowedOrigins: Set<string>,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
  });
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headers.set(k, v);
    }
  }
  applyCorsHeaders(headers, request, allowedOrigins);
  return new Response(JSON.stringify(body), { status, headers });
}

function getFetch(env: WorkerEnv): typeof fetch {
  return env.FETCH_IMPL ?? fetch;
}

function getEdgeCache(env: WorkerEnv): EdgeCacheLike | null {
  if (env.CACHE_STORAGE?.default) {
    return env.CACHE_STORAGE.default;
  }
  const maybeGlobal = (globalThis as { caches?: CacheStorageLike }).caches;
  return maybeGlobal?.default ?? null;
}

function generateId(env: WorkerEnv): string {
  if (env.RANDOM_ID) {
    return env.RANDOM_ID();
  }
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function nowIso(env: WorkerEnv): string {
  const ms = env.NOW_MS ? env.NOW_MS() : Date.now();
  return new Date(ms).toISOString();
}

function scheduleBackground(ctx: ExecutionContextLike | undefined, task: Promise<unknown>): void {
  const safeTask = task.catch(() => {
    // Telemetry and cache-fill failures must never fail client responses.
  });
  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(safeTask);
  }
}

function buildUpstreamHeaders(request: Request, env: WorkerEnv): Headers {
  const headers = new Headers({
    Accept: "application/json",
  });
  const auth = request.headers.get("authorization");
  if (auth) {
    headers.set("Authorization", auth);
  }
  if (env.CONTROL_PLANE_INTERNAL_TOKEN) {
    headers.set("X-Release-Worker-Token", env.CONTROL_PLANE_INTERNAL_TOKEN);
  }
  return headers;
}

function sanitizeSource(raw: string | null): string {
  if (!raw) {
    return "portal";
  }
  const cleaned = raw.trim().toLowerCase();
  return ALLOWED_SOURCES.has(cleaned) ? cleaned : "portal";
}

function sanitizeSessionId(raw: string | null): string | null {
  if (!raw) {
    return null;
  }
  const trimmed = raw.trim();
  if (!/^[A-Za-z0-9._-]{8,128}$/.test(trimmed)) {
    return null;
  }
  return trimmed;
}

async function emitDeliveryObservation(
  env: WorkerEnv,
  controlOrigin: string,
  observation: DeliveryObservation,
): Promise<void> {
  const ingestPath = normalizePathPrefix(env.TELEMETRY_INGEST_PATH, "/v1/releases/telemetry/delivery");
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
  });
  if (env.TELEMETRY_INGEST_TOKEN) {
    headers.set("Authorization", `Bearer ${env.TELEMETRY_INGEST_TOKEN}`);
  }
  const doFetch = getFetch(env);
  try {
    const resp = await doFetch(`${controlOrigin}${ingestPath}`, {
      method: "POST",
      headers,
      body: JSON.stringify(observation),
    });
    // Drain body cleanly to prevent stream/socket leaks in workerd & Node.
    try {
      await resp.arrayBuffer();
    } catch {
      // Ignore drain errors.
    }
  } catch {
    // Never propagate telemetry ingest failures to the download path.
  }
}

async function fetchArtifactMetadata(
  artifactId: string,
  request: Request,
  env: WorkerEnv,
  controlOrigin: string,
): Promise<
  | { ok: true; meta: ArtifactMetadata; hasAuth: boolean }
  | { ok: false; status: number; code: string; message: string; isPrivate: boolean }
> {
  const prefix = normalizePathPrefix(env.RELEASE_CATALOG_PATH_PREFIX, "/v1/releases");
  const hasAuth = Boolean(request.headers.get("authorization"));
  const doFetch = getFetch(env);
  let upstream: Response;
  try {
    upstream = await doFetch(`${controlOrigin}${prefix}/artifacts/${encodeURIComponent(artifactId)}`, {
      method: "GET",
      headers: buildUpstreamHeaders(request, env),
    });
  } catch {
    return {
      ok: false,
      status: 503,
      code: "control_plane_unavailable",
      message: "Release control plane is temporarily unavailable",
      isPrivate: hasAuth,
    };
  }

  if (upstream.status === 410) {
    return {
      ok: false,
      status: 410,
      code: "artifact_revoked",
      message: "Requested release artifact has been revoked",
      isPrivate: hasAuth,
    };
  }
  if (upstream.status === 404) {
    return {
      ok: false,
      status: 404,
      code: "artifact_not_found",
      message: "Release artifact not found",
      isPrivate: hasAuth,
    };
  }
  if (upstream.status === 401 || upstream.status === 403) {
    return {
      ok: false,
      status: upstream.status,
      code: upstream.status === 401 ? "unauthorized" : "forbidden",
      message: "Authorization required to access this release artifact",
      isPrivate: true,
    };
  }
  if (upstream.status === 400) {
    return {
      ok: false,
      status: 400,
      code: "invalid_artifact_request",
      message: "Invalid artifact identifier",
      isPrivate: hasAuth,
    };
  }
  if (!upstream.ok) {
    return {
      ok: false,
      status: 503,
      code: "control_plane_unavailable",
      message: "Release control plane returned an upstream error",
      isPrivate: hasAuth,
    };
  }

  let parsed: ArtifactMetadata;
  try {
    parsed = (await upstream.json()) as ArtifactMetadata;
  } catch {
    return {
      ok: false,
      status: 503,
      code: "control_plane_invalid_payload",
      message: "Release control plane returned invalid artifact metadata",
      isPrivate: hasAuth,
    };
  }

  if (parsed.status === "revoked") {
    return {
      ok: false,
      status: 410,
      code: "artifact_revoked",
      message: parsed.revoked_reason || "Requested release artifact has been revoked",
      isPrivate: hasAuth,
    };
  }
  if (parsed.status !== "published") {
    return {
      ok: false,
      status: 404,
      code: "artifact_not_published",
      message: "Release artifact is not published",
      isPrivate: hasAuth,
    };
  }
  if (
    !parsed.sha256 ||
    !SHA256_HEX_RE.test(parsed.sha256.toLowerCase()) ||
    !isValidFilename(parsed.filename) ||
    !isValidObjectKey(parsed.object_key)
  ) {
    return {
      ok: false,
      status: 502,
      code: "invalid_artifact_metadata",
      message: "Control plane returned malformed artifact metadata",
      isPrivate: hasAuth,
    };
  }

  return {
    ok: true,
    meta: {
      ...parsed,
      sha256: parsed.sha256.toLowerCase(),
    },
    hasAuth,
  };
}

async function handleManifest(
  request: Request,
  url: URL,
  env: WorkerEnv,
  controlOrigin: string,
  allowedOrigins: Set<string>,
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonResponse({ error: "method_not_allowed" }, 405, request, allowedOrigins, {
      Allow: "GET, HEAD, OPTIONS",
    });
  }
  const component = (url.searchParams.get("component") || "desktop_client").trim();
  const channel = (url.searchParams.get("channel") || "stable").trim();
  const target = url.searchParams.get("target")?.trim() || null;

  if (!ALLOWED_COMPONENTS.has(component)) {
    return jsonResponse(
      { error: "unsupported_component", message: `Unsupported component: ${component}` },
      400,
      request,
      allowedOrigins,
    );
  }
  if (!ALLOWED_CHANNELS.has(channel)) {
    return jsonResponse(
      { error: "unsupported_channel", message: `Unsupported channel: ${channel}` },
      400,
      request,
      allowedOrigins,
    );
  }
  if (target !== null && !ALLOWED_MANIFEST_TARGETS.has(target)) {
    return jsonResponse(
      { error: "unsupported_target", message: `Unsupported target: ${target}` },
      400,
      request,
      allowedOrigins,
    );
  }

  const prefix = normalizePathPrefix(env.RELEASE_CATALOG_PATH_PREFIX, "/v1/releases");
  const query = new URLSearchParams({ component, channel });
  if (target) {
    query.set("target", target);
  }
  const hasAuth = Boolean(request.headers.get("authorization"));
  const doFetch = getFetch(env);

  let upstream: Response;
  try {
    upstream = await doFetch(`${controlOrigin}${prefix}/channel-revision?${query.toString()}`, {
      method: "GET",
      headers: buildUpstreamHeaders(request, env),
    });
  } catch {
    return jsonResponse(
      { error: "control_plane_unavailable", message: "Unable to reach release control plane" },
      503,
      request,
      allowedOrigins,
    );
  }

  if (upstream.status === 410) {
    return jsonResponse(
      { error: "release_revoked", message: "Active release revision has been revoked" },
      410,
      request,
      allowedOrigins,
    );
  }
  if (upstream.status === 400) {
    return jsonResponse(
      { error: "invalid_request", message: "Invalid manifest query parameters" },
      400,
      request,
      allowedOrigins,
    );
  }
  if (upstream.status === 401 || upstream.status === 403) {
    return jsonResponse(
      { error: upstream.status === 401 ? "unauthorized" : "forbidden" },
      upstream.status,
      request,
      allowedOrigins,
      { "Cache-Control": "private, no-store", Vary: "Origin, Authorization" },
    );
  }
  if (upstream.status === 404) {
    return jsonResponse(
      { error: "revision_not_found", message: "No active channel revision found" },
      404,
      request,
      allowedOrigins,
    );
  }
  if (!upstream.ok) {
    return jsonResponse(
      { error: "control_plane_unavailable", message: "Release control plane error" },
      503,
      request,
      allowedOrigins,
    );
  }

  let payload: Record<string, unknown>;
  try {
    payload = (await upstream.json()) as Record<string, unknown>;
  } catch {
    return jsonResponse(
      { error: "control_plane_invalid_payload", message: "Invalid JSON from release control plane" },
      503,
      request,
      allowedOrigins,
    );
  }

  if (payload.status === "revoked" || payload.revoked === true) {
    return jsonResponse(
      {
        error: "release_revoked",
        reason: typeof payload.revoked_reason === "string" ? payload.revoked_reason : "revoked",
        channel_revision: payload.channel_revision ?? null,
      },
      410,
      request,
      allowedOrigins,
    );
  }

  // Strip raw bucket keys or r2.dev URLs from public manifest view.
  const rawArtifacts = Array.isArray(payload.artifacts) ? payload.artifacts : [];
  const sanitizedArtifacts = rawArtifacts.map((entry) => {
    if (!entry || typeof entry !== "object") {
      return entry;
    }
    const obj = { ...(entry as Record<string, unknown>) };
    delete obj.object_key;
    if (typeof obj.url === "string") {
      try {
        const parsedUrl = new URL(obj.url);
        if (isR2DevHost(parsedUrl.hostname)) {
          delete obj.url;
        }
      } catch {
        // Keep relative path if valid.
      }
    }
    if (typeof obj.artifact_id === "string" && isValidArtifactId(obj.artifact_id)) {
      obj.download_path = `/download/${encodeURIComponent(obj.artifact_id)}`;
    }
    return obj;
  });

  const isRestricted = hasAuth || payload.restricted === true || payload.visibility === "restricted";
  const manifestMaxAge = parsePositiveInt(env.PUBLIC_MANIFEST_MAX_AGE_SECONDS, 60, 300);

  const responseBody: Record<string, unknown> = {
    ...payload,
    component,
    channel,
    artifacts: sanitizedArtifacts,
  };

  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": isRestricted
      ? "private, no-store"
      : `public, max-age=${manifestMaxAge}, must-revalidate`,
  });
  if (isRestricted) {
    appendVary(headers, "Authorization");
  }
  if (payload.channel_revision !== undefined && payload.channel_revision !== null) {
    headers.set("ETag", `"rev-${String(payload.channel_revision)}"`);
  }
  applyCorsHeaders(headers, request, allowedOrigins);

  return new Response(request.method === "HEAD" ? null : JSON.stringify(responseBody), {
    status: 200,
    headers,
  });
}

async function handleDesktopUpdater(
  request: Request,
  url: URL,
  rawTarget: string,
  rawArch: string,
  rawCurrent: string,
  env: WorkerEnv,
  controlOrigin: string,
  allowedOrigins: Set<string>,
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonResponse({ error: "method_not_allowed" }, 405, request, allowedOrigins, {
      Allow: "GET, HEAD, OPTIONS",
    });
  }

  let target: string;
  let arch: string;
  let current: string;
  try {
    target = decodeURIComponent(rawTarget).trim().toLowerCase();
    arch = decodeURIComponent(rawArch).trim().toLowerCase();
    current = decodeURIComponent(rawCurrent).trim();
  } catch {
    return jsonResponse(
      { error: "invalid_updater_path", message: "Invalid percent-encoding in updater path" },
      400,
      request,
      allowedOrigins,
    );
  }

  const normalized = DESKTOP_TARGET_MAP[`${target}:${arch}`];
  if (!normalized) {
    return jsonResponse(
      {
        error: "unsupported_target",
        message: `Unsupported updater target/arch combination: ${target}/${arch}`,
      },
      400,
      request,
      allowedOrigins,
    );
  }
  if (!current || current.length > 64 || !SEMVER_RE.test(current)) {
    return jsonResponse(
      { error: "invalid_current_version", message: "Invalid current version string" },
      400,
      request,
      allowedOrigins,
    );
  }

  const channel = (url.searchParams.get("channel") || "stable").trim();
  if (!ALLOWED_CHANNELS.has(channel)) {
    return jsonResponse(
      { error: "unsupported_channel", message: `Unsupported channel: ${channel}` },
      400,
      request,
      allowedOrigins,
    );
  }

  const prefix = normalizePathPrefix(env.RELEASE_CATALOG_PATH_PREFIX, "/v1/releases");
  const hasAuth = Boolean(request.headers.get("authorization"));
  const doFetch = getFetch(env);

  let upstream: Response;
  try {
    upstream = await doFetch(
      `${controlOrigin}${prefix}/updater/desktop/${normalized.platform_os}/${normalized.arch}/${encodeURIComponent(current)}?channel=${encodeURIComponent(channel)}`,
      {
        method: "GET",
        headers: buildUpstreamHeaders(request, env),
      },
    );
  } catch {
    // NEVER return fake 204 when control plane is unavailable!
    return jsonResponse(
      { error: "control_plane_unavailable", message: "Unable to check desktop updates right now" },
      503,
      request,
      allowedOrigins,
    );
  }

  const manifestMaxAge = parsePositiveInt(env.PUBLIC_MANIFEST_MAX_AGE_SECONDS, 60, 300);

  if (upstream.status === 204) {
    const headers = new Headers({
      "Cache-Control": hasAuth
        ? "private, no-store"
        : `public, max-age=${manifestMaxAge}, must-revalidate`,
      "X-Content-Type-Options": "nosniff",
    });
    if (hasAuth) {
      appendVary(headers, "Authorization");
    }
    applyCorsHeaders(headers, request, allowedOrigins);
    return new Response(null, { status: 204, headers });
  }

  if (upstream.status === 410) {
    return jsonResponse(
      { error: "release_revoked", message: "Update channel revision has been revoked" },
      410,
      request,
      allowedOrigins,
    );
  }
  if (upstream.status === 400) {
    return jsonResponse(
      { error: "invalid_updater_request", message: "Invalid update check request" },
      400,
      request,
      allowedOrigins,
    );
  }
  if (upstream.status === 401 || upstream.status === 403) {
    return jsonResponse(
      { error: upstream.status === 401 ? "unauthorized" : "forbidden" },
      upstream.status,
      request,
      allowedOrigins,
      { "Cache-Control": "private, no-store", Vary: "Origin, Authorization" },
    );
  }
  if (!upstream.ok) {
    // NEVER mask 5xx/upstream errors as 204!
    return jsonResponse(
      { error: "control_plane_unavailable", message: "Release control plane error during update check" },
      503,
      request,
      allowedOrigins,
    );
  }

  let payload: Record<string, unknown>;
  try {
    payload = (await upstream.json()) as Record<string, unknown>;
  } catch {
    return jsonResponse(
      { error: "control_plane_invalid_payload", message: "Malformed updater response from control plane" },
      503,
      request,
      allowedOrigins,
    );
  }

  if (payload.status === "revoked" || payload.revoked === true) {
    return jsonResponse(
      {
        error: "release_revoked",
        reason: typeof payload.revoked_reason === "string" ? payload.revoked_reason : "revoked",
      },
      410,
      request,
      allowedOrigins,
    );
  }

  const out: Record<string, unknown> = { ...payload };
  delete out.object_key;
  if (typeof out.artifact_id === "string" && isValidArtifactId(out.artifact_id)) {
    out.url = `${url.origin}/download/${encodeURIComponent(out.artifact_id)}?source=updater`;
  } else if (typeof out.url === "string") {
    try {
      const parsed = new URL(out.url);
      if (isR2DevHost(parsed.hostname)) {
        return jsonResponse(
          { error: "forbidden_upstream_url", message: "Public r2.dev URLs are forbidden" },
          502,
          request,
          allowedOrigins,
        );
      }
    } catch {
      return jsonResponse(
        { error: "invalid_updater_url", message: "Invalid updater download URL" },
        502,
        request,
        allowedOrigins,
      );
    }
  }

  const isRestricted = hasAuth || payload.restricted === true || payload.visibility === "restricted";
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": isRestricted
      ? "private, no-store"
      : `public, max-age=${manifestMaxAge}, must-revalidate`,
  });
  if (isRestricted) {
    appendVary(headers, "Authorization");
  }
  applyCorsHeaders(headers, request, allowedOrigins);

  return new Response(request.method === "HEAD" ? null : JSON.stringify(out), {
    status: 200,
    headers,
  });
}

async function handleDownloadRedirect(
  request: Request,
  url: URL,
  rawArtifactId: string,
  env: WorkerEnv,
  controlOrigin: string,
  allowedOrigins: Set<string>,
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonResponse({ error: "method_not_allowed" }, 405, request, allowedOrigins, {
      Allow: "GET, HEAD, OPTIONS",
    });
  }

  let artifactId: string;
  try {
    artifactId = decodeURIComponent(rawArtifactId);
  } catch {
    return jsonResponse(
      { error: "invalid_artifact_id", message: "Malformed artifact identifier" },
      400,
      request,
      allowedOrigins,
    );
  }
  if (!isValidArtifactId(artifactId)) {
    return jsonResponse(
      { error: "invalid_artifact_id", message: "Invalid artifact identifier" },
      400,
      request,
      allowedOrigins,
    );
  }

  const metaRes = await fetchArtifactMetadata(artifactId, request, env, controlOrigin);
  if (!metaRes.ok) {
    const extra: Record<string, string> = metaRes.isPrivate
      ? { "Cache-Control": "private, no-store", Vary: "Origin, Authorization" }
      : { "Cache-Control": "no-store" };
    return jsonResponse(
      { error: metaRes.code, message: metaRes.message },
      metaRes.status,
      request,
      allowedOrigins,
      extra,
    );
  }

  const sessionId = generateId(env);
  const source = sanitizeSource(url.searchParams.get("source"));
  const location = `/files/${encodeURIComponent(artifactId)}/${encodeURIComponent(metaRes.meta.filename)}?sid=${encodeURIComponent(sessionId)}&source=${encodeURIComponent(source)}`;

  const headers = new Headers({
    Location: location,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  if (metaRes.hasAuth || metaRes.meta.restricted || metaRes.meta.visibility === "restricted") {
    appendVary(headers, "Authorization");
  }
  applyCorsHeaders(headers, request, allowedOrigins);

  // Never count 302 redirects as file delivery.
  return new Response(null, { status: 302, headers });
}

async function handleFileDelivery(
  request: Request,
  url: URL,
  rawArtifactId: string,
  rawFilename: string,
  env: WorkerEnv,
  ctx: ExecutionContextLike | undefined,
  controlOrigin: string,
  allowedOrigins: Set<string>,
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonResponse({ error: "method_not_allowed" }, 405, request, allowedOrigins, {
      Allow: "GET, HEAD, OPTIONS",
    });
  }

  // Reject encoded path separators or traversal attempts immediately.
  if (
    rawArtifactId.includes("%2f") ||
    rawArtifactId.includes("%2F") ||
    rawArtifactId.includes("%5c") ||
    rawArtifactId.includes("%5C") ||
    rawFilename.includes("%2f") ||
    rawFilename.includes("%2F") ||
    rawFilename.includes("%5c") ||
    rawFilename.includes("%5C")
  ) {
    return jsonResponse(
      { error: "invalid_file_path", message: "Path separators are not allowed in artifact or filename" },
      400,
      request,
      allowedOrigins,
    );
  }

  let artifactId: string;
  let filename: string;
  try {
    artifactId = decodeURIComponent(rawArtifactId);
    filename = decodeURIComponent(rawFilename);
  } catch {
    return jsonResponse(
      { error: "invalid_file_path", message: "Malformed percent-encoding in file path" },
      400,
      request,
      allowedOrigins,
    );
  }

  if (!isValidArtifactId(artifactId) || !isValidFilename(filename)) {
    return jsonResponse(
      { error: "invalid_file_path", message: "Invalid artifact identifier or filename" },
      400,
      request,
      allowedOrigins,
    );
  }

  const metaRes = await fetchArtifactMetadata(artifactId, request, env, controlOrigin);
  if (!metaRes.ok) {
    const extra: Record<string, string> = metaRes.isPrivate
      ? { "Cache-Control": "private, no-store", Vary: "Origin, Authorization" }
      : { "Cache-Control": "no-store" };
    return jsonResponse(
      { error: metaRes.code, message: metaRes.message },
      metaRes.status,
      request,
      allowedOrigins,
      extra,
    );
  }

  const meta = metaRes.meta;
  if (filename !== meta.filename) {
    return jsonResponse(
      { error: "filename_mismatch", message: "Requested filename does not match approved artifact metadata" },
      404,
      request,
      allowedOrigins,
    );
  }

  const isRestricted = Boolean(
    meta.restricted || meta.visibility === "restricted" || metaRes.hasAuth,
  );
  const immutableMaxAge = parsePositiveInt(env.IMMUTABLE_BYTES_MAX_AGE_SECONDS, 31536000, 31536000);
  const cacheControl = isRestricted
    ? "private, no-store"
    : `public, max-age=${immutableMaxAge}, immutable`;
  const strongEtag = `"${meta.sha256}"`;
  const contentType = inferContentType(meta.filename, meta.content_type);
  const contentDisposition = buildSafeContentDisposition(meta.filename);
  const edgeCache = !isRestricted ? getEdgeCache(env) : null;

  // Evaluate If-None-Match (RFC 9110 §13.1.2) — 304 never emits delivery telemetry.
  const ifNoneMatch = request.headers.get("if-none-match");
  if (ifNoneMatch && matchesIfNoneMatch(ifNoneMatch, strongEtag)) {
    const headers = new Headers({
      ETag: strongEtag,
      "Accept-Ranges": "bytes",
      "Cache-Control": cacheControl,
      "X-Content-Type-Options": "nosniff",
      "X-Artifact-Sha256": meta.sha256,
    });
    if (isRestricted) {
      appendVary(headers, "Authorization");
    }
    applyCorsHeaders(headers, request, allowedOrigins);
    return new Response(null, { status: 304, headers });
  }

  // HEAD request — returns exact metadata headers from private R2, never emits telemetry.
  if (request.method === "HEAD") {
    const headObj = await env.RELEASES_BUCKET.head(meta.object_key);
    if (!headObj) {
      return jsonResponse(
        { error: "object_not_found", message: "Artifact binary not found in private storage" },
        404,
        request,
        allowedOrigins,
      );
    }
    const headers = new Headers({
      "Content-Type": contentType,
      "Content-Length": String(headObj.size),
      "Content-Disposition": contentDisposition,
      ETag: strongEtag,
      "Accept-Ranges": "bytes",
      "Cache-Control": cacheControl,
      "X-Content-Type-Options": "nosniff",
      "X-Artifact-Sha256": meta.sha256,
    });
    if (isRestricted) {
      appendVary(headers, "Authorization");
    }
    applyCorsHeaders(headers, request, allowedOrigins);
    return new Response(null, { status: 200, headers });
  }

  // Parse optional Range + If-Range headers on GET.
  const rangeHeader = request.headers.get("range");
  const ifRangeHeader = request.headers.get("if-range");
  let activeParsedRange: ParsedSingleRange | null = null;

  if (rangeHeader !== null) {
    const honorRange =
      ifRangeHeader === null || matchesIfRange(ifRangeHeader, strongEtag, meta.published_at);
    if (honorRange) {
      const parsed = parseSingleByteRange(rangeHeader);
      if (parsed.kind === "error") {
        return jsonResponse(
          { error: parsed.code, message: parsed.message },
          parsed.status,
          request,
          allowedOrigins,
        );
      }
      activeParsedRange = parsed;
    }
  }

  const sessionId = sanitizeSessionId(url.searchParams.get("sid")) ?? `direct_${generateId(env)}`;
  const source = sanitizeSource(url.searchParams.get("source"));

  const buildDeliveryHeaders = (
    contentLength: number,
    contentRange?: string,
  ): Headers => {
    const headers = new Headers({
      "Content-Type": contentType,
      "Content-Length": String(contentLength),
      "Content-Disposition": contentDisposition,
      ETag: strongEtag,
      "Accept-Ranges": "bytes",
      "Cache-Control": cacheControl,
      "X-Content-Type-Options": "nosniff",
      "X-Artifact-Sha256": meta.sha256,
    });
    if (contentRange) {
      headers.set("Content-Range", contentRange);
    }
    if (isRestricted) {
      appendVary(headers, "Authorization");
    }
    applyCorsHeaders(headers, request, allowedOrigins);
    return headers;
  };

  const maybeEmitTelemetry = (
    status: 200 | 206,
    rangeStart: number,
    rangeEnd: number,
    totalBytes: number,
  ): void => {
    if (totalBytes <= 0 || rangeEnd < rangeStart) {
      return;
    }
    if (!shouldEmitDeliveryTelemetry(request)) {
      return;
    }
    const observation: DeliveryObservation = {
      event_id: generateId(env),
      session_id: sessionId,
      artifact_id: artifactId,
      entity_etag: strongEtag,
      source,
      status,
      status_code: status,
      range_start: rangeStart,
      range_end: rangeEnd,
      total_bytes: totalBytes,
      observed_at: nowIso(env),
    };
    scheduleBackground(ctx, emitDeliveryObservation(env, controlOrigin, observation));
  };

  // Single-range 206 Partial Content flow.
  if (activeParsedRange !== null) {
    let totalSize: number;
    if (typeof meta.size_bytes === "number" && Number.isSafeInteger(meta.size_bytes) && meta.size_bytes >= 0) {
      totalSize = meta.size_bytes;
    } else {
      const headObj = await env.RELEASES_BUCKET.head(meta.object_key);
      if (!headObj) {
        return jsonResponse(
          { error: "object_not_found", message: "Artifact binary not found in private storage" },
          404,
          request,
          allowedOrigins,
        );
      }
      totalSize = headObj.size;
    }

    const resolved = resolveByteRange(activeParsedRange, totalSize);
    if (!resolved) {
      const headers = new Headers({
        "Content-Range": `bytes */${totalSize}`,
        "Accept-Ranges": "bytes",
        ETag: strongEtag,
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      });
      applyCorsHeaders(headers, request, allowedOrigins);
      return new Response(null, { status: 416, headers });
    }

    const contentRange = `bytes ${resolved.start}-${resolved.end}/${totalSize}`;
    const rangeCacheKey = buildPublicBytesCacheKey(artifactId, meta.sha256, {
      start: resolved.start,
      end: resolved.end,
    });

    if (edgeCache) {
      const cached = await edgeCache.match(rangeCacheKey);
      if (cached) {
        const headers = buildDeliveryHeaders(resolved.length, contentRange);
        headers.set("X-Edge-Cache", "HIT");
        maybeEmitTelemetry(206, resolved.start, resolved.end, totalSize);
        return new Response(cached.body, { status: 206, headers });
      }
    }

    const r2Obj = await env.RELEASES_BUCKET.get(meta.object_key, {
      range: { offset: resolved.start, length: resolved.length },
    });
    if (!r2Obj || !r2Obj.body) {
      return jsonResponse(
        { error: "object_not_found", message: "Artifact binary not found in private storage" },
        404,
        request,
        allowedOrigins,
      );
    }

    const headers = buildDeliveryHeaders(resolved.length, contentRange);
    if (edgeCache) {
      headers.set("X-Edge-Cache", "MISS");
    }
    const response = new Response(r2Obj.body, { status: 206, headers });

    if (edgeCache) {
      const cacheHeaders = new Headers({
        "Content-Type": contentType,
        "Content-Length": String(resolved.length),
        "Content-Range": contentRange,
        ETag: strongEtag,
        "Cache-Control": cacheControl,
      });
      const cacheCopy = response.clone();
      scheduleBackground(
        ctx,
        edgeCache.put(rangeCacheKey, new Response(cacheCopy.body, { status: 200, headers: cacheHeaders })),
      );
    }

    maybeEmitTelemetry(206, resolved.start, resolved.end, totalSize);
    return response;
  }

  // Full 200 OK flow (no Range header, or If-Range mismatch fallback).
  const fullCacheKey = buildPublicBytesCacheKey(artifactId, meta.sha256);
  if (edgeCache) {
    const cached = await edgeCache.match(fullCacheKey);
    if (cached) {
      const cachedLengthRaw = cached.headers.get("Content-Length");
      const totalSize =
        cachedLengthRaw !== null && Number.isSafeInteger(Number.parseInt(cachedLengthRaw, 10))
          ? Number.parseInt(cachedLengthRaw, 10)
          : (meta.size_bytes ?? 0);
      const headers = buildDeliveryHeaders(totalSize);
      headers.set("X-Edge-Cache", "HIT");
      if (totalSize > 0) {
        maybeEmitTelemetry(200, 0, totalSize - 1, totalSize);
      }
      return new Response(cached.body, { status: 200, headers });
    }
  }

  const r2Obj = await env.RELEASES_BUCKET.get(meta.object_key);
  if (!r2Obj || !r2Obj.body) {
    return jsonResponse(
      { error: "object_not_found", message: "Artifact binary not found in private storage" },
      404,
      request,
      allowedOrigins,
    );
  }

  const totalSize = r2Obj.size;
  const headers = buildDeliveryHeaders(totalSize);
  if (edgeCache) {
    headers.set("X-Edge-Cache", "MISS");
  }
  const response = new Response(r2Obj.body, { status: 200, headers });

  if (edgeCache) {
    const cacheHeaders = new Headers({
      "Content-Type": contentType,
      "Content-Length": String(totalSize),
      ETag: strongEtag,
      "Cache-Control": cacheControl,
    });
    const cacheCopy = response.clone();
    scheduleBackground(
      ctx,
      edgeCache.put(fullCacheKey, new Response(cacheCopy.body, { status: 200, headers: cacheHeaders })),
    );
  }

  if (totalSize > 0) {
    maybeEmitTelemetry(200, 0, totalSize - 1, totalSize);
  }
  return response;
}

function handleCorsPreflight(request: Request, allowedOrigins: Set<string>): Response {
  const origin = request.headers.get("origin");
  if (!origin) {
    return new Response(null, { status: 400, headers: { "Cache-Control": "no-store" } });
  }
  if (!allowedOrigins.has(origin)) {
    return new Response(null, {
      status: 403,
      headers: {
        Vary: "Origin",
        "Cache-Control": "no-store",
      },
    });
  }
  return new Response(null, {
    status: 204,
    headers: {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
      "Access-Control-Allow-Headers": "Range, If-Range, If-None-Match, Authorization",
      "Access-Control-Max-Age": "600",
      Vary: "Origin",
    },
  });
}

export async function handleRequest(
  request: Request,
  env: WorkerEnv,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const allowedOrigins = parseAllowedCorsOrigins(env.ALLOWED_CORS_ORIGINS);

  if (request.method === "OPTIONS") {
    return handleCorsPreflight(request, allowedOrigins);
  }

  const controlOrigin = parseControlPlaneOrigin(env);
  if (!controlOrigin) {
    return jsonResponse(
      { error: "worker_misconfigured", message: "Invalid or missing CONTROL_PLANE_ORIGIN" },
      503,
      request,
      allowedOrigins,
    );
  }

  const url = new URL(request.url);
  const rawPath = url.pathname;

  // Reject raw path traversal patterns anywhere in the request path.
  if (
    rawPath.includes("/../") ||
    rawPath.endsWith("/..") ||
    rawPath.toLowerCase().includes("%2e%2e") ||
    rawPath.includes("\\")
  ) {
    return jsonResponse(
      { error: "invalid_path", message: "Path traversal segments are forbidden" },
      400,
      request,
      allowedOrigins,
    );
  }

  if (rawPath === "/manifest.json") {
    return handleManifest(request, url, env, controlOrigin, allowedOrigins);
  }

  if (rawPath.startsWith("/desktop/")) {
    const segments = rawPath.slice("/desktop/".length).split("/");
    if (segments.length !== 3 || segments.some((s) => s.length === 0)) {
      return jsonResponse(
        { error: "invalid_updater_path", message: "Expected /desktop/:target/:arch/:current" },
        400,
        request,
        allowedOrigins,
      );
    }
    return handleDesktopUpdater(
      request,
      url,
      segments[0],
      segments[1],
      segments[2],
      env,
      controlOrigin,
      allowedOrigins,
    );
  }

  if (rawPath.startsWith("/download/")) {
    const segments = rawPath.slice("/download/".length).split("/");
    if (segments.length !== 1 || !segments[0]) {
      return jsonResponse(
        { error: "invalid_download_path", message: "Expected /download/:artifactId" },
        400,
        request,
        allowedOrigins,
      );
    }
    return handleDownloadRedirect(request, url, segments[0], env, controlOrigin, allowedOrigins);
  }

  if (rawPath.startsWith("/files/")) {
    const segments = rawPath.slice("/files/".length).split("/");
    if (segments.length !== 2 || !segments[0] || !segments[1]) {
      return jsonResponse(
        {
          error: "arbitrary_key_forbidden",
          message: "Expected /files/:artifactId/:filename; arbitrary bucket paths are forbidden",
        },
        400,
        request,
        allowedOrigins,
      );
    }
    return handleFileDelivery(
      request,
      url,
      segments[0],
      segments[1],
      env,
      ctx,
      controlOrigin,
      allowedOrigins,
    );
  }

  return jsonResponse(
    { error: "not_found", message: "Unknown release distribution route" },
    404,
    request,
    allowedOrigins,
  );
}

const worker = {
  fetch: handleRequest,
};

export default worker;
