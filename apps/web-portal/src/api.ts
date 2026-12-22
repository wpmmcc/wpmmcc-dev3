export const DEFAULT_CLOUD_API =
  (typeof import.meta !== "undefined" && import.meta.env?.VITE_CLOUD_API_URL) ||
  "http://127.0.0.1:8787";

export type PaymentProvider = "stripe" | "alipay" | "wechat_pay" | "sandbox";
export type ProjectPermissionId =
  | "dev"
  | "test"
  | "preview"
  | "deploy"
  | "project_template";
export type BillingSku =
  | "org_instance_annual"
  | "org_seat_addon"
  | "traffic_topup"
  | "traffic_topup_gb"
  | "relay_topup_1tb_3usd"
  | "project_modular"
  | "membership_annual_15usd"
  | (string & {});
export type BillingCurrency = "USD" | "CNY" | (string & {});
export type BillingOrderStatus =
  | "pending"
  | "paid"
  | "refund_pending"
  | "partially_refunded"
  | "refunded"
  | (string & {});
export type RefundChannelStatus =
  | "succeeded"
  | "pending"
  | "failed"
  | "sandbox_ledger_only"
  | "partially_refunded"
  | (string & {});
export type TemplateVisibility = "free_public" | "designated_paid" | "org";
export type TemplateReviewAction = "approve" | "reject" | "suspend";

export const TEMPLATE_PACKAGE_MAX_MIB = 64;
export const TEMPLATE_PACKAGE_MAX_BYTES = TEMPLATE_PACKAGE_MAX_MIB * 1024 * 1024;

export const TEMPLATE_PROFILES = [
  "web",
  "script",
  "ai-llm",
  "monorepo",
  "app",
  "hardware",
] as const;

export const TEMPLATE_CATEGORIES = [
  "cms",
  "fullstack",
  "docs-blog",
  "admin-saas",
  "automation",
  "data-etl",
  "rag",
  "mcp-agent",
  "fullstack-monorepo",
  "commerce-cms",
  "mobile-cross",
  "desktop-app",
  "embedded-esp32",
  "iot-logger",
] as const;

export interface PortalTemplateItem {
  id: string;
  owner_user_id: string;
  slug: string;
  name: string;
  profile: string;
  visibility: string;
  latest_version: string;
  status: string;
  is_official?: boolean;
  primary_category?: string;
  category?: string;
  tags?: string[];
  license?: string;
  upstream_url?: string;
  review_status?: string;
  review_reason?: string | null;
  package_sha256?: string;
  package_size_bytes?: number;
  security_scan_json?: unknown;
  description: string;
  created_at: string;
  updated_at?: string;
}

export interface TemplateListQueryParams {
  q?: string;
  tag?: string;
  primary_category?: string;
  category?: string;
  source?: "all" | "official" | "community" | (string & {});
  visibility?: string;
  profile?: string;
  limit?: number;
  cursor?: string | null;
}

export interface TemplateListPageResp {
  ok?: boolean;
  templates: PortalTemplateItem[];
  next_cursor: string | null;
  has_more: boolean;
  total_visible: number;
  limit?: number;
}

export interface PortalMe {
  ok?: boolean;
  user_id: string;
  email: string;
  email_verified?: boolean;
  status?: string;
  is_paid_member: boolean;
  membership_expires_at: string | null;
  published_templates_count: number;
  published_templates_limit: number;
  shared_projects_count: number;
  shared_projects_limit: number;
  max_members_per_project: number;
  relay_included_bytes?: number;
  relay_topup_bytes?: number;
  relay_remaining_bytes?: number;
  relay_total_used_bytes?: number;
  relay_included_gb: number;
  relay_topup_gb: number;
  relay_remaining_gb: number;
  relay_max_mbps: number;
}

export interface PortalSessionItem {
  device_id: string;
  created_at: string;
  expires_at: string;
  last_seen_at?: string | null;
  is_current?: boolean;
}

export interface AccountExportProfile {
  id: string;
  email: string;
  email_verified: boolean;
  status: string;
  role: string;
  created_at: string;
}

export interface AccountExportData {
  ok: boolean;
  exported_at: string;
  profile: AccountExportProfile;
  sessions: Array<{
    device_id: string;
    created_at: string;
    expires_at: string;
  }>;
  membership: {
    status: string;
    expires_at: string;
    updated_at: string;
  } | null;
  membership_grants: Array<{
    grant_id: string;
    order_id: string | null;
    days: number;
    included_bytes: number;
    included_remaining_bytes: number;
    status: string;
    granted_at: string;
    revoked_at: string | null;
  }>;
  relay_quota: {
    included_remaining_bytes: number;
    topup_remaining_bytes: number;
    total_used_bytes: number;
    updated_at: string;
  } | null;
  topup_batches: Array<{
    batch_id: string;
    order_id: string | null;
    initial_bytes: number;
    remaining_bytes: number;
    consumed_bytes: number;
    status: string;
    created_at: string;
    revoked_at: string | null;
  }>;
  billing_orders: Array<{
    order_id: string;
    sku: string;
    amount_cents: number;
    currency: string;
    refunded_amount_cents: number;
    status: string;
    provider: string;
    created_at: string;
    paid_at: string | null;
    refunded_at: string | null;
    provider_trade_no: string | null;
    refund_channel_status: string | null;
  }>;
  owned_templates: Array<{
    id: string;
    slug: string;
    name: string;
    profile: string;
    visibility: string;
    latest_version: string;
    status: string;
    created_at: string;
  }>;
  shared_projects: Array<{
    shared_project_id: string;
    name: string;
    owner_user_id: string;
    role: string;
    node_id: string;
    last_seen_at: string | null;
  }>;
}

export interface AccountDeleteResponse {
  ok: boolean;
  deleted: boolean;
  user_id: string;
}

export interface AuthResponse {
  ok: boolean;
  user_id: string;
  email: string;
  access_token: string;
  deeplink_url: string;
  email_verified?: boolean;
}

export interface AuthLogoutResp {
  ok: boolean;
  logged_out: boolean;
  revoked?: boolean;
  device_id?: string | null;
}

export interface DesktopCodeReq {
  code_challenge?: string;
  code_challenge_method?: "S256";
  manual_mode?: boolean;
  device_name?: string;
}

export interface DesktopCodeResp {
  ok: boolean;
  code: string;
  expires_in_secs: number;
  expires_at: string;
  manual_mode: boolean;
}

export interface DesktopConnectRequest {
  callbackUrl: string;
  state: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  deviceName?: string;
}

export interface EmailVerifyRequestResp {
  ok: boolean;
  message?: string;
  verify_token?: string;
  token?: string;
  expires_at?: string;
}

export interface PasswordResetRequestResp {
  ok: boolean;
  message?: string;
  reset_token?: string;
  token?: string;
  expires_at?: string;
}

export interface CheckoutResponse {
  ok: boolean;
  order_id: string;
  sku: string;
  amount_cents: number;
  currency: BillingCurrency;
  provider_hint: string;
  provider?: string;
  checkout_url?: string | null;
  qr_code_url?: string | null;
  status?: BillingOrderStatus;
  expires_at?: string | null;
}

export interface BillingOrderItem {
  order_id: string;
  user_id?: string;
  user_email?: string;
  sku: string;
  amount_cents: number;
  currency: BillingCurrency;
  refunded_amount_cents: number;
  provider?: string | null;
  status: BillingOrderStatus;
  created_at: string;
  paid_at?: string | null;
  refunded_at?: string | null;
  refund_reason?: string | null;
  checkout_url?: string | null;
  qr_code_url?: string | null;
  provider_trade_no?: string | null;
  refund_request_id?: string | null;
  refund_channel_status?: RefundChannelStatus | null;
  refund_provider_id?: string | null;
}

export interface BillingReceipt {
  receipt_id?: string;
  receipt_no?: string;
  receipt_number?: string;
  order_id: string;
  user_id?: string;
  email?: string;
  user_email?: string;
  sku: string;
  sku_label?: string;
  description?: string;
  amount_cents: number;
  currency?: BillingCurrency;
  refunded_amount_cents?: number;
  provider?: string | null;
  status: BillingOrderStatus;
  issued_at?: string;
  created_at?: string;
  paid_at?: string | null;
  refunded_at?: string | null;
  refund_channel_status?: RefundChannelStatus | null;
  refund_provider_id?: string | null;
  merchant_name?: string;
  note?: string;
}

export interface PortalSharedProject {
  shared_project_id: string;
  owner_user_id: string;
  name: string;
  created_at: string;
  my_role: string;
  member_count?: number;
  seat_limit?: number;
  enabled_permissions?: ProjectPermissionId[];
  org_id?: string | null;
}

export interface PortalOrgItem {
  org_id: string;
  slug: string;
  name: string;
  owner_user_id: string;
  my_role: string;
  created_at: string;
  member_count: number;
}

export interface PortalOrgMember {
  user_id: string;
  email?: string;
  role: string;
  joined_at?: string;
}

export interface PortalOrgInvitation {
  invitation_id: string;
  org_id: string;
  org_name: string;
  inviter_user_id: string;
  inviter_email?: string;
  role: string;
  status: string;
  expires_at: string;
  created_at: string;
}

export interface PortalOrgSkill {
  skill_id: string;
  slug: string;
  name: string;
  description?: string;
  version: string;
  package_sha256: string;
  signature_b64?: string;
  publisher_user_id?: string;
  created_at?: string;
}

export interface PortalOrgEnvBinding {
  binding_id: string;
  name: string;
  env_type: string;
  connection_hint?: string;
  keyring_key_names?: string[];
  created_by?: string;
  created_at?: string;
}

export interface PortalOrgRemoteTarget {
  target_id: string;
  name: string;
  host_hint?: string;
  broker_endpoint?: string;
  notes?: string;
  created_by?: string;
  created_at?: string;
}

export interface SharedProjectMemberItem {
  user_id: string;
  email?: string;
  role: string;
  permissions?: ProjectPermissionId[];
  node_id?: string;
  last_seen_at?: string | null;
}

export interface SharedProjectMembersResp {
  ok?: boolean;
  shared_project_id?: string;
  members: SharedProjectMemberItem[];
}

export interface RemoveSharedProjectMemberResp {
  ok: boolean;
  shared_project_id?: string;
  removed_user_id?: string;
  user_id?: string;
}

interface SharedProjectAccessChange {
  ok: boolean;
  shared_project_id: string;
  key_rotation_required: boolean;
  key_epoch: number;
}

export type SharedProjectInvitationStatus =
  | "pending"
  | "accepted"
  | "declined"
  | "revoked"
  | "expired"
  | (string & {});

export interface SharedProjectInvitationItem {
  invitation_id: string;
  shared_project_id: string;
  project_name: string;
  inviter_user_id: string;
  inviter_email?: string;
  invitee_user_id: string;
  invitee_email: string;
  status: SharedProjectInvitationStatus;
  expires_at: string;
  created_at: string;
  responded_at?: string | null;
}

export interface CreateInvitationResp {
  ok: boolean;
  accepted: boolean;
  status: string;
  shared_project_id: string;
  message: string;
}

export interface AcceptInvitationResp {
  ok: boolean;
  invitation_id: string;
  shared_project_id: string;
  member_user_id: string;
  role: string;
  key_epoch: number;
}

export interface DeclineInvitationResp {
  ok: boolean;
  invitation_id: string;
  shared_project_id: string;
  status: string;
}

export interface AcquireTemplateResp {
  ok: boolean;
  template_id: string;
  version: string;
  is_official?: boolean;
  owner_id?: string;
  visibility?: string;
  package_sha256: string;
  package_signature_b64?: string;
  registry_public_key_b64?: string;
  expires_at: number;
  download_url: string;
}

export interface PublishTemplateResp {
  ok: boolean;
  template_id: string;
  visibility: string;
  latest_version: string;
  is_official?: boolean;
  primary_category?: string;
  category?: string;
  package_sha256?: string;
  review_status?: string;
  security_scan_json?: unknown;
}

export interface PublishTemplateVersionResp {
  ok: boolean;
  template_id: string;
  version?: string;
  latest_version?: string;
  package_sha256?: string;
  review_status?: string;
  status?: string;
  security_scan_json?: unknown;
}

export interface UploadBinaryTemplateParams {
  slug: string;
  name: string;
  profile: string;
  visibility: string;
  version: string;
  description?: string;
  primary_category?: string;
  category?: string;
  tags?: string[] | string;
  license?: string;
  upstream_url?: string;
  org_id?: string;
  validationBundle?: Record<string, unknown>;
  data: File | ArrayBuffer | Uint8Array;
}

export interface AdminCredentials {
  secret: string;
  totp?: string;
  actor?: string;
}

export interface AdminOverviewData {
  users_total?: number;
  users_active?: number;
  users_banned?: number;
  active_paid_memberships?: number;
  templates_total?: number;
  templates_pending?: number;
  templates_active?: number;
  templates_suspended?: number;
  orders_total?: number;
  orders_paid?: number;
  orders_refunded?: number;
  total_relay_bytes_used?: number;
  total_users?: number;
  users_count?: number;
  active_paid_members?: number;
  paid_members_count?: number;
  total_templates?: number;
  templates_count?: number;
  pending_review_templates?: number;
  pending_templates_count?: number;
  total_orders?: number;
  paid_orders_count?: number;
  revenue_cents?: number;
  total_revenue_cents?: number;
  total_revenue_usd_cents?: number;
  total_revenue_cny_fen?: number;
  revenue_by_currency?: Record<string, number>;
  total_shared_projects?: number;
  shared_projects_count?: number;
  total_relay_used_bytes?: number;
  [key: string]: unknown;
}

export interface AdminOverviewResponse extends AdminOverviewData {
  ok?: boolean;
  total_revenue_usd_cents: number;
  total_revenue_cny_fen: number;
  revenue_by_currency: Record<string, number>;
  overview?: AdminOverviewData;
  stats?: AdminOverviewData;
}

export interface AdminTemplateItem extends PortalTemplateItem {
  owner_email?: string;
  rejection_reason?: string | null;
  submitted_by?: string | null;
  submitted_admin_id?: string | null;
  reviewed_by?: string | null;
  reviewed_at?: string | null;
  published_by?: string | null;
  approved_version?: string | null;
  approved_sha256?: string | null;
}

export interface AdminUserItem {
  id?: string;
  user_id?: string;
  email: string;
  status?: string;
  role?: string;
  email_verified?: boolean;
  membership_status?: string | null;
  is_paid_member: boolean;
  membership_expires_at?: string | null;
  published_templates_count?: number;
  shared_projects_count?: number;
  relay_included_bytes?: number;
  relay_topup_bytes?: number;
  relay_remaining_bytes?: number;
  relay_total_used_bytes?: number;
  created_at: string;
}

export interface AdminOrderItem extends BillingOrderItem {
  email?: string;
}

export interface AdminOrderRefundResp {
  ok: boolean;
  order_id: string;
  refunded?: boolean;
  status?: BillingOrderStatus;
  order_status?: BillingOrderStatus;
  currency?: BillingCurrency;
  refunded_amount_cents?: number;
  refund_request_id?: string | null;
  refund_channel_status?: RefundChannelStatus | null;
  refund_provider_id?: string | null;
  action?: string;
  error?: string;
  code?: string;
  http_status?: number;
}

export type RefundOrderResponse = AdminOrderRefundResp;

export interface AdminRefundOutcomeNotice {
  tone: "success" | "error" | "info";
  message: string;
}

export interface AdminUnsuspendTemplateResp {
  ok: boolean;
  template_id: string;
  status: string;
  review_status?: string;
}

export interface AdminAuditLogItem {
  id?: string | number;
  admin_actor?: string;
  actor?: string;
  action: string;
  target_type?: string;
  target_id?: string;
  detail_json?: string;
  reason?: string | null;
  detail?: string | null;
  metadata_json?: unknown;
  created_at: string;
}

export function normalizeApiBase(apiBase: string): string {
  return apiBase.trim().replace(/\/+$/, "");
}

/**
 * Resolves both absolute S3/R2 presigned URLs (`https://...`) and relative `/v1/cdn/...` paths.
 */
export function resolveDownloadUrl(apiBase: string, downloadUrl: string): string {
  const trimmed = downloadUrl.trim();
  if (!trimmed) {
    return "";
  }
  if (/^https?:\/\//i.test(trimmed) || trimmed.startsWith("//")) {
    return trimmed;
  }
  const base = normalizeApiBase(apiBase);
  if (!base) {
    return trimmed;
  }
  return trimmed.startsWith("/") ? `${base}${trimmed}` : `${base}/${trimmed}`;
}

export function buildEffectiveDeeplink(
  rawDeeplink: string | null | undefined,
  apiBase: string,
  email?: string,
  token?: string
): string | null {
  const cleanBase = normalizeApiBase(apiBase);
  const raw = rawDeeplink?.trim() ?? "";
  if (raw) {
    if (/[?&]api_url=/.test(raw) || !cleanBase) {
      return raw;
    }
    const sep = raw.includes("?") ? "&" : "?";
    return `${raw}${sep}api_url=${encodeURIComponent(cleanBase)}`;
  }
  if (email && token) {
    const baseLink = `wpmmcc-dev://auth/callback?email=${encodeURIComponent(
      email
    )}&token=${encodeURIComponent(token)}`;
    return cleanBase
      ? `${baseLink}&api_url=${encodeURIComponent(cleanBase)}`
      : baseLink;
  }
  return null;
}

export function formatMoney(amountMinor: number, currency?: string): string {
  const code = (currency || "USD").trim().toUpperCase();
  const safeMinor = Number.isFinite(amountMinor) ? amountMinor : 0;
  const major = (safeMinor / 100).toFixed(2);
  if (code === "CNY" || code === "RMB") {
    return `¥${major}`;
  }
  if (code === "USD" || !code) {
    return `$${major}`;
  }
  return `${code} ${major}`;
}

export function formatCurrencyCents(cents: number, currency?: string): string {
  return formatMoney(cents, currency);
}

export interface SeparatedRevenue {
  usdCents: number;
  cnyFen: number;
  byCurrency: Record<string, number>;
}

/**
 * Extracts per-currency paid revenue without ever summing USD cents and CNY fen together.
 */
export function extractRevenueByCurrency(
  overview?: AdminOverviewData | null,
  orders: Array<
    Pick<BillingOrderItem, "status" | "amount_cents" | "currency"> & {
      refunded_amount_cents?: number;
    }
  > = []
): SeparatedRevenue {
  const byCurrency: Record<string, number> = { USD: 0, CNY: 0 };
  if (
    overview?.revenue_by_currency &&
    typeof overview.revenue_by_currency === "object"
  ) {
    for (const [rawCode, val] of Object.entries(overview.revenue_by_currency)) {
      const code = rawCode.trim().toUpperCase();
      if (code && typeof val === "number" && Number.isFinite(val)) {
        byCurrency[code] = val;
      }
    }
  } else if (
    typeof overview?.total_revenue_usd_cents === "number" ||
    typeof overview?.total_revenue_cny_fen === "number"
  ) {
    if (typeof overview.total_revenue_usd_cents === "number") {
      byCurrency.USD = overview.total_revenue_usd_cents;
    }
    if (typeof overview.total_revenue_cny_fen === "number") {
      byCurrency.CNY = overview.total_revenue_cny_fen;
    }
  } else if (orders.length > 0) {
    for (const ord of orders) {
      if (ord.status !== "paid" && ord.status !== "partially_refunded") {
        continue;
      }
      const code = (ord.currency || "USD").trim().toUpperCase();
      const refunded = Math.max(0, ord.refunded_amount_cents ?? 0);
      const net = Math.max(0, ord.amount_cents - refunded);
      byCurrency[code] = (byCurrency[code] ?? 0) + net;
    }
  } else if (
    typeof overview?.total_revenue_cents === "number" ||
    typeof overview?.revenue_cents === "number"
  ) {
    byCurrency.USD = overview.total_revenue_cents ?? overview.revenue_cents ?? 0;
  }

  const usdCents =
    typeof overview?.total_revenue_usd_cents === "number"
      ? overview.total_revenue_usd_cents
      : byCurrency.USD ?? 0;
  const cnyFen =
    typeof overview?.total_revenue_cny_fen === "number"
      ? overview.total_revenue_cny_fen
      : byCurrency.CNY ?? 0;
  byCurrency.USD = usdCents;
  byCurrency.CNY = cnyFen;

  return { usdCents, cnyFen, byCurrency };
}

export function formatBytes(bytes?: number | null): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) {
    return "0 B";
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  const units = ["KB", "MB", "GB", "TB"];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(2)} ${units[idx]}`;
}

export function buildAdminHeaders(creds: AdminCredentials): Record<string, string> {
  const headers: Record<string, string> = {};
  if (creds.secret.trim()) {
    headers["X-Admin-Secret"] = creds.secret.trim();
  }
  if (creds.totp?.trim()) {
    headers["X-Admin-Totp"] = creds.totp.trim();
  }
  if (creds.actor?.trim()) {
    headers["X-Admin-Actor"] = encodeHeaderValue(creds.actor);
  }
  return headers;
}

/**
 * Browser `fetch` rejects non-ISO-8859-1 header values. Keep printable ASCII verbatim and
 * percent-encode Unicode strings so non-ASCII metadata never crashes client uploads.
 */
export function encodeHeaderValue(raw: string): string {
  const sanitized = raw.replace(/[\r\n]+/g, " ").trim();
  if (/^[\x20-\x7e]*$/.test(sanitized)) {
    return sanitized;
  }
  return encodeURIComponent(sanitized);
}

function mergeHeaders(
  initHeaders: HeadersInit | undefined,
  extraHeaders: Record<string, string> | undefined,
  token: string | null,
  defaultContentType: string | null
): Record<string, string> {
  const merged: Record<string, string> = {};
  if (defaultContentType) {
    merged["Content-Type"] = defaultContentType;
  }
  if (initHeaders) {
    if (initHeaders instanceof Headers) {
      initHeaders.forEach((value, key) => {
        merged[key] = value;
      });
    } else if (Array.isArray(initHeaders)) {
      for (const [key, value] of initHeaders) {
        merged[key] = value;
      }
    } else {
      Object.assign(merged, initHeaders);
    }
  }
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      if (value !== undefined && value !== "") {
        merged[key] = value;
      }
    }
  }
  if (token && token.trim()) {
    merged.Authorization = `Bearer ${token.trim()}`;
  }
  return merged;
}

async function parseJsonResponse<T>(resp: Response): Promise<T> {
  const text = await resp.text();
  let data: Record<string, unknown> = {};
  if (text) {
    try {
      data = JSON.parse(text) as Record<string, unknown>;
    } catch {
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}: ${text.slice(0, 200)}`);
      }
      throw new Error(`服务器返回非 JSON 响应 (HTTP ${resp.status})`);
    }
  }
  if (!resp.ok || data.ok === false) {
    const errMsg =
      typeof data.error === "string" && data.error.trim()
        ? data.error
        : `HTTP ${resp.status}`;
    throw new Error(errMsg);
  }
  return data as T;
}

export async function apiRequest<T>(
  baseUrl: string,
  path: string,
  token: string | null,
  init?: RequestInit,
  extraHeaders?: Record<string, string>
): Promise<T> {
  const isBinaryOrForm =
    typeof FormData !== "undefined" && init?.body instanceof FormData;
  const headers = mergeHeaders(
    init?.headers,
    extraHeaders,
    token,
    isBinaryOrForm ? null : "application/json"
  );
  const resp = await fetch(`${normalizeApiBase(baseUrl)}${path}`, {
    ...init,
    headers,
  });
  return parseJsonResponse<T>(resp);
}

async function toBinaryBody(
  data: File | ArrayBuffer | Uint8Array
): Promise<ArrayBuffer> {
  if (data instanceof ArrayBuffer) {
    return data;
  }
  if (data instanceof Uint8Array) {
    return data.slice().buffer;
  }
  return data.arrayBuffer();
}

export function normalizeTemplateTags(tags?: string[] | string): string {
  if (!tags) return "";
  const items = Array.isArray(tags) ? tags : tags.split(",");
  return items
    .map((t) => t.trim())
    .filter(Boolean)
    .join(",");
}

export async function readTemplateValidationBundle(
  file: Pick<File, "size" | "text"> | null,
  version: string,
  required: "instantiate" | "env_live"
): Promise<Record<string, unknown>> {
  const level = required === "env_live" ? "L-C" : "L-B";
  if (!file) {
    throw new Error(`请选择 CLI 导出的 ${level} 验证 JSON（template validate --bundle-out）。`);
  }
  if (file.size > 1024 * 1024) {
    throw new Error("验证文件超过 1 MiB，请重新生成验证 JSON。");
  }
  let evidence: unknown;
  try {
    evidence = JSON.parse(await file.text());
  } catch {
    throw new Error("无法读取验证 JSON，请选择 template validate --bundle-out 导出的文件。");
  }
  if (!evidence || typeof evidence !== "object" || Array.isArray(evidence)) {
    throw new Error("验证 JSON 格式无效。");
  }
  const bundle = evidence as Record<string, unknown>;
  if (typeof bundle.version !== "string" || bundle.version.trim() !== version.trim()) {
    throw new Error("验证文件的版本与发布版本不一致。");
  }
  if (bundle.recipe_valid !== true ||
      typeof bundle.package_sha256 !== "string" ||
      !/^[0-9a-f]{64}$/i.test(bundle.package_sha256) ||
      (bundle.level !== "env_live" && !(required === "instantiate" && bundle.level === "instantiate"))) {
    throw new Error(`验证文件无效或未达到 ${level}。`);
  }
  return bundle;
}

function templateValidationHeaders(bundle?: Record<string, unknown>): Record<string, string> {
  return bundle ? { "X-Validation-Bundle": encodeURIComponent(JSON.stringify(bundle)) } : {};
}

function buildTemplateMetadataHeaders(
  params: Omit<UploadBinaryTemplateParams, "data" | "visibility"> & {
    visibility?: string;
  }
): Record<string, string> {
  const headers: Record<string, string> = {
    ...templateValidationHeaders(params.validationBundle),
    "Content-Type": "application/octet-stream",
    "X-Template-Slug": encodeHeaderValue(params.slug),
    "X-Template-Name": encodeHeaderValue(params.name),
    "X-Template-Profile": encodeHeaderValue(params.profile),
    "X-Template-Version": encodeHeaderValue(params.version),
    "X-Template-Description": encodeHeaderValue(params.description ?? ""),
  };
  if (params.visibility?.trim()) {
    headers["X-Template-Visibility"] = encodeHeaderValue(params.visibility);
  }
  if (params.org_id?.trim()) {
    headers["X-Template-Org-Id"] = encodeHeaderValue(params.org_id);
  }
  if (params.primary_category?.trim()) {
    headers["X-Template-Primary-Category"] = encodeHeaderValue(params.primary_category);
  }
  if (params.category?.trim()) {
    headers["X-Template-Category"] = encodeHeaderValue(params.category);
  }
  const normalizedTags = normalizeTemplateTags(params.tags);
  if (normalizedTags) {
    headers["X-Template-Tags"] = encodeHeaderValue(normalizedTags);
  }
  if (params.license?.trim()) {
    headers["X-Template-License"] = encodeHeaderValue(params.license);
  }
  if (params.upstream_url?.trim()) {
    headers["X-Template-Upstream-Url"] = encodeHeaderValue(params.upstream_url);
  }
  return headers;
}

export async function fetchTemplatesPage(
  apiBase: string,
  token: string | null,
  params?: TemplateListQueryParams,
  signal?: AbortSignal
): Promise<TemplateListPageResp> {
  const qs = new URLSearchParams();
  const q = params?.q?.trim().replace(/\s+/g, " ");
  if (q) {
    qs.set("q", q);
  }
  const tag = params?.tag?.trim();
  if (tag) {
    qs.set("tag", tag);
  }
  const primaryCategory = params?.primary_category?.trim();
  if (primaryCategory && primaryCategory !== "all") {
    qs.set("primary_category", primaryCategory);
  }
  const category = params?.category?.trim();
  if (category && category !== "all") {
    qs.set("category", category);
  }
  const source = params?.source?.trim();
  if (source && source !== "all") {
    qs.set("source", source);
  }
  const visibility = params?.visibility?.trim();
  if (visibility && visibility !== "all") {
    qs.set("visibility", visibility);
  }
  const profile = params?.profile?.trim();
  if (profile && profile !== "all") {
    qs.set("profile", profile);
  }
  if (typeof params?.limit === "number" && Number.isFinite(params.limit)) {
    qs.set("limit", String(Math.max(1, Math.min(100, Math.floor(params.limit)))));
  }
  const cursor = params?.cursor?.trim();
  if (cursor) {
    qs.set("cursor", cursor);
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const resp = await apiRequest<{
    ok?: boolean;
    templates?: PortalTemplateItem[];
    next_cursor?: string | null;
    has_more?: boolean;
    total_visible?: number;
    limit?: number;
  }>(apiBase, `/v1/templates${suffix}`, token, {
    method: "GET",
    signal,
  });
  const templates = Array.isArray(resp.templates) ? resp.templates : [];
  const nextCursor =
    typeof resp.next_cursor === "string" && resp.next_cursor.trim().length > 0
      ? resp.next_cursor.trim()
      : null;
  const totalVisible =
    typeof resp.total_visible === "number" && Number.isFinite(resp.total_visible)
      ? Math.max(0, Math.floor(resp.total_visible))
      : templates.length;
  return {
    ok: resp.ok ?? true,
    templates,
    next_cursor: nextCursor,
    has_more: Boolean(resp.has_more && nextCursor),
    total_visible: totalVisible,
    limit: resp.limit,
  };
}

export async function uploadBinaryTemplate(
  baseUrl: string,
  token: string,
  params: UploadBinaryTemplateParams
): Promise<PublishTemplateResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录付费会员账号后再上传模板");
  }
  const bodyBuffer = await toBinaryBody(params.data);
  const headers: Record<string, string> = {
    ...buildTemplateMetadataHeaders(params),
    Authorization: `Bearer ${token.trim()}`,
  };

  const resp = await fetch(`${normalizeApiBase(baseUrl)}/v1/templates/upload`, {
    method: "POST",
    headers,
    body: bodyBuffer,
  });
  return parseJsonResponse<PublishTemplateResp>(resp);
}

export async function adminUploadOfficialTemplate(
  apiBase: string,
  creds: AdminCredentials | string,
  params: Omit<UploadBinaryTemplateParams, "visibility"> & {
    status?: "draft" | "pending_review" | "active";
  }
): Promise<PublishTemplateResp> {
  if (typeof creds === "string" ? !creds.trim() : !creds.secret.trim()) {
    throw new Error("请先输入 X-Admin-Secret 管理员密钥");
  }
  const bodyBuffer = await toBinaryBody(params.data);
  const headers: Record<string, string> = {
    ...buildTemplateMetadataHeaders(params),
    ...(params.status?.trim() ? { "X-Template-Status": encodeHeaderValue(params.status) } : {}),
    ...(typeof creds === "string" ? { Authorization: `Bearer ${creds.trim()}` } : buildAdminHeaders(creds)),
  };

  const resp = await fetch(
    `${normalizeApiBase(apiBase)}/v1/admin/templates/upload`,
    {
      method: "POST",
      headers,
      body: bodyBuffer,
    }
  );
  return parseJsonResponse<PublishTemplateResp>(resp);
}

export async function publishTemplateVersion(
  apiBase: string,
  token: string,
  templateId: string,
  params: {
    version: string;
    changelog?: string;
    validationBundle?: Record<string, unknown>;
    data: File | ArrayBuffer | Uint8Array;
  }
): Promise<PublishTemplateVersionResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录付费会员账号后再发布模板新版本");
  }
  const cleanTemplateId = templateId.trim();
  if (!cleanTemplateId) {
    throw new Error("请选择要升级的目标模板 ID");
  }
  if (!params.version.trim()) {
    throw new Error("请输入新版本号");
  }
  const bodyBuffer = await toBinaryBody(params.data);
  const headers: Record<string, string> = {
    ...templateValidationHeaders(params.validationBundle),
    "Content-Type": "application/octet-stream",
    Authorization: `Bearer ${token.trim()}`,
    "X-Template-Version": encodeHeaderValue(params.version),
    "X-Template-Changelog": encodeHeaderValue(params.changelog ?? ""),
    // PUB-07: creator "发布新版本" is an intentional living upgrade — promote full, not gray.
    "X-Wpmmcc-Version-Rollout": "full",
  };

  const resp = await fetch(
    `${normalizeApiBase(apiBase)}/v1/templates/${encodeURIComponent(
      cleanTemplateId
    )}/versions`,
    {
      method: "POST",
      headers,
      body: bodyBuffer,
    }
  );
  return parseJsonResponse<PublishTemplateVersionResp>(resp);
}

export async function fetchSharedProjectMembers(
  apiBase: string,
  token: string,
  sharedProjectId: string,
  signal?: AbortSignal
): Promise<SharedProjectMembersResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再查看共享项目成员");
  }
  const cleanId = sharedProjectId.trim();
  if (!cleanId) {
    throw new Error("共享项目 ID 不能为空");
  }
  const resp = await apiRequest<{
    ok?: boolean;
    shared_project_id?: string;
    members?: SharedProjectMemberItem[];
    peers?: SharedProjectMemberItem[];
  }>(
    apiBase,
    `/v1/shared-projects/${encodeURIComponent(cleanId)}/members`,
    token,
    { method: "GET", signal }
  );
  const members = Array.isArray(resp.members)
    ? resp.members
    : Array.isArray(resp.peers)
    ? resp.peers
    : [];
  return {
    ok: resp.ok ?? true,
    shared_project_id: resp.shared_project_id ?? cleanId,
    members,
  };
}

export async function removeSharedProjectMember(
  apiBase: string,
  token: string,
  sharedProjectId: string,
  userId: string,
  signal?: AbortSignal
): Promise<RemoveSharedProjectMemberResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再管理共享项目成员");
  }
  const cleanProjectId = sharedProjectId.trim();
  const cleanUserId = userId.trim();
  if (!cleanProjectId || !cleanUserId) {
    throw new Error("共享项目 ID 与成员用户 ID 不能为空");
  }
  return apiRequest<RemoveSharedProjectMemberResp>(
    apiBase,
    `/v1/shared-projects/${encodeURIComponent(
      cleanProjectId
    )}/members/${encodeURIComponent(cleanUserId)}`,
    token,
    { method: "DELETE", signal }
  );
}

export function transferSharedProjectOwnership(
  apiBase: string,
  token: string,
  projectId: string,
  newOwnerUserId: string,
  signal?: AbortSignal
) {
  return apiRequest<SharedProjectAccessChange & {
    previous_owner_user_id: string;
    new_owner_user_id: string;
  }>(apiBase, `/v1/shared-projects/${encodeURIComponent(projectId)}/transfer-ownership`, token, {
    method: "POST",
    body: JSON.stringify({ new_owner_user_id: newOwnerUserId }),
    signal,
  });
}

export function leaveSharedProject(
  apiBase: string,
  token: string,
  projectId: string,
  signal?: AbortSignal
) {
  return apiRequest<SharedProjectAccessChange & { left_user_id: string }>(
    apiBase,
    `/v1/shared-projects/${encodeURIComponent(projectId)}/leave`,
    token,
    { method: "POST", signal }
  );
}

export function describeAdminRefundOutcome(
  resp: AdminOrderRefundResp
): AdminRefundOutcomeNotice {
  const status = (resp.status || resp.order_status || "").toLowerCase();
  const channelStatus = (resp.refund_channel_status || "").toLowerCase();

  if (!resp.ok || channelStatus === "failed") {
    const detail = resp.error?.trim() ? `：${resp.error.trim()}` : "";
    const keptStatus = resp.status || resp.order_status || "paid";
    return {
      tone: "error",
      message: `上游支付渠道退款失败，订单仍保持 ${keptStatus}（用户权益未被改动）${detail}`,
    };
  }
  if (status === "refund_pending" || channelStatus === "pending") {
    return {
      tone: "info",
      message:
        "订单已提交渠道异步退款（refund_pending），待渠道回调确认后自动撤销对应订单权益。",
    };
  }
  if (
    status === "partially_refunded" ||
    channelStatus === "partially_refunded"
  ) {
    const refundedLabel =
      typeof resp.refunded_amount_cents === "number" &&
      resp.refunded_amount_cents > 0
        ? `（累计已退 ${formatMoney(resp.refunded_amount_cents, resp.currency)}）`
        : "";
    return {
      tone: "info",
      message: `订单已记录部分退款（partially_refunded）${refundedLabel}，未达全额前保留原订单权益。`,
    };
  }
  if (channelStatus === "sandbox_ledger_only") {
    return {
      tone: "info",
      message: "沙箱订单已执行本地账本撤销（未调用外部支付渠道原路退钱）。",
    };
  }
  if (channelStatus === "succeeded") {
    return {
      tone: "success",
      message: "订单已完成原路退款，并仅撤销该订单对应权益批次。",
    };
  }
  return {
    tone: "info",
    message: `订单 ${resp.order_id} 已处理（状态：${status || "refunded"}）。`,
  };
}

export async function adminRefundOrder(
  apiBase: string,
  creds: AdminCredentials,
  orderId: string,
  reason?: string
): Promise<AdminOrderRefundResp> {
  if (!creds.secret || !creds.secret.trim()) {
    throw new Error("请先输入 X-Admin-Secret 管理员密钥");
  }
  const cleanOrderId = orderId.trim();
  if (!cleanOrderId) {
    throw new Error("订单号不能为空");
  }
  const headers = mergeHeaders(
    undefined,
    buildAdminHeaders(creds),
    null,
    "application/json"
  );
  const resp = await fetch(
    `${normalizeApiBase(apiBase)}/v1/admin/orders/${encodeURIComponent(
      cleanOrderId
    )}/refund`,
    {
      method: "POST",
      headers,
      body: JSON.stringify({
        reason: reason?.trim() || "管理员执行原路退款与权益回收",
      }),
    }
  );
  const text = await resp.text();
  let data: Record<string, unknown> = {};
  if (text) {
    try {
      data = JSON.parse(text) as Record<string, unknown>;
    } catch {
      throw new Error(`HTTP ${resp.status}: ${text.slice(0, 200)}`);
    }
  }
  const channelStatus =
    typeof data.refund_channel_status === "string"
      ? data.refund_channel_status
      : null;
  if ((!resp.ok || data.ok === false) && channelStatus === "failed") {
    return {
      ok: false,
      order_id:
        typeof data.order_id === "string" ? data.order_id : cleanOrderId,
      refunded: Boolean(data.refunded),
      status: typeof data.status === "string" ? data.status : undefined,
      order_status:
        typeof data.order_status === "string" ? data.order_status : undefined,
      refund_request_id:
        typeof data.refund_request_id === "string"
          ? data.refund_request_id
          : null,
      refund_channel_status: "failed",
      refund_provider_id:
        typeof data.refund_provider_id === "string"
          ? data.refund_provider_id
          : null,
      error:
        typeof data.error === "string" ? data.error : `HTTP ${resp.status}`,
      code: typeof data.code === "string" ? data.code : undefined,
      http_status: resp.status,
    };
  }
  if (!resp.ok || data.ok === false) {
    const errMsg =
      typeof data.error === "string" && data.error.trim()
        ? data.error
        : `HTTP ${resp.status}`;
    throw new Error(errMsg);
  }
  return {
    ...(data as unknown as AdminOrderRefundResp),
    ok: true,
    order_id:
      typeof data.order_id === "string" ? data.order_id : cleanOrderId,
    http_status: resp.status,
  };
}

export async function adminUnsuspendTemplate(
  apiBase: string,
  creds: AdminCredentials,
  templateId: string,
  reason?: string
): Promise<AdminUnsuspendTemplateResp> {
  if (!creds.secret || !creds.secret.trim()) {
    throw new Error("请先输入 X-Admin-Secret 管理员密钥");
  }
  const cleanTemplateId = templateId.trim();
  if (!cleanTemplateId) {
    throw new Error("模板 ID 不能为空");
  }
  return apiRequest<AdminUnsuspendTemplateResp>(
    apiBase,
    `/v1/admin/templates/${encodeURIComponent(cleanTemplateId)}/unsuspend`,
    null,
    {
      method: "POST",
      body: JSON.stringify({
        reason: reason?.trim() || undefined,
      }),
    },
    buildAdminHeaders(creds)
  );
}

export async function exportAccountData(
  apiBase: string,
  token: string
): Promise<AccountExportData> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再导出个人数据");
  }
  return apiRequest<AccountExportData>(apiBase, "/v1/account/export", token, {
    method: "GET",
  });
}

/**
 * S4: Race-guard predicate ensuring an async account-scoped request (such as
 * GDPR account export) only updates UI state if the active session token and
 * monotonic request sequence still match the values captured on dispatch.
 */
export function isCurrentAccountRequest(
  activeToken: string | null,
  reqToken: string | null,
  currentSeq: number,
  reqSeq: number
): boolean {
  return Boolean(reqToken) && activeToken === reqToken && currentSeq === reqSeq;
}

export async function deleteUserAccount(
  apiBase: string,
  token: string,
  password: string,
  confirm = "DELETE"
): Promise<AccountDeleteResponse> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再执行账号注销");
  }
  if (!password) {
    throw new Error("请输入当前账号密码以确认注销");
  }
  return apiRequest<AccountDeleteResponse>(
    apiBase,
    "/v1/account/delete",
    token,
    {
      method: "POST",
      body: JSON.stringify({
        password,
        confirm,
      }),
    }
  );
}

/**
 * K28: Revoke ONLY the current browser Bearer session on the server before clearing local storage.
 */
export async function logoutSession(
  apiBase: string,
  token: string
): Promise<AuthLogoutResp> {
  if (!token || !token.trim()) {
    return { ok: true, logged_out: true, revoked: false };
  }
  return apiRequest<AuthLogoutResp>(apiBase, "/v1/auth/logout", token, {
    method: "POST",
  });
}

/**
 * K30 / B5: Validate that a desktop loopback callback URL strictly targets
 * `http://127.0.0.1:<port>/auth/callback/<alnum_nonce>` with no credentials, query, or hash.
 */
export function validateDesktopLoopbackCallback(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:") return null;
  if (parsed.hostname !== "127.0.0.1") return null;
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    return null;
  }
  const portNum = Number(parsed.port);
  if (!parsed.port || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    return null;
  }
  if (!/^\/auth\/callback\/[A-Za-z0-9_-]{8,128}$/.test(parsed.pathname)) {
    return null;
  }
  return `${parsed.protocol}//${parsed.hostname}:${portNum}${parsed.pathname}`;
}

/**
 * K30 / B5: Parse and validate desktop loopback PKCE query parameters from `window.location.search`.
 */
export function parseDesktopConnectParams(
  search: string
): DesktopConnectRequest | null {
  const params = new URLSearchParams(search);
  const rawCallback = params.get("desktop_callback") ?? "";
  const state = (params.get("state") ?? "").trim();
  const codeChallenge = (params.get("code_challenge") ?? "").trim();
  const method = (params.get("code_challenge_method") ?? "S256").trim().toUpperCase();
  const deviceName = (params.get("device_name") ?? "").trim() || undefined;

  const callbackUrl = validateDesktopLoopbackCallback(rawCallback);
  if (!callbackUrl) return null;
  if (!state || state.length > 128) return null;
  if (method !== "S256") return null;
  if (!/^[A-Za-z0-9_-]{43}$/.test(codeChallenge)) return null;

  return {
    callbackUrl,
    state,
    codeChallenge,
    codeChallengeMethod: "S256",
    deviceName,
  };
}

/**
 * K30 / B5: Build the loopback redirect URL carrying ONLY the 60s single-use code + state + api_url
 * (NEVER exposing the 30-day access_token in URLs).
 */
export function buildDesktopLoopbackRedirectUrl(
  callbackUrl: string,
  code: string,
  state: string,
  apiBase: string
): string {
  const validated = validateDesktopLoopbackCallback(callbackUrl);
  if (!validated) {
    throw new Error("无效的桌面端本地回环回调地址（仅允许 http://127.0.0.1:<port>/auth/callback/<nonce>）");
  }
  const url = new URL(validated);
  url.searchParams.set("code", code.trim());
  url.searchParams.set("state", state.trim());
  const cleanBase = normalizeApiBase(apiBase);
  if (cleanBase) {
    url.searchParams.set("api_url", cleanBase);
  }
  return url.toString();
}

/**
 * K30 / B5: Request a 60-second single-use desktop exchange code (PKCE S256 or explicit manual_mode).
 */
export async function requestDesktopCode(
  apiBase: string,
  token: string,
  req: DesktopCodeReq
): Promise<DesktopCodeResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再签发一次性桌面登录码");
  }
  return apiRequest<DesktopCodeResp>(apiBase, "/v1/auth/desktop-code", token, {
    method: "POST",
    body: JSON.stringify(req),
  });
}

/**
 * K29: Send a shared project collaboration invitation (replaces deprecated direct POST /members).
 */
export async function inviteSharedProjectMember(
  apiBase: string,
  token: string,
  sharedProjectId: string,
  emailOrId: string,
  expiresInHours?: number
): Promise<CreateInvitationResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再发送协作邀请");
  }
  const cleanProjectId = sharedProjectId.trim();
  const cleanTarget = emailOrId.trim();
  if (!cleanProjectId || !cleanTarget) {
    throw new Error("共享项目 ID 与受邀成员邮箱或 usr_ ID 不能为空");
  }
  return apiRequest<CreateInvitationResp>(
    apiBase,
    `/v1/shared-projects/${encodeURIComponent(cleanProjectId)}/invitations`,
    token,
    {
      method: "POST",
      body: JSON.stringify({
        email_or_id: cleanTarget,
        ...(expiresInHours !== undefined ? { expires_in_hours: expiresInHours } : {}),
      }),
    }
  );
}

export async function fetchMyInvitations(
  apiBase: string,
  token: string,
  signal?: AbortSignal
): Promise<SharedProjectInvitationItem[]> {
  if (!token || !token.trim()) {
    return [];
  }
  const resp = await apiRequest<{
    ok: boolean;
    invitations?: SharedProjectInvitationItem[];
  }>(apiBase, "/v1/shared-projects/invitations", token, { method: "GET", signal });
  return Array.isArray(resp.invitations) ? resp.invitations : [];
}

export async function fetchProjectInvitations(
  apiBase: string,
  token: string,
  sharedProjectId: string,
  signal?: AbortSignal
): Promise<SharedProjectInvitationItem[]> {
  if (!token || !token.trim()) {
    return [];
  }
  const cleanId = sharedProjectId.trim();
  if (!cleanId) return [];
  const resp = await apiRequest<{
    ok: boolean;
    invitations?: SharedProjectInvitationItem[];
  }>(
    apiBase,
    `/v1/shared-projects/${encodeURIComponent(cleanId)}/invitations`,
    token,
    { method: "GET", signal }
  );
  return Array.isArray(resp.invitations) ? resp.invitations : [];
}

export async function acceptSharedProjectInvitation(
  apiBase: string,
  token: string,
  invitationId: string
): Promise<AcceptInvitationResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再接受协作邀请");
  }
  const cleanId = invitationId.trim();
  if (!cleanId) {
    throw new Error("邀请 ID 不能为空");
  }
  return apiRequest<AcceptInvitationResp>(
    apiBase,
    `/v1/shared-projects/invitations/${encodeURIComponent(cleanId)}/accept`,
    token,
    { method: "POST" }
  );
}

export async function declineSharedProjectInvitation(
  apiBase: string,
  token: string,
  invitationId: string
): Promise<DeclineInvitationResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再拒绝协作邀请");
  }
  const cleanId = invitationId.trim();
  if (!cleanId) {
    throw new Error("邀请 ID 不能为空");
  }
  return apiRequest<DeclineInvitationResp>(
    apiBase,
    `/v1/shared-projects/invitations/${encodeURIComponent(cleanId)}/decline`,
    token,
    { method: "POST" }
  );
}

export async function revokeSharedProjectInvitation(
  apiBase: string,
  token: string,
  sharedProjectId: string,
  invitationId: string
): Promise<{ ok: boolean; invitation_id: string; status: string }> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再撤回协作邀请");
  }
  return apiRequest<{ ok: boolean; invitation_id: string; status: string }>(
    apiBase,
    `/v1/shared-projects/${encodeURIComponent(sharedProjectId.trim())}/invitations/${encodeURIComponent(invitationId.trim())}`,
    token,
    { method: "DELETE" }
  );
}

export interface PortalRegistryEnvelope {
  version: string;
  asset_kind: string;
  payload_json: string;
  signature_b64: string;
}

export interface PortalRegistryAssetSummary {
  asset_kind: string;
  version: string;
  sha256: string;
  source: string;
  updated_at?: string | null;
}

export interface PortalRegistryBundleResp {
  ok: boolean;
  schema_version: string;
  algorithm: string;
  etag: string;
  generated_at: string;
  key_id: string;
  public_key_b64: string;
  summaries: Record<string, PortalRegistryAssetSummary>;
  envelopes: Record<string, PortalRegistryEnvelope>;
}

export interface PortalEcosystemProviderSpec {
  display_name?: string;
  base_url?: string;
  regions?: string[];
  ecosystems?: string[];
  paths?: Record<string, string>;
}

export interface PortalEcosystemRegionProfile {
  display_name?: string;
  probe_anchors?: string[];
  apt_mirrors?: string[];
  ubuntu_mirrors?: string[];
  alpine_mirrors?: string[];
  container_registries?: string[];
  github_release_proxies?: string[];
}

export interface PortalEcosystemMirrorsPayload {
  schema_version?: string;
  updated_at?: string;
  providers?: Record<string, PortalEcosystemProviderSpec>;
  regions?: Record<string, PortalEcosystemRegionProfile>;
  layers?: {
    binaries?: Record<string, { official: string; cn_mirror: string; cn_mirrors?: string[] }>;
    containers?: {
      registries_cn?: string[];
      registries_official?: string[];
      prefix_mirrors_cn?: Record<string, string>;
      prefix_mirror_candidates_cn?: Record<string, string[]>;
      apt_mirror_cn?: string;
      alpine_mirror_cn?: string;
      apt_mirrors_cn?: string[];
      ubuntu_mirrors_cn?: string[];
      ubuntu_ports_mirrors_cn?: string[];
      alpine_mirrors_cn?: string[];
      rocky_mirrors_cn?: string[];
      fedora_mirrors_cn?: string[];
    };
    pytorch_wheels?: Record<string, Record<string, string[]>>;
    package_managers?: Record<string, Record<string, string>>;
    package_manager_candidates?: Record<string, Record<string, string[]>>;
    models?: Record<string, Record<string, string>>;
    ollama_cn_aliases?: Record<string, string>;
  };
  catalog?: Array<{
    tool_id: string;
    display_name: string;
    version: string;
    install_strategy: string;
    official: string;
    cn_mirror: string;
    cn_mirrors?: string[];
    platforms?: Record<string, { url: string; sha256: string }>;
  }>;
}

export interface PortalEcosystemCapability {
  capability_id: string;
  category: string;
  display_name: string;
  description: string;
  image: string;
  platforms?: string[];
  default_resources: {
    mem_limit_mb: number;
    cpus: string;
    min_host_ram_mb?: number;
  };
  service_role: string;
  container_port?: number | null;
  protocol: string;
  verified_digest?: string | null;
  profile_affinity?: string[];
  lightweight_alternative?: string | null;
  host_arch_verified?: string[];
}

export interface PortalEcosystemCatalogPayload {
  schema_version?: string;
  updated_at?: string;
  capabilities?: PortalEcosystemCapability[];
}

export async function fetchRegistryBundle(
  apiBase: string,
  signal?: AbortSignal
): Promise<PortalRegistryBundleResp> {
  return apiRequest<PortalRegistryBundleResp>(apiBase, "/v1/meta/registry/bundle", null, {
    method: "GET",
    signal,
  });
}

export async function fetchRegistryPublicKey(
  apiBase: string
): Promise<{ ok: boolean; algorithm: string; key_id: string; public_key_b64: string }> {
  return apiRequest(apiBase, "/v1/meta/registry-public-key", null, { method: "GET" });
}

export async function adminReloadRegistry(
  apiBase: string,
  auth: AdminCredentials | string
): Promise<{ ok: boolean; etag: string; key_id: string; public_key_b64: string }> {
  const token = typeof auth === "string" ? auth.trim() || null : null;
  const headers = typeof auth === "string" ? undefined : buildAdminHeaders(auth);
  return apiRequest(apiBase, "/v1/admin/registry/reload", token, {
    method: "POST",
    headers,
  });
}

export const PROJECT_PERMISSION_META: ReadonlyArray<{
  id: ProjectPermissionId;
  label: string;
  desc: string;
}> = [
  { id: "dev", label: "开发权限 (dev)", desc: "看板任务协同、Agent 编码与开发环境容器联动" },
  { id: "test", label: "测试权限 (test)", desc: "测试用例执行、Bug 提交与指派 Agent 修复跟进" },
  { id: "preview", label: "预览权限 (preview)", desc: "在线反代预览与 Cloudflare 隧道域名访问" },
  { id: "deploy", label: "部署权限 (deploy)", desc: "本地与远程服务器多环境容器编排部署" },
  { id: "project_template", label: "项目模板 (project_template)", desc: "将项目代码及可选文档/看板配置打包为可分享项目模板" },
];

export interface ModularQuoteRequest {
  plan_type: "project_modular" | "traffic_topup";
  provider?: PaymentProvider;
  seat_count?: number;
  permissions?: ProjectPermissionId[];
  traffic_gb?: number;
}

export interface ModularQuoteResponse {
  ok: boolean;
  plan_type: string;
  currency: string;
  total_amount_cents: number;
  seat_count?: number | null;
  permissions: ProjectPermissionId[];
  traffic_gb?: number | null;
  traffic_bytes?: number | null;
  breakdown: Array<{ code: string; label: string; amount_cents: number }>;
}

export async function quoteModularBilling(
  apiBase: string,
  req: ModularQuoteRequest
): Promise<ModularQuoteResponse> {
  if (req.plan_type === "traffic_topup" && (!req.traffic_gb || req.traffic_gb < 1)) {
    throw new Error("跨设备通信流量至少 1 GB 起充");
  }
  return apiRequest<ModularQuoteResponse>(apiBase, "/v1/billing/quote", null, {
    method: "POST",
    body: JSON.stringify(req),
  });
}

export async function checkoutModularProject(
  apiBase: string,
  token: string,
  params: {
    provider: PaymentProvider;
    shared_project_id?: string;
    project_name?: string;
    org_id?: string;
    seat_count: number;
    permissions: ProjectPermissionId[];
  }
): Promise<CheckoutResponse> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再购买项目功能");
  }
  return apiRequest<CheckoutResponse>(apiBase, "/v1/billing/checkout", token, {
    method: "POST",
    body: JSON.stringify({
      sku: "project_modular",
      provider: params.provider,
      shared_project_id: params.shared_project_id,
      project_name: params.project_name,
      org_id: params.org_id,
      seat_count: params.seat_count,
      permissions: params.permissions,
    }),
  });
}

export async function checkoutTrafficTopupGb(
  apiBase: string,
  token: string,
  params: {
    provider: PaymentProvider;
    traffic_gb: number;
  }
): Promise<CheckoutResponse> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再充值流量");
  }
  if (!Number.isFinite(params.traffic_gb) || params.traffic_gb < 1) {
    throw new Error("跨设备通信流量至少 1 GB 起充");
  }
  return apiRequest<CheckoutResponse>(apiBase, "/v1/billing/checkout", token, {
    method: "POST",
    body: JSON.stringify({
      sku: "traffic_topup",
      provider: params.provider,
      traffic_gb: Math.floor(params.traffic_gb),
    }),
  });
}

export async function updateSharedProjectMemberPermissions(
  apiBase: string,
  token: string,
  sharedProjectId: string,
  userId: string,
  permissions: ProjectPermissionId[]
): Promise<{
  ok: boolean;
  shared_project_id: string;
  user_id: string;
  permissions: ProjectPermissionId[];
}> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再调整成员权限");
  }
  if (!permissions.length) {
    throw new Error("请至少保留 1 项成员权限");
  }
  return apiRequest(
    apiBase,
    `/v1/shared-projects/${encodeURIComponent(sharedProjectId.trim())}/members/${encodeURIComponent(userId.trim())}/permissions`,
    token,
    {
      method: "PUT",
      body: JSON.stringify({ permissions }),
    }
  );
}


// Phase 3 O01 (Confirmed Decision D2): Pure Organization Backend Node License (no seat billing)
export const ORG_LICENSE_V2_FEATURE_LABELS: ReadonlyArray<{ id: string; label: string }> = [
  { id: "mcp_gateway", label: "组织 MCP 网关" },
  { id: "bastion", label: "堡垒机代理" },
  { id: "workflow", label: "工作流引擎" },
  { id: "git_governance", label: "Git 权限治理" },
  { id: "org_templates", label: "组织模板库" },
];

export type FadeOrgLicenseAction = "new" | "purchase" | "renew" | "migrate";

export interface FadeOrgInstanceCheckoutResp {
  ok: boolean;
  order_id: string;
  org_instance_id: string;
  source_org_instance_id?: string | null;
  sku: string;
  license_model?: "node_only" | string;
  period_years?: number;
  license_action?: FadeOrgLicenseAction | string;
  seat_limit?: number | null;
  amount_cents: number;
  currency: BillingCurrency;
  provider: string;
  buyer_grants_org_admin: boolean;
}

export interface FadeOrgInstanceSettleResp {
  ok: boolean;
  idempotent_duplicate: boolean;
  license_id: string;
  org_instance_id: string;
  source_org_instance_id?: string | null;
  event_kind?: string;
  license_model?: "node_only" | string;
  renewed_count: number;
  seat_limit?: number | null;
  included_features?: string[];
  expires_at?: string;
  signed_license: Record<string, unknown>;
  org_member_created: boolean;
}

export interface FadeOrgInstanceRecord {
  license_id: string;
  order_id: string;
  org_instance_id: string;
  status: string;
  activated_at?: string | null;
  expires_at: string;
  renewed_count: number;
  license_model?: "node_only" | "legacy_v1_node" | "legacy_seat_bound" | string;
  legacy_readonly_verified?: boolean;
  seat_limit?: number | null;
  included_features?: string[];
  buyer_has_org_login: boolean;
  signed_license: Record<string, unknown> | null;
}

export interface FadeReleaseCatalogItem {
  component: "desktop_client" | "org_server";
  version: string;
  platform_os: string;
  arch: string;
  min_compatible_protocol: string;
  min_compatible_counterpart: string;
  rollback_to_version: string;
  signed_installer_available: boolean;
  depends_on_org_private_data: boolean;
}

export interface CloudHealthResp {
  ok?: boolean;
  status?: string;
  service?: string;
  mock_checkout_enabled?: boolean;
}

export async function fetchCloudHealth(
  apiBase: string,
  signal?: AbortSignal
): Promise<CloudHealthResp> {
  return apiRequest<CloudHealthResp>(apiBase, "/health", null, {
    method: "GET",
    signal,
  });
}

export async function checkoutFadeOrgInstance(
  apiBase: string,
  token: string,
  orgInstanceId: string,
  provider: PaymentProvider = "sandbox",
  options?: {
    periodYears?: number;
    licenseAction?: FadeOrgLicenseAction;
    sourceOrgInstanceId?: string;
  }
): Promise<FadeOrgInstanceCheckoutResp> {
  const payload: Record<string, unknown> = {
    org_instance_id: orgInstanceId,
    sku: "org_instance_annual",
    provider,
  };
  if (
    typeof options?.periodYears === "number" &&
    Number.isFinite(options.periodYears) &&
    options.periodYears >= 1
  ) {
    payload.period_years = Math.min(5, Math.floor(options.periodYears));
  }
  if (options?.licenseAction) {
    payload.license_action =
      options.licenseAction === "purchase" ? "new" : options.licenseAction;
  }
  if (options?.sourceOrgInstanceId?.trim()) {
    payload.source_org_instance_id = options.sourceOrgInstanceId.trim();
  }
  return apiRequest<FadeOrgInstanceCheckoutResp>(
    apiBase,
    "/v1/fade/org-instances/checkout",
    token,
    {
      method: "POST",
      body: JSON.stringify(payload),
    }
  );
}

export async function settleFadeOrgInstanceOrder(
  apiBase: string,
  token: string,
  orderId: string,
  notificationId: string
): Promise<FadeOrgInstanceSettleResp> {
  return apiRequest<FadeOrgInstanceSettleResp>(
    apiBase,
    `/v1/fade/org-instances/orders/${encodeURIComponent(orderId)}/settle`,
    token,
    {
      method: "POST",
      body: JSON.stringify({ notification_id: notificationId }),
    }
  );
}

export async function confirmFadeActivation(
  apiBase: string,
  token: string,
  instance: Pick<FadeOrgInstanceRecord, "license_id" | "org_instance_id">,
  publicKey: string,
  signature: string
) {
  return apiRequest<{ ok: boolean; status: string; activated_at: string }>(
    apiBase, "/v1/fade/org-instances/activate", token, {
      method: "POST",
      body: JSON.stringify({
        license_id: instance.license_id,
        org_instance_id: instance.org_instance_id,
        org_public_key_b64: publicKey.trim(),
        activation_signature_b64: signature.trim(),
      }),
    }
  );
}

export async function listFadeOrgInstances(
  apiBase: string,
  token: string
): Promise<{
  ok: boolean;
  mock_checkout_enabled?: boolean;
  instances: FadeOrgInstanceRecord[];
}> {
  return apiRequest<{
    ok: boolean;
    mock_checkout_enabled?: boolean;
    instances: FadeOrgInstanceRecord[];
  }>(
    apiBase,
    "/v1/fade/org-instances",
    token
  );
}

export async function fetchFadeReleaseCatalog(
  apiBase: string,
  component?: "desktop_client" | "org_server"
): Promise<{
  ok: boolean;
  mock_checkout_enabled?: boolean;
  releases: FadeReleaseCatalogItem[];
}> {
  const qs = component ? `?component=${encodeURIComponent(component)}` : "";
  return apiRequest<{
    ok: boolean;
    mock_checkout_enabled?: boolean;
    releases: FadeReleaseCatalogItem[];
  }>(
    apiBase,
    `/v1/fade/releases/catalog${qs}`,
    null
  );
}

export type ReconciledOrder = Pick<BillingOrderItem,
  "order_id" | "sku" | "amount_cents" | "currency" | "refunded_amount_cents" | "status" | "created_at"
> & { net_cents: number };

export function billingOrderGroup(sku: string) {
  switch (sku.split(":", 1)[0]) {
    case "org_instance_annual":
    case "org_node_annual":
    case "org_node":
      return "instances";
    case "traffic_topup":
    case "traffic_topup_gb":
    case "relay_topup_1tb_3usd":
      return "traffic";
    case "org_seat_addon":
    case "project_modular":
    case "membership_annual_15usd":
    case "app_host":
    case "seat":
      return "legacy";
    default:
      return "unknown";
  }
}

export async function fetchLegacyBillingReconciliation(
  apiBase: string,
  token: string
): Promise<{
  ok: boolean;
  historical_records_preserved: boolean;
  legacy_seat_or_module_orders: ReconciledOrder[];
  fade_org_instance_orders: ReconciledOrder[];
  traffic_orders: ReconciledOrder[];
  unclassified_orders: ReconciledOrder[];
}> {
  return apiRequest(apiBase, "/v1/billing/legacy-reconciliation", token);
}

export async function fetchOrderInvoice(
  apiBase: string,
  token: string,
  orderId: string
): Promise<{
  ok: boolean;
  invoice_number: string;
  order_id: string;
  amount_cents: number;
  refunded_amount_cents: number;
  net_cents: number;
  currency: BillingCurrency;
  status: string;
}> {
  return apiRequest(
    apiBase,
    `/v1/billing/orders/${encodeURIComponent(orderId)}/invoice`,
    token
  );
}

export interface FadeOrgInstanceRefundResp {
  ok: boolean;
  order_id: string;
  status: string;
  instance_license_status: string;
}

export interface FadePublicOrgTemplateItem {
  submission_id?: string | null;
  public_template_id: string | null;
  name: string;
  resource_kind: string;
  version: string;
  visibility: string;
  published_at: string;
  historical_metadata_only?: boolean;
  downloadable?: boolean;
  installable?: boolean;
}

export async function refundFadeOrgInstanceOrder(
  apiBase: string,
  token: string,
  orderId: string
): Promise<FadeOrgInstanceRefundResp> {
  return apiRequest<FadeOrgInstanceRefundResp>(
    apiBase,
    `/v1/fade/org-instances/orders/${encodeURIComponent(orderId)}/refund`,
    token,
    {
      method: "POST",
    }
  );
}

export async function fetchApprovedPublicOrgTemplates(
  apiBase: string
): Promise<{
  ok: boolean;
  submission_channel_disabled?: boolean;
  historical_archive_only?: boolean;
  public_templates: FadePublicOrgTemplateItem[];
  submissions?: FadePublicOrgTemplateItem[];
}> {
  return apiRequest<{
    ok: boolean;
    submission_channel_disabled?: boolean;
    historical_archive_only?: boolean;
    public_templates: FadePublicOrgTemplateItem[];
    submissions?: FadePublicOrgTemplateItem[];
  }>(
    apiBase,
    "/v1/fade/public-submissions",
    null
  );
}


export const OFFICIAL_CATALOG_PRIMARY_CATEGORIES = [
  { id: "ai-agents", label: "AI 与智能体工程" },
  { id: "web-content", label: "建站、内容与电商" },
  { id: "app-backend", label: "企业应用与全栈后端" },
  { id: "data-bi", label: "数据库、存储与商业智能" },
  { id: "automation-ops", label: "云原生、自动化与安全运维" },
  { id: "collab-office", label: "团队协同与文档生产力" },
  { id: "client-apps", label: "跨端桌面与移动工程" },
  { id: "hardware-iot", label: "物联网与嵌入式系统" },
] as const;

export const OFFICIAL_OSS_DELIVERY_FORMS = [
  { id: "deployable_service", label: "可部署服务容器 (deployable_service)" },
  { id: "dev_framework_starter", label: "研发框架与脚手架 (dev_framework_starter)" },
  { id: "cli_desktop_tool", label: "CLI 与桌面客户端工具 (cli_desktop_tool)" },
] as const;

export const OFFICIAL_SKILL_KINDS = [
  { id: "skill_md", label: "标准 SKILL.md 能力包 (skill_md)" },
  { id: "mcp_stdio", label: "本地 Stdio MCP Server (mcp_stdio)" },
  { id: "mcp_http", label: "远端 HTTPS MCP 网关 (mcp_http)" },
  { id: "agent_plugin", label: "Agent 工作流插件 (agent_plugin)" },
] as const;

export interface OfficialCatalogOssItem {
  id: number;
  slug: string;
  name: string;
  url: string;
  homepage: string;
  primary_category: string;
  subcategory: string;
  cat: string;
  sub: string;
  delivery_form: string;
  tier: string;
  recommended_preset: string;
  default_port: number;
  health_path: string;
  license: string;
  lang: string;
  stars: number;
  tags: string;
  desc: string;
  status: string;
  updated_by?: string;
  updated_at?: string;
  submitted_by?: string | null;
  reviewed_by?: string | null;
  published_by?: string | null;
  approved_version?: string | null;
  approved_sha256?: string | null;
  rejection_reason?: string | null;
  digest_sha256?: string | null;
}

export interface OfficialCatalogSkillItem {
  id: string;
  slug: string;
  name: string;
  kind: string;
  source_tier: string;
  primary_category: string;
  subcategory: string;
  category_id: string;
  category_name: string;
  publisher: string;
  url: string;
  description: string;
  install_cmd: string;
  skill_markdown?: string;
  compatible_agents: string[];
  /** Comma-separated tag ids; absent from servers and snapshots older than migration 0029. */
  tags?: string;
  license?: string;
  content_sha256: string;
  lifecycle_state: string;
  can_publish: boolean;
  updated_by?: string;
  updated_at?: string;
  submitted_by?: string | null;
  reviewed_by?: string | null;
  published_by?: string | null;
  approved_version?: string | null;
  approved_sha256?: string | null;
  rejection_reason?: string | null;
}

export interface IndustrySolutionItem {
  solution_id: string;
  slug: string;
  industry_key: string;
  name: string;
  summary: string;
  oss_project_ids: string[];
  skill_ids: string[];
  sample_workflow_json?: string | null;
  status: string;
  version: string;
  updated_by?: string;
  updated_at?: string;
  submitted_by?: string | null;
  reviewed_by?: string | null;
  published_by?: string | null;
  approved_version?: string | null;
  approved_sha256?: string | null;
  rejection_reason?: string | null;
  digest_sha256?: string | null;
}

export interface McpPlatformConnectorItem {
  platform_id: string;
  region: "cn" | "global" | string;
  display_name: string;
  transport_priority: "official_remote_http" | "self_hosted_container" | string;
  remote_mcp_url?: string | null;
  oauth_pkce_supported: boolean;
  container_image?: string | null;
  auth_kind: string;
  capabilities: string[];
}

export interface CatalogAuditInfo {
  resource_id: string;
  recommendation: string;
  flags: string[];
  license_claimed: string;
  license_checked: string;
  upstream_repo: string;
  upstream_head: string;
  upstream_tag: string;
  checked_on: string;
  note: string;
}

export const CATALOG_AUDIT_LABELS: Record<string, string> = {
  retain_candidate: "建议保留",
  manual_review: "需人工判断",
  license_mismatch: "许可证不符",
  license_unidentified: "许可证无法识别",
  no_root_license: "根目录无许可证",
  restricted_license: "限制性许可证",
  no_readme: "缺少 README",
  deprecated_notice: "上游声明弃用",
  archived: "上游已归档",
  source_unavailable: "上游无法访问",
  placeholder_source: "占位仓库地址",
  source_moved: "来源地址需更新",
};

/** Mirrors the server gate: these items cannot be promoted. */
export const CATALOG_AUDIT_BLOCKING = ["source_unavailable", "placeholder_source"];

export interface CatalogReviewPoolItem {
  source: "oss" | "skill" | "connector" | string;
  ordinal: number;
  original_id: string;
  name: string;
  kind: string;
  slug: string;
  canonical_url?: string | null;
  disposition: "pending" | "duplicate" | "rejected" | string;
  reason: string;
  matched_source?: string | null;
  audit?: CatalogAuditInfo | null;
}

export const OFFICIAL_INDUSTRIES = [
  { key: "ecommerce-retail", label: "电商零售" },
  { key: "food-local-life", label: "餐饮与本地生活" },
  { key: "education-training", label: "教育培训" },
  { key: "healthcare-clinic", label: "医疗健康与诊所" },
  { key: "manufacturing-mes", label: "制造与工厂 MES" },
  { key: "logistics-warehousing", label: "物流仓储" },
  { key: "finance-smb-erp", label: "财务会计与中小企业 ERP" },
  { key: "legal-contracts", label: "法律与合同" },
  { key: "real-estate-property", label: "房地产与物业" },
  { key: "hr-recruiting", label: "人力资源与招聘" },
  { key: "marketing-content", label: "市场营销与自媒体内容" },
  { key: "support-ticketing", label: "客服与工单" },
  { key: "data-analytics-bi", label: "数据分析与 BI" },
  { key: "hospitality-travel", label: "酒店旅游" },
  { key: "gov-nonprofit-community", label: "政务/非营利/社区" },
  { key: "agriculture", label: "农业" },
  { key: "gaming-entertainment", label: "游戏与数字娱乐" },
  { key: "automotive-service", label: "汽车服务" },
] as const;

function resolveAdminAuthArgs(auth: AdminCredentials | string): {
  bearer: string | null;
  extraHeaders?: Record<string, string>;
} {
  if (typeof auth === "string") {
    return { bearer: auth.trim() || null };
  }
  return { bearer: null, extraHeaders: buildAdminHeaders(auth) };
}

export async function fetchPublicCatalogSnapshot(apiBase: string): Promise<{
  ok: boolean;
  schema?: string;
  catalog_version: string;
  sequence: number;
  oss_sha256: string;
  skills_sha256: string;
  industry_solutions_sha256?: string;
  public_key_b64: string;
  signature_b64: string;
  oss_items: OfficialCatalogOssItem[];
  skill_items: OfficialCatalogSkillItem[];
  industry_solutions?: IndustrySolutionItem[];
}> {
  return apiRequest(apiBase, "/v1/meta/catalog/snapshot", null);
}

export async function fetchPublicOssCatalog(
  apiBase: string,
  params?: {
    query?: string;
    primary_category?: string;
    delivery_form?: string;
    tier?: string;
    page?: number;
    page_size?: number;
  },
  signal?: AbortSignal
): Promise<{
  ok: boolean;
  catalog_version: string;
  sequence: number;
  total: number;
  page: number;
  page_size: number;
  categories?: string[];
  items: OfficialCatalogOssItem[];
}> {
  const qs = new URLSearchParams();
  if (params?.query?.trim()) qs.set("query", params.query.trim());
  if (params?.primary_category?.trim()) {
    qs.set("primary_category", params.primary_category.trim());
  }
  if (params?.delivery_form?.trim()) {
    qs.set("delivery_form", params.delivery_form.trim());
  }
  if (params?.tier?.trim()) qs.set("tier", params.tier.trim());
  if (params?.page) qs.set("page", String(params.page));
  if (params?.page_size) qs.set("page_size", String(params.page_size));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return apiRequest(apiBase, `/v1/catalog/oss${suffix}`, null, {
    method: "GET",
    signal,
  });
}

export async function fetchPublicSkillCatalog(
  apiBase: string,
  params?: {
    query?: string;
    primary_category?: string;
    kind?: string;
    page?: number;
    page_size?: number;
  },
  signal?: AbortSignal
): Promise<{
  ok: boolean;
  catalog_version: string;
  sequence: number;
  total: number;
  page: number;
  page_size: number;
  categories?: string[];
  items: OfficialCatalogSkillItem[];
}> {
  const qs = new URLSearchParams();
  if (params?.query?.trim()) qs.set("query", params.query.trim());
  if (params?.primary_category?.trim()) {
    qs.set("primary_category", params.primary_category.trim());
  }
  if (params?.kind?.trim()) qs.set("kind", params.kind.trim());
  if (params?.page) qs.set("page", String(params.page));
  if (params?.page_size) qs.set("page_size", String(params.page_size));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return apiRequest(apiBase, `/v1/catalog/skills${suffix}`, null, {
    method: "GET",
    signal,
  });
}

export async function fetchPublicIndustrySolutions(
  apiBase: string,
  params?: { industry_key?: string; query?: string },
  signal?: AbortSignal
): Promise<{
  ok: boolean;
  catalog_version: string;
  sequence: number;
  items: IndustrySolutionItem[];
}> {
  const qs = new URLSearchParams();
  if (params?.industry_key?.trim()) qs.set("industry_key", params.industry_key.trim());
  if (params?.query?.trim()) qs.set("query", params.query.trim());
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return apiRequest(apiBase, `/v1/catalog/industry-solutions${suffix}`, null, {
    method: "GET",
    signal,
  });
}

export async function fetchPublicMcpConnectors(
  apiBase: string,
  params?: { region?: "cn" | "global" | string; query?: string },
  signal?: AbortSignal
): Promise<{
  ok: boolean;
  total: number;
  items: McpPlatformConnectorItem[];
}> {
  const qs = new URLSearchParams();
  if (params?.region?.trim()) qs.set("region", params.region.trim());
  if (params?.query?.trim()) qs.set("query", params.query.trim());
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return apiRequest(apiBase, `/v1/catalog/mcp-connectors${suffix}`, null, {
    method: "GET",
    signal,
  });
}

export async function adminListIndustrySolutions(
  apiBase: string,
  auth: AdminCredentials | string
): Promise<{
  ok: boolean;
  catalog_version: string;
  sequence: number;
  items: IndustrySolutionItem[];
}> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    "/v1/admin/catalog/industry-solutions",
    bearer,
    { method: "GET" },
    extraHeaders
  );
}

export async function adminUpsertIndustrySolution(
  apiBase: string,
  auth: AdminCredentials | string,
  payload: {
    solution_id?: string;
    slug?: string;
    industry_key: string;
    name: string;
    summary: string;
    oss_project_ids: string[];
    skill_ids: string[];
    sample_workflow_json?: string | null;
    status?: "draft" | "active" | "delisted" | string;
    version?: string;
  }
): Promise<{ ok: boolean; item: IndustrySolutionItem; sequence: number }> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    "/v1/admin/catalog/industry-solutions",
    bearer,
    { method: "POST", body: JSON.stringify(payload) },
    extraHeaders
  );
}

export async function adminPublishIndustrySolution(
  apiBase: string,
  auth: AdminCredentials | string,
  id: string,
  status: "active" | "draft" | "delisted" = "active"
): Promise<{ ok: boolean; solution_id: string; status: string; sequence: number }> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/catalog/industry-solutions/${encodeURIComponent(id)}/publish`,
    bearer,
    { method: "POST", body: JSON.stringify({ status }) },
    extraHeaders
  );
}

export async function adminDeleteIndustrySolution(
  apiBase: string,
  auth: AdminCredentials | string,
  id: string
): Promise<{ ok: boolean; deleted: boolean; solution_id: string; sequence: number }> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/catalog/industry-solutions/${encodeURIComponent(id)}`,
    bearer,
    { method: "DELETE" },
    extraHeaders
  );
}

export async function adminListCatalogReviewPool(
  apiBase: string,
  auth: AdminCredentials | string,
  params?: {
    source?: "oss" | "skill" | "connector" | string;
    disposition?: "pending" | "duplicate" | "rejected" | string;
    recommendation?: string;
    query?: string;
    page?: number;
    page_size?: number;
  }
): Promise<{
  ok: boolean;
  total: number;
  page: number;
  page_size: number;
  items: CatalogReviewPoolItem[];
}> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  const qs = new URLSearchParams();
  if (params?.source?.trim()) qs.set("source", params.source.trim());
  if (params?.disposition?.trim()) qs.set("disposition", params.disposition.trim());
  if (params?.recommendation?.trim()) qs.set("recommendation", params.recommendation.trim());
  if (params?.query?.trim()) qs.set("query", params.query.trim());
  if (params?.page) qs.set("page", String(params.page));
  if (params?.page_size) qs.set("page_size", String(params.page_size));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return apiRequest(
    apiBase,
    `/v1/admin/catalog/review-pool${suffix}`,
    bearer,
    { method: "GET" },
    extraHeaders
  );
}

export interface CatalogReleaseContent {
  name?: string;
  description?: string;
  primary_category?: string;
  subcategory?: string;
  tags?: string[];
  license?: string;
  source_url?: string;
  delivery_form?: string;
  homepage?: string;
  lang?: string;
  tier?: string;
  recommended_preset?: string;
  default_port?: number;
  health_path?: string;
  publisher?: string;
  source_tier?: string;
  install_cmd?: string;
  skill_markdown?: string;
  compatible_agents?: string[];
  review_note?: string;
  require_complete?: boolean;
  dry_run?: boolean;
}

export async function adminPromoteCatalogReviewItem(
  apiBase: string,
  auth: AdminCredentials | string,
  source: "oss" | "skill" | string,
  ordinal: number,
  payload?: CatalogReleaseContent
): Promise<{
  ok: boolean;
  /** Absent for a dry run, which writes nothing. */
  promoted_id?: string;
  source: string;
  dry_run?: boolean;
  /** Fields the request left out and the server filled with placeholders. */
  defaulted_fields?: string[];
  status?: string;
  requires_publisher_release?: boolean;
  approved_version?: string;
  digest_sha256?: string;
  sequence?: number;
}> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/catalog/review-pool/${encodeURIComponent(source)}/${encodeURIComponent(String(ordinal))}/promote`,
    bearer,
    { method: "POST", body: JSON.stringify(payload ?? {}) },
    extraHeaders
  );
}

export async function adminListOfficialOssCatalog(
  apiBase: string,
  auth: AdminCredentials | string
): Promise<{
  ok: boolean;
  catalog_version: string;
  sequence: number;
  updated_at: string;
  items: OfficialCatalogOssItem[];
}> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(apiBase, "/v1/admin/catalog/oss", bearer, { method: "GET" }, extraHeaders);
}

export async function adminUpsertOfficialOssItem(
  apiBase: string,
  auth: AdminCredentials | string,
  payload: {
    id?: number;
    name: string;
    url: string;
    homepage?: string;
    primary_category: string;
    subcategory?: string;
    subcategory_label?: string;
    delivery_form: string;
    tier?: string;
    recommended_preset?: string;
    default_port?: number;
    health_path?: string;
    license?: string;
    lang?: string;
    stars?: number;
    tags?: string;
    description: string;
    status?: string;
  }
): Promise<{ ok: boolean; id: number; status: string; sequence: number }> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    "/v1/admin/catalog/oss",
    bearer,
    { method: "POST", body: JSON.stringify(payload) },
    extraHeaders
  );
}

export async function adminUpdateOfficialOssStatus(
  apiBase: string,
  auth: AdminCredentials | string,
  id: number,
  status: "active" | "delisted"
): Promise<{ ok: boolean; id: number; status: string; sequence: number }> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/catalog/oss/${encodeURIComponent(String(id))}/status`,
    bearer,
    { method: "POST", body: JSON.stringify({ status }) },
    extraHeaders
  );
}

export async function adminDeleteOfficialOssItem(
  apiBase: string,
  auth: AdminCredentials | string,
  id: number
): Promise<{ ok: boolean; deleted_id: number; sequence: number }> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/catalog/oss/${encodeURIComponent(String(id))}`,
    bearer,
    { method: "DELETE" },
    extraHeaders
  );
}

export async function adminListOfficialSkillCatalog(
  apiBase: string,
  auth: AdminCredentials | string
): Promise<{
  ok: boolean;
  catalog_version: string;
  sequence: number;
  updated_at: string;
  items: OfficialCatalogSkillItem[];
}> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(apiBase, "/v1/admin/catalog/skills", bearer, { method: "GET" }, extraHeaders);
}

export async function adminUpsertOfficialSkillItem(
  apiBase: string,
  auth: AdminCredentials | string,
  payload: {
    id?: string;
    slug: string;
    name: string;
    kind: string;
    source_tier?: string;
    primary_category: string;
    subcategory?: string;
    publisher: string;
    url: string;
    description: string;
    install_cmd: string;
    skill_markdown?: string;
    compatible_agents?: string[];
    /** Omit `tags` or `license` to keep the stored value. */
    tags?: string;
    license?: string;
    lifecycle_state?: string;
  }
): Promise<{
  ok: boolean;
  id: string;
  content_sha256: string;
  can_publish: boolean;
  lifecycle_state: string;
  sequence: number;
}> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    "/v1/admin/catalog/skills",
    bearer,
    { method: "POST", body: JSON.stringify(payload) },
    extraHeaders
  );
}

export async function adminUpdateOfficialSkillStatus(
  apiBase: string,
  auth: AdminCredentials | string,
  id: string,
  status: "active" | "deprecated" | "quarantined_security"
): Promise<{ ok: boolean; id: string; lifecycle_state: string; sequence: number }> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/catalog/skills/${encodeURIComponent(id)}/status`,
    bearer,
    { method: "POST", body: JSON.stringify({ status }) },
    extraHeaders
  );
}

export async function adminDeleteOfficialSkillItem(
  apiBase: string,
  auth: AdminCredentials | string,
  id: string
): Promise<{ ok: boolean; deleted_id: string; sequence: number }> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/catalog/skills/${encodeURIComponent(id)}`,
    bearer,
    { method: "DELETE" },
    extraHeaders
  );
}

// ============================================================================
// Phase 3 T08: Official Template & Official Catalog 3-Role Governance Helpers
// ============================================================================

export async function adminSubmitTemplateForReview(
  apiBase: string,
  auth: AdminCredentials | string,
  templateId: string
): Promise<{ ok: boolean; template_id: string; status: string; submitted_by: string }> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/templates/${encodeURIComponent(templateId)}/submit-review`,
    bearer,
    { method: "POST", body: JSON.stringify({}) },
    extraHeaders
  );
}

export async function adminPublishApprovedTemplate(
  apiBase: string,
  auth: AdminCredentials | string,
  templateId: string,
  payload: {
    expected_sha256?: string;
    expected_version?: string;
    reason?: string;
  }
): Promise<{
  ok: boolean;
  template_id: string;
  status: string;
  version: string;
  package_sha256: string;
  published_by: string;
}> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/templates/${encodeURIComponent(templateId)}/publish`,
    bearer,
    { method: "POST", body: JSON.stringify(payload) },
    extraHeaders
  );
}

export async function adminRollbackOfficialTemplate(
  apiBase: string,
  auth: AdminCredentials | string,
  templateId: string,
  payload?: { target_version?: string; reason?: string }
): Promise<{ ok: boolean; template_id: string; status: string; published_by?: string }> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/templates/${encodeURIComponent(templateId)}/rollback`,
    bearer,
    { method: "POST", body: JSON.stringify(payload ?? {}) },
    extraHeaders
  );
}

export type OfficialCatalogGovernanceKind = "oss" | "skill" | "industry_solution";

export async function adminSubmitOfficialCatalogForReview(
  apiBase: string,
  auth: AdminCredentials | string,
  kind: OfficialCatalogGovernanceKind,
  id: string | number
): Promise<{
  ok: boolean;
  kind: string;
  id?: string;
  item_id: string;
  status: string;
  submitted_by: string;
}> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/official-catalog/${encodeURIComponent(kind)}/${encodeURIComponent(String(id))}/submit-review`,
    bearer,
    { method: "POST", body: JSON.stringify({}) },
    extraHeaders
  );
}

export async function adminReviewOfficialCatalogItem(
  apiBase: string,
  auth: AdminCredentials | string,
  kind: OfficialCatalogGovernanceKind,
  id: string | number,
  payload: { action: "approve" | "reject"; reason?: string }
): Promise<{
  ok: boolean;
  kind: string;
  id?: string;
  item_id: string;
  status: string;
  reviewed_by: string;
  approved_sha256?: string | null;
  approved_version?: string | null;
  requires_publisher_release?: boolean;
}> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/official-catalog/${encodeURIComponent(kind)}/${encodeURIComponent(String(id))}/review`,
    bearer,
    { method: "POST", body: JSON.stringify(payload) },
    extraHeaders
  );
}

export async function adminPublishOfficialCatalogItem(
  apiBase: string,
  auth: AdminCredentials | string,
  kind: OfficialCatalogGovernanceKind,
  id: string | number,
  payload: {
    action?: "publish" | "delist" | "rollback";
    expected_sha256?: string;
    expected_version?: string;
    reason?: string;
  }
): Promise<{
  ok: boolean;
  kind: string;
  id?: string;
  item_id: string;
  status: string;
  sequence: number;
  published_by: string;
}> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/official-catalog/${encodeURIComponent(kind)}/${encodeURIComponent(String(id))}/publish`,
    bearer,
    { method: "POST", body: JSON.stringify(payload) },
    extraHeaders
  );
}

// ============================================================================
// Phase 3 D01–D05: Software Release Distribution 3-Role Admin Governance
//   release_builder -> release_verifier -> release_publisher
// ============================================================================

export interface AdminSoftwareReleaseRow {
  release_id: string;
  component: "desktop_client" | "org_server" | string;
  version: string;
  build_number: string;
  git_commit: string;
  release_notes: string;
  support_until?: string | null;
  compatibility_json?: string;
  approval_ref?: string;
  created_by: string;
  created_by_admin_id?: string;
  created_at: string;
}

export interface AdminSoftwareArtifactRow {
  artifact_id: string;
  release_id: string;
  purpose: string;
  os: string;
  arch: string;
  package_kind: string;
  object_key: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  signature: string;
  signing_key_id: string;
  verification_report_json?: string;
  status: "candidate" | "verified" | "published" | "revoked" | string;
  created_by: string;
  verified_by?: string | null;
  verified_at?: string | null;
  created_at: string;
}

export interface AdminChannelRevisionRow {
  revision_id: string;
  component: string;
  channel: string;
  target_key: string;
  revision_seq: number;
  release_id: string;
  artifact_id: string;
  updater_artifact_id?: string | null;
  manifest_sha256: string;
  expires_at: string;
  previous_revision_seq: number;
  published_by: string;
  revoked_at?: string | null;
  revoke_reason?: string | null;
  created_at: string;
}

export interface AdminReleaseStatsTotals {
  download_requests: number;
  delivery_started: number;
  delivery_completed_estimated: number;
  delivery_errors: number;
  delivery_unknown: number;
  optin_verified: number;
  optin_installed: number;
  optin_first_launch: number;
  optin_upgraded: number;
}

export interface AdminReleaseDailyStatsRow extends AdminReleaseStatsTotals {
  day_utc: string;
  component: string;
  version: string;
  platform: string;
  channel: string;
  purpose: string;
  source: string;
  telemetry_schema_version?: string;
}

export async function adminListReleases(
  apiBase: string,
  auth: AdminCredentials | string,
  params?: { component?: string; channel?: string }
): Promise<{
  ok: boolean;
  releases: AdminSoftwareReleaseRow[];
  artifacts: AdminSoftwareArtifactRow[];
  revisions: AdminChannelRevisionRow[];
}> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  const qs = new URLSearchParams();
  if (params?.component?.trim()) qs.set("component", params.component.trim());
  if (params?.channel?.trim()) qs.set("channel", params.channel.trim());
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return apiRequest(
    apiBase,
    `/v1/admin/releases${suffix}`,
    bearer,
    { method: "GET" },
    extraHeaders
  );
}

export async function adminCreateRelease(
  apiBase: string,
  auth: AdminCredentials | string,
  payload: {
    component: "desktop_client" | "org_server" | string;
    version: string;
    build_number: string;
    git_commit: string;
    release_notes?: string;
    support_until?: string;
    approval_ref?: string;
  }
): Promise<{ ok: boolean; release: AdminSoftwareReleaseRow }> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    "/v1/admin/releases",
    bearer,
    { method: "POST", body: JSON.stringify(payload) },
    extraHeaders
  );
}

export async function adminUploadReleaseArtifact(
  apiBase: string,
  auth: AdminCredentials | string,
  releaseId: string,
  payload: {
    purpose: string;
    target_key?: string;
    os?: string;
    arch?: string;
    package_kind: string;
    filename?: string;
    content_base64: string;
    sha256?: string;
    signature: string;
    signing_key_id: string;
    content_type?: string;
  }
): Promise<{ ok: boolean; artifact: AdminSoftwareArtifactRow }> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/releases/${encodeURIComponent(releaseId)}/artifacts`,
    bearer,
    { method: "POST", body: JSON.stringify(payload) },
    extraHeaders
  );
}

export async function adminVerifyReleaseArtifact(
  apiBase: string,
  auth: AdminCredentials | string,
  artifactId: string,
  payload?: {
    expected_sha256?: string;
    public_key_b64?: string;
    verification_report?: Record<string, unknown>;
  }
): Promise<{ ok: boolean; artifact: AdminSoftwareArtifactRow }> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    `/v1/admin/releases/artifacts/${encodeURIComponent(artifactId)}/verify`,
    bearer,
    { method: "POST", body: JSON.stringify(payload ?? {}) },
    extraHeaders
  );
}

export async function adminPromoteReleaseChannel(
  apiBase: string,
  auth: AdminCredentials | string,
  payload: {
    component: string;
    channel: string;
    target_key: string;
    release_id: string;
    artifact_id: string;
    updater_artifact_id?: string | null;
    expected_previous_revision_seq: number;
    expires_in_hours?: number;
  }
): Promise<{ ok: boolean; revision: AdminChannelRevisionRow }> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    "/v1/admin/releases/channels/promote",
    bearer,
    { method: "POST", body: JSON.stringify(payload) },
    extraHeaders
  );
}

export async function adminRevokeReleaseChannel(
  apiBase: string,
  auth: AdminCredentials | string,
  payload: {
    component: string;
    channel: string;
    target_key: string;
    revision_seq?: number;
    revoke_reason: string;
    revoke_artifact?: boolean;
    fallback_revision_seq?: number;
  }
): Promise<{
  ok: boolean;
  revoked_revision: AdminChannelRevisionRow;
  replacement_revision?: AdminChannelRevisionRow | null;
}> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  return apiRequest(
    apiBase,
    "/v1/admin/releases/channels/revoke",
    bearer,
    { method: "POST", body: JSON.stringify(payload) },
    extraHeaders
  );
}

export async function adminGetReleaseStats(
  apiBase: string,
  auth: AdminCredentials | string,
  params?: {
    component?: string;
    channel?: string;
    version?: string;
    day_utc?: string;
  }
): Promise<{
  ok: boolean;
  telemetry_schema_version: string;
  totals: AdminReleaseStatsTotals;
  rows: AdminReleaseDailyStatsRow[];
}> {
  const { bearer, extraHeaders } = resolveAdminAuthArgs(auth);
  const qs = new URLSearchParams();
  if (params?.component?.trim()) qs.set("component", params.component.trim());
  if (params?.channel?.trim()) qs.set("channel", params.channel.trim());
  if (params?.version?.trim()) qs.set("version", params.version.trim());
  if (params?.day_utc?.trim()) qs.set("day_utc", params.day_utc.trim());
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return apiRequest(
    apiBase,
    `/v1/admin/releases/stats${suffix}`,
    bearer,
    { method: "GET" },
    extraHeaders
  );
}
