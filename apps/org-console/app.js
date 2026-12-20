"use strict";

const $ = selector => document.querySelector(selector);
const element = (tag, text = "") => {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
};

let token = "";
let generation = 0;
let busy = false;
let current = "";
let passwordTarget = null;
let reviewTarget = null;
let orgInfo = null;
let intendedHash = "";
let suppressHashChange = false;
let activeGrantEditorMemberId = null;
let lastSetupBootstrapToken = "";
let lastActivationProof = null;

// U15: Canonical #hash routing table
const HASH_TO_TAB = {
  members: "members",
  departments: "departments",
  devices: "devices",
  projects: "projects",
  templates: "templates",
  git: "git-governance",
  "git-governance": "git-governance",
  tunnels: "cf-tunnels",
  "cf-tunnels": "cf-tunnels",
  revocations: "revocations",
  backups: "backups",
  "backup-escrow": "backup-escrow",
  audit: "audit-logs",
  "audit-logs": "audit-logs",
  policy: "policy",
  license: "policy",
  "mcp-gateway": "mcp-gateway",
  vault: "vault",
  "host-grants": "host-grants",
};

const TAB_TO_HASH = {
  members: "members",
  departments: "departments",
  devices: "devices",
  projects: "projects",
  templates: "templates",
  "git-governance": "git",
  "cf-tunnels": "tunnels",
  revocations: "revocations",
  backups: "backups",
  "backup-escrow": "backup-escrow",
  "audit-logs": "audit",
  policy: "policy",
  "mcp-gateway": "mcp-gateway",
  vault: "vault",
  "host-grants": "host-grants",
};

// O03: FadeOrgRole default actions (mirrored from crates/protocol/src/fade.rs)
const ROLE_DEFAULT_ACTIONS = {
  owner: [
    "project_create", "project_read_meta", "member_and_device_manage", "policy_configure",
    "license_renew", "revoke_member_or_device", "audit_read", "backup_create", "backup_restore",
    "template_use_public", "template_use_org_private", "template_approve_internal",
    "bastion_use", "mcp_gateway_use", "workflow_manage", "workflow_run", "tunnel_manage", "git_manage",
  ],
  admin: [
    "project_read_meta", "member_and_device_manage", "policy_configure", "revoke_member_or_device",
    "audit_read", "template_use_public", "template_use_org_private", "template_approve_internal",
    "mcp_gateway_use", "workflow_manage", "tunnel_manage", "git_manage",
  ],
  developer: [
    "project_read_meta", "project_source_read", "project_dev_write", "project_test_preview",
    "template_use_public", "template_use_org_private", "agent_use", "mcp_gateway_use",
    "workflow_manage", "workflow_run", "git_manage",
  ],
  operator: [
    "project_read_meta", "host_manage", "app_operate", "remote_deploy_staging",
    "template_use_public", "template_use_org_private", "bastion_use", "mcp_gateway_use",
    "workflow_run", "tunnel_manage",
  ],
  tester: [
    "project_read_meta", "project_test_preview", "template_use_public", "template_use_org_private",
    "bastion_use", "mcp_gateway_use", "workflow_run",
  ],
  viewer: ["project_read_meta"],
};

const ALL_ACTIONS = [
  ["project_create", "创建项目", false],
  ["project_read_meta", "查看项目元数据", false],
  ["project_source_read", "读取项目源码", false],
  ["project_dev_write", "项目开发写入", false],
  ["project_test_preview", "测试与预览", false],
  ["project_export", "项目导出（高危，须逐项目勾选）", true],
  ["local_runtime_exec", "本机运行（高危）", true],
  ["remote_deploy_staging", "部署预发/测试环境", false],
  ["remote_deploy_prod", "部署生产环境（高危 · L3）", true],
  ["host_manage", "主机与服务器管理", true],
  ["app_operate", "应用运维操作", false],
  ["template_use_public", "使用公开模板", false],
  ["template_use_org_private", "使用本组织私有模板", false],
  ["template_author_internal", "创作/上传内部模板（开发默认不含）", false],
  ["template_approve_internal", "审核并发布内部模板", true],
  ["agent_use", "使用外部 Agent", false],
  ["agent_extension_install", "安装 Agent 扩展", false],
  ["backup_create", "创建组织备份/恢复集", false],
  ["backup_restore", "执行灾备恢复（高危）", true],
  ["member_and_device_manage", "成员与设备管理", true],
  ["policy_configure", "策略与授权配置（高危）", true],
  ["license_renew", "节点授权续费", false],
  ["revoke_member_or_device", "永久撤权成员/设备（高危）", true],
  ["audit_read", "查阅组织审计日志", false],
  ["bastion_use", "使用主机堡垒机", false],
  ["mcp_gateway_use", "使用组织 MCP 网关", false],
  ["workflow_manage", "编辑工作流", false],
  ["workflow_run", "执行工作流", false],
  ["tunnel_manage", "管理内网穿透与隧道", false],
  ["git_manage", "组织 Git 仓库操作", false],
];

const ACTION_LABEL = Object.fromEntries(ALL_ACTIONS.map(([k, l]) => [k, l]));

const REVOCATION_STATE_LABEL = {
  pending_delivery: "待送达 (pending_delivery)",
  workspace_locked: "已锁定 (workspace_locked)",
  unsynced_quarantined: "移交中 (unsynced_quarantined)",
  locked_retry_pending: "失败重试 (locked_retry_pending)",
  cleaned_verified: "已核验 (cleaned_verified)",
};

const ROLE_LABELS = {
  owner: "组织所有者 (owner)",
  admin: "组织管理员 (admin)",
  developer: "开发者 (developer)",
  operator: "运维 (operator)",
  tester: "测试 (tester)",
  viewer: "只读 (viewer)",
};

function formatRevocationState(state) {
  return REVOCATION_STATE_LABEL[state] || state || "—";
}

function parseHash() {
  const raw = String(window.location.hash || "").replace(/^#\/?/, "").trim();
  if (!raw) return "";
  return raw.split(/[?/]/)[0].trim().toLowerCase();
}

function setHashQuietly(hashName) {
  const desired = hashName ? `#${hashName}` : "";
  if (window.location.hash === desired) return;
  suppressHashChange = true;
  try {
    if (window.history && typeof window.history.replaceState === "function") {
      window.history.replaceState(null, "", desired || window.location.pathname);
    } else {
      window.location.hash = desired;
    }
  } finally {
    setTimeout(() => { suppressHashChange = false; }, 0);
  }
}

function notice(message, error = false) {
  $("#notice").className = error ? "error" : "";
  $("#notice").textContent = message;
}

function updateTargetHashHint() {
  const hint = $("#target-hash-hint");
  if (!hint) return;
  if (intendedHash && HASH_TO_TAB[intendedHash]) {
    hint.textContent = `登录后将直接跳转至目标功能页：#${intendedHash}`;
    hint.hidden = false;
  } else {
    hint.textContent = "";
    hint.hidden = true;
  }
}

async function sha256HexFromBuffer(arrayBuffer) {
  const bytes = new Uint8Array(arrayBuffer);
  if (globalThis.crypto && globalThis.crypto.subtle && typeof globalThis.crypto.subtle.digest === "function") {
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
  }
  // Pure-JS SHA-256 fallback for plain HTTP LAN hosts where WebCrypto subtle is unavailable
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);
  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);
  const W = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) W[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  return Array.from(H, v => v.toString(16).padStart(8, "0")).join("");
}

async function computePubkeyFingerprint(pkB64) {
  if (!pkB64) return "—";
  try {
    const raw = Uint8Array.from(atob(pkB64.trim()), c => c.charCodeAt(0));
    const hex = await sha256HexFromBuffer(raw.buffer);
    return `SHA256:${hex.slice(0, 32)}…`;
  } catch {
    return pkB64.slice(0, 24);
  }
}

async function copyText(text, label) {
  if (!text) return `暂无可复制的${label}`;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return `已复制${label}到剪贴板。`;
    }
  } catch {}
  result(`${label}（请手动复制）：${text}`);
  return `已展示${label}供复制。`;
}

function clearSession() {
  generation++;
  token = "";
  current = "";
  passwordTarget = null;
  reviewTarget = null;
  activeGrantEditorMemberId = null;
  lastSetupBootstrapToken = "";
  if ($("#result").open) $("#result").close();
  $("#result p").textContent = "";
  if ($("#password-dialog").open) $("#password-dialog").close();
  $("#password-target").textContent = "";
  $("#password-form").reset();
  if ($("#template-review-dialog").open) $("#template-review-dialog").close();
  $("#template-review-meta").replaceChildren();
  $("#template-review-form").reset();
  for (const selector of ["nav", "#rows", "#actions", "#identity", "#title", "#section-subtitle"]) {
    $(selector).replaceChildren();
  }
  $("#section-subtitle").hidden = true;
  $("#workspace").hidden = $("#logout").hidden = true;
  $("#login").reset();
  $("#accept").reset();
  if (orgInfo && !orgInfo.initialized) {
    $("#setup-wizard").hidden = false;
    $("#entry").hidden = true;
  } else {
    $("#setup-wizard").hidden = parseHash() !== "setup";
    $("#entry").hidden = parseHash() === "setup";
  }
  if ($("#setup-open-btn")) {
    $("#setup-open-btn").hidden = false;
  }
  updateTargetHashHint();
}

async function api(path, data, method = data ? "POST" : "GET", extraHeaders = {}) {
  const epoch = generation;
  const response = await fetch(`/v1/org/${path}`, {
    method,
    redirect: "error",
    cache: "no-store",
    credentials: "omit",
    signal: AbortSignal.timeout(20000),
    headers: {
      "Content-Type": "application/json",
      ...(token && { Authorization: `Bearer ${token}` }),
      ...extraHeaders,
    },
    body: data === undefined ? undefined : JSON.stringify(data),
  });
  const rawText = await response.text();
  let value;
  try {
    value = rawText ? JSON.parse(rawText) : {};
  } catch {
    value = { ok: false, error: rawText || `请求失败 (${response.status})` };
  }
  if (epoch !== generation) throw new Error("会话已切换");
  if (response.status === 401 && token) clearSession();
  if (!response.ok || value.ok !== true) {
    const err = new Error(value.error || `请求失败 (${response.status})`);
    err.status = response.status;
    err.payload = value;
    throw err;
  }
  return value;
}

async function run(task) {
  if (busy) return;
  busy = true;
  document.querySelectorAll("button").forEach(button => button.disabled = true);
  notice("正在处理…");
  try {
    notice(await task() || "");
  } catch (error) {
    notice(error.message, true);
  } finally {
    busy = false;
    document.querySelectorAll("button").forEach(button => button.disabled = false);
    syncSetupFormDisabledState();
  }
}

function result(message) {
  $("#result p").textContent = message;
  $("#result").showModal();
}
$("#result button").onclick = () => $("#result").close();
$("#result").onclose = () => { $("#result p").textContent = ""; };

function openPasswordDialog(member, isSelf) {
  passwordTarget = { memberId: member.member_id, isSelf };
  $("#password-target").textContent = `账号：${member.login_handle}（${member.display_name}）`;
  $("#password-form").reset();
  $("#password-dialog").showModal();
}
$("#password-cancel").onclick = () => {
  passwordTarget = null;
  $("#password-form").reset();
  $("#password-dialog").close();
};
$("#password-dialog").onclose = () => {
  passwordTarget = null;
  $("#password-form").reset();
};

// T02 / T03: Template Review Dialog
function syncReviewVisibilityInputs() {
  const mode = $("#template-review-form").elements.visibility_mode.value;
  $("#review-depts-wrap").hidden = mode !== "departments";
  $("#review-members-wrap").hidden = mode !== "members";
}
$("#template-review-form").elements.visibility_mode.onchange = syncReviewVisibilityInputs;

function openTemplateReviewDialog(item) {
  const revs = Array.isArray(item.revisions) ? item.revisions : [];
  const latestRev = [...revs].reverse().find(r => r.version === item.latest_version) || null;
  const targetVis = latestRev?.visibility || item.visibility || "all_members";
  const targetDepts = latestRev?.visible_department_ids || item.visible_department_ids || [];
  const targetMembers = latestRev?.visible_member_ids || item.visible_member_ids || [];
  const targetSha = latestRev?.sha256 || item.archive_sha256 || "";
  const targetRevId = latestRev?.revision_id || "";

  reviewTarget = {
    template_id: item.template_id,
    name: item.name,
    expected_version: item.latest_version,
    expected_sha256: targetSha,
    expected_revision_id: targetRevId,
    original_visibility: targetVis,
    original_department_ids: targetDepts,
    original_member_ids: targetMembers,
  };

  const metaBox = $("#template-review-meta");
  metaBox.replaceChildren();
  const audienceDesc = targetVis === "departments"
    ? `departments (${targetDepts.join(", ") || "空"})`
    : targetVis === "members"
      ? `members (${targetMembers.join(", ") || "空"})`
      : "all_members（本组织全员）";
  const lines = [
    `模板：${item.name} (${item.template_id})`,
    `锁定审核版本：${item.latest_version}${targetRevId ? ` · 修订 ${targetRevId}` : ""}`,
    `当前已发布版本：${item.published_version || "尚未发布"}`,
    `锁定制品 SHA-256：${targetSha || "（仅元数据，无归档包）"}`,
    `原提交可见范围：${audienceDesc}`,
  ];
  for (const line of lines) {
    metaBox.append(element("div", line));
  }

  const form = $("#template-review-form");
  form.reset();
  form.elements.decision.value = "approve";
  form.elements.visibility_mode.value = "keep";
  form.elements.visible_department_ids.value = targetDepts.join(",");
  form.elements.visible_member_ids.value = targetMembers.join(",");
  form.elements.allow_scope_escalation.checked = false;
  syncReviewVisibilityInputs();
  $("#template-review-dialog").showModal();
}

$("#template-review-cancel").onclick = () => {
  reviewTarget = null;
  $("#template-review-form").reset();
  $("#template-review-dialog").close();
};
$("#template-review-dialog").onclose = () => {
  reviewTarget = null;
  $("#template-review-form").reset();
};

function submit(form, task) {
  form.onsubmit = event => {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(form));
    form.querySelectorAll("input[type=password], [data-secret='1']").forEach(input => input.value = "");
    run(() => task(data));
  };
}

// U15: Setup Wizard rendering & handlers
function syncSetupFormDisabledState() {
  if (!orgInfo) return;
  const actBtn = $("#setup-activate-form button[type=submit]");
  const bootBtn = $("#setup-bootstrap-form button[type=submit]");
  if (actBtn) actBtn.disabled = busy || Boolean(orgInfo.initialized) || Boolean(orgInfo.license_installed);
  if (bootBtn) bootBtn.disabled = busy || Boolean(orgInfo.initialized);
}

async function renderSetupWizard(info) {
  orgInfo = info;
  const pk = info.public_key_b64 || info.org_public_key_b64 || "";
  const safeUrl = `${window.location.origin}/console`;
  $("#setup-instance-id").textContent = info.org_instance_id || "—";
  $("#setup-pubkey").textContent = pk || "—";
  $("#setup-pubkey-fp").textContent = await computePubkeyFingerprint(pk);
  $("#setup-safe-url").textContent = safeUrl;

  const badge = $("#setup-status-badge");
  const p1 = $("#wizard-step-1-pill");
  const p2 = $("#wizard-step-2-pill");
  const p3 = $("#wizard-step-3-pill");
  p1.className = "step-pill done";

  const licBox = $("#setup-license-result");
  licBox.replaceChildren();
  if (info.license_active || info.license_installed || lastActivationProof) {
    p2.className = "step-pill done";
    licBox.hidden = false;
    licBox.className = info.license_active ? "callout ok" : "callout warn";
    const licId = lastActivationProof?.license_id || info.license_id || "已安装";
    const exp = lastActivationProof?.expires_at || info.license_expires_at || "—";
    licBox.append(element("div", `节点许可证状态：${info.license_active ? "已激活（纯节点授权 · 不限成员数）" : info.license_state}`));
    licBox.append(element("div", `许可证编号：${licId} · 有效期至：${exp}`));
    if (lastActivationProof?.activation_signature_b64) {
      const sigRow = element("div");
      sigRow.append(
        element("span", "激活证明签名："),
        (() => { const c = element("code", lastActivationProof.activation_signature_b64); c.className = "mono"; return c; })(),
      );
      licBox.append(sigRow);
      licBox.append(button("复制激活证明签名", () => copyText(lastActivationProof.activation_signature_b64, "激活证明签名"), false, true));
    }
  } else {
    p2.className = "step-pill active";
    licBox.hidden = true;
  }

  if (info.initialized) {
    p3.className = "step-pill done";
    badge.className = "badge allow";
    badge.textContent = `已完成初始化 · 组织 ${info.organization_name || info.organization_id}`;
    $("#setup-enter-login").hidden = false;
  } else {
    p3.className = (info.license_active || info.license_installed) ? "step-pill active" : "step-pill";
    badge.className = "badge warn";
    badge.textContent = info.license_active ? "许可证已激活 · 待首任管理员初始化" : "未初始化 · 请按三步完成节点开通";
    $("#setup-enter-login").hidden = true;
  }

  if (lastSetupBootstrapToken && !info.initialized) {
    const step3Tok = $("#setup-bootstrap-form").elements.bootstrap_token;
    if (step3Tok && !step3Tok.value) step3Tok.value = lastSetupBootstrapToken;
  }
  syncSetupFormDisabledState();
}

$("#copy-instance-id").onclick = () => run(() => copyText($("#setup-instance-id").textContent, "节点实例编号"));
$("#copy-pubkey").onclick = () => run(() => copyText($("#setup-pubkey").textContent, "实例公钥"));
$("#copy-safe-url").onclick = () => run(() => copyText($("#setup-safe-url").textContent, "安全访问地址"));

$("#setup-enter-login").onclick = () => {
  $("#setup-wizard").hidden = true;
  if (token) {
    $("#workspace").hidden = false;
    setHashQuietly(TAB_TO_HASH[current] || "policy");
  } else {
    $("#entry").hidden = false;
    setHashQuietly(intendedHash && HASH_TO_TAB[intendedHash] ? intendedHash : "");
  }
};

$("#setup-open-btn").onclick = () => run(async () => {
  const info = await api("info");
  await renderSetupWizard(info);
  $("#setup-wizard").hidden = false;
  $("#entry").hidden = true;
  $("#workspace").hidden = true;
  setHashQuietly("setup");
  return info.initialized ? "已展示节点开通状态（本节点已完成初始化）。" : "请按步骤完成首次开通。";
});

submit($("#setup-activate-form"), async data => {
  const bootTok = String(data.bootstrap_token || "").trim();
  if (bootTok.length < 32) throw new Error("ORG_BOOTSTRAP_TOKEN 长度必须至少 32 位");
  let parsed;
  try {
    parsed = JSON.parse(data.signed_license);
  } catch {
    throw new Error("节点许可证 JSON 格式无效，请完整粘贴官网签发的签名 JSON");
  }
  const res = await api(
    "license/activate",
    { signed_license: parsed },
    "POST",
    { "x-org-bootstrap-token": bootTok },
  );
  lastSetupBootstrapToken = bootTok;
  lastActivationProof = res;
  const info = await api("info");
  await renderSetupWizard(info);
  return `节点许可证 ${res.license_id} 已激活（有效期至 ${res.expires_at}），请继续步骤 3 创建首任管理员。`;
});

submit($("#setup-bootstrap-form"), async data => {
  const bootTok = String(data.bootstrap_token || lastSetupBootstrapToken || "").trim();
  if (bootTok.length < 32) throw new Error("ORG_BOOTSTRAP_TOKEN 长度必须至少 32 位");
  const payload = {
    organization_name: String(data.organization_name || "").trim(),
    first_admin_login: String(data.first_admin_login || "").trim(),
    first_admin_display_name: String(data.first_admin_display_name || "").trim(),
    first_admin_password: String(data.first_admin_password || ""),
    initial_department_name: String(data.initial_department_name || "").trim() || "总部研发与运维部",
  };
  if (String(data.organization_id || "").trim()) {
    payload.organization_id = String(data.organization_id).trim();
  }
  const res = await api("bootstrap", payload, "POST", { "x-org-bootstrap-token": bootTok });
  lastSetupBootstrapToken = "";
  lastActivationProof = null;
  $("#setup-activate-form").reset();
  $("#setup-bootstrap-form").reset();
  orgInfo = await api("info");
  await renderSetupWizard(orgInfo);
  $("#setup-wizard").hidden = true;
  $("#entry").hidden = false;
  $("#login").elements.login_handle.value = payload.first_admin_login;
  setHashQuietly(intendedHash && HASH_TO_TAB[intendedHash] ? intendedHash : "");
  return `组织「${res.organization_name}」(${res.organization_id}) 初始化完成！请使用首任管理员账号 ${payload.first_admin_login} 登录。`;
});

submit($("#login"), async data => {
  const session = await api("auth/login", data);
  if (!session.access_token) throw new Error("缺少组织会话");
  token = session.access_token;
  $("#setup-wizard").hidden = true;
  $("#entry").hidden = true;
  $("#workspace").hidden = $("#logout").hidden = false;
  $("#setup-open-btn").hidden = true;
  const targetHash = intendedHash || parseHash();
  intendedHash = "";
  updateTargetHashHint();
  const requestedTab = HASH_TO_TAB[targetHash] || undefined;
  return refresh(requestedTab, { rawHash: targetHash });
});

submit($("#accept"), async data => {
  const { member } = await api("invitations/accept", data);
  $("#accept").reset();
  $("#login").elements.login_handle.value = member.login_handle;
  return "已加入，请用刚设置的密码登录。";
});

submit($("#password-form"), async data => {
  const target = passwordTarget;
  if (!target) throw new Error("未选择目标成员");
  $("#password-dialog").close();
  await api(`members/${encodeURIComponent(target.memberId)}/reset-password`, {
    new_password: data.new_password,
  });
  if (target.isSelf) {
    clearSession();
    return "已修改本人密码，请使用新密码重新登录。";
  }
  await refresh();
  return "成员密码已重置，旧会话已全部失效。";
});

submit($("#template-review-form"), async data => {
  const target = reviewTarget;
  if (!target) throw new Error("未选择待审核模板修订");
  const decision = data.decision === "reject" ? "reject" : "approve";
  const visMode = data.visibility_mode || "keep";
  const splitCsv = raw => String(raw || "").split(",").map(s => s.trim()).filter(Boolean);
  const body = {
    decision,
    expected_version: target.expected_version,
    review_note: String(data.review_note || "").trim() || undefined,
    allow_scope_escalation: $("#template-review-form").elements.allow_scope_escalation.checked,
  };
  if (target.expected_sha256) body.expected_sha256 = target.expected_sha256;
  if (target.expected_revision_id) body.expected_revision_id = target.expected_revision_id;
  if (visMode !== "keep") {
    body.visibility_mode = visMode;
    if (visMode === "departments") {
      const depts = splitCsv(data.visible_department_ids);
      if (!depts.length) throw new Error("选择「指定部门」时，部门编号不能为空");
      body.visible_department_ids = depts;
    } else if (visMode === "members") {
      const mems = splitCsv(data.visible_member_ids);
      if (!mems.length) throw new Error("选择「指定成员」时，成员编号不能为空");
      body.visible_member_ids = mems;
    }
  }
  $("#template-review-dialog").close();
  const out = await api(`templates/${encodeURIComponent(target.template_id)}/review`, body);
  await refresh("templates");
  return decision === "approve"
    ? `模板「${target.name}」v${out.version} 已审核通过并发布（范围：${out.visibility}）。`
    : `模板「${target.name}」v${out.version} 已驳回（当前正式版本保持：${out.published_version || "未发布"}）。`;
});

$("#logout").onclick = () => run(async () => {
  try {
    await api("auth/logout", {});
    return "已退出组织后台。";
  } finally {
    clearSession();
  }
});
window.addEventListener("pagehide", clearSession);

window.addEventListener("hashchange", () => {
  if (suppressHashChange) return;
  const h = parseHash();
  if (h === "setup") {
    if (!token) {
      run(async () => {
        const info = await api("info");
        await renderSetupWizard(info);
        $("#setup-wizard").hidden = false;
        $("#entry").hidden = true;
        return info.initialized ? "本节点已完成初始化。" : "已进入首次开通向导。";
      });
    } else {
      run(() => refresh("policy", { rawHash: "policy" }));
    }
    return;
  }
  const tabKey = HASH_TO_TAB[h];
  if (tabKey) {
    if (token) {
      run(() => refresh(tabKey, { rawHash: h }));
    } else {
      intendedHash = h;
      if (orgInfo && orgInfo.initialized) {
        $("#setup-wizard").hidden = true;
        $("#entry").hidden = false;
      }
      updateTargetHashHint();
    }
  }
});

function button(label, task, danger = false, secondary = false, extraClass = "") {
  const node = element("button", label);
  node.type = "button";
  if (extraClass) node.className = extraClass;
  else if (danger) node.className = "danger";
  else if (secondary) node.className = "secondary";
  node.onclick = () => run(task);
  return node;
}

function select(name, options) {
  const node = element("select");
  node.name = name;
  for (const [value, label] of options) node.add(new Option(label, value));
  return node;
}

function actionForm(id, fields, label, task, container = $("#actions")) {
  const form = element("form");
  form.id = id;
  form.method = "post";
  for (const [name, title, control, optional = false] of fields) {
    const wrapper = element("label", title);
    if (control && control.tagName === "TEXTAREA") wrapper.className = "wide";
    const input = control || element("input");
    input.name = name;
    if (!control && !optional) input.required = true;
    wrapper.append(input);
    form.append(wrapper);
  }
  form.append(element("button", label));
  submit(form, task);
  container.append(form);
  return form;
}

async function downloadHandoffAsset(revocationId, asset) {
  const epoch = generation;
  const query = new URLSearchParams({ device_id: asset.device_id, path: asset.original_path });
  const response = await fetch(
    `/v1/org/revocations/${encodeURIComponent(revocationId)}/handoff/download?${query.toString()}`,
    {
      method: "GET",
      redirect: "error",
      cache: "no-store",
      credentials: "omit",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    },
  );
  if (epoch !== generation) throw new Error("会话已切换");
  if (!response.ok) {
    let msg = `下载失败 (${response.status})`;
    try {
      const errBody = await response.json();
      if (errBody?.error) msg = errBody.error;
    } catch {}
    throw new Error(msg);
  }
  const blob = await response.blob();
  const sha = response.headers.get("x-content-sha256") || asset.sha256 || "";
  const url = URL.createObjectURL(blob);
  try {
    const link = document.createElement("a");
    link.href = url;
    link.download = asset.original_path.split("/").pop() || "handoff-asset.bin";
    document.body.append(link);
    link.click();
    link.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return `已流式恢复 ${asset.original_path}（${blob.size} 字节，SHA-256 ${sha.slice(0, 12)}…）`;
}

// T07: Verified download with real SHA-256 check against X-Wpmmcc-Artifact-Sha256 + genuine browser file download
function parseDownloadFilename(contentDisposition, fallbackName) {
  if (contentDisposition) {
    const utf8Match = contentDisposition.match(/filename\*\s*=\s*UTF-8''([^;]+)/i);
    if (utf8Match) {
      try {
        return decodeURIComponent(utf8Match[1].trim());
      } catch {}
    }
    const asciiMatch = contentDisposition.match(/filename\s*=\s*"([^"]+)"/i);
    if (asciiMatch) return asciiMatch[1].trim();
  }
  return fallbackName;
}

async function downloadVerifiedTemplate(item, explicitVersion = "") {
  const epoch = generation;
  const qs = explicitVersion ? `?version=${encodeURIComponent(explicitVersion)}` : "";
  const response = await fetch(
    `/v1/org/templates/${encodeURIComponent(item.template_id)}/download${qs}`,
    {
      method: "GET",
      redirect: "error",
      cache: "no-store",
      credentials: "omit",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    },
  );
  if (epoch !== generation) throw new Error("会话已切换");
  if (!response.ok) {
    let msg = `模板下载失败 (${response.status})`;
    try {
      const errBody = await response.json();
      if (errBody?.error) msg = errBody.error;
    } catch {}
    throw new Error(msg);
  }
  const buf = await response.arrayBuffer();
  if (epoch !== generation) throw new Error("会话已切换");
  const expectedSha = (
    response.headers.get("x-wpmmcc-artifact-sha256")
    || response.headers.get("x-content-sha256")
    || item.published_sha256
    || item.archive_sha256
    || ""
  ).trim().toLowerCase();
  const actualSha = await sha256HexFromBuffer(buf);
  if (expectedSha && actualSha !== expectedSha) {
    throw new Error(
      `模板下载 SHA-256 核验失败：服务端声明 ${expectedSha.slice(0, 16)}…，实收内容 ${actualSha.slice(0, 16)}…，已中止文件交付！`,
    );
  }
  const ver = response.headers.get("x-template-version") || explicitVersion || item.published_version || item.latest_version;
  const downloadName = parseDownloadFilename(
    response.headers.get("content-disposition"),
    item.filename || `${item.template_id}-${ver}.pkg`,
  );
  const blob = new Blob([buf], { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  try {
    const link = document.createElement("a");
    link.href = url;
    link.download = downloadName;
    document.body.append(link);
    link.click();
    link.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return `已完成 SHA-256 校验 (${actualSha.slice(0, 12)}…) 并触发浏览器下载：${downloadName}（${buf.byteLength} 字节）`;
}

// O03: 4-Column Member Asset Grant Editor
function renderMemberGrantEditor(container, me, originalMember, assetsData, devicesList, departmentsList, onSaved, onClose) {
  const isOwner = me.member.role === "owner";
  const callerActionSet = new Set(me.console_actions || []);
  const state = {
    role: originalMember.role,
    departmentId: originalMember.department_id || "",
    extra: new Set(originalMember.extra_actions || []),
    denied: new Set(originalMember.denied_actions || []),
    projects: new Set(originalMember.granted_project_ids || []),
    exportProjects: new Set(originalMember.export_authorized_project_ids || []),
    hosts: new Set(originalMember.granted_host_ids || []),
    apps: new Set(originalMember.granted_app_ids || []),
    devices: new Set(originalMember.authorized_device_ids || []),
    actionFilter: "",
    assetFilter: "",
  };

  const root = element("div");
  root.id = "member-grant-editor";
  root.className = "grant-editor";
  root.dataset.memberId = originalMember.member_id;

  const hdr = element("div");
  hdr.className = "grant-editor-header";
  const titleWrap = element("div");
  titleWrap.append(
    element("h2", `细粒度资产授权编辑器 · ${originalMember.display_name} (${originalMember.login_handle})`),
    element("p", `成员编号：${originalMember.member_id} · 状态：${originalMember.status} · 当前策略版本：v${originalMember.policy_version}`),
  );
  const roleOptions = [["viewer", "只读"], ["developer", "开发"], ["operator", "运维"], ["tester", "测试"]];
  if (isOwner) roleOptions.push(["admin", "管理员"]);
  const roleSel = select("grant_role", roleOptions);
  roleSel.id = "grant-role-select";
  roleSel.value = state.role;
  const deptOptions = [["", "未分配"], ...(departmentsList || []).map(d => [d.department_id, `${d.name} (${d.department_id})`])];
  if (state.departmentId && !deptOptions.some(([id]) => id === state.departmentId)) {
    deptOptions.push([state.departmentId, state.departmentId]);
  }
  const deptSel = select("grant_department_id", deptOptions);
  deptSel.id = "grant-department-select";
  deptSel.value = state.departmentId;
  const hdrControls = element("div");
  hdrControls.className = "controls";
  const roleLabel = element("label", "基础角色模板");
  roleLabel.append(roleSel);
  const deptLabel = element("label", "所属部门");
  deptLabel.append(deptSel);
  const closeBtn = element("button", "关闭编辑器");
  closeBtn.type = "button";
  closeBtn.className = "secondary";
  closeBtn.onclick = () => onClose();
  hdrControls.append(roleLabel, deptLabel, closeBtn);
  hdr.append(titleWrap, hdrControls);
  root.append(hdr);

  const grid = element("div");
  grid.className = "grant-grid-4col";

  const col1 = element("div");
  col1.className = "grant-col";
  col1.dataset.col = "role-defaults";
  const col2 = element("div");
  col2.className = "grant-col";
  col2.dataset.col = "action-overrides";
  const col3 = element("div");
  col3.className = "grant-col";
  col3.dataset.col = "asset-scope";
  const col4 = element("div");
  col4.className = "grant-col";
  col4.dataset.col = "effective-preview";

  grid.append(col1, col2, col3, col4);
  root.append(grid);

  // Normalize asset pools
  const projectMap = new Map();
  for (const p of (assetsData.projects || [])) {
    projectMap.set(p.asset_id, { id: p.asset_id, name: p.display_name || p.asset_id, remote_only: Boolean(p.remote_only), export_allowed: Boolean(p.export_allowed) });
  }
  for (const pid of [...state.projects, ...state.exportProjects]) {
    if (!projectMap.has(pid)) projectMap.set(pid, { id: pid, name: `${pid}（已授权）`, remote_only: false, export_allowed: false });
  }

  const hostMap = new Map();
  hostMap.set("local", { id: "local", name: "本机运行环境 (local)" });
  for (const h of (assetsData.hosts || [])) {
    const env = h.envelope || h;
    hostMap.set(env.asset_id, { id: env.asset_id, name: env.display_name || env.asset_id });
  }
  for (const hid of state.hosts) {
    if (!hostMap.has(hid)) hostMap.set(hid, { id: hid, name: `${hid}（已授权）` });
  }

  const appMap = new Map();
  for (const a of (assetsData.applications || [])) {
    const env = a.envelope || a;
    appMap.set(env.asset_id, { id: env.asset_id, name: env.display_name || env.asset_id });
  }
  for (const aid of state.apps) {
    if (!appMap.has(aid)) appMap.set(aid, { id: aid, name: `${aid}（已授权）` });
  }

  const deviceMap = new Map();
  for (const d of (devicesList || [])) {
    if (d.member_id === originalMember.member_id) {
      deviceMap.set(d.device_id, { id: d.device_id, name: `${d.device_label || d.device_id} (${d.platform_os || "device"} · ${d.status})` });
    }
  }
  for (const did of state.devices) {
    if (!deviceMap.has(did)) deviceMap.set(did, { id: did, name: `${did}（已绑定）` });
  }

  const computeEffectiveActions = () => {
    const defaults = new Set(ROLE_DEFAULT_ACTIONS[state.role] || []);
    const effective = [];
    for (const [act] of ALL_ACTIONS) {
      if (state.denied.has(act)) continue;
      if (defaults.has(act)) effective.push([act, "角色默认"]);
      else if (state.extra.has(act)) effective.push([act, "额外允许"]);
    }
    return effective;
  };

  const renderCol1 = () => {
    col1.replaceChildren();
    col1.append(element("h3", "1. 角色默认值"));
    const defaults = ROLE_DEFAULT_ACTIONS[state.role] || [];
    const callout = element("div");
    callout.className = "callout warn";
    if (state.role === "developer") {
      callout.textContent = "开发者 (developer) 默认不含 template_author_internal（创作内部模板）、project_export（项目导出）与 remote_deploy_prod（生产部署）。如需授予请在第二栏显式勾选。";
    } else if (state.role === "viewer") {
      callout.textContent = "只读 (viewer) 默认仅含 project_read_meta，不含源码读取、模板创作及运维动作。";
    } else {
      callout.textContent = `当前角色 ${ROLE_LABELS[state.role] || state.role} 共自带 ${defaults.length} 项默认动作，不会自动授予全量项目源码或默认导出权。`;
    }
    col1.append(callout);
    const list = element("div");
    list.className = "grant-scroll";
    for (const act of defaults) {
      const row = element("div");
      row.className = "action-row";
      const badge = element("span", state.denied.has(act) ? "已被显式拒绝" : "默认生效");
      badge.className = state.denied.has(act) ? "badge deny" : "badge allow";
      const top = element("div");
      top.className = "action-row-title";
      top.append(element("strong", ACTION_LABEL[act] || act), badge);
      const code = element("code", act);
      code.className = "mono";
      row.append(top, code);
      list.append(row);
    }
    col1.append(list);
  };

  const renderCol2 = () => {
    const existingSearch = col2.querySelector("#grant-action-search");
    const savedFocus = existingSearch && document.activeElement === existingSearch;
    col2.replaceChildren();
    col2.append(element("h3", "2. 额外允许 / 显式拒绝动作"));
    const search = element("input");
    search.id = "grant-action-search";
    search.placeholder = "搜索动作名称或代码（如 template_author_internal）";
    search.value = state.actionFilter;
    search.oninput = () => {
      state.actionFilter = search.value;
      renderCol2();
    };
    col2.append(search);

    const defaults = new Set(ROLE_DEFAULT_ACTIONS[state.role] || []);
    const kw = state.actionFilter.trim().toLowerCase();
    const list = element("div");
    list.className = "grant-scroll";
    for (const [act, label, highRisk] of ALL_ACTIONS) {
      if (kw && !act.toLowerCase().includes(kw) && !label.toLowerCase().includes(kw)) continue;
      const inDefault = defaults.has(act);
      const canGrant = isOwner || callerActionSet.has(act);
      const row = element("div");
      row.className = "action-row";
      row.dataset.actionKey = act;
      const top = element("div");
      top.className = "action-row-title";
      top.append(element("strong", label));
      if (highRisk) {
        const riskBadge = element("span", "高危");
        riskBadge.className = "badge warn";
        top.append(riskBadge);
      }
      const code = element("code", act);
      code.className = "mono";

      const toggles = element("div");
      toggles.className = "action-toggles";

      const extraLbl = element("label");
      const extraCb = element("input");
      extraCb.type = "checkbox";
      extraCb.dataset.grantExtra = act;
      extraCb.checked = state.extra.has(act);
      extraCb.disabled = inDefault || !canGrant;
      extraLbl.append(extraCb, element("span", inDefault ? "角色默认已含" : "额外允许"));

      const denyLbl = element("label");
      const denyCb = element("input");
      denyCb.type = "checkbox";
      denyCb.dataset.grantDeny = act;
      denyCb.checked = state.denied.has(act);
      denyLbl.append(denyCb, element("span", "显式拒绝"));

      extraCb.onchange = () => {
        if (extraCb.checked) {
          state.extra.add(act);
          state.denied.delete(act);
          denyCb.checked = false;
        } else {
          state.extra.delete(act);
        }
        renderCol1();
        renderCol4();
      };
      denyCb.onchange = () => {
        if (denyCb.checked) {
          state.denied.add(act);
          state.extra.delete(act);
          extraCb.checked = false;
        } else {
          state.denied.delete(act);
        }
        renderCol1();
        renderCol4();
      };

      toggles.append(extraLbl, denyLbl);
      row.append(top, code, toggles);
      list.append(row);
    }
    col2.append(list);
    if (savedFocus) {
      search.focus();
      search.setSelectionRange(search.value.length, search.value.length);
    }
  };

  const renderCol3 = () => {
    const existingSearch = col3.querySelector("#grant-asset-search");
    const savedFocus = existingSearch && document.activeElement === existingSearch;
    col3.replaceChildren();
    col3.append(element("h3", "3. 资产范围（按名称/编号勾选）"));
    const search = element("input");
    search.id = "grant-asset-search";
    search.placeholder = "按名称或稳定编号搜索项目、主机、应用、设备";
    search.value = state.assetFilter;
    search.oninput = () => {
      state.assetFilter = search.value;
      renderCol3();
    };
    col3.append(search);

    const kw = state.assetFilter.trim().toLowerCase();
    const matches = item => !kw || item.name.toLowerCase().includes(kw) || item.id.toLowerCase().includes(kw);

    const scroll = element("div");
    scroll.className = "grant-scroll";

    // 3a. Projects (+ per-project export authorization!)
    const projHeading = element("h4", `项目 (${state.projects.size} 已选 · 导出 ${state.exportProjects.size} 已选)`);
    scroll.append(projHeading);
    const updateProjHeading = () => {
      projHeading.textContent = `项目 (${state.projects.size} 已选 · 导出 ${state.exportProjects.size} 已选)`;
    };
    const matchedProjects = [...projectMap.values()].filter(matches);
    if (!matchedProjects.length) scroll.append(element("small", "无匹配项目"));
    for (const p of matchedProjects) {
      const box = element("div");
      box.className = "asset-item";
      const top = element("div");
      top.className = "asset-item-top";
      const allowLbl = element("label");
      const allowCb = element("input");
      allowCb.type = "checkbox";
      allowCb.dataset.grantProject = p.id;
      allowCb.checked = state.projects.has(p.id);
      allowLbl.append(allowCb, element("strong", p.name));
      const idCode = element("code", p.id);
      idCode.className = "mono";
      top.append(allowLbl, idCode);

      const expLbl = element("label");
      const expCb = element("input");
      expCb.type = "checkbox";
      expCb.dataset.grantExportProject = p.id;
      expCb.checked = state.exportProjects.has(p.id);
      expCb.disabled = p.remote_only;
      expLbl.append(expCb, element("span", p.remote_only ? "仅远程项目（禁止导出）" : "独立允许导出此项目"));

      allowCb.onchange = () => {
        if (allowCb.checked) state.projects.add(p.id);
        else {
          state.projects.delete(p.id);
          state.exportProjects.delete(p.id);
          expCb.checked = false;
        }
        updateProjHeading();
        renderCol4();
      };
      expCb.onchange = () => {
        if (expCb.checked) {
          state.projects.add(p.id);
          state.exportProjects.add(p.id);
          allowCb.checked = true;
        } else {
          state.exportProjects.delete(p.id);
        }
        updateProjHeading();
        renderCol4();
      };
      box.append(top, expLbl);
      scroll.append(box);
    }

    // 3b. Hosts
    scroll.append(element("h4", `主机 (${state.hosts.size} 已选)`));
    const matchedHosts = [...hostMap.values()].filter(matches);
    for (const h of matchedHosts) {
      const box = element("div");
      box.className = "asset-item";
      const top = element("div");
      top.className = "asset-item-top";
      const lbl = element("label");
      const cb = element("input");
      cb.type = "checkbox";
      cb.dataset.grantHost = h.id;
      cb.checked = state.hosts.has(h.id);
      cb.onchange = () => {
        if (cb.checked) state.hosts.add(h.id);
        else state.hosts.delete(h.id);
        renderCol4();
      };
      lbl.append(cb, element("span", h.name));
      const idCode = element("code", h.id);
      idCode.className = "mono";
      top.append(lbl, idCode);
      box.append(top);
      scroll.append(box);
    }

    // 3c. Applications
    scroll.append(element("h4", `应用 (${state.apps.size} 已选)`));
    const matchedApps = [...appMap.values()].filter(matches);
    if (!matchedApps.length) scroll.append(element("small", "无匹配应用"));
    for (const a of matchedApps) {
      const box = element("div");
      box.className = "asset-item";
      const top = element("div");
      top.className = "asset-item-top";
      const lbl = element("label");
      const cb = element("input");
      cb.type = "checkbox";
      cb.dataset.grantApp = a.id;
      cb.checked = state.apps.has(a.id);
      cb.onchange = () => {
        if (cb.checked) state.apps.add(a.id);
        else state.apps.delete(a.id);
        renderCol4();
      };
      lbl.append(cb, element("span", a.name));
      const idCode = element("code", a.id);
      idCode.className = "mono";
      top.append(lbl, idCode);
      box.append(top);
      scroll.append(box);
    }

    // 3d. Devices
    scroll.append(element("h4", `授权设备 (${state.devices.size ? `${state.devices.size} 台白名单` : "留空 = 该成员全部活跃设备"})`));
    const matchedDevs = [...deviceMap.values()].filter(matches);
    if (!matchedDevs.length) scroll.append(element("small", "该成员暂无已登记设备"));
    for (const d of matchedDevs) {
      const box = element("div");
      box.className = "asset-item";
      const top = element("div");
      top.className = "asset-item-top";
      const lbl = element("label");
      const cb = element("input");
      cb.type = "checkbox";
      cb.dataset.grantDevice = d.id;
      cb.checked = state.devices.has(d.id);
      cb.onchange = () => {
        if (cb.checked) state.devices.add(d.id);
        else state.devices.delete(d.id);
        renderCol4();
      };
      lbl.append(cb, element("span", d.name));
      const idCode = element("code", d.id);
      idCode.className = "mono";
      top.append(lbl, idCode);
      box.append(top);
      scroll.append(box);
    }

    col3.append(scroll);
    if (savedFocus) {
      search.focus();
      search.setSelectionRange(search.value.length, search.value.length);
    }
  };

  let reasonValue = "";
  const computeDiffs = () => {
    const diffs = [];
    if (state.role !== originalMember.role) {
      diffs.push(["-", `角色：${originalMember.role}`]);
      diffs.push(["+", `角色：${state.role}`]);
    }
    const origDept = originalMember.department_id || "";
    if (state.departmentId !== origDept) {
      diffs.push(["-", `部门：${origDept || "未分配"}`]);
      diffs.push(["+", `部门：${state.departmentId || "未分配"}`]);
    }
    const diffSet = (label, prevArr, nextSet) => {
      const prev = new Set(prevArr || []);
      for (const v of nextSet) if (!prev.has(v)) diffs.push(["+", `${label}：${v}`]);
      for (const v of prev) if (!nextSet.has(v)) diffs.push(["-", `${label}：${v}`]);
    };
    diffSet("额外允许", originalMember.extra_actions, state.extra);
    diffSet("显式拒绝", originalMember.denied_actions, state.denied);
    diffSet("项目范围", originalMember.granted_project_ids, state.projects);
    diffSet("项目导出", originalMember.export_authorized_project_ids, state.exportProjects);
    diffSet("主机范围", originalMember.granted_host_ids, state.hosts);
    diffSet("应用范围", originalMember.granted_app_ids, state.apps);
    diffSet("设备白名单", originalMember.authorized_device_ids, state.devices);
    return diffs;
  };

  const renderCol4 = () => {
    const prevTa = col4.querySelector("#grant-reason-input");
    if (prevTa) reasonValue = prevTa.value;
    col4.replaceChildren();
    col4.append(element("h3", "4. 生效权限预览与变更对比"));

    const effective = computeEffectiveActions();
    const effWrap = element("div");
    effWrap.className = "callout ok";
    effWrap.append(element("strong", `当前生效动作 (${effective.length}) · 显式拒绝 (${state.denied.size})`));
    const effBadges = element("div");
    for (const [act, src] of effective) {
      const b = element("span", `${act} (${src})`);
      b.className = src === "额外允许" ? "badge warn" : "badge allow";
      effBadges.append(b);
    }
    for (const act of state.denied) {
      const b = element("span", `拒绝:${act}`);
      b.className = "badge deny";
      effBadges.append(b);
    }
    effWrap.append(effBadges);
    col4.append(effWrap);

    const scopeSummary = element("div");
    scopeSummary.className = "callout";
    scopeSummary.textContent = `资产范围：项目 ${state.projects.size}（导出 ${state.exportProjects.size}）· 主机 ${state.hosts.size} · 应用 ${state.apps.size} · 设备 ${state.devices.size || "不限"}`;
    col4.append(scopeSummary);

    const diffs = computeDiffs();
    col4.append(element("h4", `提交前变更对比 (${diffs.length} 项变更)`));
    const diffUl = element("ul");
    diffUl.className = "diff-list";
    diffUl.id = "grant-diff-list";
    if (!diffs.length) {
      diffUl.append(element("li", "尚未产生与当前生效策略的差异"));
    } else {
      for (const [sign, text] of diffs) {
        const li = element("li", `${sign} ${text}`);
        li.className = sign === "+" ? "diff-add" : "diff-rem";
        diffUl.append(li);
      }
    }
    col4.append(diffUl);

    const verNote = element("p", `并发版本校验：expected_policy_version = v${originalMember.policy_version}`);
    verNote.className = "subtitle";
    col4.append(verNote);

    const reasonLbl = element("label", "变更原因（必填，写入组织不可变审计）");
    const reasonTa = element("textarea");
    reasonTa.id = "grant-reason-input";
    reasonTa.required = true;
    reasonTa.placeholder = "例如：审批单 #2026-042 授予内部模板创作权与指定项目范围";
    reasonTa.value = reasonValue;
    reasonTa.oninput = () => { reasonValue = reasonTa.value; };
    reasonLbl.append(reasonTa);
    col4.append(reasonLbl);

    const saveBtn = button("保存并回读验证", async () => {
      const cleanReason = String(reasonTa.value || "").trim();
      if (!cleanReason) throw new Error("请填写本次权限变更的原因");
      const payload = {
        role: state.role,
        department_id: state.departmentId || null,
        extra_actions: [...state.extra],
        denied_actions: [...state.denied],
        granted_project_ids: [...state.projects],
        export_authorized_project_ids: [...state.exportProjects],
        granted_host_ids: [...state.hosts],
        granted_app_ids: [...state.apps],
        authorized_device_ids: [...state.devices],
        expected_policy_version: originalMember.policy_version,
        reason: cleanReason,
      };
      await api(`members/${encodeURIComponent(originalMember.member_id)}/grants`, payload, "PUT");
      // O03: Mandatory read-back verification after save!
      const verified = await api(`members/${encodeURIComponent(originalMember.member_id)}`);
      const m = verified.member;
      if (!m || m.policy_version <= originalMember.policy_version) {
        throw new Error("权限保存后回读校验失败：策略版本未递增，请人工核查");
      }
      await onSaved(m);
      return `已保存 ${m.display_name} 的授权并通过服务端回读验证（策略版本 v${m.policy_version}）。`;
    });
    saveBtn.id = "grant-save-btn";
    col4.append(saveBtn);
  };

  roleSel.onchange = () => {
    state.role = roleSel.value;
    const defaults = new Set(ROLE_DEFAULT_ACTIONS[state.role] || []);
    for (const act of [...state.extra]) {
      if (defaults.has(act)) state.extra.delete(act);
    }
    renderCol1();
    renderCol2();
    renderCol4();
  };
  deptSel.onchange = () => {
    state.departmentId = deptSel.value;
    renderCol4();
  };

  renderCol1();
  renderCol2();
  renderCol3();
  renderCol4();
  container.append(root);
}

const tabs = [
  ["members", "成员与授权", "member_and_device_manage", { display_name: "成员", login_handle: "账号", department_id: "部门", role: "角色", status: "状态", policy_version: "策略版本" }],
  ["departments", "部门", "member_and_device_manage", { name: "部门", department_id: "编号" }],
  ["devices", "设备", "member_and_device_manage", { device_label: "设备", device_id: "设备编号", member_id: "成员编号", platform_os: "平台", local_exec_authorized: "允许本机运行", offline_lease_allowed: "允许离线租约", status: "状态" }],
  ["projects", "资产与项目", "project_read_meta", { asset_type: "类型", display_name: "名称", asset_id: "编号", host_or_version: "主机/版本", remote_only: "仅远程", export_allowed: "允许导出" }],
  ["templates", "组织模板审核与策略", "template_use_org_private", { name: "模板", published_version: "已发布版", latest_version: "最新修订", visibility: "可见范围", review_status: "审核状态" }],
  ["git-governance", "Git 治理与 Gitea", "git_manage", { repo_name: "仓库名称", platform: "平台", provider_kind: "来源", default_branch: "默认分支", protected_branches: "受保护分支", require_merge_approval: "合并审批", remote_url: "仓库地址" }],
  ["cf-tunnels", "CF 与隧道授权", "tunnel_manage", { zone_domain: "域名区域", subject_type: "主体类型", subject_id: "主体编号", allowed_subdomains: "允许子域名", tunnel_name: "隧道名称", status: "状态" }],
  ["revocations", "撤权进度", "audit_read", { member_id: "成员", target_device_id: "目标设备", state: "总状态", device_progress: "设备回执与移交", updated_at: "更新时间" }],
  ["backups", "备份与灾备恢复集", "audit_read", { backup_id: "备份", created_at: "时间", size_bytes: "字节", sha256: "SHA-256" }],
  ["backup-escrow", "备份与存储归属", "audit_read", { backup_id: "备份编号", created_by_member_id: "创建成员", owner_org_id: "归属组织", target_provider: "存储", remote_object_key: "对象路径", size_bytes: "字节", ownership_retained: "离职留存", status: "状态" }],
  ["vault", "加密保险库", "policy_configure", { secret_id: "凭据编号", scope_kind: "作用域", target_id: "目标编号", label: "标签", auth_kind: "认证方式", host_key_sha256: "主机指纹 Pin", created_by: "创建人", updated_at: "更新时间" }],
  ["host-grants", "主机与堡垒机授权", "policy_configure", { grant_id: "授权编号", subject_type: "主体类型", subject_id: "主体编号", host_id: "主机编号", allowed_actions: "允许操作", allowed_port_ranges: "允许端口段", allowed_domains: "允许域名", status: "状态", updated_at: "更新时间" }],
  ["mcp-gateway", "MCP 网关与授权", "policy_configure", { conn_id: "连接编号", platform_id: "平台", display_name: "显示名称", transport_mode: "传输方式", endpoint_url: "网关地址", vault_secret_id: "凭据编号", status: "状态", updated_at: "更新时间" }],
  ["audit-logs", "审计", "audit_read", { seq: "序号", created_at: "时间", actor_display: "操作人", category: "类别", action: "操作", target_id: "对象", outcome: "结果", detail: "详情" }],
  ["policy", "策略与节点授权", "policy_configure", {}],
];

async function refresh(requested = current, opts = {}) {
  for (const selector of ["nav", "#rows", "#actions", "#title", "#identity", "#section-subtitle"]) {
    $(selector).replaceChildren();
  }
  $("#section-subtitle").hidden = true;
  const me = await api("auth/me");
  const can = action => me.console_actions.includes(action);
  const restricted = me.license_state === "expired_restricted";
  const owner = me.member.role === "owner";
  const isAdminOrOwner = owner || me.member.role === "admin";
  const available = tabs.filter(([id, , permission]) => can(permission)
    || (id === "templates" && (can("template_author_internal") || can("template_approve_internal")))
    || (id === "git-governance" && (can("git_manage") || can("policy_configure")))
    || (id === "cf-tunnels" && (can("tunnel_manage") || can("policy_configure")))
    || (id === "backups" && (can("backup_create") || can("backup_restore")))
    || (id === "backup-escrow" && (can("audit_read") || can("backup_create")))
    || (id === "vault" && can("host_manage"))
    || (id === "host-grants" && (can("host_manage") || can("bastion_use")))
    || (id === "mcp-gateway" && (can("host_manage") || can("mcp_gateway_use")))
    || (id === "policy" && can("license_renew")));
  $("#identity").textContent = `${me.organization_id} · ${me.member.display_name} · ${me.member.role}`;
  const tab = available.find(([key]) => key === requested) || available[0];
  if (!tab) return "当前账号没有可查看的管理功能。";
  const [key, title, , columns] = tab;
  current = key;
  const canonicalHash = (opts.rawHash === "license" && key === "policy")
    ? "license"
    : (TAB_TO_HASH[key] || key);
  setHashQuietly(canonicalHash);

  for (const [id, name] of available) {
    const link = button(name, () => refresh(id));
    link.dataset.tab = id;
    if (id === key) link.setAttribute("aria-current", "page");
    $("nav").append(link);
  }
  $("#title").textContent = title;

  const roles = [["viewer", "只读"], ["developer", "开发"], ["operator", "运维"], ["tester", "测试"]];
  if (owner) roles.push(["admin", "管理员"]);
  const reload = async (path, body, method) => {
    await api(path, body, method);
    return refresh();
  };

  if (key === "policy") {
    $("#section-subtitle").textContent = "纯节点授权模式（node_only）：官网仅按组织后台节点授权，不限制也不售卖成员席位；组织所有者可按需设置本地内部成员软上限。";
    $("#section-subtitle").hidden = false;
    if (can("policy_configure") && !restricted) {
      const allowedSel = select("offline_allowed", [["true", "允许短期离线"], ["false", "禁止离线"]]);
      allowedSel.value = me.offline_allowed ? "true" : "false";
      const ttlInput = element("input");
      ttlInput.type = "number";
      ttlInput.min = "0";
      ttlInput.max = "168";
      ttlInput.required = true;
      ttlInput.value = String(me.offline_lease_ttl_hours ?? 72);
      actionForm("offline-policy", [
        ["offline_allowed", "离线策略", allowedSel],
        ["offline_lease_ttl_hours", "离线租约有效期（小时，0-168）", ttlInput],
      ], "保存离线策略", async body => {
        await api("policy/offline", {
          offline_allowed: body.offline_allowed === "true",
          offline_lease_ttl_hours: Number(body.offline_lease_ttl_hours),
        });
        return refresh("policy");
      });
    }
    if (owner && can("policy_configure") && !restricted) {
      const capInput = element("input");
      capInput.type = "number";
      capInput.min = "1";
      capInput.placeholder = "留空表示不限（本地管理软上限，非官网计费）";
      capInput.value = me.internal_member_soft_cap != null ? String(me.internal_member_soft_cap) : "";
      actionForm("member-soft-cap-form", [
        ["internal_member_soft_cap", "本组织内部成员软上限（可选，留空不限）", capInput, true],
      ], "保存本地人数策略", async body => {
        const raw = String(body.internal_member_soft_cap || "").trim();
        const cap = raw ? Number(raw) : null;
        await api("policy/member-cap", { internal_member_soft_cap: cap }, "PUT");
        return refresh("policy");
      });
    }
    let renewForm = null;
    if (can("license_renew")) {
      const licInput = element("textarea");
      licInput.required = true;
      licInput.placeholder = '{"payload":{...},"issuer_public_key_b64":"...","signature_b64":"..."}';
      renewForm = actionForm("license-renew", [
        ["signed_license", "签名节点许可证 JSON（续费）", licInput],
      ], "导入续费节点许可证", async body => {
        let parsed;
        try {
          parsed = JSON.parse(body.signed_license);
        } catch {
          throw new Error("许可证 JSON 格式无效");
        }
        await api("license/renew", { signed_license: parsed });
        return refresh("policy", { rawHash: opts.rawHash });
      });
      if (opts.rawHash === "license") {
        renewForm.classList.add("highlight-ring");
      }
    }
    const grid = element("div");
    grid.className = "card-grid";
    const cards = [
      ["实例编号", me.org_instance_id],
      ["组织名称 / 编号", `${me.organization_name || "—"} (${me.organization_id})`],
      ["授权计费模式", "纯节点授权 (node_only · 不限组织成员数)"],
      ["实例授权状态", me.license_state],
      ["当前许可证编号", me.license_id || "—"],
      ["授权到期时间", me.license_expires_at || "—"],
      ["云端连通状态", me.cloud_unreachable ? "失联宽限中" : "正常"],
      ["当前活跃成员数", `${me.active_members_count ?? 0}（内部软上限：${me.internal_member_soft_cap ?? "未设置 / 不限"}）`],
      ["组织模板上限", `${me.max_template_bytes ?? 2147483648} 字节 (${me.storage_backend || "org_server"})`],
      ["成员个人备份至组织存储", me.member_backup_enabled !== false ? "已开启" : "已关闭"],
      ["离线工作策略", me.offline_allowed ? `允许（${me.offline_lease_ttl_hours} 小时）` : "已禁用"],
      ["策略版本", String(me.policy_version)],
      ["组织实例公钥", me.org_public_key_b64 || "—"],
    ];
    if (me.legacy_license_seat_limit != null) {
      cards.push(["历史证书兼容记录（只读验真，不限人数）", String(me.legacy_license_seat_limit)]);
    }
    for (const [label, value] of cards) {
      const card = element("div");
      card.className = "kv-card";
      card.append(element("small", label), element("strong", value));
      grid.append(card);
    }
    $("#rows").append(grid);
    return restricted ? "授权受限，请导入有效续费节点许可证。已有业务继续运行。" : "策略与节点授权状态已加载";
  }

  if (key === "projects") {
    const assetData = await api("assets");
    const creatableTypes = [];
    if (can("project_create")) creatableTypes.push(["project", "项目 (project)"]);
    if (can("app_operate")) creatableTypes.push(["application", "应用 (application)"]);
    if (can("remote_deploy_staging") || can("app_operate")) creatableTypes.push(["deployment", "部署 (deployment)"]);
    if (can("host_manage")) creatableTypes.push(["host_server", "主机 (host_server)"]);
    if (!restricted && creatableTypes.length > 0) {
      const typeSel = select("asset_type", creatableTypes);
      const remoteSel = select("remote_only", [["false", "否"], ["true", "是（仅远程）"]]);
      const exportSel = select("export_allowed", [["false", "否（默认禁止）"], ["true", "允许导出"]]);
      const hostInput = element("input");
      hostInput.placeholder = "部署必填 host_id，其他可选";
      const metaInput = element("input");
      metaInput.placeholder = "可选 JSON 或说明";
      actionForm("asset-form", [
        ["asset_type", "资产类型", typeSel],
        ["display_name", "资产名称"],
        ["host_id", "关联主机编号", hostInput, true],
        ["remote_only", "仅远程", remoteSel],
        ["export_allowed", "导出权限", exportSel],
        ["metadata_note", "元数据备注", metaInput, true],
      ], "登记资产", async body => {
        let metadata = {};
        if (body.metadata_note && body.metadata_note.trim()) {
          try {
            const parsed = JSON.parse(body.metadata_note);
            metadata = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : { note: body.metadata_note.trim() };
          } catch {
            metadata = { note: body.metadata_note.trim() };
          }
        }
        await api("assets", {
          asset_type: body.asset_type,
          display_name: body.display_name,
          host_id: body.host_id?.trim() || undefined,
          remote_only: body.remote_only === "true",
          export_allowed: body.export_allowed === "true",
          metadata,
        });
        return refresh("projects");
      });
    }
    const summary = element("div");
    summary.className = "summary-bar";
    for (const text of [
      `项目 ${assetData.projects.length}`,
      `应用 ${assetData.applications.length}`,
      `部署 ${assetData.deployments.length}`,
      `主机 ${assetData.hosts.length}`,
      `模板 ${assetData.templates.length}`,
    ]) {
      const badge = element("span", text);
      badge.className = "badge";
      summary.append(badge);
    }
    $("#rows").append(summary);

    const items = assetData.assets || [];
    const table = element("table");
    const head = table.createTHead().insertRow();
    for (const label of [...Object.values(columns), "元数据"]) head.append(element("th", label));
    const tbody = table.createTBody();
    for (const item of items) {
      const row = tbody.insertRow();
      const hostOrVer = item.host_id || item.metadata?.latest_version || "—";
      const values = [
        item.asset_type,
        item.display_name,
        item.asset_id,
        hostOrVer,
        item.remote_only ? "是" : "否",
        item.export_allowed ? "是" : "否",
        Object.keys(item.metadata || {}).length ? JSON.stringify(item.metadata) : "—",
      ];
      for (const val of values) row.insertCell().textContent = val;
    }
    $("#rows").append(items.length ? table : element("p", "暂无可见资产"));
    return restricted ? "授权受限，不能新增或变更资产。已有业务继续运行。" : `共 ${items.length} 条可见资产`;
  }

  if (key === "vault") {
    $("#section-subtitle").textContent = "只写加密凭据库（ChaCha20-Poly1305）：仅保存密文与元数据摘要，任何管理员或成员均无法回读明文。";
    $("#section-subtitle").hidden = false;
    if (!restricted) {
      const scopeSel = select("scope_kind", [
        ["host_ssh", "主机 SSH (host_ssh)"],
        ["mcp_platform", "MCP 平台 (mcp_platform)"],
        ["git_platform", "Git 平台 (git_platform)"],
        ["storage_s3", "S3/对象存储 (storage_s3)"],
        ["cf_tunnel", "Cloudflare Tunnel (cf_tunnel)"],
        ["byo_model", "BYO 模型 (byo_model)"],
      ]);
      const authSel = select("auth_kind", [
        ["ssh_privkey", "SSH 私钥 (ssh_privkey)"],
        ["ssh_password", "SSH 密码 (ssh_password)"],
      ]);
      const targetInput = element("input");
      targetInput.placeholder = "例如 host_prod / org_minio / feishu_mcp";
      const labelInput = element("input");
      labelInput.placeholder = "例如 生产节点 s5 / 组织 S3 存储";

      // host_ssh fields
      const fpInput = element("input");
      fpInput.placeholder = "host_ssh 必填: SHA256:...";
      const sshHostInput = element("input");
      sshHostInput.placeholder = "可选：SSH 地址/域名（host_ssh）";
      const sshPortInput = element("input");
      sshPortInput.type = "number";
      sshPortInput.min = "1";
      sshPortInput.max = "65535";
      sshPortInput.placeholder = "22";
      const sshUserInput = element("input");
      sshUserInput.placeholder = "root";
      const passInput = element("input");
      passInput.type = "password";
      passInput.autocomplete = "new-password";
      passInput.placeholder = "可选：SSH 私钥口令";

      // storage_s3 fields
      const s3EndpointInput = element("input");
      s3EndpointInput.placeholder = "例如 https://s3.example.com 或 http://127.0.0.1:9000";
      const s3RegionInput = element("input");
      s3RegionInput.value = "us-east-1";
      s3RegionInput.defaultValue = "us-east-1";
      const s3BucketInput = element("input");
      s3BucketInput.placeholder = "例如 org-backups";
      const s3PrefixInput = element("input");
      s3PrefixInput.placeholder = "可选对象前缀，例如 fade-org";
      const s3AddrStyleSel = select("s3_addressing_style", [
        ["path_style", "Path Style (path_style · MinIO/自建推荐)"],
        ["virtual_hosted", "Virtual Hosted (virtual_hosted)"],
      ]);
      const s3AkInput = element("input");
      s3AkInput.placeholder = "Access Key ID（同时写入元数据摘要与密文域）";

      // cf_tunnel fields
      const cfAccountInput = element("input");
      cfAccountInput.placeholder = "Cloudflare Account ID";
      const cfTunnelInput = element("input");
      cfTunnelInput.placeholder = "Cloudflare Tunnel ID";
      const cfZoneInput = element("input");
      cfZoneInput.placeholder = "可选：Cloudflare Zone ID";
      const cfApiBaseInput = element("input");
      cfApiBaseInput.placeholder = "可选：自定义 CF API 地址（默认 https://api.cloudflare.com/client/v4）";

      // mcp_platform fields
      const mcpHeaderNameInput = element("input");
      mcpHeaderNameInput.value = "x-api-key";
      mcpHeaderNameInput.defaultValue = "x-api-key";
      mcpHeaderNameInput.placeholder = "默认 x-api-key";

      // git_platform / byo_model fields
      const baseUrlInput = element("input");
      baseUrlInput.placeholder = "可选：平台或模型 API Base URL";

      const secretInput = element("textarea");
      secretInput.required = true;
      secretInput.dataset.secret = "1";
      secretInput.placeholder = "粘贴 SSH 私钥 PEM、SSH 密码、S3 Secret Access Key 或平台 Token（提交后立即清空，绝不明文回显）";

      const vaultForm = actionForm("vault-secret-form", [
        ["scope_kind", "作用域", scopeSel],
        ["target_id", "目标编号", targetInput],
        ["label", "显示标签", labelInput, true],
        ["auth_kind", "凭据类型", authSel],
        ["host_key_sha256", "SSH 主机指纹 Pin", fpInput, true],
        ["ssh_host", "SSH 主机地址", sshHostInput, true],
        ["ssh_port", "SSH 端口", sshPortInput, true],
        ["ssh_user", "SSH 用户名", sshUserInput, true],
        ["s3_endpoint", "S3 Endpoint URL", s3EndpointInput, true],
        ["s3_region", "S3 Region", s3RegionInput, true],
        ["s3_bucket", "S3 Bucket", s3BucketInput, true],
        ["s3_prefix", "S3 前缀 (可选)", s3PrefixInput, true],
        ["s3_addressing_style", "S3 寻址风格", s3AddrStyleSel, true],
        ["s3_access_key_id", "S3 Access Key ID", s3AkInput, true],
        ["cf_account_id", "CF Account ID", cfAccountInput, true],
        ["cf_tunnel_id", "CF Tunnel ID", cfTunnelInput, true],
        ["cf_zone_id", "CF Zone ID (可选)", cfZoneInput, true],
        ["cf_api_base_url", "CF API Base URL (可选)", cfApiBaseInput, true],
        ["header_name", "API Key 请求头名称", mcpHeaderNameInput, true],
        ["base_url", "平台/模型 Base URL (可选)", baseUrlInput, true],
        ["secret_value", "凭据明文 / Secret Key（加密写入，不可回读）", secretInput],
        ["ssh_passphrase", "私钥口令（可选）", passInput, true],
      ], "加密写入 / 轮换凭据", async body => {
        const scope = body.scope_kind;
        const secretFields = {};
        const metadata = {};
        if (body.label?.trim()) metadata.label = body.label.trim();

        if (scope === "host_ssh") {
          const ak = body.auth_kind === "ssh_password" ? "ssh_password" : "ssh_privkey";
          metadata.auth_kind = ak;
          if (ak === "ssh_password") secretFields.ssh_password = body.secret_value;
          else secretFields.ssh_privkey = body.secret_value;
          if (body.ssh_passphrase) secretFields.ssh_passphrase = body.ssh_passphrase;
          if (body.host_key_sha256?.trim()) metadata.host_key_sha256 = body.host_key_sha256.trim();
          if (body.ssh_host?.trim()) metadata.host = body.ssh_host.trim();
          if (body.ssh_port?.trim()) metadata.port = body.ssh_port.trim();
          if (body.ssh_user?.trim()) metadata.username = body.ssh_user.trim();
        } else if (scope === "storage_s3") {
          const ep = String(body.s3_endpoint || "").trim();
          const bkt = String(body.s3_bucket || "").trim();
          const akId = String(body.s3_access_key_id || "").trim();
          if (!ep || !bkt || !akId) {
            throw new Error("storage_s3 凭据必须填写 S3 Endpoint、Bucket 与 Access Key ID");
          }
          metadata.auth_kind = "s3_access_key";
          metadata.endpoint = ep;
          metadata.region = String(body.s3_region || "").trim() || "us-east-1";
          metadata.bucket = bkt;
          if (body.s3_prefix?.trim()) metadata.prefix = body.s3_prefix.trim();
          metadata.addressing_style = body.s3_addressing_style === "virtual_hosted" ? "virtual_hosted" : "path_style";
          metadata.access_key_id = akId;
          secretFields.access_key_id = akId;
          secretFields.secret_access_key = body.secret_value;
          secretFields.api_token = body.secret_value;
        } else if (scope === "cf_tunnel") {
          metadata.auth_kind = "api_token";
          if (body.cf_account_id?.trim()) metadata.account_id = body.cf_account_id.trim();
          if (body.cf_tunnel_id?.trim()) metadata.tunnel_id = body.cf_tunnel_id.trim();
          if (body.cf_zone_id?.trim()) metadata.zone_id = body.cf_zone_id.trim();
          if (body.cf_api_base_url?.trim()) metadata.api_base_url = body.cf_api_base_url.trim();
          secretFields.api_token = body.secret_value;
        } else if (scope === "mcp_platform") {
          const ak = body.auth_kind === "api_key" ? "api_key" : "api_token";
          metadata.auth_kind = ak;
          const hdrName = String(body.header_name || "").trim() || "x-api-key";
          if (ak === "api_key") {
            metadata.header_name = hdrName;
            secretFields.api_key = body.secret_value;
          } else {
            if (body.header_name?.trim()) metadata.header_name = hdrName;
            secretFields.api_token = body.secret_value;
            secretFields.bearer_token = body.secret_value;
          }
        } else {
          // git_platform / byo_model
          metadata.auth_kind = "api_token";
          if (body.base_url?.trim()) metadata.base_url = body.base_url.trim();
          secretFields.api_token = body.secret_value;
        }

        await api("vault/secrets", {
          scope_kind: scope,
          target_id: body.target_id.trim(),
          secret_fields: secretFields,
          metadata,
        });
        vaultForm.reset();
        syncVaultScopeInputs();
        await refresh("vault");
        return "凭据已使用 ChaCha20-Poly1305 加密写入组织保险库。";
      });

      const setAuthOptions = (opts, keepVal) => {
        authSel.replaceChildren();
        for (const [v, l] of opts) authSel.add(new Option(l, v));
        if (opts.some(([v]) => v === keepVal)) authSel.value = keepVal;
      };
      const toggleVaultField = (ctrl, visible, req = false) => {
        const lbl = ctrl.closest("label");
        if (lbl) lbl.hidden = !visible;
        ctrl.disabled = !visible;
        ctrl.required = visible && req;
      };
      const syncVaultScopeInputs = () => {
        const sc = scopeSel.value;
        const prevAuth = authSel.value;
        if (sc === "host_ssh") {
          setAuthOptions([["ssh_privkey", "SSH 私钥 (ssh_privkey)"], ["ssh_password", "SSH 密码 (ssh_password)"]], prevAuth);
          toggleVaultField(authSel, true);
        } else if (sc === "mcp_platform") {
          setAuthOptions([["api_token", "Bearer Token (api_token)"], ["api_key", "API Key Header (api_key)"]], prevAuth);
          toggleVaultField(authSel, true);
        } else {
          setAuthOptions([["api_token", "API Token / Secret"]], "api_token");
          toggleVaultField(authSel, false);
        }

        const isSsh = sc === "host_ssh";
        toggleVaultField(fpInput, isSsh, true);
        toggleVaultField(sshHostInput, isSsh);
        toggleVaultField(sshPortInput, isSsh);
        toggleVaultField(sshUserInput, isSsh);
        toggleVaultField(passInput, isSsh && authSel.value !== "ssh_password");

        const isS3 = sc === "storage_s3";
        toggleVaultField(s3EndpointInput, isS3, true);
        toggleVaultField(s3RegionInput, isS3);
        toggleVaultField(s3BucketInput, isS3, true);
        toggleVaultField(s3PrefixInput, isS3);
        toggleVaultField(s3AddrStyleSel, isS3);
        toggleVaultField(s3AkInput, isS3, true);

        const isCf = sc === "cf_tunnel";
        toggleVaultField(cfAccountInput, isCf);
        toggleVaultField(cfTunnelInput, isCf);
        toggleVaultField(cfZoneInput, isCf);
        toggleVaultField(cfApiBaseInput, isCf);

        const isMcp = sc === "mcp_platform";
        toggleVaultField(mcpHeaderNameInput, isMcp && authSel.value === "api_key");

        const hasBaseUrl = sc === "git_platform" || sc === "byo_model";
        toggleVaultField(baseUrlInput, hasBaseUrl);
      };
      scopeSel.onchange = syncVaultScopeInputs;
      authSel.onchange = syncVaultScopeInputs;
      syncVaultScopeInputs();
    }

    const vaultData = await api("vault/secrets");
    const items = vaultData.secret_details || vaultData.secrets || [];
    const table = element("table");
    table.id = "vault-secrets-table";
    const head = table.createTHead().insertRow();
    for (const label of [...Object.values(columns), "操作"]) head.append(element("th", label));
    const tbody = table.createTBody();
    for (const item of items) {
      const row = tbody.insertRow();
      for (const name of Object.keys(columns)) {
        row.insertCell().textContent = item[name] ?? "—";
      }
      const actions = element("div");
      actions.className = "controls";
      if (isAdminOrOwner && !restricted) {
        actions.append(button("删除", async () => {
          if (!confirm(`确认从组织保险库删除凭据 ${item.target_id} (${item.secret_id})？`)) return "已取消。";
          await api(`vault/secrets/${encodeURIComponent(item.secret_id)}`, undefined, "DELETE");
          return refresh("vault");
        }, true));
      }
      row.insertCell().append(actions);
    }
    $("#rows").append(items.length ? table : element("p", "保险库暂无已配置凭据"));
    return restricted ? "授权受限，不可修改保险库凭据。" : `已配置 ${items.length} 条加密凭据（仅显示元数据，永不返回明文）`;
  }

  if (key === "host-grants") {
    $("#section-subtitle").textContent = "按成员或部门授予主机堡垒机访问权限、允许端口段与域名，撤销后立即生效并全量审计。";
    $("#section-subtitle").hidden = false;
    if (isAdminOrOwner && can("policy_configure") && !restricted) {
      const subjTypeSel = select("subject_type", [["member", "成员 (member)"], ["department", "部门 (department)"]]);
      const subjInput = element("input");
      subjInput.placeholder = "mem_... 或 dept_...";
      const hostInput = element("input");
      hostInput.placeholder = "例如 host_prod 或 *";
      const actInput = element("input");
      actInput.defaultValue = "probe,exec,deploy,logs,tunnel";
      actInput.value = "probe,exec,deploy,logs,tunnel";
      const portsInput = element("input");
      portsInput.placeholder = "可选，如 8000-8999,443";
      const domainsInput = element("input");
      domainsInput.placeholder = "可选，如 *.internal.example";
      actionForm("host-grant-form", [
        ["subject_type", "主体类型", subjTypeSel],
        ["subject_id", "主体编号", subjInput],
        ["host_id", "主机编号", hostInput],
        ["allowed_actions", "允许动作（逗号分隔）", actInput],
        ["allowed_port_ranges", "允许端口段（逗号分隔）", portsInput, true],
        ["allowed_domains", "允许域名（逗号分隔）", domainsInput, true],
      ], "授予主机权限", async body => {
        const splitCsv = raw => (raw || "").split(",").map(s => s.trim()).filter(Boolean);
        await api("bastion/grants", {
          subject_type: body.subject_type,
          subject_id: body.subject_id.trim(),
          host_id: body.host_id.trim(),
          allowed_actions: splitCsv(body.allowed_actions),
          allowed_port_ranges: splitCsv(body.allowed_port_ranges),
          allowed_domains: splitCsv(body.allowed_domains),
        });
        $("#host-grant-form").reset();
        return refresh("host-grants");
      });
    }

    const grantQuery = isAdminOrOwner ? "bastion/grants?include_revoked=true" : "bastion/grants";
    const grantData = await api(grantQuery);
    const grants = grantData.grants || [];
    const table = element("table");
    table.id = "host-grants-table";
    const head = table.createTHead().insertRow();
    for (const label of [...Object.values(columns), "操作"]) head.append(element("th", label));
    const tbody = table.createTBody();
    for (const g of grants) {
      const row = tbody.insertRow();
      const cells = [
        g.grant_id,
        g.subject_type,
        g.subject_id,
        g.host_id,
        (g.allowed_actions || []).join(", "),
        (g.allowed_port_ranges || []).join(", ") || "—",
        (g.allowed_domains || []).join(", ") || "—",
        g.revoked_at ? `已撤销 (${g.revoked_at})` : "有效",
        g.updated_at,
      ];
      for (const val of cells) row.insertCell().textContent = val ?? "—";
      const actions = element("div");
      actions.className = "controls";
      if (isAdminOrOwner && !g.revoked_at) {
        actions.append(button("撤销授权", async () => {
          if (!confirm(`确认撤销授权 ${g.grant_id}（${g.subject_type}:${g.subject_id} -> ${g.host_id}）？`)) return "已取消。";
          await api(`bastion/grants/${encodeURIComponent(g.grant_id)}`, undefined, "DELETE");
          return refresh("host-grants");
        }, true));
      }
      row.insertCell().append(actions);
    }
    $("#rows").append(grants.length ? table : element("p", "暂无主机堡垒机授权记录"));
    return `共 ${grants.length} 条主机授权记录`;
  }

  if (key === "mcp-gateway") {
    const canManageGw = !restricted && (can("policy_configure") || can("host_manage"));
    const canSeeAll = can("policy_configure") || can("host_manage");
    if (canManageGw) {
      const transportSel = select("transport_mode", [
        ["official_remote_http", "官方远程 HTTPS (official_remote_http)"],
        ["self_hosted_container", "自部署 MCP 容器 (self_hosted_container)"],
        ["org_mcp_gateway", "内部 MCP 网关 (org_mcp_gateway)"],
      ]);
      const vaultSelInput = element("input");
      vaultSelInput.placeholder = "可选：org_vault_secrets 中的 secret_id";
      actionForm("mcp-conn-form", [
        ["platform_id", "平台标识（如 feishu / github）"],
        ["display_name", "显示名称"],
        ["transport_mode", "传输方式", transportSel],
        ["endpoint_url", "MCP Endpoint URL"],
        ["vault_secret_id", "保险库凭据编号", vaultSelInput, true],
      ], "登记 MCP 网关连接", async body => {
        await api("mcp-gateway/connections", {
          platform_id: body.platform_id.trim(),
          display_name: body.display_name.trim(),
          transport_mode: body.transport_mode,
          endpoint_url: body.endpoint_url.trim(),
          vault_secret_id: body.vault_secret_id?.trim() || undefined,
          status: "active",
        });
        $("#mcp-conn-form").reset();
        return refresh("mcp-gateway");
      });

      const subjTypeSel = select("subject_type", [["member", "成员 (member)"], ["department", "部门 (department)"]]);
      const accessSel = select("access_mode", [["read_only", "只读 (read_only)"], ["read_write", "读写 (read_write)"]]);
      const toolsInput = element("input");
      toolsInput.placeholder = "逗号分隔，如 search_issues,get_doc（留空默认允许对应模式工具）";
      actionForm("mcp-grant-form", [
        ["conn_id", "网关连接编号 (conn_id)"],
        ["subject_type", "主体类型", subjTypeSel],
        ["subject_id", "成员或部门编号"],
        ["access_mode", "访问级别", accessSel],
        ["allowed_tools", "工具白名单（可选）", toolsInput, true],
      ], "授予成员/部门 MCP 权限", async body => {
        const splitCsv = raw => (raw || "").split(",").map(s => s.trim()).filter(Boolean);
        await api("mcp-gateway/grants", {
          conn_id: body.conn_id.trim(),
          subject_type: body.subject_type,
          subject_id: body.subject_id.trim(),
          access_mode: body.access_mode,
          allowed_tools: splitCsv(body.allowed_tools),
        });
        $("#mcp-grant-form").reset();
        return refresh("mcp-gateway");
      });
    }

    const connData = await api("mcp-gateway/connections");
    const conns = connData.connections || [];
    const grantQuery = canSeeAll ? "mcp-gateway/grants?include_revoked=1" : "mcp-gateway/grants";
    const grantData = await api(grantQuery);
    const grants = grantData.grants || [];

    const connHeading = element("h3", `组织 MCP 网关连接 (${conns.length})`);
    $("#rows").append(connHeading);
    if (conns.length) {
      const cTable = element("table");
      cTable.id = "mcp-connections-table";
      const head = cTable.createTHead().insertRow();
      for (const label of [...Object.values(columns), "操作"]) head.append(element("th", label));
      const tbody = cTable.createTBody();
      for (const c of conns) {
        const row = tbody.insertRow();
        const cells = [
          c.conn_id, c.platform_id, c.display_name, c.transport_mode,
          c.endpoint_url || "—", c.vault_secret_id || "—", c.status, c.updated_at,
        ];
        for (const v of cells) row.insertCell().textContent = v;
        const actions = element("div");
        actions.className = "controls";
        if (canManageGw) {
          actions.append(button("删除连接", async () => {
            if (!confirm(`确认删除 MCP 网关连接 ${c.conn_id}？所有关联成员授权将同步失效。`)) return "已取消。";
            await api(`mcp-gateway/connections/${encodeURIComponent(c.conn_id)}`, undefined, "DELETE");
            return refresh("mcp-gateway");
          }, true));
        }
        row.insertCell().append(actions);
      }
      $("#rows").append(cTable);
    } else {
      $("#rows").append(element("p", "暂无已登记的组织 MCP 网关连接"));
    }

    const grantHeading = element("h3", `成员与部门 MCP 访问授权 (${grants.length})`);
    $("#rows").append(grantHeading);
    if (grants.length) {
      const gTable = element("table");
      gTable.id = "mcp-grants-table";
      const head = gTable.createTHead().insertRow();
      for (const label of ["授权编号", "连接编号", "主体类型", "主体编号", "权限模式", "工具白名单", "策略版本", "状态", "操作"]) {
        head.append(element("th", label));
      }
      const tbody = gTable.createTBody();
      for (const g of grants) {
        const row = tbody.insertRow();
        const cells = [
          g.grant_id, g.conn_id, g.subject_type, g.subject_id, g.access_mode,
          (g.allowed_tools || []).join(", ") || "*", `v${g.policy_version}`,
          g.revoked_at ? `已撤销 (${g.revoked_at})` : "有效",
        ];
        for (const v of cells) row.insertCell().textContent = v;
        const actions = element("div");
        actions.className = "controls";
        if (canManageGw && !g.revoked_at) {
          actions.append(button("撤销授权", async () => {
            if (!confirm(`确认立即撤销 MCP 授权 ${g.grant_id}？`)) return "已取消。";
            await api(`mcp-gateway/grants/${encodeURIComponent(g.grant_id)}`, undefined, "DELETE");
            return refresh("mcp-gateway");
          }, true));
        }
        row.insertCell().append(actions);
      }
      $("#rows").append(gTable);
    } else {
      $("#rows").append(element("p", "暂无 MCP 访问授权记录"));
    }
    return `共 ${conns.length} 个 MCP 连接，${grants.length} 条 MCP 访问授权`;
  }

  // F08: Server-side filtered, keyset cursor-paginated audit logs
  if (key === "audit-logs") {
    $("#section-subtitle").textContent = "服务端全量筛选 + 降序 audit_seq 游标分页（覆盖历史第 201+ 条记录，未授权返回 403 且零泄露）。";
    $("#section-subtitle").hidden = false;

    const filterState = {
      category: "all",
      actor: "",
      result: "all",
      q: "",
      limit: "50",
      cursor: null,
      hasMore: false,
      totalVisible: 0,
      loaded: [],
      seenSeqs: new Set(),
    };

    const catSel = select("category", [
      ["all", "全部类别"],
      ["member_rev", "成员与撤权 (member_rev)"],
      ["bastion_vault", "堡垒机与保险库 (bastion_vault)"],
      ["template", "组织模板治理 (template)"],
      ["backup", "备份与灾备 (backup)"],
      ["license", "授权与初始化 (license)"],
      ["policy", "策略配置 (policy)"],
      ["git", "Git 治理 (git)"],
      ["mcp_gateway", "MCP 网关 (mcp_gateway)"],
      ["tunnel", "隧道与 CF (tunnel)"],
      ["asset", "资产与项目 (asset)"],
      ["auth", "认证与越权拦截 (auth)"],
    ]);
    const actorInput = element("input");
    actorInput.placeholder = "member_id 或登录账号";
    const resultSel = select("result", [["all", "全部结果"], ["allow", "允许 (allow)"], ["deny", "拒绝 (deny)"]]);
    const qInput = element("input");
    qInput.placeholder = "关键词：动作 / 目标 / 详情";
    const limitSel = select("limit", [["10", "每页 10 条"], ["20", "每页 20 条"], ["50", "每页 50 条"], ["100", "每页 100 条"], ["200", "每页 200 条"]]);
    limitSel.value = "50";

    const buildAuditQuery = (cursor = null) => {
      const params = new URLSearchParams();
      if (filterState.category && filterState.category !== "all") params.set("category", filterState.category);
      if (filterState.actor.trim()) params.set("actor", filterState.actor.trim());
      if (filterState.result && filterState.result !== "all") params.set("result", filterState.result);
      if (filterState.q.trim()) params.set("q", filterState.q.trim());
      params.set("limit", filterState.limit || "50");
      if (cursor) params.set("cursor", String(cursor));
      return `audit-logs?${params.toString()}`;
    };

    const renderAuditUI = () => {
      $("#rows").replaceChildren();
      const summary = element("div");
      summary.className = "summary-bar";
      summary.id = "audit-summary-bar";
      const badges = [
        [`命中总数 ${filterState.totalVisible}`, "badge"],
        [`已加载 ${filterState.loaded.length}`, "badge allow"],
        [filterState.hasMore ? `还有更多 (游标 #${filterState.cursor})` : "已加载全部匹配记录", filterState.hasMore ? "badge warn" : "badge"],
      ];
      for (const [text, cls] of badges) {
        const b = element("span", text);
        b.className = cls;
        summary.append(b);
      }
      $("#rows").append(summary);

      if (!filterState.loaded.length) {
        $("#rows").append(element("p", "暂无匹配审计记录"));
        return;
      }

      const table = element("table");
      table.id = "audit-logs-table";
      const head = table.createTHead().insertRow();
      for (const label of Object.values(columns)) head.append(element("th", label));
      const tbody = table.createTBody();
      for (const item of filterState.loaded) {
        const row = tbody.insertRow();
        const actorDisp = item.actor_handle ? `${item.actor_handle} (${item.actor_id})` : item.actor_id;
        const cells = [
          `#${item.seq}`,
          item.created_at,
          actorDisp,
          item.category || "—",
          item.action,
          item.target_id,
          item.outcome,
          item.detail,
        ];
        for (const val of cells) row.insertCell().textContent = val ?? "—";
      }
      $("#rows").append(table);

      const pager = element("div");
      pager.className = "pagination-bar";
      pager.append(element("span", `显示 ${filterState.loaded.length} / ${filterState.totalVisible} 条可见审计记录`));
      if (filterState.hasMore && filterState.cursor) {
        const moreBtn = button("加载更多", async () => {
          const next = await api(buildAuditQuery(filterState.cursor));
          const rows = next.logs || next.audit_logs || [];
          for (const r of rows) {
            if (!filterState.seenSeqs.has(r.seq)) {
              filterState.seenSeqs.add(r.seq);
              filterState.loaded.push(r);
            }
          }
          filterState.totalVisible = next.total_visible ?? filterState.loaded.length;
          filterState.cursor = next.next_cursor || null;
          filterState.hasMore = Boolean(next.has_more);
          renderAuditUI();
          return `已追加加载，当前共显示 ${filterState.loaded.length} / ${filterState.totalVisible} 条审计`;
        }, false, true);
        moreBtn.id = "audit-load-more";
        pager.append(moreBtn);
      }
      $("#rows").append(pager);
    };

    const loadFirstAuditPage = async () => {
      const data = await api(buildAuditQuery(null));
      const rows = data.logs || data.audit_logs || [];
      filterState.loaded = [];
      filterState.seenSeqs = new Set();
      for (const r of rows) {
        if (!filterState.seenSeqs.has(r.seq)) {
          filterState.seenSeqs.add(r.seq);
          filterState.loaded.push(r);
        }
      }
      filterState.totalVisible = data.total_visible ?? filterState.loaded.length;
      filterState.cursor = data.next_cursor || null;
      filterState.hasMore = Boolean(data.has_more);
      renderAuditUI();
      return `服务端检索命中 ${filterState.totalVisible} 条，当前已加载 ${filterState.loaded.length} 条`;
    };

    const filterForm = actionForm("audit-filter-form", [
      ["category", "事件类别", catSel],
      ["actor", "操作人", actorInput, true],
      ["result", "执行结果", resultSel],
      ["q", "关键词检索", qInput, true],
      ["limit", "单页条数", limitSel],
    ], "服务端检索", async body => {
      filterState.category = body.category || "all";
      filterState.actor = body.actor || "";
      filterState.result = body.result || "all";
      filterState.q = body.q || "";
      filterState.limit = body.limit || "50";
      return loadFirstAuditPage();
    });
    filterForm.append(button("重置筛选", async () => {
      filterForm.reset();
      limitSel.value = "50";
      filterState.category = "all";
      filterState.actor = "";
      filterState.result = "all";
      filterState.q = "";
      filterState.limit = "50";
      return loadFirstAuditPage();
    }, false, true));

    return loadFirstAuditPage();
  }

  const appendMemberBackupPolicyToggle = targetTab => {
    const statusBar = element("div");
    statusBar.className = "summary-bar";
    const enabled = me.member_backup_enabled !== false;
    const stBadge = element(
      "span",
      enabled
        ? "成员个人数据备份至组织存储：已开启 (member_backup_enabled = true)"
        : "成员个人数据备份至组织存储：已关闭 (member_backup_enabled = false)",
    );
    stBadge.className = enabled ? "badge allow" : "badge warn";
    statusBar.append(stBadge);
    $("#rows").append(statusBar);

    if (can("policy_configure") && !restricted) {
      const toggleSel = select("member_backup_enabled", [
        ["true", "开启：允许成员备份个人数据至组织存储"],
        ["false", "关闭：禁止成员备份个人数据至组织存储"],
      ]);
      toggleSel.value = enabled ? "true" : "false";
      actionForm("member-backup-policy-form", [
        ["member_backup_enabled", "成员个人备份至组织存储策略", toggleSel],
      ], "保存成员备份开关", async body => {
        await api("policy", {
          member_backup_enabled: body.member_backup_enabled === "true",
        }, "POST");
        return refresh(targetTab);
      });
    }
  };

  // D06: Honest split between SQLite Database Snapshots vs Complete DR Restore Sets
  if (key === "backups") {
    $("#section-subtitle").textContent = "清晰区分「数据库快照（仅 SQLite，不含外置模板包）」与「完整灾备恢复集（Restore Set，含模板包与缺件核验）」。";
    $("#section-subtitle").hidden = false;
    appendMemberBackupPolicyToggle("backups");

    const [snapsRes, rsetsRes] = await Promise.all([
      api("backups").catch(() => ({ backups: [] })),
      api("backups/restore-sets").catch(() => ({ restore_sets: [] })),
    ]);
    const snapshots = snapsRes.backups || [];
    const restoreSets = rsetsRes.restore_sets || [];

    const split = element("div");
    split.className = "backups-split";

    // Card 1: Database Snapshot (SQLite only)
    const snapCard = element("section");
    snapCard.id = "db-snapshot-section";
    snapCard.className = "section-card snapshot-card";
    snapCard.append(element("h2", "数据库快照（仅 SQLite，不含外置模板包）"));
    const snapWarn = element("div", "范围提示：仅包含 SQLite 数据库元数据快照，不含外置模板归档包，也不含保险库解封密钥（disaster_recovery_complete = false）。");
    snapWarn.className = "callout warn";
    snapCard.append(snapWarn);
    if (can("backup_create")) {
      actionForm("backup", [["note", "数据库快照说明"]], "创建数据库快照", body => reload("backups", body), snapCard);
    }
    if (snapshots.length) {
      const t = element("table");
      t.id = "db-snapshots-table";
      const h = t.createTHead().insertRow();
      for (const label of ["快照编号", "创建时间", "字节", "SHA-256", "范围标记", "操作"]) h.append(element("th", label));
      const tb = t.createTBody();
      for (const item of snapshots) {
        const row = tb.insertRow();
        for (const val of [
          item.backup_id,
          item.created_at,
          item.size_bytes,
          item.sha256,
          "仅 SQLite，不含外置模板包",
        ]) row.insertCell().textContent = val ?? "—";
        const act = element("div");
        act.className = "controls";
        if (!restricted && can("backup_restore")) {
          act.append(button("隔离恢复快照", async () => {
            if (!confirm(`将数据库快照 ${item.backup_id} 还原至隔离目录（不含外置模板包，不切换当前组织）。继续？`)) return "已取消。";
            const copy = await api(`backups/${encodeURIComponent(item.backup_id)}/restore-isolated`, { sha256: item.sha256 });
            result(`数据库快照已还原至独立目录 ${copy.directory}（switched=${copy.switched}，includes_template_artifacts=false）。请核对记录，当前服务未切换。`);
            return `快照 ${item.backup_id} 已隔离恢复至 ${copy.directory}`;
          }));
        }
        row.insertCell().append(act);
      }
      snapCard.append(t);
    } else {
      snapCard.append(element("p", "暂无数据库快照记录"));
    }

    // Card 2: Complete Disaster Recovery Restore Set
    const drCard = element("section");
    drCard.id = "dr-restore-set-section";
    drCard.className = "section-card dr-card";
    drCard.append(element("h2", "完整灾备恢复集（Restore Set，含模板包与缺件核验）"));
    const drInfo = element("div", "范围说明：打包 SQLite 数据库快照 + 全量外置模板制品包 + 清单 SHA-256 校验，隔离恢复时自动核验缺件并在校验不通过时硬阻断切换（保险库解封密钥仍需离线单独保管）。");
    drInfo.className = "callout ok";
    drCard.append(drInfo);
    if (can("backup_create")) {
      actionForm("restore-set-form", [["note", "灾备恢复集说明"]], "创建完整灾备恢复集", async body => {
        const out = await api("backups/restore-sets", { note: body.note || "" });
        result(`已创建完整灾备恢复集 ${out.set_id}（模板制品 ${out.manifest?.artifacts?.length ?? 0} 个，源缺件 ${out.manifest?.missing_source_artifacts?.length ?? 0} 个，完整状态：${out.disaster_recovery_complete ? "完整" : "存在缺件"}）。`);
        return refresh("backups");
      }, drCard);
    }
    if (restoreSets.length) {
      const rt = element("table");
      rt.id = "restore-sets-table";
      const rh = rt.createTHead().insertRow();
      for (const label of ["恢复集编号", "创建时间", "已打包模板包", "源缺件数", "完整性状态", "说明", "操作"]) rh.append(element("th", label));
      const rtb = rt.createTBody();
      for (const rs of restoreSets) {
        const m = rs.manifest || {};
        const artCount = Array.isArray(m.artifacts) ? m.artifacts.length : 0;
        const missCount = Array.isArray(m.missing_source_artifacts) ? m.missing_source_artifacts.length : 0;
        const complete = Boolean(m.disaster_recovery_complete);
        const row = rtb.insertRow();
        for (const val of [
          rs.set_id,
          rs.created_at,
          String(artCount),
          String(missCount),
          complete ? "完整 (含模板包)" : "缺件告警",
          rs.note || "—",
        ]) row.insertCell().textContent = val ?? "—";
        const act = element("div");
        act.className = "controls";
        if (can("backup_restore")) {
          act.append(button("隔离恢复并核验缺件", async () => {
            if (!confirm(`将完整灾备恢复集 ${rs.set_id} 隔离恢复至独立目录并校验数据库与全部模板制品摘要？`)) return "已取消。";
            try {
              const rep = await api(`backups/restore-sets/${encodeURIComponent(rs.set_id)}/restore-isolated`, {});
              result(`灾备恢复集 ${rs.set_id} 隔离恢复校验通过：目录=${rep.restore_dir}，db_ok=${rep.db_ok}，已核验制品=${rep.artifacts_verified}，缺件=${(rep.missing_artifacts || []).length}，switched=${rep.switched}`);
              return `恢复集 ${rs.set_id} 隔离核验完成。`;
            } catch (err) {
              const p = err.payload || {};
              if (p.code === "RESTORE_CUTOVER_BLOCKED") {
                result(`恢复集 ${rs.set_id} 核验未通过，已硬阻断切换：${(p.cutover_block_reasons || []).join("；") || err.message}`);
                return "恢复集存在缺件或解封密钥未就绪，已按 D06 规则阻断切换。";
              }
              throw err;
            }
          }));
        }
        row.insertCell().append(act);
      }
      drCard.append(rt);
    } else {
      drCard.append(element("p", "暂无完整灾备恢复集记录"));
    }

    split.append(snapCard, drCard);
    $("#rows").append(split);
    return `共 ${snapshots.length} 个数据库快照，${restoreSets.length} 个完整灾备恢复集`;
  }

  if (key === "git-governance") {
    $("#section-subtitle").textContent = "管理组织外部 Git 或一键部署自托管 MIT Gitea (gitea/gitea:1.22.6)，配置分支保护与合并审批。";
    $("#section-subtitle").hidden = false;
    if (isAdminOrOwner && can("policy_configure") && !restricted) {
      const provSel = select("provider_kind", [["external_git", "外部 Git (external_git)"], ["self_hosted_gitea", "自托管 Gitea (self_hosted_gitea)"]]);
      const platSel = select("platform", [["gitea", "Gitea"], ["github", "GitHub"], ["gitlab", "GitLab"], ["gitee", "Gitee"]]);
      const defBranchInput = element("input");
      defBranchInput.value = "main";
      defBranchInput.defaultValue = "main";
      const upstreamUrlInput = element("input");
      upstreamUrlInput.placeholder = "可选：上游 API/仓库地址 (upstream_url)";
      const protInput = element("input");
      protInput.value = "main,master";
      protInput.defaultValue = "main,master";
      const reqAppSel = select("require_merge_approval", [["true", "必须审阅批准"], ["false", "允许直接合并"]]);
      const vsInput = element("input");
      vsInput.placeholder = "可选：git_platform 凭据编号";
      actionForm("git-repo-form", [
        ["repo_name", "仓库名称（如 core/erp）"],
        ["provider_kind", "仓库来源", provSel],
        ["platform", "Git 平台", platSel],
        ["remote_url", "远端仓库 HTTPS URL"],
        ["upstream_url", "上游仓库/API URL（可选）", upstreamUrlInput, true],
        ["default_branch", "默认分支", defBranchInput],
        ["protected_branches", "受保护分支（逗号分隔）", protInput],
        ["require_merge_approval", "合并审批策略", reqAppSel],
        ["vault_secret_id", "保险库凭据编号", vsInput, true],
      ], "登记 Git 仓库", async body => {
        const splitCsv = raw => (raw || "").split(",").map(s => s.trim()).filter(Boolean);
        await api("git/repos", {
          repo_name: body.repo_name.trim(),
          provider_kind: body.provider_kind,
          platform: body.platform,
          remote_url: body.remote_url.trim(),
          upstream_url: body.upstream_url?.trim() || undefined,
          default_branch: body.default_branch?.trim() || "main",
          protected_branches: splitCsv(body.protected_branches),
          require_merge_approval: body.require_merge_approval === "true",
          vault_secret_id: body.vault_secret_id?.trim() || undefined,
        });
        $("#git-repo-form").reset();
        return refresh("git-governance");
      });

      const subjSel = select("subject_type", [["member", "成员 (member)"], ["department", "部门 (department)"]]);
      const modeSel = select("access_mode", [["read", "只读 (read)"], ["write", "读写 (write)"], ["maintainer", "维护者 (maintainer)"]]);
      const bpSel = select("branch_protection", [["true", "启用分支保护"], ["false", "不限制"]]);
      const grantReqAppSel = select("require_merge_approval", [["true", "必须审阅批准"], ["false", "允许直接合并"]]);
      const approveSel = select("can_approve_merge", [["false", "不可审批 MR"], ["true", "允许审批 MR"]]);
      actionForm("git-grant-form", [
        ["repo_id", "仓库编号 (repo_id)"],
        ["subject_type", "主体类型", subjSel],
        ["subject_id", "成员或部门编号"],
        ["access_mode", "权限模式", modeSel],
        ["branch_protection", "分支保护", bpSel],
        ["require_merge_approval", "合并审批要求", grantReqAppSel],
        ["can_approve_merge", "合并审批权限", approveSel],
      ], "授予 Git 权限", async body => {
        await api("git/grants", {
          repo_id: body.repo_id.trim(),
          subject_type: body.subject_type,
          subject_id: body.subject_id.trim(),
          access_mode: body.access_mode,
          branch_protection: body.branch_protection === "true",
          require_merge_approval: body.require_merge_approval === "true",
          can_approve_merge: body.can_approve_merge === "true",
        });
        $("#git-grant-form").reset();
        return refresh("git-governance");
      });

      const httpPortInput = element("input");
      httpPortInput.type = "number";
      httpPortInput.value = "3000";
      httpPortInput.defaultValue = "3000";
      const sshPortInput = element("input");
      sshPortInput.type = "number";
      sshPortInput.value = "2222";
      sshPortInput.defaultValue = "2222";
      const dryRunSel = select("dry_run", [["false", "真实 SSH 堡垒机部署"], ["true", "仅校验演练 (dry_run)"]]);
      actionForm("gitea-deploy-form", [
        ["host_id", "目标主机编号 (host_id)"],
        ["http_port", "HTTP 端口", httpPortInput],
        ["ssh_port", "SSH 端口", sshPortInput],
        ["dry_run", "执行模式", dryRunSel],
      ], "一键部署 MIT Gitea", async body => {
        const res = await api("git/gitea/deploy", {
          host_id: body.host_id.trim(),
          http_port: Number(body.http_port || 3000),
          ssh_port: Number(body.ssh_port || 2222),
          dry_run: body.dry_run === "true",
        });
        result(`MIT Gitea (${res.image}) 部署结果：host=${res.host_id}, root_url=${res.root_url}`);
        return refresh("git-governance");
      });
    }

    if (!restricted && (can("git_manage") || isAdminOrOwner)) {
      const targetBrInput = element("input");
      targetBrInput.value = "main";
      targetBrInput.defaultValue = "main";
      const prNumInput = element("input");
      prNumInput.type = "number";
      prNumInput.min = "1";
      prNumInput.placeholder = "可选：上游 PR 编号";
      const mrDescInput = element("input");
      mrDescInput.placeholder = "可选：变更摘要";
      actionForm("git-mr-form", [
        ["repo_id", "仓库编号 (repo_id)"],
        ["title", "合并请求标题"],
        ["source_branch", "源分支 (source_branch)"],
        ["target_branch", "目标分支 (target_branch)", targetBrInput],
        ["upstream_pr_number", "上游 PR 编号（可选）", prNumInput, true],
        ["description", "变更说明（可选）", mrDescInput, true],
      ], "创建合并请求", async body => {
        const payload = {
          repo_id: body.repo_id.trim(),
          title: body.title.trim(),
          source_branch: body.source_branch.trim(),
          target_branch: body.target_branch.trim(),
          description: body.description?.trim() || "",
        };
        if (String(body.upstream_pr_number || "").trim()) {
          payload.upstream_pr_number = Number(body.upstream_pr_number);
        }
        await api("git/merge-requests", payload);
        $("#git-mr-form").reset();
        return refresh("git-governance");
      });
    }

    const reposData = await api("git/repos");
    const grantsData = await api("git/grants?include_revoked=1");
    const mrsData = await api("git/merge-requests");
    const repos = reposData.repos || [];
    const grants = grantsData.grants || [];
    const mrs = mrsData.merge_requests || [];

    $("#rows").append(element("h3", `组织 Git 仓库 (${repos.length})`));
    if (repos.length) {
      const t = element("table");
      t.id = "git-repos-table";
      const h = t.createTHead().insertRow();
      for (const label of ["仓库编号", ...Object.values(columns)]) h.append(element("th", label));
      const tb = t.createTBody();
      for (const r of repos) {
        const row = tb.insertRow();
        for (const val of [
          r.repo_id, r.repo_name, r.platform, r.provider_kind, r.default_branch,
          (r.protected_branches || []).join(", "), r.require_merge_approval ? "是" : "否", r.remote_url,
        ]) row.insertCell().textContent = val ?? "—";
      }
      $("#rows").append(t);
    } else {
      $("#rows").append(element("p", "暂无组织 Git 仓库"));
    }

    $("#rows").append(element("h3", `Git 仓库授权 (${grants.length})`));
    if (grants.length) {
      const gt = element("table");
      gt.id = "git-grants-table";
      const gh = gt.createTHead().insertRow();
      for (const label of ["授权编号", "仓库编号", "主体", "权限", "分支保护", "可审阅合并", "状态", "操作"]) gh.append(element("th", label));
      const gtb = gt.createTBody();
      for (const g of grants) {
        const row = gtb.insertRow();
        for (const val of [
          g.grant_id, g.repo_id, `${g.subject_type}:${g.subject_id}`, g.access_mode,
          g.branch_protection ? "是" : "否", g.can_approve_merge ? "是" : "否",
          g.revoked_at ? `已撤销 (${g.revoked_at})` : "有效",
        ]) row.insertCell().textContent = val ?? "—";
        const act = element("div");
        act.className = "controls";
        if (isAdminOrOwner && !g.revoked_at) {
          act.append(button("撤销", async () => {
            await api(`git/grants/${encodeURIComponent(g.grant_id)}`, undefined, "DELETE");
            return refresh("git-governance");
          }, true));
        }
        row.insertCell().append(act);
      }
      $("#rows").append(gt);
    }

    const submitMrDecision = async (mrId, approvePayload) => {
      try {
        await api(`git/merge-requests/${encodeURIComponent(mrId)}/approve`, approvePayload);
      } catch (err) {
        if (err.payload?.code === "ORG_GIT_SELF_APPROVAL_DENIED" && isAdminOrOwner) {
          const reason = prompt("受保护分支作者自审需管理员紧急例外授权，请输入紧急审批原因（至少 4 个字符）：");
          if (!reason || reason.trim().length < 4) throw err;
          await api(`git/merge-requests/${encodeURIComponent(mrId)}/approve`, {
            ...approvePayload,
            emergency_override: true,
            emergency_reason: reason.trim(),
          });
        } else {
          throw err;
        }
      }
      return refresh("git-governance");
    };

    $("#rows").append(element("h3", `合并请求 Merge Requests (${mrs.length})`));
    if (mrs.length) {
      const mt = element("table");
      mt.id = "git-mrs-table";
      const mh = mt.createTHead().insertRow();
      for (const label of [
        "MR 编号", "仓库", "标题", "分支", "作者", "状态", "审批人",
        "上游 PR", "合并提交 (merged_commit_sha)", "上游核验", "合并错误", "操作",
      ]) mh.append(element("th", label));
      const mtb = mt.createTBody();
      for (const mr of mrs) {
        const row = mtb.insertRow();
        row.dataset.mrId = mr.mr_id;
        for (const val of [
          mr.mr_id,
          mr.repo_id,
          mr.title,
          `${mr.source_branch} -> ${mr.target_branch}`,
          mr.author_member_id,
          mr.status,
          mr.approved_by_member_id || "—",
          mr.upstream_pr_number != null ? `#${mr.upstream_pr_number}` : "—",
          mr.merged_commit_sha || "—",
          mr.upstream_merge_verified ? "已核验 (true)" : "未核验 (false)",
          mr.merge_error || "—",
        ]) row.insertCell().textContent = val ?? "—";
        const act = element("div");
        act.className = "controls";
        if ((mr.status === "pending" || mr.status === "open") && !restricted) {
          const appMergeBtn = button("审批并合并", () => submitMrDecision(mr.mr_id, { approve: true, execute_merge: true }));
          appMergeBtn.dataset.action = "approve-and-merge";
          const appOnlyBtn = button("仅审批", () => submitMrDecision(mr.mr_id, { approve: true, execute_merge: false }), false, true);
          appOnlyBtn.dataset.action = "approve-only";
          const rejBtn = button("驳回", () => submitMrDecision(mr.mr_id, { approve: false }), true);
          rejBtn.dataset.action = "reject-mr";
          act.append(appMergeBtn, appOnlyBtn, rejBtn);
        } else if ((mr.status === "approved" || mr.status === "unverified_pending_reconcile") && !restricted) {
          const retryBtn = button("重试上游合并", () => submitMrDecision(mr.mr_id, { approve: true, execute_merge: true }));
          retryBtn.dataset.action = "retry-merge";
          act.append(retryBtn);
        }
        row.insertCell().append(act);
      }
      $("#rows").append(mt);
    } else {
      $("#rows").append(element("p", "暂无合并请求记录"));
    }
    return `共 ${repos.length} 个 Git 仓库，${grants.length} 条授权，${mrs.length} 条合并请求`;
  }

  if (key === "cf-tunnels") {
    $("#section-subtitle").textContent = "分配组织 Cloudflare Tunnel 域名权限与服务器 SSH 反向隧道 + Caddy 回环路由（127.0.0.1:2019）。";
    $("#section-subtitle").hidden = false;
    if (isAdminOrOwner && can("policy_configure") && !restricted) {
      const subjSel = select("subject_type", [["member", "成员 (member)"], ["department", "部门 (department)"]]);
      const subsInput = element("input");
      subsInput.placeholder = "例如 *.app.example.com,api.example.com";
      const vsInput = element("input");
      vsInput.placeholder = "可选：cf_tunnel 凭据编号";
      actionForm("cf-grant-form", [
        ["subject_type", "主体类型", subjSel],
        ["subject_id", "成员或部门编号"],
        ["zone_domain", "Cloudflare 主域名 (Zone)"],
        ["allowed_subdomains", "允许子域名规则（逗号分隔）", subsInput],
        ["vault_secret_id", "保险库凭据编号", vsInput, true],
      ], "分配 CF 域名权限", async body => {
        const splitCsv = raw => (raw || "").split(",").map(s => s.trim()).filter(Boolean);
        await api("cf/grants", {
          subject_type: body.subject_type,
          subject_id: body.subject_id.trim(),
          zone_domain: body.zone_domain.trim(),
          allowed_subdomains: splitCsv(body.allowed_subdomains),
          vault_secret_id: body.vault_secret_id?.trim() || undefined,
        });
        $("#cf-grant-form").reset();
        return refresh("cf-tunnels");
      });
    }
    if (can("tunnel_manage") && !restricted) {
      actionForm("cf-route-form", [
        ["hostname", "CF 公网域名"],
        ["local_target_url", "本地/内部目标地址（如 http://127.0.0.1:8080）"],
      ], "创建 CF 隧道路由", async body => {
        await api("cf/routes", { hostname: body.hostname.trim(), local_target_url: body.local_target_url.trim() });
        $("#cf-route-form").reset();
        return refresh("cf-tunnels");
      });
      const portInput = element("input");
      portInput.type = "number";
      portInput.min = "1";
      portInput.max = "65535";
      portInput.value = "8150";
      const drySel = select("dry_run", [["false", "SSH 执行 Caddy 配置"], ["true", "仅校验演练 (dry_run)"]]);
      actionForm("bastion-tunnel-form", [
        ["host_id", "主机编号 (host_id)"],
        ["tunnel_domain", "隧道域名 (RFC-1123)"],
        ["remote_bind_port", "远端绑定端口", portInput],
        ["dry_run", "模式", drySel],
      ], "创建反向隧道 + Caddy 路由", async body => {
        await api("bastion/tunnel", {
          host_id: body.host_id.trim(),
          tunnel_domain: body.tunnel_domain.trim(),
          remote_bind_port: Number(body.remote_bind_port),
          dry_run: body.dry_run === "true",
        });
        $("#bastion-tunnel-form").reset();
        return refresh("cf-tunnels");
      });
    }

    const cfGrantsData = await api(isAdminOrOwner ? "cf/grants?include_revoked=true" : "cf/grants");
    const cfRoutesData = await api("cf/routes");
    const tunData = await api("bastion/tunnels");
    const cfGrants = cfGrantsData.grants || [];
    const cfRoutes = cfRoutesData.routes || [];
    const tuns = tunData.routes || [];

    $("#rows").append(element("h3", `Cloudflare 授权 (${cfGrants.length})`));
    if (cfGrants.length) {
      const t = element("table");
      t.id = "cf-grants-table";
      const h = t.createTHead().insertRow();
      for (const label of ["授权编号", ...Object.values(columns), "操作"]) h.append(element("th", label));
      const tb = t.createTBody();
      for (const g of cfGrants) {
        const row = tb.insertRow();
        for (const val of [
          g.grant_id, g.zone_domain, g.subject_type, g.subject_id,
          (g.allowed_subdomains || []).join(", "), g.tunnel_name || "—",
          g.revoked_at ? `已撤销 (${g.revoked_at})` : "有效",
        ]) row.insertCell().textContent = val ?? "—";
        const act = element("div");
        act.className = "controls";
        if (isAdminOrOwner && !g.revoked_at) {
          act.append(button("撤销", async () => {
            await api(`cf/grants/${encodeURIComponent(g.grant_id)}`, undefined, "DELETE");
            return refresh("cf-tunnels");
          }, true));
        }
        row.insertCell().append(act);
      }
      $("#rows").append(t);
    }

    $("#rows").append(element("h3", `CF 路由 (${cfRoutes.length}) & 服务器反向隧道 (${tuns.length})`));
    const mergedRoutes = [
      ...cfRoutes.map(r => ({ kind: "CF", route_id: r.route_id, domain: r.hostname, target: r.target_url, member_id: r.member_id, status: r.status, revoked_at: r.revoked_at })),
      ...tuns.map(r => ({ kind: "Bastion+Caddy", route_id: r.route_id, domain: r.tunnel_domain, target: `${r.host_id}:${r.remote_bind_port}`, member_id: r.member_id, status: r.status, revoked_at: r.revoked_at })),
    ];
    if (mergedRoutes.length) {
      const rt = element("table");
      rt.id = "tunnel-routes-table";
      const rh = rt.createTHead().insertRow();
      for (const label of ["类型", "路由编号", "公网域名", "目标/端口", "成员", "状态", "操作"]) rh.append(element("th", label));
      const rtb = rt.createTBody();
      for (const r of mergedRoutes) {
        const row = rtb.insertRow();
        row.dataset.routeId = r.route_id;
        for (const val of [r.kind, r.route_id, r.domain, r.target, r.member_id, r.status]) {
          row.insertCell().textContent = val ?? "—";
        }
        const act = element("div");
        act.className = "controls";
        const canRevokeRoute = r.status !== "revoked" && !r.revoked_at && (isAdminOrOwner || r.member_id === me.member.member_id);
        if (canRevokeRoute) {
          if (r.kind === "CF") {
            const btn = button("撤销路由", async () => {
              if (!confirm(`确认撤销 CF 隧道路由 ${r.route_id} (${r.domain})？`)) return "已取消。";
              await api(`cf/routes/${encodeURIComponent(r.route_id)}`, undefined, "DELETE");
              return refresh("cf-tunnels");
            }, true);
            btn.dataset.action = "revoke-cf-route";
            act.append(btn);
          } else {
            const btn = button("撤销隧道", async () => {
              if (!confirm(`确认撤销反向隧道及回环 Caddy 路由 ${r.route_id} (${r.domain})？`)) return "已取消。";
              await api(`bastion/tunnels/${encodeURIComponent(r.route_id)}`, undefined, "DELETE");
              return refresh("cf-tunnels");
            }, true);
            btn.dataset.action = "revoke-bastion-tunnel";
            act.append(btn);
          }
        }
        row.insertCell().append(act);
      }
      $("#rows").append(rt);
    }
    return `共 ${cfGrants.length} 条 CF 授权，${mergedRoutes.length} 条隧道路由`;
  }

  if (key === "backup-escrow") {
    $("#section-subtitle").textContent = "组织备份托管台账：成员在组织内上传的加密备份归属组织所有，离职撤权后组织仍保有完整访问与解密权。";
    $("#section-subtitle").hidden = false;
    appendMemberBackupPolicyToggle("backup-escrow");
    if (isAdminOrOwner || can("host_manage")) {
      try {
        const cfg = await api("backups/storage-config");
        const configs = cfg.storage_configs || [];
        if (configs.length) {
          const grid = element("div");
          grid.className = "card-grid";
          for (const c of configs) {
            const card = element("div");
            card.className = "kv-card";
            card.append(
              element("small", `${c.provider} (${c.target_id})`),
              element("strong", `${c.endpoint} / ${c.bucket}`),
            );
            grid.append(card);
          }
          $("#rows").append(grid);
        }
      } catch {}
    }
    let records = [];
    let ledgerBlockedReason = "";
    try {
      const ledgerData = await api("backups/ledger");
      records = ledgerData.records || [];
    } catch (err) {
      if (err.payload?.code === "ORG_MEMBER_BACKUP_DISABLED") {
        ledgerBlockedReason = err.message;
      } else {
        throw err;
      }
    }
    if (ledgerBlockedReason) {
      const warn = element("div", ledgerBlockedReason);
      warn.className = "callout warn";
      $("#rows").append(warn);
    } else if (records.length) {
      const t = element("table");
      t.id = "backup-ledger-table";
      const h = t.createTHead().insertRow();
      for (const label of Object.values(columns)) h.append(element("th", label));
      const tb = t.createTBody();
      for (const item of records) {
        const row = tb.insertRow();
        for (const name of Object.keys(columns)) {
          const v = item[name];
          row.insertCell().textContent = typeof v === "boolean" ? (v ? "是" : "否") : v ?? "—";
        }
      }
      $("#rows").append(t);
    } else {
      $("#rows").append(element("p", "暂无组织托管备份记录"));
    }
    return `共 ${records.length} 条组织托管备份记录`;
  }

  const tplPageLimit = opts.templatesLimit || "20";
  const data = key === "templates"
    ? await api(`templates?limit=${encodeURIComponent(tplPageLimit)}`)
    : await api(key);
  const items = [...(data[key.replace("-", "_")] || [])];
  let tplNextCursor = key === "templates" ? (data.next_cursor || null) : null;
  let tplHasMore = key === "templates" ? Boolean(data.has_more) : false;
  let tplTotalVisible = key === "templates" ? (data.total_visible ?? items.length) : items.length;
  let invitations = [];
  let memberDepts = [];
  let memberDeptMap = new Map();
  let memberRevocationMap = new Map();
  if (key === "members") {
    const invRes = await api("invitations");
    invitations = invRes.invitations || [];
    try {
      const deptRes = await api("departments");
      memberDepts = deptRes.departments || [];
      for (const d of memberDepts) {
        memberDeptMap.set(d.department_id, `${d.name} (${d.department_id})`);
      }
    } catch {}
    if (can("audit_read")) {
      try {
        const revRes = await api("revocations");
        for (const rev of (revRes.revocations || [])) {
          if (!rev.target_device_id && !memberRevocationMap.has(rev.member_id)) {
            memberRevocationMap.set(rev.member_id, rev);
          }
        }
      } catch {}
    }
    // O01: Pure Node Licensing summary bar (no official seat billing cap!)
    const summaryBar = element("div");
    summaryBar.className = "summary-bar";
    const activeCount = me.active_members_count ?? items.filter(m => m.status === "active").length;
    const modeBadge = element("span", "授权模式：纯节点授权 (node_only · 官网不限成员数)");
    modeBadge.className = "badge allow";
    const countText = me.internal_member_soft_cap != null
      ? `活跃成员：${activeCount} / 本地内部软上限 ${me.internal_member_soft_cap}`
      : `活跃成员：${activeCount}（未设内部上限）`;
    const countBadge = element("span", countText);
    countBadge.className = me.internal_member_soft_cap && activeCount >= me.internal_member_soft_cap ? "badge warn" : "badge";
    summaryBar.append(modeBadge, countBadge);
    $("#rows").append(summaryBar);

    // Mount container for O03 4-Column Member Asset Grant Editor
    const editorHost = element("div");
    editorHost.id = "grant-editor-host";
    $("#rows").append(editorHost);
  }

  if (key === "members" && !restricted) {
    const depts = memberDepts.map(d => [d.department_id, d.name]);
    actionForm("invite", [["login_handle", "成员账号"], ["display_name", "姓名"],
      ["department_id", "部门", select("department_id", [["", "未分配"], ...depts])],
      ["role", "角色", select("role", roles)]], "生成邀请", async body => {
      if (!body.department_id) delete body.department_id;
      const invitation = await api("invitations", body);
      $("#invite").reset();
      result(`请通过安全渠道交给受邀人。一次性邀请码：${invitation.invite_code}`);
      await refresh("members");
      return "邀请已创建。";
    });
    const pwInput = element("input");
    pwInput.type = "password";
    pwInput.minLength = 8;
    pwInput.required = true;
    pwInput.autocomplete = "new-password";
    actionForm("create-member", [
      ["login_handle", "直接创建账号"],
      ["display_name", "姓名"],
      ["password", "初始密码（至少 8 位）", pwInput],
      ["department_id", "部门", select("department_id", [["", "未分配"], ...depts])],
      ["role", "角色", select("role", roles)],
    ], "直接创建成员", async body => {
      if (!body.department_id) delete body.department_id;
      await api("members", body);
      $("#create-member").reset();
      return refresh("members");
    });
  }

  if (key === "departments" && !restricted) {
    actionForm("department", [["name", "部门名称"]], "新建部门", body => reload(key, body));
  }

  if (key === "templates") {
    $("#section-subtitle").textContent = "本组织私有模板严格保留在本组织内部（T09 已彻底切断官网投稿出口）。支持 UTF-8 两步流式上传（最高 2 GiB）、修订摘要锁定审核与 SHA-256 核验下载。";
    $("#section-subtitle").hidden = false;

    let orgDepts = [];
    let orgMembers = [];
    if (can("member_and_device_manage")) {
      try { orgDepts = (await api("departments")).departments || []; } catch {}
      try { orgMembers = (await api("members")).members || []; } catch {}
    }

    if (!restricted && can("policy_configure")) {
      let curPolicy = null;
      try {
        curPolicy = (await api("templates/policy")).policy;
      } catch {}
      const maxBytesInput = element("input");
      maxBytesInput.type = "number";
      maxBytesInput.min = "1";
      maxBytesInput.value = String(curPolicy?.max_template_bytes ?? me.max_template_bytes ?? 2147483648);
      const backendSel = select("storage_backend", [["org_server", "组织服务器磁盘 (org_server)"], ["org_s3_oss", "组织 S3/OSS 对象存储 (org_s3_oss)"]]);
      const effBackend = curPolicy?.storage_backend ?? me.storage_backend;
      backendSel.value = effBackend === "org_s3_oss" ? "org_s3_oss" : "org_server";
      const s3BucketPolicyInput = element("input");
      s3BucketPolicyInput.placeholder = "可选：覆盖 S3 Bucket";
      s3BucketPolicyInput.value = curPolicy?.s3_bucket ?? me.s3_bucket ?? "";
      const s3PrefixPolicyInput = element("input");
      s3PrefixPolicyInput.placeholder = "可选：对象前缀（默认 org-templates）";
      s3PrefixPolicyInput.value = curPolicy?.s3_prefix ?? me.s3_prefix ?? "";
      actionForm("template-policy-form", [
        ["max_template_bytes", "单模板上限（字节，默认 2 GiB = 2147483648）", maxBytesInput],
        ["storage_backend", "存储后端", backendSel],
        ["s3_bucket", "S3 Bucket（可选）", s3BucketPolicyInput, true],
        ["s3_prefix", "S3 对象前缀（可选）", s3PrefixPolicyInput, true],
      ], "保存模板存储策略", async body => {
        await api("templates/policy", {
          max_template_bytes: Number(body.max_template_bytes),
          storage_backend: body.storage_backend,
          s3_bucket: String(body.s3_bucket || "").trim(),
          s3_prefix: String(body.s3_prefix || "").trim(),
        }, "PUT");
        return refresh("templates");
      });
    }

    if (!restricted && can("template_author_internal")) {
      const visSel = select("visibility_mode", [["all_members", "全员可见 (all_members)"], ["departments", "指定部门 (departments)"], ["members", "指定成员 (members)"]]);
      const deptIdsInput = element("input");
      deptIdsInput.placeholder = "指定部门时必填（逗号分隔）";
      const memIdsInput = element("input");
      memIdsInput.placeholder = "指定成员时必填（逗号分隔）";
      actionForm("template-form", [
        ["name", "模板名称（仅元数据）"],
        ["resource_kind", "资源类型", select("resource_kind", [["project_template", "项目模板"], ["app_template", "应用模板"], ["app_recipe", "应用配方"], ["skill", "Skill"], ["mcp", "MCP"]])],
        ["version", "版本号"],
        ["summary", "说明"],
        ["visibility_mode", "可见范围", visSel, true],
        ["visible_department_ids", "可见部门编号", deptIdsInput, true],
        ["visible_member_ids", "可见成员编号", memIdsInput, true],
      ], "保存内部模板元数据", body => {
        const splitCsv = raw => (raw || "").split(",").map(s => s.trim()).filter(Boolean);
        const vis = body.visibility_mode || "all_members";
        const depts = splitCsv(body.visible_department_ids);
        const mems = splitCsv(body.visible_member_ids);
        if (vis === "departments" && !depts.length) throw new Error("可见范围为「指定部门」时，部门编号不能为空");
        if (vis === "members" && !mems.length) throw new Error("可见范围为「指定成员」时，成员编号不能为空");
        return reload("templates", {
          name: body.name,
          resource_kind: body.resource_kind,
          version: body.version,
          summary: body.summary,
          visibility_mode: vis,
          visible_department_ids: depts,
          visible_member_ids: mems,
        });
      });

      // T03 + T06: Two-step UTF-8 JSON upload init (`POST /v1/org/templates/uploads`) + raw stream content (`PUT .../content`)
      const uploadForm = element("form");
      uploadForm.id = "template-upload-form";
      uploadForm.method = "post";

      const makeField = (name, title, control, optional = false, wide = false) => {
        const w = element("label", title);
        if (wide) w.className = "wide";
        const inp = control || element("input");
        inp.name = name;
        if (!control && !optional) inp.required = true;
        w.append(inp);
        return [w, inp];
      };

      const [wName] = makeField("name", "流式上传模板名称（支持中文 UTF-8）");
      const [wDesc] = makeField("description", "模板说明（支持中文 UTF-8）", null, true);
      const [wKind] = makeField("resource_kind", "类型", select("resource_kind", [["app_template", "应用模板"], ["project_template", "项目模板"], ["skill", "Skill"], ["mcp", "MCP"]]));
      const [wVer, verInp] = makeField("version", "版本号");
      verInp.value = "1.0.0";
      const [wTid, tidInp] = makeField("template_id", "已有模板编号（续传新版时填写，可选）", null, true);
      tidInp.placeholder = "留空则创建新模板";
      const upVisSel = select("visibility_mode", [["all_members", "本组织全员可见 (all_members)"], ["departments", "仅指定部门 (departments)"], ["members", "仅指定成员 (members)"]]);
      const [wVis] = makeField("visibility_mode", "可见范围", upVisSel);

      const upDeptWrap = element("div");
      upDeptWrap.className = "wide";
      upDeptWrap.id = "upload-departments-picker";
      upDeptWrap.hidden = true;
      upDeptWrap.append(element("strong", "选择可见部门（必选至少 1 个）"));
      const deptPickerBox = element("div");
      deptPickerBox.className = "picker-box";
      for (const d of orgDepts) {
        const chip = element("label");
        chip.className = "picker-chip";
        const cb = element("input");
        cb.type = "checkbox";
        cb.name = "pick_dept_id";
        cb.value = d.department_id;
        chip.append(cb, element("span", `${d.name} (${d.department_id})`));
        deptPickerBox.append(chip);
      }
      const upDeptCsv = element("input");
      upDeptCsv.name = "visible_department_ids";
      upDeptCsv.placeholder = "或手动输入部门编号（逗号分隔）";
      upDeptWrap.append(deptPickerBox, upDeptCsv);

      const upMemWrap = element("div");
      upMemWrap.className = "wide";
      upMemWrap.id = "upload-members-picker";
      upMemWrap.hidden = true;
      upMemWrap.append(element("strong", "选择可见成员（必选至少 1 个）"));
      const memPickerBox = element("div");
      memPickerBox.className = "picker-box";
      for (const m of orgMembers.filter(x => x.status === "active")) {
        const chip = element("label");
        chip.className = "picker-chip";
        const cb = element("input");
        cb.type = "checkbox";
        cb.name = "pick_member_id";
        cb.value = m.member_id;
        chip.append(cb, element("span", `${m.display_name} / ${m.login_handle} (${m.member_id})`));
        memPickerBox.append(chip);
      }
      const upMemCsv = element("input");
      upMemCsv.name = "visible_member_ids";
      upMemCsv.placeholder = "或手动输入成员编号（逗号分隔）";
      upMemWrap.append(memPickerBox, upMemCsv);

      const syncUploadPickers = () => {
        upDeptWrap.hidden = upVisSel.value !== "departments";
        upMemWrap.hidden = upVisSel.value !== "members";
      };
      upVisSel.onchange = syncUploadPickers;

      const fileInput = element("input");
      fileInput.type = "file";
      fileInput.required = true;
      const [wFile] = makeField("archive", "归档包 (.tar.gz / .tar.zst / .tar)", fileInput);

      uploadForm.append(wName, wDesc, wKind, wVer, wTid, wVis, upDeptWrap, upMemWrap, wFile, element("button", "两步 UTF-8 流式上传 (最高 2 GiB)"));
      submit(uploadForm, async body => {
        const f = uploadForm.elements.archive.files?.[0];
        if (!f) throw new Error("请选择要上传的归档文件");
        const vis = body.visibility_mode || "all_members";
        const splitCsv = raw => String(raw || "").split(",").map(s => s.trim()).filter(Boolean);
        const checkedDepts = Array.from(uploadForm.querySelectorAll("input[name='pick_dept_id']:checked"), el => el.value);
        const checkedMems = Array.from(uploadForm.querySelectorAll("input[name='pick_member_id']:checked"), el => el.value);
        const depts = [...new Set([...checkedDepts, ...splitCsv(body.visible_department_ids)])];
        const mems = [...new Set([...checkedMems, ...splitCsv(body.visible_member_ids)])];
        if (vis === "departments" && !depts.length) {
          throw new Error("可见范围为「指定部门」时，必须至少选择或填写一个部门编号");
        }
        if (vis === "members" && !mems.length) {
          throw new Error("可见范围为「指定成员」时，必须至少选择或填写一个成员编号");
        }
        const initPayload = {
          template_id: String(body.template_id || "").trim() || undefined,
          name: String(body.name || "").trim(),
          description: String(body.description || "").trim(),
          resource_kind: body.resource_kind,
          version: String(body.version || "").trim(),
          filename: f.name,
          visibility_mode: vis,
          visible_department_ids: depts,
          visible_member_ids: mems,
        };
        const initRes = await api("templates/uploads", initPayload, "POST");
        const putResp = await fetch(
          `/v1/org/templates/uploads/${encodeURIComponent(initRes.upload_id)}/content`,
          {
            method: "PUT",
            redirect: "error",
            cache: "no-store",
            credentials: "omit",
            headers: { Authorization: `Bearer ${token}` },
            body: f,
          },
        );
        const out = await putResp.json().catch(() => ({}));
        if (!putResp.ok || out.ok !== true) {
          throw new Error(out.error || `流式内容上传失败 (${putResp.status})`);
        }
        uploadForm.reset();
        syncUploadPickers();
        await refresh("templates");
        return `已通过两步 UTF-8 流式上传模板「${out.name}」v${out.version}（SHA-256 ${String(out.archive_sha256 || "").slice(0, 12)}…），状态：待审核。`;
      });
      $("#actions").append(uploadForm);
    }
  }

  const openGrantEditorFor = async memberObj => {
    activeGrantEditorMemberId = memberObj.member_id;
    const host = $("#grant-editor-host");
    if (!host) return;
    host.replaceChildren(element("p", "正在加载成员资产授权详情…"));
    const [freshMemberRes, assetsRes, devicesRes] = await Promise.all([
      api(`members/${encodeURIComponent(memberObj.member_id)}`),
      api("assets").catch(() => ({ projects: [], hosts: [], applications: [] })),
      api("devices").catch(() => ({ devices: [] })),
    ]);
    host.replaceChildren();
    renderMemberGrantEditor(
      host,
      me,
      freshMemberRes.member,
      assetsRes,
      devicesRes.devices || [],
      memberDepts,
      async savedMember => {
        activeGrantEditorMemberId = savedMember.member_id;
        await refresh("members");
      },
      () => {
        activeGrantEditorMemberId = null;
        host.replaceChildren();
      },
    );
  };

  const table = element("table");
  if (key === "members") table.id = "members-table";
  if (key === "devices") table.id = "devices-table";
  if (key === "templates") table.id = "templates-table";
  const head = table.createTHead().insertRow();
  for (const label of [...Object.values(columns), "操作"]) head.append(element("th", label));
  const tbody = table.createTBody();
  const appendRowItem = item => {
    const row = tbody.insertRow();
    if (key === "members") row.dataset.memberId = item.member_id;
    if (key === "devices") row.dataset.deviceId = item.device_id;
    if (key === "templates") row.dataset.templateId = item.template_id;
    for (const name of Object.keys(columns)) {
      if (key === "revocations" && name === "state") {
        const cell = row.insertCell();
        const badge = element("span", formatRevocationState(item.state));
        badge.className = item.state === "cleaned_verified" ? "badge allow" : item.state === "locked_retry_pending" ? "badge deny" : "badge warn";
        cell.append(badge);
        continue;
      }
      if (key === "revocations" && name === "device_progress") {
        const cell = row.insertCell();
        const ul = element("ul");
        ul.className = "sublist";
        const receipts = item.device_receipts || [];
        if (receipts.length) {
          for (const rec of receipts) {
            const detail = rec.last_failure_reason ? `（${rec.last_failure_reason}）` : "";
            ul.append(element("li", `设备 ${rec.device_id}: ${formatRevocationState(rec.state)}${detail}`));
          }
        } else {
          ul.append(element("li", "暂无已登记设备回执"));
        }
        const batchCount = item.handoff_batch_count ?? 0;
        const batchSummary = (item.handoff_batches || [])
          .map(b => `${b.device_id}#${String(b.manifest_sha256 || "").slice(0, 8)}(${b.entries_count}文件/${b.chunked_assets_count}分块)`)
          .join("; ");
        ul.append(element("li", `移交批次: ${batchCount}${batchSummary ? ` · ${batchSummary}` : ""}`));
        cell.append(ul);
        continue;
      }
      if (key === "members" && name === "department_id") {
        row.insertCell().textContent = item.department_id
          ? (memberDeptMap.get(item.department_id) || item.department_id)
          : "未分配";
        continue;
      }
      if (key === "members" && name === "status") {
        const cell = row.insertCell();
        if (item.status === "active") {
          const b = element("span", "活跃 (active)");
          b.className = "badge allow";
          cell.append(b);
        } else if (item.status === "disabled") {
          const b = element("span", "已暂停 (disabled · 可恢复)");
          b.className = "badge warn";
          cell.append(b);
        } else {
          const rev = memberRevocationMap.get(item.member_id);
          const revText = rev ? ` · ${formatRevocationState(rev.state)}` : "";
          const b = element("span", `永久撤权 (revoked)${revText}`);
          b.className = "badge deny";
          cell.append(b);
        }
        continue;
      }
      if (key === "members" && name === "policy_version") {
        row.insertCell().textContent = `v${item.policy_version ?? 1}`;
        continue;
      }
      if (key === "templates" && name === "visibility") {
        const depts = item.visible_department_ids || [];
        const mems = item.visible_member_ids || [];
        const scopeExtra = item.visibility === "departments"
          ? ` (${depts.length} 部门)`
          : item.visibility === "members"
            ? ` (${mems.length} 成员)`
            : " (本组织全员)";
        row.insertCell().textContent = `${item.visibility || "all_members"}${scopeExtra}`;
        continue;
      }
      if (key === "templates" && name === "published_version") {
        row.insertCell().textContent = item.published_version || "未发布";
        continue;
      }
      const value = item[name];
      row.insertCell().textContent = typeof value === "boolean" ? (value ? "是" : "否") : value ?? "—";
    }

    const actions = element("div");
    actions.className = "controls";
    row.insertCell().append(actions);
    const other = item.member_id !== me.member.member_id;
    const manageableActive = (other || key === "devices") && item.status === "active"
      && item.role !== "owner" && (owner || item.role !== "admin");
    const manageableDisabled = other && item.status === "disabled"
      && item.role !== "owner" && (owner || item.role !== "admin");

    if (key === "members" && manageableActive && can("policy_configure") && !restricted) {
      const editBtn = button("编辑授权", () => openGrantEditorFor(item));
      editBtn.dataset.action = "edit-grants";
      actions.append(editBtn);

      const role = select("role", roles);
      role.setAttribute("aria-label", `${item.display_name} 的角色`);
      role.value = item.role;
      actions.append(role, button("保存角色", () => reload(`members/${encodeURIComponent(item.member_id)}/grants`,
        { role: role.value, expected_policy_version: item.policy_version, reason: "快速角色调整" }, "PUT"), false, true));
    }

    if (key === "members" && manageableActive && can("member_and_device_manage") && !restricted) {
      const pauseBtn = button("暂停成员", async () => {
        if (!confirm(`确认暂停成员 ${item.display_name}？暂停后会话立即失效，稍后可随时恢复。`)) return "已取消。";
        await api(`members/${encodeURIComponent(item.member_id)}/disable`, {});
        return refresh("members");
      }, false, false, "warn");
      pauseBtn.dataset.action = "disable-member";
      actions.append(pauseBtn);
    }

    if (key === "members" && manageableDisabled && can("member_and_device_manage") && !restricted) {
      const resumeBtn = button("恢复成员", async () => {
        await api(`members/${encodeURIComponent(item.member_id)}/enable`, {});
        return refresh("members");
      });
      resumeBtn.dataset.action = "enable-member";
      actions.append(resumeBtn);
    }

    if (key === "devices" && item.status === "active" && !restricted && (can("member_and_device_manage") || can("policy_configure"))) {
      const execBtn = button(
        item.local_exec_authorized ? "禁止本机运行" : "允许本机运行",
        async () => {
          await api(`devices/${encodeURIComponent(item.device_id)}/policy`, {
            local_exec_authorized: !item.local_exec_authorized,
          });
          return refresh("devices");
        },
        false,
        true,
      );
      execBtn.dataset.action = "toggle-device-local-exec";
      const leaseBtn = button(
        item.offline_lease_allowed ? "禁止离线租约" : "允许离线租约",
        async () => {
          await api(`devices/${encodeURIComponent(item.device_id)}/policy`, {
            offline_lease_allowed: !item.offline_lease_allowed,
          });
          return refresh("devices");
        },
        false,
        true,
      );
      leaseBtn.dataset.action = "toggle-device-offline-lease";
      actions.append(execBtn, leaseBtn);
    }

    if (["members", "devices"].includes(key) && manageableActive && can("revoke_member_or_device")) {
      const device = key === "devices";
      const revBtn = button(device ? "撤销设备" : "永久撤权", async () => {
        const reason = prompt(`确认永久撤销 ${item.display_name || item.device_label}？（不可恢复，将进入待送达→已锁定→移交中→失败重试→已核验流程）请输入原因：`);
        if (!reason?.trim()) return "已取消。";
        await api("revocations", {
          member_id: item.member_id,
          target_device_id: item.device_id,
          trigger: device ? "device_revoked" : "admin_remove_member",
          reason,
        });
        return refresh("revocations");
      }, true);
      revBtn.dataset.action = device ? "revoke-device" : "revoke-member";
      actions.append(revBtn);
    }

    if (key === "members" && (manageableActive || !other) && item.status === "active" && !restricted) {
      const resetBtn = element("button", other ? "重置密码" : "修改密码");
      resetBtn.type = "button";
      resetBtn.className = "secondary";
      resetBtn.dataset.action = "reset-password";
      resetBtn.onclick = () => openPasswordDialog(item, !other);
      actions.append(resetBtn);
    }

    // T02 / T03: Revision-locked review modal (NO T09 public submission button!)
    if (key === "templates" && !restricted && can("template_approve_internal") && item.review_status === "pending_review") {
      const revBtn = element("button", "审核修订");
      revBtn.type = "button";
      revBtn.dataset.action = "review-template";
      revBtn.onclick = () => openTemplateReviewDialog(item);
      actions.append(revBtn);
    }

    // T07: Verified download with real SHA-256 check + browser download
    if (key === "templates" && (item.size_bytes > 0 || item.published_size_bytes > 0)) {
      const dlBtn = button("核验并下载", () => downloadVerifiedTemplate(item), false, true);
      dlBtn.dataset.action = "download-template";
      actions.append(dlBtn);
    }

    if (key === "revocations" && can("revoke_member_or_device")) {
      for (const asset of (item.recoverable_assets || [])) {
        const kindTag = asset.kind === "chunked" ? `分块(${asset.chunk_count})` : "直传";
        actions.append(button(`恢复 ${asset.original_path} [${kindTag}]`, () => downloadHandoffAsset(item.revocation_id, asset), false, true));
      }
    }
  };
  for (const item of items) appendRowItem(item);
  $("#rows").append(items.length ? table : element("p", "暂无记录"));

  if (key === "templates") {
    const pagerHost = element("div");
    pagerHost.id = "templates-pagination-host";
    const seenTemplateIds = new Set(items.map(t => t.template_id));
    const renderTemplatesPager = () => {
      pagerHost.replaceChildren();
      const pager = element("div");
      pager.className = "pagination-bar";
      const limitSel = select("templates_limit", [["2", "每页 2 条"], ["5", "每页 5 条"], ["10", "每页 10 条"], ["20", "每页 20 条"], ["50", "每页 50 条"]]);
      limitSel.id = "templates-page-limit";
      limitSel.value = String(tplPageLimit);
      limitSel.onchange = () => run(() => refresh("templates", { templatesLimit: limitSel.value }));
      pager.append(
        element("span", `显示 ${items.length} / ${tplTotalVisible} 个可见组织模板`),
        limitSel,
      );
      if (tplHasMore && tplNextCursor) {
        const moreBtn = button("加载更多", async () => {
          const next = await api(`templates?limit=${encodeURIComponent(tplPageLimit)}&cursor=${encodeURIComponent(tplNextCursor)}`);
          const nextRows = next.templates || [];
          for (const t of nextRows) {
            if (!seenTemplateIds.has(t.template_id)) {
              seenTemplateIds.add(t.template_id);
              items.push(t);
              appendRowItem(t);
            }
          }
          tplTotalVisible = next.total_visible ?? items.length;
          tplNextCursor = next.next_cursor || null;
          tplHasMore = Boolean(next.has_more);
          renderTemplatesPager();
          return `已追加加载，当前显示 ${items.length} / ${tplTotalVisible} 个组织模板`;
        }, false, true);
        moreBtn.id = "templates-load-more";
        pager.append(moreBtn);
      }
      pagerHost.append(pager);
    };
    renderTemplatesPager();
    $("#rows").append(pagerHost);
  }

  if (key === "members" && activeGrantEditorMemberId) {
    const target = items.find(m => m.member_id === activeGrantEditorMemberId && m.status === "active");
    if (target) {
      await openGrantEditorFor(target);
    } else {
      activeGrantEditorMemberId = null;
    }
  }

  if (key === "members") {
    $("#rows").append(element("h3", "邀请记录"));
    if (invitations.length) {
      const invTable = element("table");
      invTable.id = "invitations-table";
      const invHead = invTable.createTHead().insertRow();
      for (const label of ["账号", "姓名", "部门", "角色", "状态", "邀请码前缀", "创建时间", "操作"]) invHead.append(element("th", label));
      const invBody = invTable.createTBody();
      for (const inv of invitations) {
        const row = invBody.insertRow();
        const deptDisp = inv.department_id ? (memberDeptMap.get(inv.department_id) || inv.department_id) : "未分配";
        for (const val of [inv.login_handle, inv.display_name, deptDisp, inv.role, inv.status, inv.invite_code_preview, inv.created_at]) {
          row.insertCell().textContent = val ?? "—";
        }
        const invAct = element("div");
        invAct.className = "controls";
        if (inv.status === "pending" && inv.invite_id && (can("member_and_device_manage") || can("revoke_member_or_device"))) {
          const revInvBtn = button("撤销邀请", async () => {
            if (!confirm(`确认撤销给 ${inv.login_handle} 的待接受邀请？`)) return "已取消。";
            await api(`invitations/${encodeURIComponent(inv.invite_id)}/revoke`, {});
            return refresh("members");
          }, true);
          revInvBtn.dataset.action = "revoke-invitation";
          invAct.append(revInvBtn);
        }
        row.insertCell().append(invAct);
      }
      $("#rows").append(invTable);
    } else {
      $("#rows").append(element("p", "暂无邀请记录"));
    }
  }

  return restricted ? "授权受限，不能新增成员或发布模板。已有业务继续运行。" : `共 ${items.length} 条记录`;
}

// Initial boot: detect org initialization state & parse #hash route
async function initConsole() {
  const initialHash = parseHash();
  if (initialHash && initialHash !== "setup" && HASH_TO_TAB[initialHash]) {
    intendedHash = initialHash;
  }
  try {
    orgInfo = await api("info");
    await renderSetupWizard(orgInfo);
    if (!orgInfo.initialized || initialHash === "setup") {
      $("#setup-wizard").hidden = false;
      $("#entry").hidden = true;
      $("#setup-open-btn").hidden = true;
      if (!orgInfo.initialized && initialHash !== "setup") {
        setHashQuietly("setup");
      }
      notice(orgInfo.initialized ? "本节点已完成初始化。" : "检测到组织节点尚未初始化，请按向导完成首次开通。");
    } else {
      $("#setup-wizard").hidden = true;
      $("#entry").hidden = false;
      $("#setup-open-btn").hidden = false;
      updateTargetHashHint();
    }
  } catch (err) {
    $("#setup-wizard").hidden = true;
    $("#entry").hidden = false;
    notice(`读取节点状态失败：${err.message}`, true);
  }
}

initConsole();
