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

function notice(message, error = false) {
  $("#notice").className = error ? "error" : "";
  $("#notice").textContent = message;
}

function clearSession() {
  generation++;
  token = "";
  current = "";
  passwordTarget = null;
  if ($("#result").open) $("#result").close();
  $("#result p").textContent = "";
  if ($("#password-dialog").open) $("#password-dialog").close();
  $("#password-target").textContent = "";
  $("#password-form").reset();
  for (const selector of ["nav", "#rows", "#actions", "#identity", "#title", "#section-subtitle"]) $(selector).replaceChildren();
  $("#section-subtitle").hidden = true;
  $("#entry").hidden = false;
  $("#workspace").hidden = $("#logout").hidden = true;
  $("#login").reset();
  $("#accept").reset();
}

async function api(path, data, method = data ? "POST" : "GET") {
  const epoch = generation;
  const response = await fetch(`/v1/org/${path}`, {
    method, redirect: "error", cache: "no-store", credentials: "omit",
    signal: AbortSignal.timeout(20000),
    headers: { "Content-Type": "application/json", ...(token && { Authorization: `Bearer ${token}` }) },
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
  if (!response.ok || value.ok !== true) throw new Error(value.error || `请求失败 (${response.status})`);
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

function submit(form, task) {
  form.onsubmit = event => {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(form));
    form.querySelectorAll("input[type=password], [data-secret='1']").forEach(input => input.value = "");
    run(() => task(data));
  };
}

submit($("#login"), async data => {
  const session = await api("auth/login", data);
  if (!session.access_token) throw new Error("缺少组织会话");
  token = session.access_token;
  $("#entry").hidden = true;
  $("#workspace").hidden = $("#logout").hidden = false;
  return refresh();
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
$("#logout").onclick = () => run(async () => {
  try {
    await api("auth/logout", {});
    return "已退出组织后台。";
  } finally {
    clearSession();
  }
});
window.addEventListener("pagehide", clearSession);

function button(label, task, danger = false, secondary = false) {
  const node = element("button", label);
  node.type = "button";
  if (danger) node.className = "danger";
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

function actionForm(id, fields, label, task) {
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
  $("#actions").append(form);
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
    URL.revokeObjectURL(url);
  }
  return `已流式恢复 ${asset.original_path}（${blob.size} 字节，SHA-256 ${sha.slice(0, 12)}…）`;
}

const tabs = [
  ["members", "成员与角色", "member_and_device_manage", { display_name: "成员", login_handle: "账号", role: "角色", status: "状态" }],
  ["departments", "部门", "member_and_device_manage", { name: "部门", department_id: "编号" }],
  ["devices", "设备", "member_and_device_manage", { device_label: "设备", member_id: "成员编号", platform_os: "平台", status: "状态" }],
  ["projects", "资产与项目", "project_read_meta", { asset_type: "类型", display_name: "名称", asset_id: "编号", host_or_version: "主机/版本", remote_only: "仅远程", export_allowed: "允许导出" }],
  ["templates", "组织模板审核与策略", "template_use_org_private", { name: "模板", latest_version: "版本", visibility: "范围", review_status: "审核状态", approved_internal: "内部通过" }],
  ["git-governance", "Git 治理与 Gitea", "git_manage", { repo_name: "仓库名称", platform: "平台", provider_kind: "来源", default_branch: "默认分支", protected_branches: "受保护分支", require_merge_approval: "合并审批", remote_url: "仓库地址" }],
  ["cf-tunnels", "CF 与隧道授权", "tunnel_manage", { zone_domain: "域名区域", subject_type: "主体类型", subject_id: "主体编号", allowed_subdomains: "允许子域名", tunnel_name: "隧道名称", status: "状态" }],
  ["revocations", "撤权进度", "audit_read", { member_id: "成员", target_device_id: "目标设备", state: "总状态", device_progress: "设备回执与移交", updated_at: "更新时间" }],
  ["backups", "备份与恢复", "audit_read", { backup_id: "备份", created_at: "时间", size_bytes: "字节", sha256: "SHA-256" }],
  ["backup-escrow", "备份与存储归属", "audit_read", { backup_id: "备份编号", created_by_member_id: "创建成员", owner_org_id: "归属组织", target_provider: "存储", remote_object_key: "对象路径", size_bytes: "字节", ownership_retained: "离职留存", status: "状态" }],
  ["vault", "加密保险库", "policy_configure", { secret_id: "凭据编号", scope_kind: "作用域", target_id: "目标编号", label: "标签", auth_kind: "认证方式", host_key_sha256: "主机指纹 Pin", created_by: "创建人", updated_at: "更新时间" }],
  ["host-grants", "主机与堡垒机授权", "policy_configure", { grant_id: "授权编号", subject_type: "主体类型", subject_id: "主体编号", host_id: "主机编号", allowed_actions: "允许操作", allowed_port_ranges: "允许端口段", allowed_domains: "允许域名", status: "状态", updated_at: "更新时间" }],
  ["mcp-gateway", "MCP 网关与授权", "policy_configure", { conn_id: "连接编号", platform_id: "平台", display_name: "显示名称", transport_mode: "传输方式", endpoint_url: "网关地址", vault_secret_id: "凭据编号", status: "状态", updated_at: "更新时间" }],
  ["audit-logs", "审计", "audit_read", { created_at: "时间", actor_id: "操作人", action: "操作", target_id: "对象", outcome: "结果", detail: "详情" }],
  ["policy", "策略与授权", "policy_configure", {}],
];

async function refresh(requested = current) {
  for (const selector of ["nav", "#rows", "#actions", "#title", "#identity", "#section-subtitle"]) $(selector).replaceChildren();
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
    if (can("license_renew")) {
      const licInput = element("textarea");
      licInput.required = true;
      licInput.placeholder = '{"payload":{...},"issuer_public_key_b64":"...","signature_b64":"..."}';
      actionForm("license-renew", [
        ["signed_license", "签名实例许可证 JSON（续费）", licInput],
      ], "导入续费许可证", async body => {
        let parsed;
        try {
          parsed = JSON.parse(body.signed_license);
        } catch {
          throw new Error("许可证 JSON 格式无效");
        }
        await api("license/renew", { signed_license: parsed });
        return refresh("policy");
      });
    }
    const grid = element("div");
    grid.className = "card-grid";
    const cards = [
      ["实例编号", me.org_instance_id],
      ["组织名称 / 编号", `${me.organization_name || "—"} (${me.organization_id})`],
      ["实例授权状态", me.license_state],
      ["当前许可证编号", me.license_id || "—"],
      ["授权到期时间", me.license_expires_at || "—"],
      ["云端连通状态", me.cloud_unreachable ? "失联宽限中" : "正常"],
      ["账号席位配额", `${me.active_members_count ?? 0} / ${me.seat_limit ?? "不限"}`],
      ["组织模板上限", `${me.max_template_bytes ?? 2147483648} 字节 (${me.storage_backend || "org_server"})`],
      ["离线工作策略", me.offline_allowed ? `允许（${me.offline_lease_ttl_hours} 小时）` : "已禁用"],
      ["策略版本", String(me.policy_version)],
      ["组织实例公钥", me.org_public_key_b64 || "—"],
    ];
    for (const [label, value] of cards) {
      const card = element("div");
      card.className = "kv-card";
      card.append(element("small", label), element("strong", value));
      grid.append(card);
    }
    $("#rows").append(grid);
    return restricted ? "授权受限，请导入有效续费许可证。已有业务继续运行。" : "策略与授权状态已加载";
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
        ["ssh_privkey", "SSH 私钥"],
        ["ssh_password", "SSH 密码"],
        ["api_token", "API Token / 密钥"],
      ]);
      const targetInput = element("input");
      targetInput.placeholder = "例如 host_prod 或 s5";
      const labelInput = element("input");
      labelInput.placeholder = "例如 生产节点 s5";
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
      const secretInput = element("textarea");
      secretInput.required = true;
      secretInput.dataset.secret = "1";
      secretInput.placeholder = "粘贴 SSH 私钥 PEM、SSH 密码或平台 Token（提交后立即清空，绝不明文回显）";
      const passInput = element("input");
      passInput.type = "password";
      passInput.autocomplete = "new-password";
      passInput.placeholder = "可选：SSH 私钥口令";

      actionForm("vault-secret-form", [
        ["scope_kind", "作用域", scopeSel],
        ["target_id", "目标编号", targetInput],
        ["label", "显示标签", labelInput, true],
        ["auth_kind", "凭据类型", authSel],
        ["host_key_sha256", "SSH 主机指纹 Pin", fpInput, true],
        ["ssh_host", "SSH 主机地址", sshHostInput, true],
        ["ssh_port", "SSH 端口", sshPortInput, true],
        ["ssh_user", "SSH 用户名", sshUserInput, true],
        ["secret_value", "凭据明文（加密写入，不可回读）", secretInput],
        ["ssh_passphrase", "私钥口令（可选）", passInput, true],
      ], "加密写入 / 轮换凭据", async body => {
        const secretFields = {};
        if (body.scope_kind === "host_ssh") {
          if (body.auth_kind === "ssh_password") secretFields.ssh_password = body.secret_value;
          else secretFields.ssh_privkey = body.secret_value;
          if (body.ssh_passphrase) secretFields.ssh_passphrase = body.ssh_passphrase;
        } else {
          secretFields.api_token = body.secret_value;
        }
        const metadata = { auth_kind: body.auth_kind };
        if (body.label?.trim()) metadata.label = body.label.trim();
        if (body.host_key_sha256?.trim()) metadata.host_key_sha256 = body.host_key_sha256.trim();
        if (body.ssh_host?.trim()) metadata.host = body.ssh_host.trim();
        if (body.ssh_port?.trim()) metadata.port = body.ssh_port.trim();
        if (body.ssh_user?.trim()) metadata.username = body.ssh_user.trim();
        await api("vault/secrets", {
          scope_kind: body.scope_kind,
          target_id: body.target_id.trim(),
          secret_fields: secretFields,
          metadata,
        });
        $("#vault-secret-form").reset();
        await refresh("vault");
        return "凭据已使用 ChaCha20-Poly1305 加密写入组织保险库。";
      });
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
      actInput.defaultValue = "probe,exec,deploy,logs";
      actInput.value = "probe,exec,deploy,logs";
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
    const isAdminOrOwner = can("policy_configure") || can("host_manage");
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
    const grantQuery = isAdminOrOwner ? "mcp-gateway/grants?include_revoked=1" : "mcp-gateway/grants";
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
          c.conn_id,
          c.platform_id,
          c.display_name,
          c.transport_mode,
          c.endpoint_url || "—",
          c.vault_secret_id || "—",
          c.status,
          c.updated_at,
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
          g.grant_id,
          g.conn_id,
          g.subject_type,
          g.subject_id,
          g.access_mode,
          (g.allowed_tools || []).join(", ") || "*",
          `v${g.policy_version}`,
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

  if (key === "audit-logs") {
    const auditData = await api("audit-logs");
    const allLogs = auditData.audit_logs || [];
    const bastionLogs = allLogs.filter(l => String(l.action || "").startsWith("bastion."));
    const vaultLogs = allLogs.filter(l => String(l.action || "").startsWith("vault."));
    const mcpLogs = allLogs.filter(l => String(l.action || "").startsWith("mcp_gateway."));
    const summary = element("div");
    summary.className = "summary-bar";
    for (const [text, cls] of [
      [`全部事件 ${allLogs.length}`, "badge"],
      [`堡垒机审计 ${bastionLogs.length}`, "badge allow"],
      [`MCP 网关审计 ${mcpLogs.length}`, "badge allow"],
      [`保险库审计 ${vaultLogs.length}`, "badge"],
      [`MCP 拒绝 ${mcpLogs.filter(l => l.outcome === "deny").length}`, "badge deny"],
      [`堡垒机拒绝 ${bastionLogs.filter(l => l.outcome === "deny").length}`, "badge deny"],
    ]) {
      const b = element("span", text);
      b.className = cls;
      summary.append(b);
    }
    $("#rows").append(summary);

    const renderAuditRows = filterKind => {
      const existing = $("#audit-table-wrap");
      if (existing) existing.remove();
      const wrap = element("div");
      wrap.id = "audit-table-wrap";
      const filtered = allLogs.filter(l => {
        const act = String(l.action || "");
        if (filterKind === "bastion_vault") return act.startsWith("bastion.") || act.startsWith("vault.");
        if (filterKind === "member_rev") return act.startsWith("member.") || act.startsWith("revocation.");
        return true;
      });
      if (!filtered.length) {
        wrap.append(element("p", "暂无匹配审计记录"));
        $("#rows").append(wrap);
        return;
      }
      const table = element("table");
      const head = table.createTHead().insertRow();
      for (const label of Object.values(columns)) head.append(element("th", label));
      const tbody = table.createTBody();
      for (const item of filtered) {
        const row = tbody.insertRow();
        for (const name of Object.keys(columns)) {
          row.insertCell().textContent = item[name] ?? "—";
        }
      }
      wrap.append(table);
      $("#rows").append(wrap);
    };

    const filterBar = element("div");
    filterBar.className = "filter-bar";
    filterBar.append(
      button("全部审计", async () => { renderAuditRows("all"); return `显示全部 ${allLogs.length} 条审计`; }, false, true),
      button("堡垒机与保险库 (bastion/vault)", async () => { renderAuditRows("bastion_vault"); return `显示 ${bastionLogs.length + vaultLogs.length} 条堡垒机/保险库审计`; }, false, true),
      button("成员与撤权", async () => { renderAuditRows("member_rev"); return "已筛选成员与撤权审计"; }, false, true),
    );
    $("#actions").append(filterBar);
    renderAuditRows("all");
    return `共 ${allLogs.length} 条审计记录（含 ${bastionLogs.length} 条堡垒机记录）`;
  }

  if (key === "git-governance") {
    $("#section-subtitle").textContent = "管理组织外部 Git 或一键部署自托管 MIT Gitea (gitea/gitea:1.22.6)，配置分支保护与合并审批。";
    $("#section-subtitle").hidden = false;
    if (isAdminOrOwner && can("policy_configure") && !restricted) {
      const provSel = select("provider_kind", [["external_git", "外部 Git (external_git)"], ["self_hosted_gitea", "自托管 Gitea (self_hosted_gitea)"]]);
      const platSel = select("platform", [["gitea", "Gitea"], ["github", "GitHub"], ["gitlab", "GitLab"], ["gitee", "Gitee"]]);
      const protInput = element("input");
      protInput.value = "main,master";
      const reqAppSel = select("require_merge_approval", [["true", "必须审阅批准"], ["false", "允许直接合并"]]);
      const vsInput = element("input");
      vsInput.placeholder = "可选：git_platform 凭据编号";
      actionForm("git-repo-form", [
        ["repo_name", "仓库名称（如 core/erp）"],
        ["provider_kind", "仓库来源", provSel],
        ["platform", "Git 平台", platSel],
        ["remote_url", "远端仓库 HTTPS URL"],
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
      const approveSel = select("can_approve_merge", [["false", "不可审批 MR"], ["true", "允许审批 MR"]]);
      actionForm("git-grant-form", [
        ["repo_id", "仓库编号 (repo_id)"],
        ["subject_type", "主体类型", subjSel],
        ["subject_id", "成员或部门编号"],
        ["access_mode", "权限模式", modeSel],
        ["branch_protection", "分支保护", bpSel],
        ["can_approve_merge", "合并审批权限", approveSel],
      ], "授予 Git 权限", async body => {
        await api("git/grants", {
          repo_id: body.repo_id.trim(),
          subject_type: body.subject_type,
          subject_id: body.subject_id.trim(),
          access_mode: body.access_mode,
          branch_protection: body.branch_protection === "true",
          can_approve_merge: body.can_approve_merge === "true",
        });
        $("#git-grant-form").reset();
        return refresh("git-governance");
      });

      const httpPortInput = element("input");
      httpPortInput.type = "number";
      httpPortInput.value = "3000";
      const sshPortInput = element("input");
      sshPortInput.type = "number";
      sshPortInput.value = "2222";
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

    $("#rows").append(element("h3", `合并请求 Merge Requests (${mrs.length})`));
    if (mrs.length) {
      const mt = element("table");
      mt.id = "git-mrs-table";
      const mh = mt.createTHead().insertRow();
      for (const label of ["MR 编号", "仓库", "标题", "分支", "作者", "状态", "审批人", "操作"]) mh.append(element("th", label));
      const mtb = mt.createTBody();
      for (const mr of mrs) {
        const row = mtb.insertRow();
        for (const val of [
          mr.mr_id, mr.repo_id, mr.title, `${mr.source_branch} -> ${mr.target_branch}`,
          mr.author_member_id, mr.status, mr.approved_by_member_id || "—",
        ]) row.insertCell().textContent = val ?? "—";
        const act = element("div");
        act.className = "controls";
        if (mr.status === "open" && !restricted) {
          act.append(button("审批并合并", () => reload(`git/merge-requests/${encodeURIComponent(mr.mr_id)}/approve`, { approve: true, execute_merge: true })));
        }
        row.insertCell().append(act);
      }
      $("#rows").append(mt);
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
      ...cfRoutes.map(r => ["CF", r.route_id, r.hostname, r.target_url, r.member_id, r.status]),
      ...tuns.map(r => ["Bastion+Caddy", r.route_id, r.tunnel_domain, `${r.host_id}:${r.remote_bind_port}`, r.member_id, r.status]),
    ];
    if (mergedRoutes.length) {
      const rt = element("table");
      rt.id = "tunnel-routes-table";
      const rh = rt.createTHead().insertRow();
      for (const label of ["类型", "路由编号", "公网域名", "目标/端口", "成员", "状态"]) rh.append(element("th", label));
      const rtb = rt.createTBody();
      for (const r of mergedRoutes) {
        const row = rtb.insertRow();
        for (const val of r) row.insertCell().textContent = val ?? "—";
      }
      $("#rows").append(rt);
    }
    return `共 ${cfGrants.length} 条 CF 授权，${mergedRoutes.length} 条隧道路由`;
  }

  if (key === "backup-escrow") {
    $("#section-subtitle").textContent = "组织备份托管台账：成员在组织内上传的加密备份归属组织所有，离职撤权后组织仍保有完整访问与解密权。";
    $("#section-subtitle").hidden = false;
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
    const ledgerData = await api("backups/ledger");
    const records = ledgerData.records || [];
    if (records.length) {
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

  const data = await api(key);
  const items = data[key.replace("-", "_")];
  let invitations = [];
  if (key === "members") {
    const invRes = await api("invitations");
    invitations = invRes.invitations || [];
    const seatBar = element("div");
    seatBar.className = "summary-bar";
    const usedSeats = me.active_members_count ?? items.filter(m => m.status === "active").length;
    const seatText = `席位配额: ${usedSeats} / ${me.seat_limit ?? "不限"}`;
    const seatBadge = element("span", seatText);
    seatBadge.className = me.seat_limit && usedSeats >= me.seat_limit ? "badge warn" : "badge allow";
    seatBar.append(seatBadge);
    $("#rows").append(seatBar);
  }

  if (key === "members" && !restricted) {
    const { departments } = await api("departments");
    const depts = departments.map(d => [d.department_id, d.name]);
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
    $("#section-subtitle").textContent = "本组织私有模板与 Skill 审核、可见范围（全员/部门/成员）与 2 GiB 流式存储策略。";
    $("#section-subtitle").hidden = false;
    if (!restricted && can("policy_configure")) {
      const maxBytesInput = element("input");
      maxBytesInput.type = "number";
      maxBytesInput.min = "1";
      maxBytesInput.value = String(me.max_template_bytes ?? 2147483648);
      const backendSel = select("storage_backend", [["org_server", "组织服务器磁盘 (org_server)"], ["org_s3_oss", "组织 S3/OSS 对象存储 (org_s3_oss)"]]);
      backendSel.value = me.storage_backend === "org_s3_oss" ? "org_s3_oss" : "org_server";
      actionForm("template-policy-form", [
        ["max_template_bytes", "单模板上限（字节，默认 2 GiB = 2147483648）", maxBytesInput],
        ["storage_backend", "存储后端", backendSel],
      ], "保存模板存储策略", async body => {
        await api("templates/policy", {
          max_template_bytes: Number(body.max_template_bytes),
          storage_backend: body.storage_backend,
        }, "PUT");
        return refresh("templates");
      });
    }
    if (!restricted && can("template_author_internal")) {
      const visSel = select("visibility_mode", [["all_members", "全员可见 (all_members)"], ["departments", "指定部门 (departments)"], ["members", "指定成员 (members)"]]);
      const deptIdsInput = element("input");
      deptIdsInput.placeholder = "可选：部门编号逗号分隔";
      const memIdsInput = element("input");
      memIdsInput.placeholder = "可选：成员编号逗号分隔";
      actionForm("template-form", [
        ["name", "模板名称"],
        ["resource_kind", "资源类型", select("resource_kind", [["project_template", "项目模板"], ["app_recipe", "应用配方"], ["skill", "Skill"], ["mcp", "MCP"]])],
        ["version", "版本号"],
        ["summary", "说明"],
        ["visibility_mode", "可见范围", visSel, true],
        ["visible_department_ids", "可见部门编号", deptIdsInput, true],
        ["visible_member_ids", "可见成员编号", memIdsInput, true],
      ], "保存内部模板", body => {
        const splitCsv = raw => (raw || "").split(",").map(s => s.trim()).filter(Boolean);
        return reload("templates", {
          name: body.name,
          resource_kind: body.resource_kind,
          version: body.version,
          summary: body.summary,
          visibility_mode: body.visibility_mode || "all_members",
          visible_department_ids: splitCsv(body.visible_department_ids),
          visible_member_ids: splitCsv(body.visible_member_ids),
        });
      });

      const fileInput = element("input");
      fileInput.type = "file";
      fileInput.required = true;
      const upVisSel = select("visibility_mode", [["all_members", "全员可见"], ["departments", "指定部门"], ["members", "指定成员"]]);
      actionForm("template-upload-form", [
        ["name", "流式上传模板名称"],
        ["resource_kind", "类型", select("resource_kind", [["app_template", "应用模板"], ["project_template", "项目模板"], ["skill", "Skill"], ["mcp", "MCP"]])],
        ["version", "版本号"],
        ["visibility_mode", "可见范围", upVisSel],
        ["archive", "归档包 (.tar.gz / .tar.zst / .tar)", fileInput],
      ], "流式上传 (最高 2 GiB)", async body => {
        const f = $("#template-upload-form").elements.archive.files?.[0];
        if (!f) throw new Error("请选择要上传的归档文件");
        const qs = new URLSearchParams({
          name: body.name.trim(),
          resource_kind: body.resource_kind,
          version: body.version.trim(),
          visibility_mode: body.visibility_mode || "all_members",
          filename: f.name,
        });
        const resp = await fetch(`/v1/org/templates/upload?${qs.toString()}`, {
          method: "POST",
          redirect: "error",
          cache: "no-store",
          credentials: "omit",
          headers: { Authorization: `Bearer ${token}` },
          body: f,
        });
        const out = await resp.json().catch(() => ({}));
        if (!resp.ok || out.ok !== true) throw new Error(out.error || `流式上传失败 (${resp.status})`);
        $("#template-upload-form").reset();
        return refresh("templates");
      });
    }
  }
  if (key === "backups" && can("backup_create")) {
    actionForm("backup", [["note", "备份说明"]], "创建备份", body => reload(key, body));
  }

  const table = element("table");
  const head = table.createTHead().insertRow();
  for (const label of [...Object.values(columns), "操作"]) head.append(element("th", label));
  const tbody = table.createTBody();
  for (const item of items) {
    const row = tbody.insertRow();
    for (const name of Object.keys(columns)) {
      if (key === "revocations" && name === "device_progress") {
        const cell = row.insertCell();
        const ul = element("ul");
        ul.className = "sublist";
        const receipts = item.device_receipts || [];
        if (receipts.length) {
          for (const rec of receipts) {
            const detail = rec.last_failure_reason ? `（${rec.last_failure_reason}）` : "";
            ul.append(element("li", `设备 ${rec.device_id}: ${rec.state}${detail}`));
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
      const value = item[name];
      row.insertCell().textContent = typeof value === "boolean" ? (value ? "是" : "否") : value ?? "—";
    }
    const actions = element("div");
    actions.className = "controls";
    row.insertCell().append(actions);
    const other = item.member_id !== me.member.member_id;
    const manageable = (other || key === "devices") && item.status === "active"
      && item.role !== "owner" && (owner || item.role !== "admin");
    if (key === "members" && manageable && can("policy_configure") && !restricted) {
      const role = select("role", roles);
      role.setAttribute("aria-label", `${item.display_name} 的角色`);
      role.value = item.role;
      actions.append(role, button("保存角色", () => reload(`members/${encodeURIComponent(item.member_id)}/grants`,
        { role: role.value }, "PUT")));
    }
    if (["members", "devices"].includes(key) && manageable && can("revoke_member_or_device")) {
      const device = key === "devices";
      actions.append(button(device ? "撤销设备" : "撤销成员", async () => {
        const reason = prompt(`确认撤销 ${item.display_name || item.device_label}？请输入原因，受管副本将进入移交流程。`);
        if (!reason?.trim()) return "已取消。";
        await api("revocations", { member_id: item.member_id, target_device_id: item.device_id,
          trigger: device ? "device_revoked" : "admin_remove_member", reason });
        return refresh("revocations");
      }, true));
    }
    if (key === "members" && (manageable || !other) && item.status === "active" && !restricted) {
      const resetBtn = element("button", other ? "重置密码" : "修改密码");
      resetBtn.type = "button";
      resetBtn.className = "secondary";
      resetBtn.dataset.action = "reset-password";
      resetBtn.onclick = () => openPasswordDialog(item, !other);
      actions.append(resetBtn);
    }
    if (key === "templates" && !restricted && can("template_approve_internal") && !item.approved_internal) {
      actions.append(button("内部通过", () => reload(`templates/${encodeURIComponent(item.template_id)}/approve`, {})));
    }
    if (key === "templates" && !restricted && can("template_submit_public") && item.approved_internal) {
      actions.append(button("导出公开审核包", async () => {
        const bundle = await api(`templates/${encodeURIComponent(item.template_id)}/public-bundle`, {});
        result(`已生成签名公开审核包（组织库保持 ${bundle.org_repo_visibility_unchanged}）：${JSON.stringify(bundle.public_submission_bundle)}`);
        return "公开审核包已生成。";
      }, false, true));
    }
    if (key === "templates" && item.size_bytes > 0) {
      actions.append(button("下载归档", async () => {
        const resp = await fetch(`/v1/org/templates/${encodeURIComponent(item.template_id)}/download`, {
          method: "GET",
          redirect: "error",
          cache: "no-store",
          credentials: "omit",
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        });
        if (!resp.ok) throw new Error(`下载失败 (${resp.status})`);
        const blob = await resp.blob();
        const sha = resp.headers.get("x-content-sha256") || item.archive_sha256 || "";
        return `已流式下载 ${item.name} v${item.latest_version}（${blob.size} 字节，SHA-256 ${sha.slice(0, 12)}…）`;
      }, false, true));
    }
    if (key === "templates" && !restricted && can("template_approve_internal") && !item.approved_internal) {
      actions.append(button("拒绝", () => reload(`templates/${encodeURIComponent(item.template_id)}/review`, { approved: false, review_note: "Rejected in Org Console" }), true));
    }
    if (key === "revocations" && can("revoke_member_or_device")) {
      for (const asset of (item.recoverable_assets || [])) {
        const kindTag = asset.kind === "chunked" ? `分块(${asset.chunk_count})` : "直传";
        actions.append(button(`恢复 ${asset.original_path} [${kindTag}]`, () => downloadHandoffAsset(item.revocation_id, asset), false, true));
      }
    }
    if (key === "backups" && !restricted && can("backup_restore")) {
      actions.append(button("隔离恢复", async () => {
        if (!confirm(`将 ${item.backup_id} 还原至新目录，不覆盖或切换当前组织。继续？`)) return "已取消。";
        const copy = await api(`backups/${encodeURIComponent(item.backup_id)}/restore-isolated`, { sha256: item.sha256 });
        result(`已还原至独立目录 ${copy.directory}。请核对授权、成员及撤权记录，当前服务未切换。`);
      }));
    }
  }
  $("#rows").append(items.length ? table : element("p", "暂无记录"));

  if (key === "members") {
    $("#rows").append(element("h3", "邀请记录"));
    if (invitations.length) {
      const invTable = element("table");
      invTable.id = "invitations-table";
      const invHead = invTable.createTHead().insertRow();
      for (const label of ["账号", "姓名", "角色", "状态", "邀请码前缀", "创建时间"]) invHead.append(element("th", label));
      const invBody = invTable.createTBody();
      for (const inv of invitations) {
        const row = invBody.insertRow();
        for (const val of [inv.login_handle, inv.display_name, inv.role, inv.status, inv.invite_code_preview, inv.created_at]) {
          row.insertCell().textContent = val ?? "—";
        }
      }
      $("#rows").append(invTable);
    } else {
      $("#rows").append(element("p", "暂无邀请记录"));
    }
  }

  return restricted ? "授权受限，不能新增成员或发布模板。已有业务继续运行。" : `共 ${items.length} 条记录`;
}
