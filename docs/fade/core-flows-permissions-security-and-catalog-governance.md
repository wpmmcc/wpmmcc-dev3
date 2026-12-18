# 核心业务流、操作流、数据流、六大权限安全域与官方签名目录治理架构 (`wpmmcc-dev3`)

## 1. 三端全链路流向拆解（业务流 · 操作流 · 数据流）

系统由 **桌面客户端与本地控制面（`wpmmcc-desktop` / `wpmmcc-dev` Owner / `wpmmcc-dev-mcp`）**、**独立单组织服务端（`wpmmcc-org-server`）**、**官方云端门户与控制面（`wpmmcc-web-portal` + `wpmmcc-cloud-api`）** 三端构成，严格实行控制面、身份域、资产归属与运行平面四层解耦。

### 1.1 八大核心业务流（Business Flows）

| 编号 | 业务流名称 | 跨越端侧 | 核心状态跃迁与边界约束 |
| :--- | :--- | :--- | :--- |
| **BF-01** | 官网实例授权 | 官网前端 -> `cloud-api` | 仅显式开启的回环 SQLite 或 PostgreSQL 沙箱允许 `org_instance_annual` 模拟结算；正式价格未批准。签发 `SignedOrgInstanceLicense` 不创建成员。 |
| **BF-02** | 独立初始化与买方确认 | `org-server`、官网购买者 | 组织端验证预置签发公钥及独立初始化凭据；购买者在官网确认实例公钥和签名，不能用官网会话创建组织管理员。见[实例授权说明](instance-license.md)。 |
| **BF-03** | 多空间并发接入与短期离线租约 | 客户端 Owner <-> 多个 `org-server` | `personal` 空间免登录常驻；同时独立登录 `Org A` / `Org B` -> 注册成员设备 -> 按策略签发 `<= 168h` Ed25519 `SignedOrgOfflineLease` -> 前台切换不中断后台应用与任务（`Q06`） |
| **BF-04** | 项目研发、规范治理与不可变版本发布 | 客户端研发区 <-> 容器/Agent | 导入或新建项目 -> 需求/Spec 冻结 -> 看板/Bug 指派外部 CLI Agent 在隔离 Worktree 执行 -> 人工 Diff 审核合入 -> `FadeProjectPublishRelease` 产出带 SHA-256 的不可变 `FadeRelease` 进入应用中心 |
| **BF-05** | 免建项目应用直装与全生命周期运维 | 模板中心 -> 应用中心 -> 本机/远程主机 | 校验 `T0–T4` 平台探活成熟度（阻断 `T0/T1` 直装，`T2` 需显式确认） -> 端口与 `SEC-001~006` 预检 -> 拉起实例并执行真实 TCP/HTTP `/health` 业务探活 -> 支持升级、自动回滚、备份还原、迁移及默认保留数据卷卸载 |
| **BF-06** | 已安装应用受控转二次开发（`Q08`） | 应用中心 -> 项目开发 | 同时校验三条件：① 具备可修改源码包（非运行数据卷）、② SPDX 许可证允许修改、③ 当前空间具备 `ProjectCreate` 权限 -> 派生独立研发项目并保留来源应用与版本溯源 |
| **BF-07** | 组织私有模板双审对外公开（`Q07`） | 客户端 -> `org-server` -> `cloud-api` -> 官网审核 | 组织成员创建组织私有模板 -> 组织 `Owner/Admin` 内部审批（`approve_internal`） -> 脱敏扫描（拦截私钥/Token 且大小 `<= 256 KiB`）并由实例私钥签名提交官网 -> 官网管理员独立安检审核后公开上架 |
| **BF-08** | 授权到期不停服降级与五步撤权清理 | `org-server` <-> 客户端 Owner | 许可证过期后既有 HTTP 业务保持 `200 OK` 在线，冻结新增成员/项目/新部署（`B04`），续费绝不恢复已撤权成员；成员离职/退组/撤设备触发五步清理（锁空间 -> 停本机受管进程 -> 隔离未同步数据 -> 按清单清受管副本 -> 回执审计） |

### 1.2 六大关键操作流（Operation Flows）

1. **客户端十入口双层操作流**：顶栏空间切换器（`WorkspaceEpochTracker` 防跨空间异步竞态）统领全局模式（工作台、项目列表、应用中心、模板中心、容器与运行环境、服务器主机、Agent 与扩展、任务中心、组织管理、设置与 CLI）与项目内九子视图；所有破坏性操作（生产部署、删除持久化数据卷、信任重置）均弹出 `ConfirmL3Modal` 签发单次 60 秒 UI Ticket。
2. **CLI / MCP / UI 统一总线操作流**：UI、CLI（`wpmmcc-dev`）与 MCP（`wpmmcc-dev-mcp`，严格暴露 11 个 L0–L2 工具、0 个 L3 工具）统一经 `OwnerClient` 请求单实例 `CommandBus`；无人工 UI Ticket 的 CLI/Agent 调用遇到 L3 动作直接返回 `AUTH_HUMAN_APPROVAL_REQUIRED`。
3. **开源项目探测与防误装操作流**：用户在模板中心按“8 大一级业务领域 × 3 类交付形态”筛选官方目录 -> 对 `deployable_service` 执行 L1–L4 仓库探针与 `SEC-001~006` 蓝图审计 -> 一键部署或转交 Agent 生成安装任务单；对 `cli_desktop_tool`（如 `ripgrep`）自动禁用服务端守护容器安装并阻断误装。
4. **Agent Skill / MCP 六道门禁挂载操作流**：从官方签名缓存检索真实 `skill_md` / `mcp_stdio` / `mcp_http` / `agent_plugin` -> 执行 `G1~G6` 六道供应链防投毒门禁与 64 位 SHA-256 摘要校验 -> 挂载至当前空间隔离的 Agent 插件目录。
5. **组织后台管理员操作流**：独立访问 `org-server` 内置 `/console` 或客户端“组织管理”页 -> 管理部门、独立成员账号、角色加减权、项目/主机/应用白名单、`export_allowed`（`Q05`）、`remote_only`（`B02`）、离线租约时长开关（`Q04`）、撤权单与离线备份。
6. **官网管理员（RBAC + TOTP）目录与商业治理操作流**：`super_admin` 与 `template_reviewer` 管理开源与 Skill 官方目录。组织模板单独审核，批准时复核原签名包与对应实例授权，已决定的单据不能改判。通用管理员退款不处理实例订单；沙箱买方通过专用入口退款，组织服务按[签名状态查询](instance-license.md)同步限制，不保证即时生效。

### 1.3 五条核心数据流与信任边界（Data Flows）

1. **商业授权签名流（单向验签、零身份穿透）**：`cloud-api` 使用独立 `official_template_signing_key` 签发 `SignedOrgInstanceLicense` -> 用户导入 `org-server` 离线/在线验签；业务源码、组织成员表、环境变量与密钥**永不回传官网**。
2. **工作空间物理分区数据流**：客户端本地磁盘按 `personal`（`<data_dir>/v2-state` 及 `fade/workspaces/personal`）与各组织实例（`fade/workspaces/org_ws_<inst>_<org>/{partition_state.json, v2-state/, projects/, unsynced/}`）严格物理隔离，所有敏感状态文件以 `0600` 权限原子落盘。
3. **官方开源与 Skill 签名目录同步流（客户端零静态内置）**：管理员写入 `cloud-api`（`official_oss_catalog` / `official_skill_catalog`） -> `GET /v1/meta/catalog/snapshot` 计算 `oss_sha256` 与 `skills_sha256` 并执行 Ed25519 签名 -> 客户端 `sync_official_curated_catalog` 校验 URL 白名单、公钥钉扎、Ed25519 签名、SHA-256 负载摘要及单调递增 `sequence`（防重放/防降级） -> 落盘 `<data_dir>/official-catalog-cache/snapshot.json`。
4. **密钥与集成凭据零明文流**：项目 `.env` 密钥与全局 OSS/R2/Cloudflare Tunnel/Git Token 写入系统 Keyring 或 `0600` 隔离凭据仓，前端与日志仅消费布尔状态与脱敏指纹，项目打包（`.tplpkg`）与诊断导出强制剥离敏感文件。
5. **双端核对**：组织端查 `org_audit_logs`，官网实例交易查 `fade_org_instance_audit_events`，组织模板审核查 `fade_public_template_submissions` 的审核人和状态。不能仅凭官网退款记录认定组织已收到通知。

## 2. 六大权限与安全域全面审计与代码加固闭环

本次对三端代码进行了逐模块渗透式走查，定位并完整修复了以下 6 个核心权限与安全域中的边界缺口：

| 安全域 | 权限模型与核心控制点 | 本次审计发现并闭环加固的代码级缺口 |
| :--- | :--- | :--- |
| **1. 项目权限（Project Permissions）** | 角色模板（`Owner/Admin/Developer/Operator/Tester/Viewer`）默认不授予全量项目源码权；读源码、开发写入、本地运行须命中 `granted_project_ids`；`remote_only` 禁本地拉取与执行；`Q05` 组织项目默认 `export_allowed = false` 且需命中 `export_authorized_project_ids` | **加固跨空间路径越界导出漏洞**：在 `fade_runtime.rs` 新增 `enforce_project_dir_export_guard` 并接入 `v2_hub.rs` 的 `ProjectTemplateExport` 与 `BackupCreate`。即使攻击者将前台切换至 `personal` 空间再传入组织空间磁盘下的项目路径打包或备份，也会被精确识别归属并按 `Q05` 与跨空间隔离直接阻断（`AuthScopeViolation`） |
| **2. 应用权限（Application Permissions）** | 区分“应用使用/运维（`AppOperate`）”与“源码读写（`ProjectSourceRead`）”；生产部署与删卷强制 `L3HumanOnly`；转二次开发须过 `Q08` 三重门禁 | **加固应用列表最小可见范围**：在 `fade_runtime.rs` 的 `FadeAppList` 中补充对非 `Owner/Admin` 组织成员按 `granted_app_ids` 与 `granted_project_ids` 过滤应用、发布记录、部署与备份列表，杜绝越权枚举未授权业务实例 |
| **3. 容器与主机权限（Container & Server Permissions）** | 主机增删探测需 `HostManage`；本地容器需 `LocalRuntimeExec` + 设备 `local_exec_authorized`；远程容器区分 `RemoteDeployStaging` 与 `RemoteDeployProd`（L3）且校验 `granted_host_ids`；强制 `SEC-001~006` 预检 | **加固 `v2_hub` 空间物理分区与主机 RBAC**：将 `servers.json`、`containers.json`、`template-install-tasks.json`、`ade-assignments.json` 按活动工作空间物理分区隔离（组织空间落入 `fade/workspaces/<ws_id>/v2-state` 并在撤权时自动擦除），为全部 `Server*`、`Container*`、`OssRepoInstall` 接入 `enforce_v2_active_workspace_auth` 与 `granted_host_ids` 校验，并阻断个人 SSH 目标向组织空间泄露 |
| **4. 组织管理安全（Organization Governance）** | 单实例单组织（`409`）；PBKDF2-HMAC-SHA256 独立成员认证；官网 Token 与跨组织 Token 严禁混用（`401`）；五步撤权与未同步数据隔离保护；`B04` 到期不停服且续费不恢复撤权 | **加固组织运维状态接口鉴权**：修复 `apps/org-server/src/lib.rs` 中 `/v1/org/license/cloud-reachability` 与 `/v1/org/license/simulate-clock` 缺少管理员鉴权的问题，强制要求已登录组织 `Owner` 或 `Admin` Bearer Token（未鉴权访问实测返回 `401`） |
| **5. 官网安全（Official Website Security）** | Argon2/PBKDF2 口令哈希、单账号 5 设备会话上限、桌面 PKCE S256 60 秒单次换取码、速率限制、管理员 RBAC（`super_admin` / `billing_admin` / `template_reviewer`）+ TOTP MFA + 审计日志 | **加固 `Q07` 公开模板投稿防伪造与防泄密**：在 `fade_commercial.rs` 的 `/v1/org-templates/public-submissions` 增加 256 KiB 负载上限、私钥/Token 敏感特征扫描（拦截 `BEGIN PRIVATE KEY`、`ghp_`、`AKIA` 等），并强制比对已激活实例钉扎的 `activated_org_pubkey_b64` 防止第三方伪造已授权组织投稿 |
| **6. 官网授权安全（Website License Security）** | 沙箱按订单与通知去重；官网退款状态 `revoked_refunded` 不代表离线组织已同步。 | 购买者确认与实例签名同时必需。绑定后更换公钥返回 409；不能据此证明使用同一密钥的多个进程只运行了一份。正式销售仍关闭。 |

## 3. 开源项目与 Skill 核心真实性审计、二维分类与官方远程更新治理

### 3.1 旧版客户端内置目录审计发现的问题（已彻底清退）

对旧版静态编译进客户端二进制的两个 `.json.gz` 包进行全量解包审计，定位出三大结构性缺陷：
1. **客户端重体积硬编码打包**：`crates/core-bus/src/v2_hub.rs` 原先通过 `include_bytes!` 将 `registry/oss-catalog-27458.json.gz`（`2,299,629` 字节）与 `registry/skill-catalog-7917.json.gz`（`924,928` 字节）直接打进二进制，无法由官方在线热更新或紧急下架高危条目。
2. **伪造失效命令与截断哈希**：旧 Skill 库 `7,917` 条记录中有 **`2,599` 条** 使用了根本不存在的伪造命令 `nexus-ade mcp mount-remote ...`，且全部 `7,917` 条的 `content_sha256` 均被截断为 16 位十六进制，无法完成真实完整性校验。
3. **分类维度混乱导致容器误装**：旧开源库将区块链底层共识库（如 `cometbft/cometbft`）误归入 `macOS 效率应用与菜单栏工具`，并将原生桌面/命令行工具与 Linux 服务端守护容器混为一谈，导致用户点击“自动创建容器安装”必然失败。

### 3.2 改造方案：真实核验种子库 + 二维正交分类体系

已彻底删除 `registry/oss-catalog-27458.json.gz` 与 `registry/skill-catalog-7917.json.gz` 并移除客户端全部 `include_bytes!`，在 `apps/cloud-api/src/official_catalog.rs` 建立 **100% 真实有效、可探活或可挂载** 的官方精选目录（首批内置 **36 个高星主流真实开源项目** + **24 个真实官方/主流 `SKILL.md`、Stdio/HTTPS MCP Server 与 Agent 插件**，全部具备真实 HTTPS 仓库、真实 `npx`/`uvx`/HTTPS/`SKILL.md` 命令与完整 **64 位 SHA-256**）：

* **维度 A：统一 8 大一级业务领域（`primary_category`）**
  1. `ai-agents`（AI 与智能体工程：`dify`、`ollama`、`open-webui`、`ragflow`、`litellm` 等）
  2. `web-content`（建站、内容与电商：`WordPress`、`Ghost`、`medusa`、`astro` 等）
  3. `app-backend`（企业应用与全栈后端：`twenty`、`odoo`、`supabase`、`nocodb`、`next.js`、`fastapi` 等）
  4. `data-bi`（数据库、存储与商业智能：`metabase`、`postgres`、`redis`、`minio`、`meilisearch`、`qdrant` 等）
  5. `automation-ops`（云原生、自动化与安全运维：`n8n`、`uptime-kuma`、`grafana`、`gitea`、`caddy`、`trivy` 等）
  6. `collab-office`（团队协同与文档生产力：`outline`、`plane`、`Rocket.Chat`、`Stirling-PDF` 等）
  7. `client-apps`（跨端桌面与移动工程：`tauri`、`shadcn/ui`、`ripgrep` 等）
  8. `hardware-iot`（物联网与嵌入式系统：`home-assistant`、`mosquitto` 等）
* **维度 B：执行与交付形态（防止误把 CLI/框架当守护容器部署）**
  * **开源项目（`delivery_form`）**：
    * `deployable_service`（可部署服务端容器/应用：带真实默认端口、预设镜像与健康检查路径，支持一键容器/应用部署）
    * `dev_framework_starter`（研发框架与脚手架：引导导入“项目开发”进行二次开发）
    * `cli_desktop_tool`（命令行与桌面工程工具：客户端 UI 与后端 `OssRepoInstall` 双重拦截服务端守护容器误装）
  * **Agent 能力生态（`kind`）**：
    * `skill_md`（标准 `SKILL.md` 规范指令包）
    * `mcp_stdio`（本地 `npx` / `uvx` Stdio MCP Server）
    * `mcp_http`（远端官方 Streamable-HTTP / SSE MCP 端点，如 Cloudflare、Sentry）
    * `agent_plugin`（官方 Agent 插件扩展包）

### 3.3 官方签名在线更新与官网管理员后台全闭环

1. **官网公开签名分发接口**：
   * `GET /v1/meta/catalog/snapshot`：输出包含 `catalog_version`、单调递增 `sequence`、`oss_sha256`、`skills_sha256`、`public_key_b64`、`signature_b64` 的完整 Ed25519 签名快照。
   * `GET /v1/catalog/oss` 与 `GET /v1/catalog/skills`：支持按 `primary_category`、`delivery_form`、`kind`、关键词实时分页检索。
2. **官网管理员治理后台（`AdminConsolePanel` -> `开源与 Skill 官方目录`）**：
   * 仅限 `SuperAdmin` 与 `TemplateReviewer` 角色访问（`GET|POST /v1/admin/catalog/oss`、`POST /v1/admin/catalog/oss/{id}/status`、`DELETE /v1/admin/catalog/oss/{id}` 及对应 `/v1/admin/catalog/skills*`）。
   * 管理员上架或编辑 Skill 时自动执行 **6 道供应链防投毒门禁**（拦截非 HTTPS 源、废弃标记、HTML 错误页、伪造 `nexus-ade` 命令及 `curl|sh` / `base64 -d|sh` / 凭据窃取指令），每次变更自动递增 `sequence` 并写入 `admin_audit_logs`。
3. **客户端验签同步与防回滚本地缓存**：
   * 冷启动离线时内置条目严格为 `0`（`sync_source = "uninitialized_offline"`）。
   * 用户在客户端模板中心点击“同步官方最新签名目录”（或执行 `wpmmcc-dev registry sync` / `wpmmcc-dev oss search --api-url ... --force-sync`）时，`core-bus` 自动校验证书公钥钉扎、Ed25519 签名、负载 SHA-256 及 `sequence >= local.sequence` 防降级检查，并以 `0600` 权限原子缓存至本地 `official-catalog-cache/snapshot.json`。
