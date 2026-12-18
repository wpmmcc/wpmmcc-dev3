# 五大核心模块关系矩阵与 ADE 统一任务协议（有状态研发 × 无状态业务持续跟进）架构及实测报告

## 1. 五大核心模块（项目 · 应用 · 容器 · 模板 · Agent）关系与双向联动闭环

在 `wpmmcc-dev3` 架构中，**项目（Project）**、**应用（Application）**、**容器（Container）**、**模板（Template）** 与 **Agent（智能体工具链）** 构成职责边界清晰且通过统一协议总线（`CommandBus`）双向贯通的五大一等公民域：

| 源模块 \ 目标模块 | 项目（研发域） | 应用（业务运行域） | 容器（本机/远程运行基建） | 模板（官方签名供给域） | Agent（协同执行与巡检域） |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **项目（Project）** | 需求、Spec 提案/冻结（L3）、结构化文档（`AssetUpsert`）、看板与缺陷治理 | `FadeProjectPublishRelease` 产出不可变版本（自动纳管 `personal` 空间本地 `ProjectInit` 项目）并上架至应用中心 | 绑定 `dev` / `test` / `prod` 阶段容器（`binding_kind = "project_env"`）承载测试环境与联调 | `ProjectTemplateExport` 按策略（`Q05` 跨空间防泄漏校验）打包导出 `.tplpkg` 代码/文档模板 | `scope_kind = "project"` + `stateful_worktree`：隔离 Git Worktree 编码/修 Bug/撰文档、行级 Diff 审查与 `.tar.zst` 快照合入 |
| **应用（Application）** | `FadeAppConvertToProject` 在满足 `Q08` 三条件（源码+可改许可证+空间权限）时一键转为二次研发项目 | 独立业务实例生命周期：直装、版本部署、升级、回滚、备份还原、跨机迁移、保留数据卷卸载与 `/health` 真实探活 | **1:1 自动配对容器**：直装或部署应用时自动在当前空间创建 `binding_kind = "app_deployment"` 容器（`ctr_app_*`），启停/迁移/卸载双向同步 | 消费 `T3/T4` 已验证应用模板与官方已签名同步的 `oss_tpl_*` 开源服务模板 | `scope_kind = "application"` + `stateless_followup`：**运行态业务无状态持续跟进任务**，不触碰源码仓，按轮次持续探活与记录业务检查点 |
| **容器（Container）** | 为研发项目提供 `env_stage = "dev" \| "test" \| "prod"` 阶段化隔离运行环境 | 对 `app_deployment` 容器执行 `start / stop / restart` 时自动联动底层 `FadeDeployment` 真实 HTTP 业务进程；本地无 Docker 时对进程驱动按真实 HTTP `/health` 判定状态 | 统一纳管本机（Local）与组织授权服务器（Remote SSH），强制 `SEC-001~006` 非特权安全预检与 `granted_host_ids` 白名单 | 承载 `OssRepoInstall` 开源仓库容器化落地及 `TemplateTaskExecute` 蓝图合成 | `scope_kind = "container"` + `stateless_followup` / `one_shot_ops`：容器端口存活、驱动状态与非特权安全姿态无状态巡检 |
| **模板（Template）** | `dev_framework_starter` 框架模板导入生成标准研发项目 | 官方签名同步的 `L1` `deployable_service` 开源项目自动映射为 `oss_tpl_<slug>-<id>`（`T3` 级），直通应用中心一键直装；复杂仓库安装完成后自动注册关联 `FadeApplication` | 自动根据 `L1_compose` 侧车（Postgres/Redis/MariaDB 等）与技术栈匹配基础容器预设并创建容器 | 零客户端内置包，全量走 `cloud-api` Ed25519 签名快照同步 + 官网后台 `AdminCatalogManager` 治理 | 提供经过 `G1~G6` 六道防投毒门禁与 64 位 SHA-256 校验的 `skill_md`、`mcp_stdio`、`mcp_http` 与 `agent_plugin` |
| **Agent（智能体）** | 挂载项目级原生规范与 MCP 配置（`.claude/skills`、`.codex/skills`、`.gemini/skills`、`.cursor/rules`、`.mcp.json` 等）并执行 Worktree 研发任务 | 以无状态持续跟进协议（`stateless_followup`）巡检与守护线上业务应用，识别故障停机与恢复并输出结构化建议 | 接管 `L4_zero_config_synthesis` 复杂开源项目合成非特权 `compose.synthesized.yaml` 并巡检运行态容器 | 消费已挂载的官方 Skill 与 Stdio/HTTP MCP 能力包 | 支持 5 小时配额耗尽自动账号故障切换（`[QUOTA-FAILOVER]`）与跨密钥脱敏，全部任务 1:1 映射至 `FadeQueuedTask` |

## 2. ADE 统一任务协议（`wpmmcc.ade.task.v2`）与账本落盘机制

为同时满足“研发期源码变更强隔离审查”与“运行期业务/容器无状态长期持续跟进”两类截然不同的智能体协同诉求，`crates/protocol/src/v2_models.rs`、`crates/core-bus/src/v2_hub.rs` 与 `crates/core-bus/src/v2_mock_and_ade.rs` 将 ADE 协议升级为跨三域统一任务模型：

### 2.1 三维作用域（`scope_kind`）与三态生命周期（`lifecycle_mode`）

1. **`stateful_worktree`（有状态研发隔离工作树任务 — 面向 `scope_kind = "project"`）**
   - **适用类型**：`board_task`（看板研发卡）、`test_bug`（测试缺陷单）、`doc_spec`（架构规格与测试环境方案文档）。
   - **执行与隔离机制**：在 `<project_dir>/.wpmmcc-dev/worktrees/<assignment_id>` 创建独立 Git Worktree，自动将当前工作空间/用户已通过 6 道门禁挂载的真实 `SKILL.md` 与 `mcp_servers.json` 注入 `<worktree>/.agents/`。人工审查通过前，主工作区文件零修改；打回修改（`request_changes`）把行级批注写入 `<worktree>/.agents/REVIEW_FEEDBACK.md` 驱动二次迭代；批准合并（`approve_merge`）前强制生成 `.tar.zst` 安全快照，合并后自动将看板卡推进至 `Done` 或将缺陷单置为 `Closed`。

2. **`stateless_followup`（无状态持续业务/容器跟进任务 — 面向 `scope_kind = "application" | "container"`）**
   - **核心设计原理**：运行态业务应用（如从模板直装的 `n8n` / `Dify` 或项目发版后的线上订单服务）与托管容器不需要也不应创建或污染任何 Git 源码仓库。每一次 Agent 介入都是一次无状态上下文采样与推理轮次，但任务单本身跨轮次长期存活、持续跟进。
   - **轮次执行流水线**：
     1. 在 `<v2_store>/ade-stateless-contexts/<assignment_id>/` 构建轻量无状态执行沙箱，注入该 Agent 已启用的真实 `SKILL.md` 与 `mcp_servers.json`；
     2. 实时探测目标应用部署实例的 TCP/HTTP `/health` 响应行及进程存活状态（或目标容器端口与运行时驱动状态），连同历史跟进指令账本写入 `stateless_input.json`；
     3. 通过带 5 小时配额自动切换的 Agent 执行器运行本轮业务跟进，产出结构化检查点 `<assignment_id>/round_<N>_checkpoint.json`（协议标识 `wpmmcc.ade.stateless_checkpoint.v2`，记录 `round`、`observed_health`、`verdict: healthy_nominal | anomaly_alert`、`skills_active`、`recommended_action`）；
     4. 递增 `followup_rounds`，更新 `last_health_snapshot`，状态保持 `following_up`（支持人类随时通过 `--follow-up` 追加新业务指令或连续触发下一轮跟进），直至显式执行 `pause_followup`（`paused`）或 `resolve_followup`（`resolved`）。

3. **`one_shot_ops`（单次运维任务）**
   - 执行单轮无状态诊断或编排合成后直接流转至 `resolved`。

### 2.2 双格式协议账本落盘与 FADE 五元组任务中心 1:1 映射

每一个 ADE 任务均在磁盘与工作空间状态库中同步维护三份可审计记录：
- **人类可读协议账本（`<aid>.md`）**：项目域存放于 `<project_dir>/.agents/ade-tasks/<aid>.md`，应用与容器域存放于 `<v2_store>/ade-runtime-tasks/{applications,containers}/<target_id>/<aid>.md`；
- **机器可读协议快照（`<aid>.protocol.json`）**：完整序列化 `wpmmcc.ade.task.v2` 状态、轮次、健康快照与交互历史；
- **FADE 空间任务队列 1:1 映射（`linked_fade_task_id -> ftsk_ade_*`）**：通过 `upsert_linked_fade_task_from_ade` 自动同步至当前工作空间的 `FadeQueuedTask` 队列，严格钉扎 `(workspace_id, member_id, device_id, target_asset_id, policy_version)` 五元组（`Q06`），在桌面端“统一任务中心”集中展示并支持一键触发下一轮无状态跟进与结单归档。

## 3. 四类 Agent 扩展形态在四大 CLI Agent 工具的原生安装矩阵

升级后的 `SkillVerifyAndMount` 在通过 `G1~G6` 供应链门禁与 64 位 SHA-256 校验后，针对 `claude-code`、`codex`、`gemini-cli`、`cursor` 执行按形态原生落盘与配置合并：

| 扩展形态（`kind`） | 空间级隔离挂载路径 | 项目级各 Agent 原生落盘路径（传入 `--project-dir` 时） | `agent-configs.json` 结构化自动配置 |
| :--- | :--- | :--- | :--- |
| **`skill_md`** | `mounted-skills/<agent>/<slug>/SKILL.md` | `.claude/skills/<slug>/SKILL.md`、`.codex/skills/<slug>/SKILL.md`、`.gemini/skills/<slug>/SKILL.md`、`.cursor/rules/<slug>.mdc` | 自动加入对应 Agent 的 `enabled_plugins` |
| **`mcp_stdio`** | `mounted-skills/<agent>/mcp_servers.json` + `SKILL.md` | `.mcp.json`（Claude）、`.codex/mcp_servers.json`、`.gemini/mcp_servers.json`、`.cursor/mcp.json` | 解析 `npx`/`uvx` 命令与参数为 `{"type":"stdio","command":...,"args":[...]}`，无损合并进 `mcp_extra_servers_json.mcpServers` 并置 `mcp_enabled = true` |
| **`mcp_http`** | `mounted-skills/<agent>/mcp_servers.json` + `SKILL.md` | 同上四端原生项目 MCP 配置文件（多 MCP 服务增量合并，绝不覆盖已有条目） | 解析官方 HTTPS 端点为 `{"type":"http","url":...}`，无损合并进 `mcp_extra_servers_json.mcpServers` 并置 `mcp_enabled = true` |
| **`agent_plugin`** | `mounted-skills/<agent>/plugins/<slug>.json` + `SKILL.md` | 按需写入 `.agents/skills/<slug>/SKILL.md` | 写入插件启用清单并注册至 `enabled_plugins` |

## 4. 后台主机多进程全链路实测验证矩阵（`verify-five-modules-ade-e2e.py` & `verify-fade-full-suite.py`）

在后台 Linux x64 主机启动真实 `wpmmcc-cloud-api`、`wpmmcc-org-server`（双独立实例）、`wpmmcc-dev` Owner 守护进程与真实本地 HTTP 业务进程，完成全套实测：

1. **M1 — 官方签名目录同步与多级开源探测（PASS）**：在线拉取 Ed25519 签名目录快照（36 个开源项目 + 24 个 Skill），验证目录 URL 直探 `langgenius/dify`（`L1_compose`）、本地 Compose 侧车自动识别（`postgres` + `redis` -> `web-fullstack`）、`L4_zero_config_synthesis` 自动标记需 Agent 协助，以及 `privileged: true` + `docker.sock` 被 `SEC-001` / `SEC-002` 精准阻断。
2. **M2 — 模板开源项目直装应用与容器 1:1 双向联动（PASS）**：`FadeTemplateCatalogQuery` 自动桥接官方 `L1` 开源服务模板（`oss_tpl_n8n-io-n8n-501` 评定为 `T3`）；调用 `FadeAppInstallDirect` 直装后真实 HTTP `/health` 返回 `200 OK`，自动创建 `ctr_app_*`（`binding_kind = "app_deployment"`）；在容器侧执行 `container action --op stop` 与 `--op start` 双向联动启停底层应用进程并再次探活 `200 OK`；执行 `infiniflow/ragflow` Agent 接管安装（触发 5h 配额切换 `[QUOTA-FAILOVER]`）自动合成合规编排并同步注册 `FadeApplication`。
3. **M3 — 4 大 Agent × 4 类 Skill/MCP/插件全矩阵安装校验（PASS）**：对 `sk_anthropic_frontend_design`（`skill_md`）、`mcp_official_filesystem`（`mcp_stdio`）、`mcp_cloudflare_remote`（`mcp_http`）、`plg_claude_code_official`（`agent_plugin`）在 `claude-code`、`codex`、`gemini-cli`、`cursor` 四端一次性挂载，逐一核验磁盘原生文件与合并后的 `mcpServers` JSON 结构。
4. **M4 — 项目研发治理（Spec L3 门禁 + 文档 + `test` 测试环境容器 + 3 类 Worktree ADE 任务）到发版部署闭环（PASS）**：完成 `ProjectInit` -> `spec propose/get` 及 `spec freeze` L3 票据门禁校验 -> `asset upsert` 测试环境规范文档 -> 创建绑定项目的 `env_stage = "test"` 容器 -> 分别由 `claude-code`、`codex`、`gemini-cli` 在隔离 Worktree 完成 `board_task`（含行级批注打回重跑）、`test_bug`、`doc_spec` 三类研发任务并生成 `.tar.zst` 快照合入主工作区 -> `FadeProjectPublishRelease` 发版 `v1.2.0` -> `FadeAppDeployManage("deploy")` 拉起真实 `200 OK` 业务应用并自动配对创建 `app_deployment` 容器。
5. **M5 — 4 轮跨故障恢复的业务无状态持续跟进（`stateless_followup`）与容器巡检（PASS）**：对运行中的订单业务应用指派无状态持续跟进任务 -> 第 1 轮（含配额切换）探活 `200 OK`（`healthy_nominal`） -> 追加高峰巡检指令执行第 2 轮（`healthy_nominal`） -> 停止业务应用模拟线上故障后执行第 3 轮精准捕获 `http_ok=false`（`anomaly_alert`） -> 恢复启动应用后执行第 4 轮确认恢复 `http_ok=true`（`healthy_nominal`） -> 验证 `round_1..4_checkpoint.json`、`.protocol.json`、`pause_followup`、`resolve_followup`、容器侧 `container_ops` 巡检、`FadeTaskQueueList` 1:1 状态同步以及卸载应用时自动回收配对容器。
