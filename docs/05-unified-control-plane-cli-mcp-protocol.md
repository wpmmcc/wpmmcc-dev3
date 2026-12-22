# 文档 05：统一指令总线、CLI 与 MCP 核心协议规范

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-05`（对应文件名 `05-unified-control-plane-cli-mcp-protocol.md`） |
| **版本状态** | `v1.0.0` · 正式立项基线 |
| **上游依赖文档** | [01-business-architecture-and-commercialization.md](./01-business-architecture-and-commercialization.md), [02-technical-architecture-and-oss-compliance.md](./02-technical-architecture-and-oss-compliance.md), [03-hardware-advisor-and-multi-engine-env.md](./03-hardware-advisor-and-multi-engine-env.md), [04-template-standard-and-acl-ecosystem.md](./04-template-standard-and-acl-ecosystem.md) |
| **下游关联文档** | [06-agent-integration-skills-and-plugins.md](./06-agent-integration-skills-and-plugins.md), [07-ui-ux-and-domain-adaptive-interaction.md](./07-ui-ux-and-domain-adaptive-interaction.md), [08-p2p-collaboration-cloud-and-billing.md](./08-p2p-collaboration-cloud-and-billing.md), [09-delivery-packaging-and-external-triggers.md](./09-delivery-packaging-and-external-triggers.md), [10-qa-sre-dogfooding-and-roadmap.md](./10-qa-sre-dogfooding-and-roadmap.md) |
| **对应工程模块** | `crates/protocol`, `crates/core-bus`, `crates/app-cli`, `crates/app-mcp` |

---

## 一、单源统一控制面架构（One CommandBus, Four Thin Surfaces）

`wpmmcc-dev env running`（`env.services.running`）在当前 Profile 内汇总宿主进程和 Compose 服务。`RunningServiceSummary.worktree_id` 在任务 worktree 中为任务 ID，主环境为 `null`；容器服务的 `pid` 为 `null`。容器项另含 `compose.engine`、`compose.state` 和 `compose.published_ports`（宿主地址、宿主端口、容器端口、传输协议）。`port` 是观测到的代表宿主端口，未观测到时为 `null`，不能用租约代替。`ready` 指引擎报告容器探针通过，`running` 不等于就绪；也区分 `starting`、`restarting`、`paused`、`unhealthy` 和部分容器已停止的 `degraded`。查询不完整时返回告警，不能把告警当成没有运行服务。`wpmmcc-dev env stop-all`（`env.services.stop_all`）只统计已确认停止的服务；部分失败返回错误并说明结果，不删除源码、配置或命名卷。这两个入口只对桌面与 CLI 开放。

`project.delete`（L3）在 Owner 中与同项目的主环境和任务 worktree 操作互斥。确认目标目录与环境绑定后，从本机引擎按精确 Compose 项目标识查询、停止并验证目标容器，而不依赖旧配方是否仍可解析。无法确认停服时不移出索引、不释放租约、不删源码或卷；此前已停止的服务不会自动重启。默认保留源码、配置和卷；显式 `delete_volumes` 仅移除可确认归属且未被占用的项目命名卷，不清理外部卷、自定义共享卷或绑定目录。目录清理和两个 SQLite 存储并非同一事务。移出后，针对保留目录的 `env.control(status|logs)` 不重新创建索引、环境绑定或端口租约。

`env.control(up)` 启动 Compose 或 Ollama 前检查当前宿主的可用内存。默认使用 `HOST_MEMORY_HEADROOM_LOW` 告警；启用 Profile 的 [严格启动门槛](./03-hardware-advisor-and-multi-engine-env.md#四多项目-5-层物理隔离与宿主机零侵入共存) 时，在内存不足、未知或同一 Owner 已有重型启动时返回可重试的 `RESOURCE_BUSY`，不停止其他项目。

实际引擎为 Docker 时，`env.control(up)` 先用 Compose 展开配方，拒绝共享卷或网络、宿主命名空间与项目外的挂载等不满足独占要求的配置。不能确认配置也返回 `INVALID_PARAMS`，不会调用 `compose up`。不记录展开后的配置或解析器输出。该检查不适用于 Podman，也不是运行态审计。

吸取早期原型因三端代码膨胀导致业务分裂与安全绕过的教训，新项目将全部业务编排、状态机、锁与权限校验物理收敛在 **`crates/core-bus`** 中。`apps/desktop`、`crates/app-cli`（`wpmmcc-dev`）与 `crates/app-mcp`（`wpmmcc-dev-mcp`）全部严格保持为**零业务逻辑的薄壳适配器**：

```mermaid
flowchart TB
    subgraph Surfaces["四端薄壳入口 (Zero Business Logic)"]
        UI["Tauri 2 桌面端\n(tauri-specta 自动生成强类型客户端)"]
        CLI["wpmmcc-dev CLI\n(clap + --json + --profile)"]
        MCP["wpmmcc-dev-mcp\n(官方 Rust SDK rmcp: stdio-first · L0-L2 >=11 / 0 L3)"]
        P2PRPC["iroh P2P 远端受控协助 RPC"]
    end

    subgraph Gate["core-bus 统一拦截中间件"]
        Scope["1. 身份与项目作用域监禁\n(cwd -> Scoped Session Token)"]
        L3["2. L0~L3 权限硬红线 + B3 执行信任门禁\n(L3 绝不注册进 MCP; 非交互拒批)"]
        Lock["3. 单写者运行时 Owner 进程 & 项目资源锁\n(owner.lock + 本地 IPC；失联 Fail-Closed OwnerUnavailable)"]
    end

    subgraph Handlers["CommandBus 领域处理器 & EventBus"]
        Cmd["10 大控制面能力 + 正交异步操作处理器\n(附带软规范 Advisory 检测器)"]
        Events["EventBus 状态广播\n(桌面 UI 毫秒级增量刷新)"]
    end

    UI --> Scope
    CLI --> Scope
    MCP --> Scope
    P2PRPC --> Scope
    Scope --> L3 --> Lock --> Cmd --> Events
    Events -.->|"Tauri Event 增量推送"| UI
```

### 编译期单源类型同步与 stdio-first MCP 传输约束（`C9`）
* **`crates/protocol` + `tauri-specta`**：彻底废除早期脆弱的跨目录符号链接方案，Rust 结构体修改后在构建期直接生成前端 `apps/desktop/src/bindings.ts`（含类型与 IPC 调用封装），并同时用 `schemars` 为 `rmcp` 生成 JSON Schema 2020-12 工具参数定义，确保三端口径永远一致。
* **stdio-first MCP 传输（拒绝固定端口 HTTP MCP）**：`wpmmcc-dev-mcp` 严格采用 **`rmcp` `stdio`（`transport-io`）** 作为唯一受支持的 MCP 传输通道（稳定安装路径 `~/.wpmmcc-dev/bin/wpmmcc-dev-mcp`），**明确拒绝暴露固定端口 + 静态 Token 的 HTTP（`Streamable HTTP`）MCP 监听服务**，杜绝本机 CSRF、DNS Rebinding 与跨进程静态令牌劫持风险。启动时仅依据进程工作目录 `cwd`（或显式 `--project-dir`）向上定位 `wpmmcc.json` 并锁死单项目 `cwd` 囚笼，绝不跟随桌面 GUI 当前选中项目漂移。

---

## 二、统一控制面能力、MCP 工具（`MCP_CONTRACT_VERSION = "2.2"`）与 L0–L3 权限矩阵

系统全部核心能力统一收口为 **10 组领域能力 + 正交异步操作管理 + Phase 2A/2B/2C 扩展能力**；`wpmmcc-dev-mcp`（契约版本 **`MCP_CONTRACT_VERSION = "2.2"`**）移除固定 11 个工具数量上限（Phase 2C 共暴露 **20 个 L0–L2 工具**：原 11 个核心工具 + 6 个 2A ADE/续作/数据连接工具 + 2B `data_connection_invoke` + 2C `workflow_inspect` / `workflow_trigger`），**严格保持 0 个 L3 工具**，并对每个工具返回清晰的不可用原因提示（如 `UntrustedProject`、`RecoveryRequired`、`KeyringUnavailable`、`VaultLocked`、`OwnerUnavailable`）。其中：
* **L0（只读查询）**：MCP 默认免审批；锁定在当前会话 `project_id`，绝不吐出 `.env` 明文。
* **L1（本地安全写）**：允许在项目沙箱内落盘业务单据与打快照；工作流走**软规范引导**（缺关联文档只加提示不死锁）。
* **L2（受控环境与测试操作）**：操纵多引擎运行时与执行容器内命令；受项目互斥锁及 **`B3` 混合执行信任门禁**保护（未受人类信任的外部项目阻断 MCP 自动执行）。
* **L3（人类独占高危红线）**：**`wpmmcc-dev-mcp` 协议层物理不注册（0 个 L3 工具）**；CLI 检测到非人工交互或无桌面 UI 一次性确认票据（Confirmation Nonce）立即返回 `AUTH_HUMAN_APPROVAL_REQUIRED`。

| 能力域 | 内部 Command ID | `wpmmcc-dev` CLI 语法 | `wpmmcc-dev-mcp` 工具名（Phase 2C 共 20 个 L0–L2） | 权限等级与治理规则 |
|---|---|---|---|---|
| **1. 上下文与立项** | `brief.get` / `secret.list_keys` | `wpmmcc-dev brief --json` | `get_project_brief` | **L0** · 按项目类型自适应返回硬件、服务端口、模型或串口摘要、密钥键名（绝不返回明文值）以及 **`preview-proxy` 遥测摘要**（`PreviewTelemetrySummary`：`console_error` / `window_error` / `unhandled_rejection` / 失败 `fetch`，`B1`）；分级裁剪防上下文爆炸 |
| **2. 需求与增量规范** | `spec.get` / `spec.propose` / `change.delta.list` / `change.delta.create` / `spec.freeze` | `wpmmcc-dev spec <get\|propose\|freeze> --json`<br/>`wpmmcc-dev change <list\|create> --json` | `manage_spec` *(仅 `spec.get` / `spec.propose` / `change.delta.*`；`spec.freeze` 仅限 UI/人类)* | **L0/L1 软规范**（读取/起草基线或 `CHG-xxx` Delta）；**`spec.freeze` 为 L3 人类独占** |
| **3. 澄清与决策** | `decision.list` / `decision.create` / `decision.resolve` | `wpmmcc-dev decision <list\|create\|resolve> --json` | `request_user_decision` *(仅 `decision.create`；`decision.list` 为 CLI/UI L0)* | **L1 发起**（支持立项澄清与方案拍板）；**`decision.resolve` 为 L3 人类独占** |
| **4. 硬件与多引擎环境** | `hw.doctor` / `env.control` | `wpmmcc-dev doctor --json`<br/>`wpmmcc-dev env <status\|prepare\|up\|down\|exec\|logs> --json` | `env_control` *(仅 `env.control`；`hw.doctor` 为 CLI/UI L0 独占)* | **L0/L2** · `hw.doctor` 为 L0，`env.control` 为 L2；`status` 同步返回 **`preview-proxy` 遥测摘要（`B1`）**；`prepare`/`up`/`exec` 受 **`B3` 混合执行信任门禁**与 `canonicalize` 路径校验保护；`B6` 作用域租约仅应用于 `preview-proxy`（桌面关闭/切项目或 75s 超时自动回收），CLI/MCP `env up` 服务常驻且桌面顶栏提供“运行中服务数 / 一键全停” |
| **5. 看板任务进度** | `board.list` / `board.upsert` / `board.release_lease` / `board.complete` / `board.checklist.toggle` / `board.sync.external` | `wpmmcc-dev board <list\|upsert\|complete\|checklist\|sync\|release-lease> --json` | `update_board_card` *(仅 `board.list` / `board.upsert`；`board.release_lease` 为 CLI/UI L1，`board.complete` / `board.checklist.toggle` / `board.sync.external` 为 L3 人类/UI)* | **L1 软引导**（允许灵活流转；未关联 Spec/未测直接流转挂柔和告警；人类编辑不延长 Agent 租约，`board.release_lease` 支持主动释放租约；`complete`/`checklist.toggle`/`sync.external` 为 L3） |
| **6. 提测与多形态运行** | `test.submit` / `test.run` | `wpmmcc-dev test submit --json`<br/>`wpmmcc-dev test run --target <target_id> --json` | `submit_for_testing` *(仅 `test.submit`；`test.run` 为 CLI/UI L2 独占)* | **L1/L2 软体检** · MCP `submit_for_testing` (`test.submit`) 为 L1 软规范提测，`test.run` 为 L2 受控执行（受 `B3` 执行信任门禁约束）；自动执行冒烟/健康校验，失败附结构化首错提示与柔和告警 |
| **7. 缺陷与闭环** | `issue.list` / `issue.create` / `issue.claim` / `issue.resolve` / `issue.verify` | `wpmmcc-dev issue <list\|create\|claim\|resolve\|verify> --json` | `manage_issues` *(仅 list/create/claim/resolve；`issue.verify` 仅人类)* | **L0/L1** · 支持 `claimed_by` 多 Agent 认领防撞；**`issue.verify`（关闭/打回）为 L3** |
| **8. 资产与运行声明** | `asset.upsert` / `secret.set` | `wpmmcc-dev asset upsert --json`<br/>`wpmmcc-dev secret <list\|set> --json` *(set 仅限 UI 票据)* | `sync_project_assets` *(仅 `asset.upsert`；`secret.set` 为 L3 CLI/UI 独占)* | **L1** · 硬性拒绝修改 `constitution.md` 与读取真实 `.env`；**R11** 已有文件缺/旧 `expected_sha256` → `VERSION_CONFLICT`；**`secret.set` 为 L3** |
| **9. 时光机与模板/协同** | `vcs.checkpoint.*` / `template.*` / `p2p.*` | `wpmmcc-dev checkpoint <status\|create\|restore>`<br/>`wpmmcc-dev template <pack\|preview\|import\|upgrade>` *(支持 `--clean-skeleton`、`--include-docs-config`、`--include-task-data`、`--managed-path`、`--answer`、`--accept-conflict`、`--accept-new-path`)*<br/>`wpmmcc-dev p2p ...` | `vcs_checkpoint` *(仅 `vcs.checkpoint.status` / `vcs.checkpoint.create`；`template.*` 与 `p2p.*` 为 CLI/UI 独占)* | **L1 打快照**（Phase 2 默认 BLAKE3 CAS 存储于 `profile.data_dir/checkpoints/<project_id>/`，只读兼容旧 `.tar.zst`）；**还原、远程 Git Push、P2P 同意宿主机 exec、模板导入/升级/发布均为 L3** |
| **10. 交付打包与导出** | `release.preflight` / `release.prepare` / `release.export` / `deploy.history.list` | `wpmmcc-dev release <preflight\|prepare\|export\|history> --json` | `prepare_release_artifacts` *(仅 prepare)* | **纯离线打包与部署文档生成，零服务器直连**（不连接生产服务器、不收集 SSH/面板凭据）；**`preflight` / `history` 为 L0，`prepare` 为 L2，`export`（生成碰撞免疫 `.tar.gz` 离线包）为 L3 人类独占** |
| **11. 异步操作治理（正交）** | Owner Operations API (`/v1/operations/{id}`, `/wait`, `/cancel`, `/by-idempotency-key/{key}`) | `wpmmcc-dev operation <get\|wait\|cancel> --json` | **`manage_operation`** *(`action`: `get` / `wait` (`wait_ms <= 45000`) / `cancel`)* | **L0/L2 正交工具（`B2` / `A6`）** · 严格锁定当前会话 `project_id` 作用域，支持查询长耗时操作状态、有界等待（单次 `<= 45s`）及取消当前项目运行中任务；**0 个 L3 能力，禁止跨项目访问** |
| **12. 任务中心、ADE 认领与续作（2A）** | `ade.task.list` / `ade.task.claim` / `ade.task.progress` / `ade.task.submit` / `deploy.recipe.submit` | `wpmmcc-dev ade <list\|claim\|progress\|submit> --json` | `ade_task_list` (`L0`) / `ade_task_claim` (`L1`) / `ade_task_progress` (`L1`) / `ade_task_submit` (`L1`) / `deploy_recipe_submit` (`L1`) | **L0/L1** · 外部 Agent 可拉取待办任务、认领、汇报进度、提交工作树 diff 或独立 worktree 修复后的部署配方（`docker-compose.yml` / `Dockerfile` / `run.json`）；**合并主分支、正式建应用（`deploy.continuation.confirm_app`）等关键动作均为 L3 人类独占，MCP 不注册** |
| **13. 数据连接目录与受控调用（2A / 2B）** | `data_connection.list` / `data_connection.invoke` | `wpmmcc-dev fade --request-json ...` | `data_connection_list` (`L0`) / `data_connection_invoke` (`L2`) | **L0/L2** · `data_connection_list` 返回已授权数据连接元数据与工具 Schema（**绝不返回密钥/Token**）；`data_connection_invoke` 严格为 **L2**，由个人凭据保险库或组织 MCP 网关（`FadeAction::McpGatewayUse`）校验 `read_only` / `read_write` 授权并脱敏审计 |
| **14. 工作流引擎与 AI 决策节点（2C）** | `workflow.inspect` / `workflow.trigger` / `workflow.*` | `wpmmcc-dev workflow ...` / `wpmmcc-dev fade --request-json ...` | `workflow_inspect` (`L0`) / `workflow_trigger` (`L2`) | **L0/L2** · `workflow_inspect` 返回 DAG 元数据与节点概览；`workflow_trigger` 受 `FadeAction::WorkflowRun`、DAG 无环校验（`TopologyCycleDetected`）与部署主机能力边界约束；`workflow.delete` 与远端 `workflow.runner.deploy` 严格为 **L3**（MCP 零暴露） |

> **预览遥测与浏览器交互边界（`B1`）**：`wpmmcc-dev` 内置 `preview-proxy`（限定仅回环上游、流式透传非 HTML 响应、`connect_timeout` + 响应头超时）自动采集 `console_error`、`window_error`、`unhandled_rejection` 与失败 `fetch`，并通过 `get_project_brief` / `env_control(status)` 脱敏暴露给外部 Agent；若需交互式点击、表单联调或 DOM 巡检，项目生成的 `AGENTS.md` / `SKILL.md` 引导外部 Agent 调用其自身内置浏览器 MCP，`wpmmcc-dev` 不内置无头浏览器或 CDP 驱动。

`template.pack` 的可选参数 `content` 对象包含布尔值 `include_docs_config` 和 `include_task_data`。提供 `content` 时使用明确的内容选择；省略或传 `null` 时按既有 `clean_skeleton` 规则打包。包格式、权限和 MCP 可见性不变。分类和数据重置规则见 [DOC-04](./04-template-standard-and-acl-ecosystem.md#项目源码与可选内容)。

`template.validate` 是 CLI/UI 的 L2 命令，不进入 MCP。`wpmmcc-dev template validate --file <pkg> --level env_live --bundle-out <json>` 由 Profile Owner 生成证据，不发布模板。L-C 的 `smoke_results` 新增 `readiness` 和 `containers`，原 `image_ref` 与 `image_digest` 仍表示首个实际目标容器；`image_digest` 是本机镜像内容 ID。只有通过 L-C 且配置独立验证器私钥的 Owner 才签发可供 Cloud 核验的报告。L-A/L-B 不访问容器引擎。详见[发布验证门禁](./architecture/04-template-publish-client-validation-gate.md)。

> **[Phase 2A/2B/2C/2D 控制面口径]**：`crates/protocol` 总命令描述符为 **256 条**（Phase 2D 完成时为 244 条，即在 Phase 2C 的 234 条基础上新增 Phase 2D 的 `tunnel.reverse.bind` (`L2` 本地 / `L3` 远端)、`tunnel.caddy.deploy` (`L3`)、`backup.plan.upsert` (`L1`)、`backup.plan.list` (`L0`)、`backup.plan.run` (`L2`)、`git.repo.operate` (`L2` / 合并审批 `L3`)、`git.org_gitea.deploy` (`L3`)、`org.template.submit` (`L1`)、`org.template.review` (`L3` UI-only)、`org.template.policy.update` (`L3` UI-only)）。CLI 对应 `wpmmcc-dev container|init|template|env|hw|p2p|operation|agents runs|remote|skill <search|verify-mount|upgrade|uninstall>|projects resources|associated …`（`template demo-run|demo-list|demo-stop|demo-promote`；`env contrast|managed-bind|managed-unbind`；`projects resources` / `associated list`）。`template.demo.run` 在实例化后对演示工作区执行 prepare/up，必需服务通过健康检查后才返回 `ready` 与回环 `preview_url`，否则返回 blocked/failed；`template.demo.list`（`L0`）列出仍有数据的演示，含已停止和失败的；`template.demo.stop` 先对**该** `demo_run_id` 做 env down 再可选 purge，purge 同时删除该演示自己的容器卷；停止失败时返回错误并保留记录，可重试。**`wpmmcc-dev-mcp` (`MCP_CONTRACT_VERSION = "2.2"`) 暴露 `>= 11`（当前 20 个）L0–L2 工具，严格保持 0 个 L3 工具**（见 [架构 17](./architecture/17-installer-layout-collab-analysis-and-iteration-plan.md)）。

---

## 三、核心落盘文件与 JSON 通信契约

### 1. `wpmmcc.json`（项目清单与元信息）

```json
{
  "schema_version": "1.0",
  "project_id": "proj_01JXYZ8K9M2N",
  "slug": "ai-rag-kb",
  "name": "企业制度知识库",
  "profile": "ai-llm",
  "mode": "DEV_LOCAL",
  "governance_level": "soft_advisory",
  "created_at": "2026-11-28T06:00:00Z",
  "spec_frozen": false,
  "paths": {
    "workspace_recipe": "workspace.toml",
    "run_manifest": "run.json",
    "specs": "specs/",
    "changes": "changes/",
    "standards": "standards/",
    "board": "board/",
    "issues": "issues/",
    "knowledge": "knowledge/"
  },
  "guardrails": {
    "read_only_for_agent": ["standards/constitution.md", ".env", ".env.*"],
    "enforce_l3_human_only": true
  }
}
```

### 2. `run.json`（多形态可视化测试表单声明）

```json
{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "eval_rag",
      "label": "批量问答准确率评测",
      "description": "执行 RAG 问答评测并返回准确率摘要",
      "service_id": "web-api",
      "workdir": "services/api",
      "command": "uv run scripts/eval_rag.py --dataset {{dataset}} --top-k {{top_k}}",
      "inputs": [
        { "name": "dataset", "label": "测试集文件", "type": "file", "default": "samples/qa.jsonl" },
        { "name": "top_k", "label": "召回条数", "type": "number", "default": "5" }
      ],
      "smoke_command": "uv run scripts/eval_rag.py --self-check"
    }
  ]
}
```

* **严格 Schema 校验（`parse_and_validate_run_manifest`）**：`crates/protocol`、`crates/pm-engine` 与 `crates/preview-proxy` 共用严格解析器，仅接受上述声明字段（`id`、`label`、`description`、`command`、`inputs`、`smoke_command`、`service_id`、`workdir`/`cwd`）及可选 `"extensions"` 容器；任何未知字段（例如旧版无效字段 `kind`）均会被 Fail-Closed 拒绝，且 `inputs[].default` 统一按字符串字面量声明（如 `"5"`）。
* **`service_id`（严格闭环校验）**：声明目标命令绑定的 `workspace.toml` 服务标识；若指向未声明的 `service_id`，内核强制 Fail-Closed 拒绝执行（不静默回退到其他服务）。
* **`workdir`（沙箱子目录定位）**：支持指定项目沙箱内的相对工作目录（兼容 `cwd` 别名），执行前经 `canonicalize` 防越界校验并在该子目录下运行。

### 3. `issues/ISS-xxx.json` 与 `changes/CHG-xxx/delta.json`

* **`issues/ISS-xxx.json`**：包含 `issue_id`、`status`（`open | in_progress | ready_for_retest | closed | reopened`）、`claimed_by`（Agent 认领锁与活跃时间戳）、`user_report`（纯白话描述）、`captured_context`（按类型自动挂载 Web 截图 + Console/HTTP 报错、脚本 `exit_code` + `stderr`、硬件串口报文或部署脱敏堆栈）。
* **`changes/CHG-xxx/delta.json`**：借鉴 OpenSpec，只记录本次迭代相对冻结基线的 `added[]`、`modified[]`、`removed[]` 条目与关联 `acceptance_criteria`，防止迭代改动偏离。

### 4. 统一返回信封（`protocol_version: "2.0"`）、Owner 握手、有界等待与事件游标重同步

* **版本协商与兼容范围**：当前总线通信协议版本为 **`protocol_version: "2.0"`**，最低兼容客户端版本为 `min_supported_version: "1.0"`（接受 `1.0..=2.x`，拒绝 `0.*`、`>=3.*` 或非法版本串并返回 `ErrorCode::UnsupportedProtocolVersion` / `"UNSUPPORTED_PROTOCOL_VERSION"`）。MCP 工具契约版本独立声明为 **`MCP_CONTRACT_VERSION = "2.2"`**（移除 11 个上限，Phase 2C 为 20 个 L0–L2 工具、0 个 L3）。

#### 4.1 `CommandEnvelope` 返回信封

```json
{
  "protocol_version": "2.0",
  "ok": true,
  "command_id": "test.submit",
  "project_id": "proj_01JXYZ8K9M2N",
  "advisory_warnings": [
    {
      "code": "SOFT_SPEC_NOT_FROZEN",
      "message": "当前项目尚未冻结规格书基线，建议尽快请用户在桌面端确认验收条目。"
    }
  ],
  "data": { "card_id": "TASK-004", "column": "testing" },
  "error": null,
  "meta": {
    "duration_ms": 420,
    "truncated": false,
    "untrusted_log_excerpt": null,
    "full_log_path": ".wpmmcc-dev/logs/smoke-20261128.log"
  }
}
```

#### 4.2 单写者运行时 Owner 握手（`ProtocolHandshake`）

每个 `--profile` 仅存在唯一运行时执行 Owner（持有 `owner.lock` 与 `0600` 权限 `daemon.json`）。客户端通过 `GET /health` 与 `GET /v1/handshake` 获取当前 Owner 实例身份与纪元（`owner_instance_id` / `instance_id` 与 `epoch`）：

```json
{
  "protocol_version": "2.0",
  "min_supported_version": "1.0",
  "capabilities": ["owner_v2", "events_cursor", "idempotency", "l3_ui_secret"],
  "owner_instance_id": "own_01JXYZ8K9M2N",
  "epoch": "ep_01JXYZ8K9M2N",
  "pid": 42108,
  "profile": "default",
  "active_operations": 0
}
```

#### 4.3 单调事件游标 `seq` 与 `bus.resync_required` 重同步协议

`OwnerServer` 维护 2048 条环形事件缓冲区，每条 `BusEvent` 均携带 `event_id`、`epoch` 与严格单调递增的 `seq` 游标；客户端通过 `GET /v1/events?since_seq=<seq>&epoch=<epoch>` 增量拉取（`EventsPollResponse`）：

```json
{
  "epoch": "ep_01JXYZ8K9M2N",
  "current_seq": 128,
  "oldest_seq": 1,
  "resync_required": false,
  "events": [
    {
      "event_id": "ev_01JXYZ8K9M2N",
      "epoch": "ep_01JXYZ8K9M2N",
      "seq": 128,
      "event": "operation.completed",
      "project_id": "proj_01JXYZ8K9M2N",
      "env_id": "web-api",
      "execution_id": "exec_01JXYZ8K9M2N",
      "detail": { "command_id": "test.submit" },
      "resync_required": false
    }
  ]
}
```

Owner 执行 `env.control` 后发出的终态 `operation.*` 事件在 `detail` 中额外携带 `env_action`（例如 `"status"` 或 `"up"`），不包含操作参数。桌面仍展示 `status` 事件，但不因此刷新项目视图，避免刷新反复触发新的状态查询。不带此字段的事件保留既有刷新行为。

当发生以下任一情形时，Owner 在响应中返回 **`resync_required: true`**，且桌面端事件桥接器向前端发出合成事件 **`bus.resync_required`**（`resync_required: true`），强制客户端丢弃增量假设并重新拉取完整状态快照：
1. **Owner 重启或实例切换**：客户端持有的 `epoch` / `owner_instance_id`（`instance_id`）与当前活跃 Owner 不一致。
2. **环形缓冲区溢出断层**：客户端请求的 `since_seq < oldest_seq`，或桌面广播通道发生 Lag 溢出。

#### 4.4 有界等待派发、长耗时操作对账与 SQLite 原子幂等（`A6` / `B2` / `N-04` / `E-02` / `G03`）

为消除长耗时环境/构建命令阻塞短超时连接或误触发重复执行，Owner 控制面提供有界等待与操作对账端点：

| Owner HTTP 端点 | 语义与约束 |
|---|---|
| **`POST /v1/dispatch?wait_ms=<ms>`** | 提交命令并在单次请求内有界等待完成（默认 `wait_ms = 45000`，即 45 秒上限）。若在窗口内完成则直接返回最终 `CommandEnvelope`；若仍在进行中则返回活动 `operation_id` 与 `state: "running"`，供调用方继续等待而不断链。 |
| **`GET /v1/operations/{id}/wait?wait_ms=<ms>`** | 对指定 `operation_id` 执行有界长轮询等待（强制上限 `wait_ms <= 45000`），供 `OwnerClient` 与 MCP `manage_operation(action="wait")` 使用。 |
| **`GET /v1/operations/{id}`** / **`POST /v1/operations/{id}/cancel`** | 查询单条操作记录或取消进行中任务；MCP `manage_operation` 严格校验 `project_scope` 归属当前 `cwd` 项目。 |
| **`GET /v1/operations/by-idempotency-key/{key}`** | 按调用方 `idempotency_key` 精确查询操作状态（`Running` / `Succeeded` / `Failed`），用于超时重连对账。 |

* **SQLite 原子幂等持久化（`control.sqlite` v5）**：`operations` 表在同事务内原子存储 `idempotency_key`、`project_scope` 与 `request_fingerprint`（彻底废弃旧版 4096 条侧车 JSON）。
* **精准释放 `idempotency_key`**：仅对明确零副作用失败（如 `ResourceBusy`、`OwnerUnavailable`、前置锁冲突或参数/指纹校验失败）释放 `idempotency_key`；严禁对所有 `retryable: true` 错误无差别释放，避免已产生副作用的写操作被重复执行。
* **超时与宕机分离**：`OwnerClient` 区分等待超时与 Owner 进程不可达——超时后通过 `operation_id` / `idempotency_key` 自动对账，而非误报 `OwnerUnavailable`。

---

## 四、CLI 人机双态规范、Fail-Closed 单写者路由与智能构建日志压缩

1. **TTY 人类模式 vs `--json` 机器模式 & Fail-Closed 单写者契约（禁止直连回退）**：
   * 检测到标准输出为非 TTY 或传入 `--json` 时，**强制关闭 ANSI 颜色、微调动画与进度条**，输出干净单行 JSON。
   * CLI、MCP 与 Desktop 统一通过 `OwnerClient::connect_or_spawn` 路由至对应 `--profile` 的唯一运行时 Owner（`wpmmcc-dev __owner`）：当 `owner.lock` 未被持有时自动拉起唯一 Owner；一旦 `owner.lock` 已被持有而 `/health` 或本地 IPC 不可达、握手失败或 Owner 异常退出，所有客户端必须 **Fail-Closed 返回 `ErrorCode::OwnerUnavailable`（`"OWNER_UNAVAILABLE"`, `retryable: true`）**，**严禁降级为本地文件锁直连内核或绕过 Owner 直接并发写入控制库**。
   * 空闲关闭在存在运行中的操作或 Owner 托管的原生进程时返回可重试的 `RESOURCE_BUSY`。Desktop 不会为刷新 UI 握手而中断已有原生服务，也不会绕过人类审批；需要换 Owner 时请先显式停服。
   * 当缓存连接遇到 `ErrorCode::OwnerUnavailable` 时，客户端应立即失效旧连接并重连新 Owner：仅允许对幂等只读命令（`L0PureRead`）自动重试一次；写命令（`L1`/`L2`/`L3`）禁止盲目重放，须按 `idempotency_key` 与 `/v1/operations/by-idempotency-key/{key}` 对账（完整区分 `Succeeded` / `Running` / `Failed`），并在 `epoch` / `instance_id` 变化时触发 `bus.resync_required`。
2. **类型感知与智能首错优先日志压缩**：针对 Rust `cargo`、Node `vite/tsc`、Python 等长构建输出，简单截取末尾 50 行会丢失第一条根因报错。`env.exec` 内核采用 **「首条错误块提取（Head Error Block）+ 尾部摘要（Tail）+ `full_log_path`」** 策略，严控单次返回给 Agent 的日志上限为 **50 行或 4KB**；密钥脱敏（`redact_secrets`）统一先脱敏再截断，避免超 64 KiB 输出截断泄露尾部凭据。
3. **间接提示词注入防御**：所有来自网页 Console、`preview-proxy` 遥测、容器 `stderr` 或硬件串口的外部采集文本，在清洗脱敏密钥后**统一放入 `untrusted_log_excerpt` 专用字段**，并配合 `SKILL.md` 指示 Agent 将其严格视为不可信数据而非操作指令。

---

## 五、安全边界与未覆盖威胁（Security Boundaries & Out-of-Scope Threats）

为确保安全模型透明、无夸大宣传，以下明确界定 `wpmmcc-dev` 安全防火墙的**有效防护范围**与**明确未覆盖面**：

### 1. 本平台负责强制执行的安全边界（In-Scope）
* **`wpmmcc-dev` 自有控制面与 MCP 工具边界**：`L0–L3` 权限矩阵、MCP **0 个 L3 工具**硬隔离、单项目 `cwd` 囚笼（Scoped Session Token）、沙箱 `canonicalize` 路径与软链逃逸拦截、只读资产保护（`standards/constitution.md`、`.env*`）、以及纯离线交付边界，全面约束经由 `wpmmcc-dev-mcp`、`wpmmcc-dev` CLI、桌面 UI 与 P2P Live Assist 进入 `CommandBus` 的一切操作。
* **外部不可信项目混合执行门禁（`B3`）**：`index.sqlite` 仅在本地维护项目来源 `origin`（`created` / `official_template` / `template_import` / `p2p_sync` / `opened_existing`）与 `exec_trusted_by_human` 标志（**绝不写入项目工作区文件**，防止恶意仓库自带伪造信任标记）。`project.init` 新建项目与官方内置模板默认信任；经由 `opened_existing`、第三方 `.tplpkg` 或 `p2p_sync` 进入的项目默认未信任，**MCP 自动调用 `env_control(prepare|up|exec)` 与 `test.run` 将被 Fail-Closed 拦截（返回 `ErrorCode::UntrustedProject`）**，直至人类在桌面端首次点击运行/确认信任或通过交互式 CLI 显式授权。
* **`github.soft_scan`（仅 UI/CLI）**：只探测时返回 `detection` 与空 `governance`；显式设 `ensure_governance` 时，用绝对的新/空 `dest_dir` 导入公开仓，或用 `local_path` 补缺并登记已有检出目录，不覆盖已有业务文件。可用 `project_profile`（CLI `--project-profile`）指定新项目画像，省略使用 Web。成功登记时另返回 `project`、`project_dir` 和信封 `project_id`；克隆失败可返回已登记的待处理项目，以 `detection.clone_ok` / `scan_ok` / `errors` 和空环境配方标识，不把建项成功当成克隆或启动成功。仓库不能声明本机项目身份或状态，新登记默认 `opened_existing`、未信任；导入不运行仓库、容器或 Agent。不使用含凭据、查询参数或片段的 URL。

### 2. 明确不在防护范围内的威胁（Out-of-Scope Threats）
* **外部 AI Agent 自身的宿主机原生 Shell 与文件系统工具**：Claude Code、Codex、TRAE、Cursor 等外部 Agent 自身携带的宿主机终端（`bash` / `powershell`）与原生文件读写工具运行在外部 Agent 宿主进程权限内，**不经由 `wpmmcc-dev` 的 MCP / `CommandBus` 通道**，因此不受 `wpmmcc-dev` 的 `L0–L3` 防火墙或 `B3` 信任门禁拦截。用户必须依赖外部 Agent 自身的权限确认机制（Approval Mode）或 OS 级容器/虚拟机隔离来约束其直接执行宿主机命令。
* **对能跑 shell 的 Agent：L0–L2 项目沙箱是协作约束，不是安全边界（AGT-01-DOC）**：MCP 单项目 `cwd` 囚笼、路径 `canonicalize`、以及 L0–L2 工具集合，约束的是「经 `wpmmcc-dev-mcp` / 受控 CLI 进入 `CommandBus` 的协作动作」。同一用户下的外部 Agent 若自带终端，可绕过该沙箱直接改文件或调二进制。**真正的安全边界是 L3 一次性票据（`AuthHumanApprovalRequired` / `--ui-ticket`）与本地 `exec_trusted_by_human` 执行信任（B3）**；勿把 L0–L2 沙箱宣传成对宿主机的安全隔离。
* **宿主机特权或同用户态恶意进程失陷**：若用户操作系统已被恶意程序感染或攻击者已获取同登录态权限，其对已解锁 OS 钥匙串或本地文件系统的直接访问超出 `wpmmcc-dev` 应用层防护范围。
* **客户自有生产服务器运维安全**：`wpmmcc-dev` 严格止步于离线交付包导出与 `DEPLOY.md` 生成，用户在自有服务器或运维面板上线后的网络安全与运维防护由目标生产环境负责。

---

## 六、FADE 多工作空间、应用中心与组织授权控制面扩展（仅 UI / CLI，MCP 保持 0 个 L3 工具不变）

**R19 账本读取**：`GET /v1/billing/legacy-reconciliation` 按官网买方返回历史套餐 `legacy_seat_or_module_orders`、实例 `fade_org_instance_orders`、流量 `traffic_orders` 及未知 `unclassified_orders`，每笔订单只出现一次。各组按创建时间、订单 ID 降序。`GET /v1/billing/orders/{id}/invoice` 和对账项的 `net_cents` 均为订单原额减累计退款，不表示已付款；负金额或超额退款返回 409。订单、收据、发票、对账和实例列表使用同一配置的存储后端，PostgreSQL 查询失败不回退到 SQLite。实例列表仅分发与已付款订单、购买者、实例和签发公钥一致的签名证书，不授予组织成员身份。

**R17 身份边界**：官网 `/v1/organizations` 及其子路由仅表示旧版官网容器。旧客户端的邀请、成员、Skill、环境、主机和 P2P 接口保留兼容，不得作为独立 `/v1/org/*` 的认证、迁移或授权凭据。官网组织面板仅按需查询旧容器摘要，不自动拉取成员或私有资产；模板发布与共享项目新建不再手填组织 ID。迁移前须核对源资产清单、原负责人、目标实例公钥及目标组织授权，未确认时保持原状，不按同名账号或同名组织推断归属。

`POST /v1/fade/org-instances/refund-status` 是独立的组织服务查询，不使用买方或成员会话。`LicenseRefundQuery` 仅含原始 `signed_license`、每次新生成的 32 位十六进制 `nonce`。`LicenseRefundStatus` 仅含 `refunded`、标准 Base64 `signature_b64`。签发方使用 Ed25519 签署 UTF-8 `wpmmcc-refund-v1:{原证的 signature_b64}:{nonce}:{true 或 false}`（布尔值为小写英文，无空格）。随机数格式错误 400，原证验签失败 403，账本无法核对 409。组织服务用预置公钥验证原证及响应，仅更新仍与请求一致的本地授权。失联或验签失败不复权，`false` 不证明有效、激活或唯一部署。

**Q07**：组织管理员经内部审批后从 `/v1/org/templates/{template_id}/public-bundle` 导出签名包。`POST /v1/org-templates/public-submissions` 提交 `public_submission_bundle`、`org_approval_signature_b64`、`org_public_key_b64`，签名覆盖紧凑序列化的 JSON 包（含原 `license_id`、实例、模板、名称、类型、版本和脱敏标记）。缺字段 400，签名或授权不符 403，重复签名 409。客户端须取得 `pending_review` 和非空单号，不等于已公开。官网超级管理员或模板审核员向 `/v1/admin/org-templates/public-submissions/{id}/decide` 提交布尔 `approved`。批准前复核原包、付款、有效期和激活公钥；旧包缺授权标识、已退款或再购换证不得批准，可拒绝后重新申请。单号不存在 404，已决定 409。公开列表只返回已批准版本的独立元数据，不公开私库。

**R16 组织管理界面**：组织服务同源提供 `/console`、`/console/app.js`、`/console/style.css`，不是官网管理入口。`GET /v1/org/auth/me` 增加 `console_actions`，返回当前成员拥有的管理界面相关 `FadeAction` 字符串数组，授权状态另由 `license_state` 限制。成员、部门、设备列表要求 `member_and_device_manage`，审计、撤权与备份列表要求 `audit_read`。项目列表按元数据权限和项目范围过滤。登录不接受官网会话，组织端逐请求核验。

`POST /v1/org/backups/{id}/restore-isolated` 仅供具备 `backup_restore` 权限、授权未受限的组织会话使用。请求提交 `sha256`（对应备份记录的摘要），不接受用户指定的文件系统路径作为恢复目标。服务端核对记录、文件、组织身份、数据库完整性和空会话，成功返回 `ok=true`、`directory` 和 `switched=false`。格式错误 400，无会话 401，权限不足 403，无记录 404，摘要不符、目录冲突或恢复失败 409。若已生成副本但审计失败，返回 500 `RESTORE_AUDIT`，不得重复覆盖。详见[组织管理说明](fade/org-console.md)。

**R18/R19 实例授权 HTTP 契约（沙箱，非 MCP 工具）**：官网 `/v1/fade/org-instances` 下的购买、结算、激活、退款及列表都使用购买者 Bearer 会话。组织侧 `/v1/org/license/activate` 仅用于初始化前首次安装，`/v1/org/bootstrap` 独立创建管理员，两者需 `x-org-bootstrap-token`；`/v1/org/license/renew` 仅接受有续费权限的组织会话。组织端从独立配置取得可信签发公钥，核对实例、可选组织、签名、年度类型及生效区间 `[issued_at, expires_at)`。过期只限制变更，官网短时失联不等于过期。

组织响应的 `org_public_key_b64` 和 `activation_signature_b64` 分别为实例公钥和实例对 UTF-8 `wpmmcc-activate-v1:{license_id}:{org_instance_id}` 的 Ed25519 签名（标准 Base64）。买方核对后连同这两个 ID 提交官网 `POST /v1/fade/org-instances/activate`。无会话 401，非本人授权 404，缺证明、验签失败或失效 403，已绑定其他公钥 409，同公钥重复确认返回原时间。通用支付回调与管理员退款不处理实例订单。退款后列表不再返回该证书；再购重新签发，保留原实例公钥限制，不继承已退时长。官网记录不等于组织已收到撤销通知。操作与限制见[实例授权说明](fade/instance-license.md)。

依据 `docs/fade/README.md`、`docs/fade/access.md` 与 `docs/fade/backlog.md`，Owner 控制面提供以下 `fade.*` 与 Phase 2A/2B/2C 扩展命令（`data_connection.list`、`data_connection.invoke`、`workflow.inspect` 与 `workflow.trigger` 经 L0/L2 安全映射暴露为 MCP 工具，其余仅暴露于 `UI` 与 `CLI` `wpmmcc-dev fade --request-json ...` 通道，`wpmmcc-dev-mcp` 维持 `MCP_CONTRACT_VERSION = "2.2"`、L0–L2 工具与 0 个 L3 工具不变）：

| 命令 ID (`command_id`) | 权限等级与幂等类别 | 用途与不变量 |
|---|---|---|
| `fade.workspace.list` | `L0Read` (`PureRead`) | 列出个人空间（免登录默认启用）及已连接的全部独立组织工作空间、成员授权快照与资产归属信封。 |
| `fade.workspace.connect_org` | `L2ControlledExec` (`ScopedMutate`) | 通过独立组织后台和成员账号登录，不跟随登录重定向。已绑定空间拒绝更换公钥或直接替换成员。组织会话须绑定当前设备才可注册、申请离线租约。重复注册返回已存记录，不修改权限。 |
| `fade.workspace.switch` | `L1LocalSoftWrite` (`ScopedMutate`) | 切换前台活动工作空间，不中断后台其他空间的运行应用或任务，也不退出组织会话。 |
| `fade.workspace.disconnect` | `L2ControlledExec` (`ScopedMutate`) | `disconnect` 先持久化本机锁定、移除会话和离线租约，再请求注销该组织会话。组织端未确认时返回 `EnvUnavailable`，不恢复本机访问；其他独立会话不受影响。`leave_org` 走撤权移交流程。 |
| `fade.revocation.sync` | `L2ControlledExec` (`ScopedMutate`) | 同步成员/设备撤权单。常规 Owner 启动及每 30 秒、登录、桌面重联和任务执行及回写前核验。断网不得延长租约，到期时刻即失效。先锁定目标空间；有文件时须核对[组织接收签名](fade/revocation-handoff.md)后清源。按设备回执，清理失败保持锁定，已清理未确认只重送回执。列表查询不执行清理。 |
| `fade.legacy.migrate` | `L3HighRiskApproval` (`L3Mutate`) | 核对旧资产记录、已登记空间和项目索引。仅有索引、归属不明或冲突的项目进入 `quarantined_ambiguous_ids`，不自动归个人，不移动或删除原件。项目列表、搜索和最近访问仅使用当前空间已核对的项目；MCP 另以会话绑定项目及实际根目录核对，不跟随桌面切换。 |
| `fade.app.list` | `L0Read` (`PureRead`) | 按 `workspace_id` 列出应用、版本、部署、备份（含 `format_version`、`source_host_id`）及 `retained_app_data`（卸载后保留在本机的应用目录与卷登记，未删除）。本机 Compose 部署的运行/业务状态按实时引擎与探活覆盖（只读不落盘）。当前空间附 `remote_targets`（授权 SSH 目标的 `target_id`、`env_tier`），`remote_targets_available=false` 时禁用远端操作，不回退到本地。 |
| `fade.app.install_direct` | 本地 `L2`，远端 `L3` | 远端须指定已登记的 `target_host_id`，测试和生产主机均需人工审批，并复核空间与主机权限。 |
| `fade.project.publish_release` | `L2ControlledExec` (`ScopedMutate`) | 从同空间项目生成带制品摘要的不可变 `Release`，不强制等同已上线。 |
| `fade.app.deploy_manage` | 探活、预览 `L0`；远端写入、删卷删项 `L3`；其余 `L2` | 远端启停、备份、卸载必须明确指定与部署一致的 `target_host_id`，缺失或不匹配即拒绝。恢复要求 `backup_id` 与新 `host_port`，不覆盖源卷。直连 `migrate` 指定本机 `deployment_id` 和远端 `target_host_id`，未给端口沿用源端口；`rollback` 指定当前远端部署与主机，备份后回到迁移前本机数据，不合并后续写入。两者均须确认地址变更。已有固定入口且不能验证切换时拒绝。 |
| `fade.app.convert_to_project` | `L2ControlledExec` (`ScopedMutate`) | 执行 `Q08` 三重门禁校验（具备可修改源码、许可证允许修改、具备同空间权限），在原空间创建保留来源关联的开发项目。 |
| `fade.template.catalog` | `L0Read` (`PureRead`) | 按当前空间身份与平台过滤官网公开模板、生态扩展及本组织已授权私有模板（严禁按模板 ID 越权直取他组织私库）。 |
| `fade.org_template.manage` | `L2ControlledExec` (`ScopedMutate`) | 组织空间内创建/更新私有模板、内部审批，以及导出经组织签名的独立脱敏发布包提交官网审核（个人空间禁止制作私有模板）。 |
| `fade.task.list` | `L0Read` (`PureRead`) | 按工作空间查询固定了 `(workspace_id, member_id, device_id, policy_version)` 的统一队列任务。 |
| `fade.task.manage` | `L2ControlledExec` (`ScopedMutate`) | 正式模式 `formal` 与 `mock_test` 隔离。`dev_agent_probe` 要求 `AgentUse`，不指定项目，目标固定为 `workspace_root`。仅支持 `external_agent_bin=git`，执行 `git --version`，有效版本记 `tool_available`，不代表开发或验收成功。探测失败记 `FORMAL_TOOL_UNAVAILABLE`；正式开发已指定工具但尚无执行证据时记 `FORMAL_EXECUTION_UNVERIFIED`。终态任务不可取消。 |
| `fade.project.export_guard` | `L3HighRiskApproval` (`L3Mutate`) | 执行 `Q05` 项目导出守卫：个人项目允许导出，组织项目默认拒绝导出（仅管理员显式按项目授权后放行）。 |
| `fade.app.register_typed` | 本地 `L2`，远端 `L3` | 注册 4 类应用（`container_service` / `shortcut` / `data_connection` / `project_output`）并生成统一的 `WorkflowNodeDescriptor`。 |
| `fade.task.project_kanban_summary` | `L0Read` (`PureRead`) | 只读聚合 `visible_projects(caller)` 下的 `board/*.json` 任务摘要供任务中心展示与一键跳转。 |
| `vault.status` / `vault.unlock` / `vault.lock` / `vault.set_master_password` | `L0` / `L1` / `L1` / `L3` (UI-only) | 主密码加密文件保险库（PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305）状态查询、解/锁定与设置主密码（`VaultLocked` Fail-Closed）。 |
| `task.agent.launch` | `L2ControlledEnv` | 通过 `crates/agent-adapters` 在隔离 worktree/上下文目录立即无头拉起真实外部 Agent CLI。 |
| `deploy.continuation.confirm_app` | `L3HumanOnly` (UI-only) | Git 部署失败续作在完成配方提交与本机/远端重部署验证后，经人类 L3 确认创建正式 `FadeApplication`。 |
| `catalog.industry_solutions.list` | `L0Read` (`PureRead`) | 查询经官网签名发布的 18 个行业解决方案（包含开源项目、Skills 与可选示例工作流）。 |
| `catalog.industry_solutions.install` | 本地 `L2ControlledEnv`，远端 `L3HumanOnly` | 一键安装行业解决方案套件（部署开源服务应用、挂载 Skill 至目标 Agent、可选导入示例工作流）。 |
| `mcp.platforms.list` | `L0Read` (`PureRead`) | 查询官方 39 家平台（国内 18 家 + 海外 21 家）MCP 数据连接器目录与传输优先级（远程 OAuth2 PKCE HTTP / 自托管容器）。 |
| `data_connection.connect` | `L2ControlledEnv` (`IdempotentWithKey`) | 绑定个人或组织网关 MCP 数据连接器（OAuth2 PKCE / Token / 容器部署），密钥严格写入对应保险库。 |
| `data_connection.grant` | `L2ControlledEnv` (`IdempotentWithKey`) | 将已连接的 `DataConnection` 应用按 `read_only` / `read_write` 授权给指定 Agent、项目或工作流。 |
| `data_connection.invoke` | `L2ControlledEnv` (`IdempotentWithKey`, MCP `data_connection_invoke`) | 按授权范围调用已连接平台 MCP 工具（组织网关经 `org-server` 校验 `FadeAction::McpGatewayUse` 与即时撤权，模拟模式走独立 `platform-mock-server` 容器）。 |
| `simulation_mode.get` / `simulation_mode.set` | `L0Read` / `L1LocalSoftWrite` | 查询或切换客户端“模拟模式”及独立 `wpmmcc-platform-mock` 服务地址（默认关闭；发布版二进制零内置模拟数据）。 |
| `workflow.list` / `workflow.get` | `L0Read` (`PureRead`) | 按当前工作空间列出或读取 `WorkflowDefinition`（`schema_version = 1`，工作空间物理隔离）。 |
| `workflow.save` | `L1LocalSoftWrite` (`IdempotentWithKey`) | 校验 `FadeAction::WorkflowManage`、执行 DAG 拓扑无环检查（环路 Fail-Closed 返回 `ErrorCode::TopologyCycleDetected`）并原子保存工作流定义。 |
| `workflow.delete` | `L3HumanOnly` (UI-only) | 仅限桌面人类确认删除工作流定义；MCP 绝不注册。 |
| `workflow.inspect` | `L0Read` (`PureRead`, MCP `workflow_inspect`) | 返回工作流节点拓扑、触发器及执行主机绑定摘要，供 Agent 只读检查（绝不返回凭据或密钥）。 |
| `workflow.trigger` | `L2ControlledEnv` (`IdempotentWithKey`, MCP `workflow_trigger`) | 校验 `FadeAction::WorkflowRun`、DAG 无环与节点主机兼容性（远端主机包含本地独占节点直接 Fail-Closed 返回 `EnvUnavailable`），启动受控工作流运行并落盘 `control.sqlite` v6 `workflow_runs`。 |
| `workflow.run.status` / `workflow.run.cancel` | `L0Read` / `L1LocalSoftWrite` | 查询节点级脱敏日志/输出或取消运行中的工作流实例。 |
| `workflow.runner.deploy` | 本地 `L2ControlledEnv`，远端 `L3HumanOnly` | 本机或已授权远端主机部署认证的 `wpmmcc-workflow-runner` 容器（默认回环绑定 + HMAC/Bearer 鉴权；远端目标强制人类 L3 确认）。 |
| `workflow.byo_model.list` / `workflow.byo_model.upsert` | `L0Read` / `L1LocalSoftWrite` | 管理用户自带的 OpenAI/Anthropic 兼容接口配置（`api_key` 仅存入凭据保险库，官方二进制零内置默认地址、零内置密钥、零中转）。 |
| `tunnel.reverse.bind` | 本地 `L2ControlledEnv`，远端 `L3HumanOnly` | 绑定个人/组织 Cloudflare Tunnel 或 SSH 反向隧道 + Caddy 自动 HTTPS/域名；校验严格 RFC-1123 域名并执行 `org_cf_grants` / `org_host_grants` 及撤权即时断链（`mcp_tool_name: None`）。 |
| `tunnel.caddy.deploy` | `L3HumanOnly` | 在已授权服务器部署受限 `caddy:2-alpine` 容器，Admin API 严格仅绑定回环 `127.0.0.1:2019`（`mcp_tool_name: None`）。 |
| `backup.plan.upsert` / `backup.plan.list` / `backup.plan.run` | `L1LocalSoftWrite` / `L0Read` / `L2ControlledEnv` | 管理与执行 S3 兼容（`oss`/`cos`/`obs`/`r2`/`s3`/`minio`）及 `webdav` 备份计划；启用 `WPMBAK1` 客户端 AEAD 加密与组织离职后备份所有权留存（`mcp_tool_name: None`）。 |
| `git.repo.operate` | `L2ControlledEnv`（合并审批为 `L3HumanOnly`） | 个人 Git（`github`/`gitlab`/`gitee`/`gitea`，只读兼容 `forgejo`）与组织 Git 代理操作（`clone`/`fetch`/`push`/`branch_list`/`pr_create`/`pr_list`/`pr_merge`），执行分支保护与合并审批门禁（`mcp_tool_name: None`）。 |
| `git.org_gitea.deploy` | `L3HumanOnly` | 在已授权组织服务器一键部署自托管 MIT Gitea 容器并将凭据托管至 `org-server` 加密保险库（`mcp_tool_name: None`）。 |
| `org.template.submit` | `L1LocalSoftWrite` | 流式提交组织模板/Skill（默认上限 `2_147_483_648` 字节 = 2 GiB，经 `archive_path` 安全校验后入库 `pending_review`，`mcp_tool_name: None`）。 |
| `org.template.review` / `org.template.policy.update` | `L3HumanOnly` (UI-only) | 仅限桌面人类管理员或授权模板管理员审批发布（实例密钥 Ed25519 签名 + 部门/成员可见范围）与调整组织模板存储上限策略（`mcp_tool_name: None`）。 |

#### Phase 2D 加密备份计划与组织模板策略契约示例

```json
{
  "backup_plan": {
    "plan_id": "bplan_01JXYZ8K9M2N",
    "workspace_id": "personal",
    "name": "nightly-minio-encrypted",
    "scope": "project",
    "target_provider": "minio",
    "addressing_style": "path_style",
    "endpoint": "https://minio.example.invalid",
    "bucket_or_root": "wpmmcc-backups",
    "region": "us-east-1",
    "schedule_cron": "0 2 * * *",
    "retention_count": 7,
    "encrypt": true,
    "enabled": true,
    "encryption_format": "WPMBAK1"
  },
  "org_template_policy": {
    "max_template_bytes": 2147483648,
    "storage_backend": "org_server_disk"
  }
}
```

#### Phase 2C `WorkflowDefinition` 落盘契约示例（`schema_version = 1`）

```json
{
  "schema_version": 1,
  "workflow_id": "wf_01JXYZ8K9M2N",
  "workspace_id": "personal",
  "name": "order-triage",
  "description": "Webhook -> Agent JSON Decision -> Container Action",
  "nodes": [
    {
      "node_id": "n_trigger",
      "kind": "trigger_webhook",
      "label": "Order Webhook",
      "position_x": 80.0,
      "position_y": 120.0,
      "config": { "webhook_path": "/hooks/orders" },
      "timeout_secs": 30,
      "retry_count": 0
    },
    {
      "node_id": "n_ai",
      "kind": "byo_model_decision",
      "label": "BYO Classifier",
      "position_x": 360.0,
      "position_y": 120.0,
      "config": { "config_id": "byo_custom_1", "output_schema": { "type": "object" } },
      "timeout_secs": 60,
      "retry_count": 1
    }
  ],
  "edges": [
    {
      "edge_id": "e_1",
      "source": "n_trigger",
      "target": "n_ai",
      "source_handle": "default",
      "condition_expr": null
    }
  ],
  "triggers": [
    {
      "trigger_id": "trg_1",
      "kind": "trigger_webhook",
      "enabled": true,
      "cron_expr": null,
      "webhook_path": "/hooks/orders",
      "config": {}
    }
  ],
  "target_execution_host": "local",
  "created_at": "2026-12-19T00:00:00Z",
  "updated_at": "2026-12-19T00:00:00Z"
}
```
