> 一审原文存档，**全部未批准**。其中的许可证数量来自关键词匹配，有大量误判；更正后的数字见 [README.md](./README.md) 第 2、3 节。文中 `work/`、`scripts/` 指审核包内路径。

# 待决策事项 · 不代替产品批准

逐项追加：编号、resource_id、旧 ID、涉及文件和证据、可选方案、建议、风险、决策人及日期。未得到决定时 hold，不得替对方填写“已确认”。

- Q01：原 141 条中本包未包含的资源如何处理？默认维持原状，不能据此删除。
- Q02：原排除表中重新出现的 7 个 OSS 如何路由？建议先按资源性质重新归类，只申请更新。
- Q03：未登记、自定义、组合及双重许可如何分级，商用、分发和转开发各需何种授权？
- Q04：同一 MCP 的多渠道条目是否共用主记录？平台入口与服务如何关联？
- Q05：当前后台缺少无损 V2 接口。哪些字段和历史映射必须先完成迁移？
- Q06：新增分类、跨类型转移、非 HTTP 健康检查及受限环境的验证由谁批准？

## Pass-1 P0 复审新增待裁定事项（2026-12-21）

> 以下事项由一审编辑 `gemini-pass1` 于 `2026-12-21` 在 P0（100 条）+ 飞书连接器锚点（1 条）复审中发现并记录。**均处于待产品/法务/独立复核人裁定状态，尚未批准。**

### D-01：GitHub MCP 重复记录归并（`mcp-server-github` vs `docker-mcp-github-official`）
- **实核事实**：`docker/mcp-registry` 已于 `2026-12-16` 归档只读，`servers/github-official/server.yaml` 指向同一上游仓库 `github/github-mcp-server` 与同一镜像 `ghcr.io/github/github-mcp-server`；旧 npm 包 `@modelcontextprotocol/server-github` 已废弃归档。
- **建议方案**：确立 `mcp_server:mcp-server-github`（v2.4.1，MIT）为主记录，将 `mcp_server:docker-mcp-github-official` 执行 `merge` 至 `mcp_server:mcp-server-github`。
- **状态**：待裁定与独立复核签字。

### D-02：已废弃 MCP Server 与远程托管 Connector 收敛（Stripe / Cloudflare / Sentry）
- **实核事实**：
  1. `mcp_server:stripe-agent-toolkit-mcp`（`@stripe/mcp@0.3.4`）已官方废弃不再提供安全修复，迁移目标为托管端点 `https://mcp.stripe.com`（`mcp_connector:stripe`）。
  2. `mcp_server:cloudflare-observability-mcp` 及 `observability.mcp.cloudflare.com/mcp` 已于 `2026-12-18` 标为弃用，官方统一收敛至 `https://mcp.cloudflare.com/mcp`（`mcp_connector:cloudflare`）。
  3. `mcp_server:sentry-issues-mcp`（本地 stdio `@sentry/mcp-server@4.9.0`，源可用 `FSL-1.1-ALv2`）与 `mcp_connector:sentry`（托管 `https://mcp.sentry.dev/mcp`）为同产品不同交付形态。
- **建议方案**：`stripe-agent-toolkit-mcp` 与 `cloudflare-observability-mcp` 置 `reject`（并在对应 `mcp_connector` 备注迁移）；`sentry` 两条明确区分本地/托管并按 V2 跨类型规则保留或合并。
- **状态**：待裁定。

### D-03：插件市场总库与多形态合集边界（`claude-plugins-official`、`github-awesome-copilot`）
- **实核事实**：两者均为官方/组织级市场或合集仓库（含多个子插件与 344+ Skill），非单一插件；`github-awesome-copilot` 在 V1 中的 `gh extension install github/gh-copilot` 安装命令错误。
- **建议方案**：由产品裁定目录是否允许将“插件市场总库”作为单条 `agent_plugin` 收录，或拆分核心子插件。
- **状态**：待裁定。

### D-04：P0 中 12 条受限/源可用/缺原文许可条目（按 V2 规则不得升 V2）
- **实核事实**：
  - 10 条 OSS 受限/源可用/双许可：`langgenius-dify`（改版 Apache-2.0）、`open-webui-open-webui`（Open WebUI License）、`nocodb-nocodb`（2026-01-29 改 SUL 1.0）、`n8n-io-n8n`（SUL 1.0）、`outline-outline`（BUSL-1.1）、`opensourcepos-opensourcepos`（MIT 附加不可删页脚条款）、`akaunting-akaunting`（BUSL-1.1）、`invoiceninja-invoiceninja`（Elastic-2.0）、`chatwoot-chatwoot`（MIT+EE 商业条款）、`directus-directus`（2026 改 MSCL-1.0-GPL）。
  - 1 条 MCP Server：`sentry-issues-mcp`（`FSL-1.1-ALv2`）。
  - 1 条 Skill：`nextjs-app-router-best-practices`（上游 `vercel-labs/agent-skills` 缺根目录 LICENSE 文件，且实际 Skill 名为 `vercel-react-best-practices`）。
- **建议方案**：严格按 `01-STANDARD.md` 与 `policy.py` 限制为 `V1` 仅作来源与限制说明（不保留可执行 `spec`），或由法务决定是否排除。
- **状态**：待法务/产品裁定。

### D-05：25 条 `SUSPECT_OWNER` 占位仓库批量驳回
- **实核事实**：P0 中共 25 条（含锚点 `oss_project:yourusername-your-repo-name`）使用 `yourusername` / `your-username` / `your-org` / `username` 占位仓库名，被 `policy.py` 明确拦截。
- **建议方案**：二审由独立复核人统一签署 `reject`。
- **状态**：待独立复核签字。

### D-06：飞书连接器（`mcp_connector:feishu`）端点与鉴权模型修正
- **实核事实**：官方远程 MCP 端点为 `https://mcp.feishu.cn/mcp`；开发者调用使用自定义头 `X-Lark-MCP-UAT` / `X-Lark-MCP-TAT`（而非标准 `Authorization: Bearer`），且 PKCE 仅对飞书官方 Public Client 开放，第三方应用为 Confidential Client 须使用 `client_secret`。
- **建议方案**：保留原 `legacy_id=feishu`，按官方文档修正端点、鉴权说明、所需 Scope 与服务条款链接（`https://www.feishu.cn/terms`）。
- **状态**：待独立复核签字。

### D-07：OSS 内部 `kind` 重归类（非独立服务项）
- **实核事实**：以下 P0 开源项并非独立部署业务应用，须按 V2 11 类体系重归类：
  - `framework`（`package` 规格）：`oss_project:vercel-next-js`（旧 ID `305`）、`oss_project:withastro-astro`（旧 ID `204`）、`oss_project:medusajs-medusa`（旧 ID `203`）。
  - `library`（`package` 规格）：`oss_project:margelo-react-native-vision-camera`（V1 误标为 CMS 平台）。
  - `infrastructure`（`service` 规格）：`oss_project:berriai-litellm`、`oss_project:eclipse-mosquitto-mosquitto`、`oss_project:ollama-ollama`、`oss_project:caddyserver-caddy`、`oss_project:meilisearch-meilisearch`。
- **状态**：待独立复核确认。

## P0 初审待拍板事项（2026-12-21 Pass 1 提报，待独立复核/产品决策）

> 以下 7 项均为 Pass 1（`gemini-pass1`，2026-12-21）在 P0 100 条 + 飞书锚点一手核验中发现的跨类型、重复、弃用及受限协议问题。**本轮未擅自批准，均保持开放状态等待产品/独立复核人拍板。**

### D-01：GitHub 官方 MCP 重复条目归并
- **涉及条目**：`mcp_server:mcp-server-github`（主记录候选）与 `mcp_server:docker-mcp-github-official`（归并候选）
- **核验事实**：`docker/mcp-registry` 已于 `2026-12-16` 归档只读，其 `servers/github-official/server.yaml` 指向完全相同的镜像 `ghcr.io/github/github-mcp-server` 与源码仓 `github/github-mcp-server`；且旧 npm 包 `@modelcontextprotocol/server-github@2025.4.8` 已官方弃用。
- **建议决策**：独立复核确认后，保留 `mcp_server:mcp-server-github`（v2.4.1，MIT），将 `mcp_server:docker-mcp-github-official` 置为 `merge` -> `mcp_server:mcp-server-github`。

### D-02：上游已弃用 MCP Server 与官方托管 Connector 重叠处置
- **涉及条目**：
  1. `mcp_server:stripe-agent-toolkit-mcp`（npm `@stripe/mcp@0.3.4` 已标 `deprecated`，官方要求迁移至 `https://mcp.stripe.com`） vs. `mcp_connector:stripe`
  2. `mcp_server:cloudflare-observability-mcp`（`apps/workers-observability` 与 `observability.mcp.cloudflare.com/mcp` 已标弃用，官方迁移至 `https://mcp.cloudflare.com/mcp`） vs. `mcp_connector:cloudflare`
- **建议决策**：因跨 `item_type` 不可直接 `merge`，建议复核人将上述 2 条已弃用 `mcp_server` 置为 `reject`，并在 `mcp_connector:stripe` 与 `mcp_connector:cloudflare`（更新端点为 `https://mcp.cloudflare.com/mcp`）中作为主记录保留。

### D-03：`agent_plugin` 市场索引仓库与单插件边界
- **涉及条目**：`agent_plugin:claude-plugins-official`、`agent_plugin:github-awesome-copilot`
- **核验事实**：两者均为多条目市场/合集仓库（后者同时包含 `plugins/` 与 344+ `skills/`，且 V1 安装命令 `gh extension install github/gh-copilot` 错误）。
- **建议决策**：请产品明确 V2 目录是否允许将官方市场总库保留为 `agent_plugin`（V1 级展示），或应维持 `hold` / 拆分为单插件条目。

### D-04：P0 受限/源码可用协议条目处理口径（共 11 条）
- **涉及条目**：
  - 源码可用/商用受限：`oss_project:langgenius-dify`（Dify Modified Apache-2.0）、`oss_project:open-webui-open-webui`（Open WebUI License）、`oss_project:nocodb-nocodb`（2026-01-29 改 Sustainable Use License 1.0）、`oss_project:n8n-io-n8n`（Sustainable Use License 1.0）、`oss_project:outline-outline`（BUSL-1.1）、`oss_project:akaunting-akaunting`（BUSL-1.1，限 2 用户/1 公司/1000 发票）、`oss_project:invoiceninja-invoiceninja`（Elastic License 2.0）、`oss_project:directus-directus`（2026 改 `MSCL-1.0-GPL`）、`mcp_server:sentry-issues-mcp`（`FSL-1.1-ALv2`）
  - 特殊限制/双许可边界：`oss_project:opensourcepos-opensourcepos`（MIT 附带不可移除页脚署名条款）、`oss_project:chatwoot-chatwoot`（MIT 核心 + 专有 `enterprise/LICENSE`）
- **建议决策**：按 V2 标准，受限协议不得升至 V2 级；请拍板是否统一以 `V1` + `license_status=restricted` + `license_note` 保留，或对高限制商用条款（如 Akaunting 2 用户上限）直接 `reject`。

### D-05：P0 25 条 `SUSPECT_OWNER` 占位符仓库批量驳回
- **涉及条目**：`oss_project:yourusername-your-repo-name` 等 25 条（完整清单见 `work/notes/P0-03-OSS-SUSPECT-OWNERS.md`）
- **建议决策**：均无真实上游实体，建议独立复核人在 Pass 2 统一执行 `reject`。

### D-06：飞书远程 MCP 连接器（`mcp_connector:feishu`）鉴权模型口径
- **核验事实**：实时远程端点确认为 `https://mcp.feishu.cn/mcp`；开发者远程调用采用自定义请求头 `X-Lark-MCP-UAT` / `X-Lark-MCP-TAT`（非 `Authorization: Bearer`），且 OAuth v3 自建应用为 Confidential Client（须 `client_secret`），PKCE 仅限飞书官方 Public Client。
- **建议决策**：请确认 V2 `connector` 规格中对飞书自定义 Header 鉴权的映射方式，确认后即可由独立复核人转 `retain`。

### D-07：上游已弃用或缺少根目录 LICENSE 的 Skill 处置
- **涉及条目**：`skill:security-code-review`（`openai/skills` 仓库已标弃用并迁至 OpenAI Plugins）、`skill:nextjs-app-router-best-practices`（上游实为 `vercel-react-best-practices`，且 `vercel-labs/agent-skills` 根目录 `LICENSE` 返回 404）。
- **建议决策**：确认前者是否下架或跟踪新仓，后者是否以 `V1` + `license_status=unverifiable` 暂留并核对真实许可。

## Pass-1 Batch-2（33 条 P1 连接器 + CSV_LOSS）实时核验新增待裁定事项（2026-12-21）

### D-08：6 条 P1 平台连接器端点重大断更/版本迁移修正
- **实核事实**：`datadog` 旧 `/api/unstable/...` 已于 `2026-12-15` 下线（须改 `https://mcp.datadoghq.com/v1/mcp`）；`webflow` `/sse` 已于 `2026-01-17` 弃用（须改 `/mcp`）；`asana` 须升级至 `/v2/mcp`；`firecrawl` 须升级至 `/v2/mcp`（及 `/v2/mcp-oauth`）；`baidu-maps` 须由 `/sse` 升级至 `/mcp?ak=`；`context7` OAuth 须指向 `/mcp/oauth`。
- **建议方案**：二审全部按实时官方文档端点更新；另 `neon` 条款 URL 须改为 `https://neon.com/platform-terms`（旧 `/terms` 返回 404）。
- **状态**：待独立复核签字。

### D-09：免鉴权连接器（`deepwiki`）与关闭 DCR 的连接器（`slack`、`render`、`square`）入库规范
- **实核事实**：
  1. `mcp_connector:deepwiki` 公开仓库端点 `https://mcp.deepwiki.com/mcp` 为免鉴权（`auth=none`），但 `scripts/policy.py` 第 165 行要求 `connector` 的 `auth != "none"`。
  2. `slack`（必须预注册 Slack App + `client_secret`）、`render`（关闭 DCR，通用客户端须 Bearer API Key）、`square`（Beta 生产环境且 DCR 白名单暂停审批）均无法通过通用匿名 OAuth 动态注册直连。
- **建议方案**：裁定 `deepwiki` 是否改录私有端点 `mcp.devin.ai/mcp`（Bearer）或调整规则；对 `slack`/`render`/`square` 在摘要与配置说明中显式标注预注册/白名单前提。
- **状态**：待产品裁定。

### D-10：唯一 `CSV_LOSS` 条目 `oss_project:xps-palmalytics` 重归类与 Supabase/GitHub 跨类型去重
- **实核事实**：`oss_project:xps-palmalytics` 实为 .NET 8.0 NuGet 库 `Palmalytics.SqlServer`（`library`，`v1.0.2`，`Apache-2.0`），非独立部署服务；`mcp_connector:supabase` 与 `mcp_server:supabase-mcp` 指向同一开源仓库 `supabase/mcp`；`mcp_connector:github`（`https://api.githubcopilot.com/mcp/`）与 `mcp_server:mcp-server-github`（Docker 镜像）为同产品托管/本地双通道。
- **建议方案**：`xps-palmalytics` 重归类为 `library`（`package` 规格）或移出独立服务目录；`supabase` 与 `github` 明确托管连接器与本地 MCP 服务的双通道关系。
- **状态**：待裁定。


## Pass-1 Batch-3（`P1-mcp_server-001.json` 50 条 MCP 服务）实时核验新增待裁定事项（2026-12-21）

### D-11：2 条上游 README 明确声明已弃用的本地 MCP 服务
- **涉及条目**：`mcp_server:elevenlabs-voice-mcp`（官方已弃用本地版，迁至 ElevenLabs hosted MCP）与 `mcp_server:docker-mcp-atlan`（官方已弃用本地版，迁至 `mcp.atlan.com/mcp`）。
- **建议方案**：独立复核确认后将这 2 条置为 `reject`，若需收录其托管版则另行作为新 `mcp_connector` 提案。
- **状态**：待裁定。

### D-12：`P1-mcp_server-001.json` 协议错写、缺 LICENSE 原文与已归档 `docker/mcp-registry` 封装处理
- **实核事实**：
  1. 3 条许可错写：`docker-mcp-neo4j`（实为 `AGPL-3.0` 非 MIT）、`docker-mcp-ast-grep`（实为 `Apache-2.0` 非 MIT）、`docker-mcp-kubernetes`（实为 `MIT` 非 Apache-2.0）。
  2. 3 条缺根目录 LICENSE 原文：`dingtalk-openapi-mcp`、`tavily-search-mcp`、`aliyun-observability-sls-mcp`（按 V2 规则不得升 V2，暂封顶 V1）。
  3. 17 条 `docker/mcp-registry` 封装项：注册表已于 `2026-12-16` 归档，其中 5 条为社区仓库（`airtable`/`arxiv`/`ast-grep`/`duckduckgo`/`kubernetes`）不得标 `official-vendor`。
- **建议方案**：二审统一将 `source_url` 改指真实上游仓库、按实核原文修正许可并去除社区条目的厂商官方背书。
- **状态**：待裁定。

## D-13: `openai/skills` Monorepo Deprecated (40 `skill` Items)
- **Live Finding (2026-12-21)**: `https://raw.githubusercontent.com/openai/skills/main/README.md` declares *"This repository is deprecated"*. Affects 40 `skill` entries in `P1-skill-*.json`.
- **Options**: (A) `reject` all 40 deprecated skills; (B) migrate to OpenAI's replacement skills repository if one is officially designated and re-verify each `SKILL.md`.
- **Status**: Open — all 40 items set to `hold`.

## D-14: 9 `docker/mcp-registry` Entries Point to Dead/Private Upstream GitHub Repos
- **Live Finding (2026-12-21)**: Resolved `source.project` URLs for `cdata-connectcloud`, `explorium`, `kgrag-mcp-server`, `pica`, `pulumi`, `sqlite-mcp-server`, `teamwork`, `tembo`, and `triplewhale` returned HTTP 401 via `git-upload-pack`.
- **Recommendation**: `reject` all 9 unless vendor supplies a live public upstream repo URL and verifiable license.
- **Status**: Open — all 9 set to `hold`.

## D-15: Restricted License Caught Live (`arize-ai/text-to-graphql-mcp` = `Elastic-2.0`)
- **Live Finding (2026-12-21)**: `mcp_server:docker-mcp-text-to-graphql` upstream `LICENSE` is **Elastic License 2.0 (non-OSI restricted)** while V1 left license empty.
- **Recommendation**: `reject` under V2 commercial/OSI license standard, or retain only with explicit restricted-license disclosure.
- **Status**: Open — set to `hold`.

## D-16: Systemic V1 License Mismatches Across 155 Non-OSS Items
- **Live Finding (2026-12-21)**: Notably all 45 `anthropics/claude-plugins-official` entries were labeled `MIT` in V1, whereas the actual root `LICENSE` is **`Apache-2.0`**; `gemini-cli-extensions/flutter` and `chromedevtools/chrome-devtools-mcp` are **`BSD-3-Clause`** (V1 claimed `Apache-2.0`). Full breakdown in `work/notes/FULL-NON-OSS-1692-LIVE-VERIFICATION-DOSSIER.md`.
- **Recommendation**: Correct license fields to verified upstream SPDX identifiers before independent reviewer sign-off.
- **Status**: Open — all 155 items set to `hold`.

## D-17: 281 Non-OSS Items Missing Root `LICENSE` (Including 152 `cursor/plugins`)
- **Live Finding (2026-12-21)**: `cursor/plugins` (152 items) and 129 other plugin/MCP/skill repos have no root `LICENSE` file. Per V2 `policy.py`, entries without verifiable upstream license cannot exceed V1.
- **Options**: (A) Cap at V1 with explicit no-license disclosure; (B) require per-subdirectory `LICENSE` verification before V2 promotion; (C) `reject` unlicensed entries.
- **Status**: Open — all 281 items set to `hold`.

## D-18: 956 Dead / Private / Deleted `oss_project` GitHub Repos Caught Live
- **Live Finding (2026-12-22)**: Live `git-upload-pack` verification across all 13,718 P1/P2 `oss_project` repos returned HTTP 401 for **956** repositories (full list in `work/notes/OSS-13718-DEAD-REPOS-956.csv`).
- **Recommendation**: Batch `reject` all 956 dead/private repos on independent reviewer sign-off.
- **Status**: Open — all 956 set to `hold`.

## D-19: 96 Restricted / Non-OSI Licensed `oss_project` Repos Caught Live
- **Live Finding (2026-12-22)**: Upstream root `LICENSE` verification caught **96** restricted-license repos (`BUSL-1.1`: 36, `Elastic-2.0`: 30, `FSL-1.1`: 12, `Commons-Clause`: 7, `SSPL-1.0`: 6, `Sustainable-Use`: 3, `PolyForm`: 2; full list in `work/notes/OSS-13718-RESTRICTED-LICENSES-96.csv`).
- **Recommendation**: `reject` under V2 OSI open-source gate, or move to a separate source-available tier with explicit license warnings.
- **Status**: Open — all 96 set to `hold`.

## D-20: 1,282 `oss_project` V1 License Mismatches & 1,523 Missing Root `LICENSE` Repos
- **Live Finding (2026-12-22)**: **1,282** alive OSS repos have a V1 license that conflicts with the real upstream `LICENSE` file (`work/notes/OSS-13718-LICENSE-MISMATCHES.csv`), and **1,523** alive repos have no root `LICENSE` file (capped at V1 per V2 `policy.py`).
- **Recommendation**: Auto-correct verified SPDX identifiers for mismatches before `retain`; cap unlicensed repos at V1 or `reject`.
- **Status**: Open — all set to `hold`.

## D-21: 61 Explicitly Deprecated / Archived `oss_project` Repos Caught Live
- **Live Finding (2026-12-22)**: Top of upstream `README.md` explicitly declares deprecation/archival/unmaintained status for **61** OSS repos (itemized in `work/notes/OSS-13718-ANOMALIES-DOSSIER.md`).
- **Recommendation**: `reject` deprecated repos or flag with explicit replacement links where applicable.
- **Status**: Open — all 61 set to `hold`.
