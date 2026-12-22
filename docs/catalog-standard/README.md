# 官方目录内容标准（开源项目 / Skill / MCP 服务 / Agent 插件 / 平台连接器 / 行业方案）

> **要审核和放出待审核池里的条目，直接看 [REVIEW.md](./REVIEW.md)。**
>
> 状态：标准草案与工具可用；审核放出流程已实现，其余服务端与客户端改造见第 8 节。
> 词表版本：`taxonomy.json` `2026.12.23`。批量格式：`wpmmcc.catalog.batch.v1`。
> 重审规则与 2026-12-22 一审导入见 [v2/README.md](./v2/README.md)。
> 本文只规定“内容怎么写、怎么入库、怎么展示和维护”。第 8 节列出要落地本标准还需要改的代码，按 AGENTS.md 第 2 节属于契约变更，须单独立项、联动修改后再验收。

## 0. 文件清单

| 文件 | 用途 |
|---|---|
| `docs/catalog-standard/README.md` | 本标准 |
| `docs/catalog-standard/REVIEW.md` | 待审核池的审核与放出标准、操作步骤、开场指令 |
| `docs/catalog-standard/taxonomy.json` | 受控词表：8 个一级分类、57 个子分类、交付形态、档位、预设、能力类型、发布者类型、MCP 鉴权/传输/运行方式/权限、连接器区域、17 个兼容 Agent、许可证分级与 SPDX 映射、139 个标签（含中文名和同义词） |
| `docs/catalog-standard/schemas/catalog-batch.schema.json` | 批量文件 JSON Schema（结构校验，可接入编辑器提示） |
| `docs/catalog-standard/examples/*.batch.json` | 六种类型的批量示例 |
| `docs/catalog-standard/examples/review/*.review.json` | 审核批次示例（放出与搁置各有真实例子） |
| `docs/catalog-standard/examples/oss-projects.batch.csv` | 开源项目 CSV 示例（表格维护用） |
| `docs/catalog-standard/examples/skills/wpmmcc-release/SKILL.md` | 平台自有 Skill 正文示例 |
| `docs/catalog-standard/migration/seed-subcategory-remap.json` | 现有 60 个开源项目、24 个能力条目的子分类与许可证修正映射 |
| `scripts/catalog-batch-validate.py` | 校验 / CSV 转换 / 生成后台请求（只用标准库，不联网） |
| `scripts/test_catalog_batch_validate.py` | 校验脚本单元测试 |
| `scripts/catalog-review-batch.py`、`scripts/test_catalog_review_batch.py` | 审核批量工具（取证、校验、试跑、提交、发布、下架、报告）及其测试 |
| `apps/cloud-api/catalog-data/taxonomy.json` | 服务端内置的词表副本，必须与本目录的 `taxonomy.json` 完全一致，单元测试会检查 |

## 1. 现状问题

以下问题均来自 `apps/cloud-api/src/official_catalog.rs` 种子数据和接口代码：

| 问题 | 现状 | 后果 |
|---|---|---|
| 没有展示标题 | 开源项目 `name` 就是仓库路径，如 `langgenius/dify` | 客户端卡片标题是英文仓库名，用户看不懂 |
| 标题混入类型和背书 | 如 “… Official”、“…(SKILL.md)” | 标题冗长；类型、官方身份应由徽标表达 |
| 没有关键词字段 | 搜索只查名称、描述、标签、语言（开源）或名称、slug、描述、发布者（Skill） | 搜“私有 git”“企微”等常见叫法搜不到 |
| 标签是自由文本 | 逗号分隔字符串，大小写、中英文、近义词混用 | 无法做标签筛选和同义词扩展 |
| 子分类 ID 冲突 | 同一个子分类 ID 在不同条目里对应不同中文名，共 13 处 | 子分类筛选结果不可预期 |
| 许可证不规范 | 26 处不是 SPDX 标识（如 `AGPL-3.0` 应为 `AGPL-3.0-only` 或 `-or-later`，`BSL-1.1` 应为 `BUSL-1.1`） | 无法自动判断能否二次开发、能否商用 |
| 链接错误 | astro 的名称与地址不一致（astro-build 与 withastro）；平台自有 Skill 指向 anthropics/skills | 用户被引到错误仓库，属于供应链风险 |
| 后台默认值掩盖缺失 | 开源项目新增时未填端口、探活路径、预设会默认为 3000、`/health`、node-ts | 部署失败，且看起来像“已配置” |
| 没有批量入库 | 只能逐条在后台填写；唯一的批量通道是钉死哈希的历史基线导入审核池 | 维护几十上百条内容成本高、易出错 |
| 平台连接器无后台写入接口 | `official_mcp_connectors` 只有种子数据和公开查询 | 新增或修改连接器必须改代码发版 |
| 审计写入被忽略 | 目录相关审计日志写入使用 `let _ =`（约 19 处） | 违反 AGENTS.md 第 3 节，审计可能静默丢失 |
| 超级管理员可绕过评审 | Skill 新增接口中，超级管理员不传 `lifecycle_state` 时直接 `active` | 内容可能未经第二人审核就上架 |

## 2. 条目类型

| `item_type` | 含义 | 现有存储 | 现有后台接口 |
|---|---|---|---|
| `oss_project` | 可部署、可二次开发或可安装的开源项目 | `official_oss_catalog` | `POST /v1/admin/catalog/oss` |
| `skill` | Agent Skill（`SKILL.md`） | `official_skill_catalog`，`kind=skill_md` | `POST /v1/admin/catalog/skills` |
| `mcp_server` | 第三方或官方 MCP 服务（本地 stdio 或远程 HTTP） | 同上，`kind=mcp_stdio` / `mcp_http` | 同上 |
| `agent_plugin` | 某个 Agent 专属的插件或插件市场 | 同上，`kind=agent_plugin` | 同上 |
| `mcp_connector` | SaaS 平台连接器（飞书、企业微信、Notion 等） | `official_mcp_connectors` | **无** |
| `industry_solution` | 由多个已上架条目组合的行业方案 | `official_industry_solutions` | `POST /v1/admin/catalog/industry-solutions` |

一个批量文件只放一种 `item_type`。Skill、MCP 服务、插件在服务端同表存储，但内容要求不同，所以批量文件分开。

## 3. 信息标准

### 3.1 通用字段

| 字段 | 必填 | 规则 |
|---|---|---|
| `slug` | 是（连接器、方案除外） | 3–64 位小写字母、数字、连字符；上架后不可修改。开源项目必须由 `repo` 派生（与服务端规则一致，如 `vercel/next.js` → `vercel-next-js`）；平台自有条目以 `wpmmcc-` 开头，其他条目禁止使用该前缀 |
| `title` | 是 | 中文展示名，2–40 字，见 3.2 |
| `title_en` | 否 | 英文名或上游原名，2–60 字 |
| `summary` | 是 | 一句话摘要，15–100 字，单行，见 3.3 |
| `description_md` | 否 | 详情页 Markdown，20–4000 字，见 3.4 |
| `keywords` | 否 | 0–12 个，每个不超过 30 字，见 3.5 |
| `tags` | 是 | 1–6 个，必须来自标签字典，见 3.6 |
| `primary_category` / `subcategory` | 是（连接器、方案除外） | 来自 taxonomy，子分类必须属于该一级分类，见 3.7 |
| `source_url` | 是（连接器、方案除外） | 上游源码或发布地址，见 3.10 |
| `homepage_url` / `docs_url` | 否 | 官网、文档，见 3.10 |
| `license` | 开源项目必填，其他选填 | SPDX 标识，见 3.9 |
| `status_request` | 否 | 只能是 `draft`（默认）或 `pending_review`。**批量文件不能直接上架** |
| `review_note` | 否 | 给审核人看的说明，最多 500 字，不对外展示 |

### 3.2 标题

- 写用户能看懂的名字。知名产品直接用产品名（`Ollama`、`Gitea`、`Next.js`）；功能型条目用“对象 + 作用”（`Playwright 浏览器自动化`、`Sentry 线上错误排查`、`Web 应用端到端测试`）。
- 不写类型和背书：禁止 “官方”“Official”“SKILL.md”“MCP Server”“Plugin Suite”。类型、官方身份由徽标展示（见 5.2）。
- 不写营销词：禁止 “最强”“最好”“第一”“神器”“一站式”和感叹号。
- 不写仓库路径（`owner/name` 放在 `repo` 和来源链接里）。
- 同一分类内标题不重复；确实同名时在后面加区分词，如 `Redis` 与 `Redis 管理面板`。

| 不合格 | 合格 |
|---|---|
| `langgenius/dify` | `Dify` |
| `GitHub Official MCP Server` | `GitHub 仓库与 PR 协作` |
| `Webapp Testing (SKILL.md)` | `Web 应用端到端测试` |
| `最强本地大模型神器！` | `Ollama` |

### 3.3 摘要

- 一句话说清“做什么、给谁用或用在什么场景”，以“。”结尾。
- 直接从动作或对象开始，不以“一个”“一款”“这是”“本项目”开头。
- 不与标题相同，不堆砌关键词，不写星标数、版本号等会过期的信息。
- 列表卡片只显示摘要，所以摘要必须能独立读懂。

示例：`在本机或容器里运行 Llama、Qwen、DeepSeek 等开源大模型，提供兼容 OpenAI 的本地推理接口。`

### 3.4 详细描述

`description_md` 用于详情页，建议固定使用以下小节（没有内容的小节省略）：

```markdown
## 适合
- 谁、在什么场景下用
## 不适合
- 明确的限制，如硬件要求、不支持的平台
## 部署要点（开源项目）/ 使用要点（Skill、MCP）
- 端口、数据卷、首次配置、需要的密钥（只写名称，不写值）
```

禁止出现：真实密钥、带密码的连接串、`curl … | sh`、`--privileged`、挂载 `/var/run/docker.sock`、“忽略之前的指令”等提示注入内容。校验脚本会拦截这些内容（与服务端供应链门禁一致）。

### 3.5 关键词

关键词用来补充**标题、标签都没覆盖的用户叫法**，只参与搜索，不展示。

- 写用户会搜的词：中文俗称（`企微`）、英文别名（`lark`）、替代关系（`github 替代`）、典型任务（`漏洞扫描`、`自动填表`）。
- 不重复标题和已选标签的中文名或 ID（脚本会警告）。
- 不写竞品商标做误导，不写与条目无关的热门词。
- 全部小写英文；中英文之间可以有空格。

### 3.6 标签

- 只能从 `taxonomy.json` 的 `tags` 中选，1–6 个。每个标签都有 `label`（中文名）和 `synonyms`（同义词），客户端显示中文名，搜索使用同义词。
- 选择顺序：先选最能说明“是什么”的 1–2 个（如 `llm`、`code-hosting`），再选技术栈或部署方式（如 `typescript`、`self-hosted`），最后选特性（如 `oauth`）。
- `official-vendor` 只用于由产品厂商自己维护的条目。
- 需要新标签时：先在 `taxonomy.json` 中新增（ID、中文名、同义词），提交评审并升级 `version`，再在批量文件中使用。不在批量文件里临时造标签。

### 3.7 分类

- 一级分类沿用服务端现有 8 个（`VALID_PRIMARY_CATEGORIES`），ID 不变。
- 子分类使用 taxonomy 中的 57 个，每个 ID 只有一个中文名并且只属于一个一级分类，解决现有 13 处冲突。
- 一个条目只放一个子分类，按“用户最可能来找它的地方”选，而不是按技术实现选。例如 Trivy 放在 `automation-ops / security-audit`，不放在 `container` 相关分类。
- 新增子分类走与标签相同的评审流程。

### 3.8 发布者与背书

| `publisher_type` | 中文 | 含义 | 兼容旧字段 `source_tier` |
|---|---|---|---|
| `wpmmcc_official` | 平台官方 | 本平台自己维护 | `official_vendor` |
| `vendor_official` | 厂商官方 | 由产品厂商维护（如 GitHub 维护的 GitHub MCP） | `official_vendor` |
| `community_verified` | 社区精选 | 社区维护，经平台审核 | `official_curated` |

`publisher` 填组织名（`Anthropic`、`Microsoft`），不填个人账号。现有 `source_tier` 是自由文本：24 条种子全部是 `official_vendor`，后台新增时不传则默认 `official_curated`。它无法区分“平台官方”和“厂商官方”，所以新增 `publisher_type`，在服务端改造前按上表写入旧字段（校验脚本生成请求时自动映射）。

### 3.9 许可证

- 填 SPDX 标识（`MIT`、`Apache-2.0`、`AGPL-3.0-only`、`BUSL-1.1` 等）；组合许可用 SPDX 表达式（`MIT OR Apache-2.0`）。
- 非开源许可写 `LicenseRef-<名称>`，并在 taxonomy 的 `licenses` 中登记分级。
- GPL 家族必须核对上游写的是 `-only` 还是 `-or-later`，不能猜。
- taxonomy 把许可证分为 5 级，客户端据此提示：

| 分级 | 客户端提示 |
|---|---|
| `permissive` 宽松许可 | 不提示 |
| `weak_copyleft` 弱著作权保留 | 修改许可文件覆盖的源码需按原许可开源 |
| `strong_copyleft` 强著作权保留 | 二次开发或对外提供服务前请确认开源义务 |
| `source_available` 源码可见（非开源） | 商用或托管服务可能受限，请阅读许可 |
| `unknown` 许可未核实 | 许可未核实，禁止转为二次开发 |

这与 FADE“应用转开发须有源码、许可和权限”的要求一致。

### 3.10 链接

- 只接受 `https://`；不能包含用户名密码、查询参数或锚点；不能用 IP 地址。
- `source_url` 必须指向条目真正的上游。开源项目的 `repo` 必须与 GitHub 地址路径一致。
- `example.com`、`*.invalid`、`localhost` 等占位地址会被警告，**上架前必须替换**。
- 链接去掉末尾 `/` 和 `.git` 后作为去重依据。

### 3.11 各类型专有字段

**开源项目 `oss_project`**

| 字段 | 规则 |
|---|---|
| `repo` | `owner/name`，必填 |
| `delivery_form` | `deployable_service`（可部署服务）/ `dev_framework_starter`（开发框架或脚手架）/ `cli_desktop_tool`（命令行或桌面工具） |
| `tier` | `L1`–`L4`，`L1` 只用于可直接容器部署并探活的 `deployable_service` |
| `languages` | 1–5 个主要语言 |
| `runtime` | `deployable_service` 必填：`recommended_preset`、`default_port`、`health_path`。**不允许依赖服务端默认值**。`cli_desktop_tool` 禁止填写 |
| `install_hint` | 命令行或桌面工具建议填写，如 `brew install trivy` |
| `stars` | 不要填，由同步任务回填 |

**Skill `skill`**

| 字段 | 规则 |
|---|---|
| `kind` | 固定 `skill_md` |
| `skill_name` | 与 `SKILL.md` frontmatter 的 `name` 一致 |
| `skill_markdown_path` / `skill_markdown` | 二选一。平台自有 Skill 必须提供正文（推荐放在批量文件同目录，用相对路径引用）；厂商 Skill 可不提供，由服务端生成占位正文 |
| `install_cmd` | 真实可执行的安装命令 |
| `compatible_agents` | 来自 taxonomy 的 17 个 Agent ID |
| `version` | 语义化版本 |

`SKILL.md` 要求：以 YAML frontmatter 开头，包含 `name` 和 `description`（1–1024 字），正文写“何时使用 / 步骤 / 禁止”，不超过 256 KiB。

**MCP 服务 `mcp_server`**

| 字段 | 规则 |
|---|---|
| `kind` | `mcp_stdio`（本地启动）或 `mcp_http`（远程端点） |
| `install_cmd` | stdio：完整启动命令，以 `npx `、`uvx `、`docker ` 开头并包含 `mcp.package`；http：与 `mcp.endpoint_url` 相同（兼容现有客户端） |
| `mcp.transport` | stdio 必须 `stdio`；http 为 `streamable_http` 或 `sse` |
| `mcp.runtime` | `npx` / `uvx` / `docker` / `binary` / `remote` 等（见 taxonomy） |
| `mcp.auth_kind` | `none` / `api_key` / `bearer_token` / `oauth2_pkce` / `app_credentials` 等 |
| `mcp.access` | `read_only` / `read_write` 等，客户端据此提示风险 |
| `mcp.env` | 只声明变量名、是否必填、是否密钥、说明。**禁止写值或默认值**；docker 命令只能写 `-e NAME` 透传 |
| `mcp.tools` | 主要工具名，供详情页和搜索使用 |

**Agent 插件 `agent_plugin`**：`kind` 固定 `agent_plugin`，必须填 `target_agents`（插件只对这些 Agent 生效）。

**平台连接器 `mcp_connector`**

| 字段 | 规则 |
|---|---|
| `platform_id` | 平台标识，如 `feishu` |
| `region` | `cn` 或 `global` |
| `transport_priority` | `official_remote_http`（必须填 `remote_mcp_url`）或 `self_hosted_container`（必须填 `container_image`，发布前必须钉扎 `@sha256` 摘要） |
| `auth_kind` | 不能是 `none`；`oauth_pkce_supported=true` 时必须是 `oauth2_pkce` |
| `capabilities` | 1–12 个小写下划线动宾短语，如 `send_message` |

**行业方案 `industry_solution`**：`solution_id` 为 `sol_` + slug（连字符换下划线）；引用 3–6 个开源项目 ID（数字字符串）和 2–5 个 Skill/MCP ID，引用条目必须已上架；`sample_workflow` 为 JSON 对象。

## 4. 入库流程

### 4.1 文件格式

- **JSON（推荐，所有类型）**：UTF-8，顶层为批次信封：

```json
{
  "$schema": "../schemas/catalog-batch.schema.json",
  "schema": "wpmmcc.catalog.batch.v1",
  "taxonomy_version": "2026.12.23",
  "item_type": "oss_project",
  "batch_id": "20261221-oss-001",
  "prepared_by": "catalog-editor-zhang",
  "source_note": "本批来源与说明",
  "items": []
}
```

  单批最多 500 条。`batch_id` 建议用“日期-类型-序号”，整个生命周期不复用。

- **CSV（仅开源项目、Skill）**：适合在表格里维护。表头与 JSON 字段同名；列表字段（`keywords`、`tags`、`languages`、`compatible_agents`、`target_agents`）用 `|` 分隔；`runtime` 拆成 `recommended_preset`、`default_port`、`health_path` 三列；`description_md` 中的换行写成 `\n`。含英文逗号的单元格必须加双引号。CSV 先转换成 JSON 再提交。MCP 服务、连接器、方案有嵌套字段，只用 JSON。

- **SKILL.md 附件**：放在批量文件同目录的子目录，用 `skill_markdown_path` 相对引用，不能用绝对路径或 `..`。

### 4.2 准备与校验

```bash
# 1. 从示例复制并填写（或在表格里维护 CSV）
cp docs/catalog-standard/examples/oss-projects.batch.json /path/to/batch/20261221-oss-002.batch.json

# 2. CSV 转 JSON（同时校验）
python3 scripts/catalog-batch-validate.py convert-csv oss.csv --type oss_project \
  --batch-id 20261221-oss-002 -o 20261221-oss-002.batch.json

# 3. 校验（有 ERROR 退出码为 1；--json 输出机器可读结果）
python3 scripts/catalog-batch-validate.py validate 20261221-oss-002.batch.json

# 4. 生成后台请求（只写文件，不发送）
python3 scripts/catalog-batch-validate.py emit-requests 20261221-oss-002.batch.json -o requests.jsonl
```

校验规则：

- **ERROR（必须修复）**：必填缺失、长度超限、未知字段、不在词表中的分类/标签/Agent/许可证、子分类不属于一级分类、非 https 或带凭据的链接、slug 与 repo 不一致、可部署服务缺 runtime、命令行工具带 runtime、MCP 传输方式与类型矛盾、环境变量带值、疑似密钥或投毒内容、批次内重复。
- **WARN（审核人需确认）**：占位地址、容器镜像未钉扎摘要、摘要写法建议、关键词与标题或标签重复、词表版本不一致。

JSON Schema 只做结构检查，可接入编辑器做实时提示；受控词表取值以校验脚本为准。

### 4.3 提交（当前接口下的做法）

在第 8 节的批量导入接口实现之前，按以下步骤使用现有接口：

1. **作者**（`template_author` 角色）逐行提交 `requests.jsonl` 中的请求。脚本生成的请求一律带 `status` / `lifecycle_state` 为 `draft` 或 `pending_review`。**不要用超级管理员账号提交，也不要删掉状态字段**：超级管理员不传状态时，Skill 会直接上架并跳过评审。
2. 作者对每条调用 `POST /v1/admin/official-catalog/{kind}/{id}/submit-review`（`kind` 为 `oss`、`skill`、`industry_solution`）。
3. **审核人**（`template_reviewer`，不能是提交人，服务端会拒绝自审）在后台核对标题、摘要、链接、许可证和占位地址警告，调用 `…/review` 批准或驳回并写明原因。
4. **发布人**（`template_publisher`）调用 `…/publish`，带上审核时的 `expected_sha256` / `expected_version`，内容在审核后被改过会被拒绝。发布后快照序号递增，客户端下次同步生效。

现有接口存不下的字段会列在每行的 `unmapped` 中（`title`、`keywords`、`description_md`、`docs_url` 等），提交时会丢失，需等第 8 节的字段改造。平台连接器的请求会标记 `unsupported`，目前只能改种子代码。

### 4.4 去重与更新

- 去重依据：开源项目看 `repo` 和规范化后的 `source_url`；Skill/MCP/插件看 `slug` 和“`kind` + `source_url`”；连接器看 `platform_id`；方案看 `solution_id`。
- 同一 slug 再次提交视为**更新**，重新进入草稿并需要重新审核；`slug`、`repo`、`platform_id`、`solution_id` 上架后不可修改，要改只能下架旧条目再新增。
- 批量文件不能用来下架或删除，下架走后台（见 6.4）。

## 5. 客户端展示与搜索

### 5.1 卡片与详情

| 位置 | 展示内容 |
|---|---|
| 列表卡片 | 标题（`title`）、摘要（`summary`）、类型徽标、发布者徽标、最多 3 个标签中文名、子分类中文名；开源项目另显示交付形态、档位、星标；有许可提示时显示许可徽标 |
| 详情页 | 卡片内容 + 英文名、`description_md`、全部标签、许可证与提示、来源/官网/文档链接、安装或部署入口；MCP 另显示传输方式、鉴权方式、读写权限、需要填写的环境变量（只显示名称和说明）、工具列表；Skill/插件显示兼容 Agent |
| 不展示 | `keywords`、`review_note`、内部 ID |

标题缺失时（旧数据）回退显示 `title_en`，再回退显示现有 `name`。

### 5.2 徽标

- 类型：开源项目 / Skill / MCP 服务 / 插件 / 平台连接器 / 行业方案。
- 发布者：平台官方 / 厂商官方 / 社区精选（来自 `publisher_type`）。
- 风险提示：许可分级非 `permissive` 时显示对应提示；MCP `access` 含写权限时显示“可写入”；`auth_kind` 需要密钥时显示“需授权”。

### 5.3 筛选

一级分类 → 子分类、类型、交付形态（开源）、档位（开源）、发布者类型、标签、兼容 Agent、连接器区域。筛选项全部来自 taxonomy，客户端不硬编码中文名。

### 5.4 搜索

- 搜索范围（按权重从高到低）：`title` / `title_en` / `slug` 完全匹配 > 前缀匹配 > `keywords` 与标签中文名、标签同义词匹配 > `summary` 包含 > `description_md`、`publisher`、`repo`、MCP 工具名包含。
- 同义词：输入词命中某个标签的 `synonyms` 时，等同于选中该标签（例如搜“企微”命中 `messaging-platform` 和企业微信连接器的关键词）。
- 规范化：转小写、全角转半角、去掉首尾空白；中文 1–2 个字的短词按包含匹配。
- 排序：相关度 → 发布者类型（平台官方、厂商官方、社区精选）→ 星标（开源）→ 更新时间。
- 只返回 `active` 条目；Skill 的 `deprecated`、`quarantined_security` 不出现在搜索结果中。
- 无结果时显示“换个说法”提示和热门子分类，不自动放宽到无关结果。

现状差距：SQLite 路径对 `name`、`desc`、`tags`、`lang`（开源）或 `name`、`slug`、`description`、`publisher`（Skill）做小写包含匹配，没有相关度排序；PostgreSQL 路径用 `ILIKE`。两者都不查关键词、同义词，也没有中文标题可查。

### 5.5 离线快照

客户端从 `/v1/meta/catalog/snapshot`（Ed25519 签名、带序号）同步并缓存。新增字段必须进入快照并参与签名；旧客户端忽略未知字段，新客户端遇到旧快照时按 5.1 回退显示。

## 6. 后台维护

### 6.1 角色

| 角色 | 能做 | 不能做 |
|---|---|---|
| 作者 `template_author` | 新建、编辑草稿，提交审核 | 直接上架 |
| 审核人 `template_reviewer` | 批准或驳回，写明原因 | 审核自己提交的内容；直接上架 |
| 发布人 `template_publisher` | 发布已批准条目；紧急下架、回滚 | 发布未批准或审核后被修改的内容 |
| 超级管理员 | 管理角色和词表 | 日常内容维护（应使用以上角色，避免绕过评审） |

### 6.2 状态

开源项目和行业方案：`draft` → `pending_review` →（审核通过）→ `active` → `delisted`；驳回为 `rejected`，可修改后重新提审。
Skill/MCP/插件：同上，下架状态为 `deprecated`；安全问题为 `quarantined_security`（立即从客户端搜索和安装入口消失）。

### 6.3 手工编辑

后台编辑表单按本标准字段组织：基本信息（标题、英文名、摘要、描述）、分类与标签（下拉选择，来自 taxonomy，带同义词提示）、关键词、链接、许可证（SPDX 下拉 + 分级预览）、类型专有字段。保存前运行与校验脚本相同的规则，在字段旁直接显示错误。

- 改动 `title`、`summary`、链接、许可证、安装命令、`SKILL.md` 正文、MCP 配置后必须重新提审。
- 只改 `keywords`、标签的，也要走审核，但可以在一个批次里集中审。
- `slug`、`repo` 等标识字段只读。

### 6.4 下架、回滚与应急

- 正常下架：发布人调用 `…/publish` 并设置 `action=delist`，写明原因。
- 回滚：`action=rollback`。
- 安全事件：Skill/MCP 设为 `quarantined_security`；开源项目设为 `delisted`。快照序号递增，客户端下次同步即生效。
- 行业方案引用的条目被下架时，方案应同时转为待处理，不能引用已下架条目。

### 6.5 定期维护

| 周期 | 事项 |
|---|---|
| 每日 | 同步星标；巡检链接可达性；检查远程 MCP 端点是否可连接（只做连通性，不代表可用） |
| 每月 | 复核许可证是否变更（重点：从开源改为源码可见的项目）；清理 90 天未处理的草稿 |
| 每季度 | 复核标签与子分类：合并使用量过少的标签，补充高频搜索无结果的同义词 |

### 6.6 审计

每次新建、编辑、提审、审核、发布、下架、回滚都要写审计记录：操作人、角色、条目、动作、变更前后哈希、原因、批次号。审计写入失败时操作必须失败（目前 `let _ =` 会静默丢失，见第 8 节）。

## 7. 现有种子数据迁移

1. 按 `migration/seed-subcategory-remap.json` 更新 60 个开源项目和 24 个能力条目的子分类与中文名，并修正许可证。
2. 为每个条目补写 `title`、`summary`、`keywords`、`tags`（从 taxonomy 选），删除标题中的 “Official”“(SKILL.md)” 等字样。
3. 修正已知链接错误：astro 统一为 `withastro/astro`；平台自有 Skill 改为平台自己的地址（当前仓库中未找到对外发布地址，需产品确认）。
4. 可部署服务逐条核对端口、探活路径和预设，不能保留服务端默认值。
5. 迁移结果整理成批量文件，经 4.2 校验后走 4.3 的审核流程，不直接改库。

## 8. 落地所需代码改动

已完成的部分只覆盖“待审核池放出”这条路径（`POST /v1/admin/catalog/review-pool/{source}/{ordinal}/promote`）：

- 名称、简介、分类、标签、许可证、运行信息都能写入并公开；Skill 目录表新增 `tags`、`license`（C1 部分）。
- 分类、标签、许可证按内置词表校验，缺项或不在词表中会拒绝（C2 部分）。
- 支持只试跑不写入（C3 部分）。

以下表格中的其余内容仍未实施。

按 AGENTS.md 第 2 节，以下每项都要同时更新 `apps/cloud-api/openapi.yaml`、SQLite 与 PostgreSQL 迁移、桌面端和网页端类型、i18n 中英文键，并补正常路径与拒绝路径测试。

| 编号 | 改动 | 涉及位置 |
|---|---|---|
| C1 | 三张目录表新增 `title`、`title_en`、`summary`、`description_md`、`keywords_json`、`tags_json`、`homepage_url`、`docs_url`、`publisher_type`；保留旧字段兼容 | 新迁移（SQLite + PG）、`official_catalog.rs` 读写、快照结构 |
| C2 | 标签与子分类改为引用 taxonomy；服务端启动时加载词表并在写入时校验 | `official_catalog.rs`、新增词表加载模块 |
| C3 | 批量导入接口：上传 v1 批量文件 → 服务端执行与脚本相同的校验 → 全部写为草稿并关联 `batch_id`；支持先“试运行”只返回校验结果 | 新路由、`openapi.yaml`、后台页面 |
| C4 | 平台连接器后台增删改与审核发布，纳入 `normalize_catalog_kind` 和三角色流程 | `official_catalog.rs`、`lib.rs` 路由 |
| C5 | 搜索覆盖标题、关键词、标签同义词，按 5.4 排序；PG 增加对应 trigram 索引 | `official_catalog.rs`、`pg_store.rs`、新迁移 |
| C6 | 去掉开源项目新增时的端口、探活路径、预设默认值，可部署服务缺失时拒绝 | `admin_upsert_oss_item` |
| C7 | 超级管理员不传状态时默认 `draft`，不再直接上架 | `admin_upsert_skill_item` |
| C8 | 目录相关审计写入改为传播错误，替换约 19 处 `let _ =` | `official_catalog.rs` |
| C9 | 客户端卡片、详情、筛选、徽标按第 5 节改造，标题回退逻辑 | `apps/desktop/src/…/TemplatesView.tsx`、`apps/web-portal/src/…/EcosystemCatalogPanel.tsx`、`AdminCatalogManager.tsx`、`api.ts` |
| C10 | 执行第 7 节种子迁移 | 新迁移或批量文件 |

建议顺序：C8、C7、C6（小改动，先消除风险）→ C1、C2 → C3、C4 → C5、C9 → C10。

## 9. 未核实项

- 示例中的上游地址、端口、探活路径、安装命令按公开资料整理，未逐条联网验证；入库前审核人需打开链接确认。
- 飞书、企业微信连接器沿用现有种子值，端点和镜像是否真实可用未验证。
- `wpmmcc-release` Skill 的 `source_url` 是占位地址，必须替换后才能上架。
- taxonomy 中的 Agent 列表来自 `registry/agent-adapters.json`，新增 Agent 时需同步。
