# 目录内容标准 V2 与 2026-12-22 一审导入

> 状态：**一审数据已可导入后台待审核池，15,487 条中没有一条获批上架**。
> V2 是离线审稿规则，不是线上接口。V1（[../README.md](../README.md)）的字段定义与词表仍然有效。

## 1. 文件

| 文件 | 用途 |
|---|---|
| [STANDARD.md](./STANDARD.md) | 11 种资源性质、V0–V4 证据等级、展示文案和身份规则 |
| [EVIDENCE.md](./EVIDENCE.md) | 逐条审核的操作步骤与证据要求 |
| [DECISIONS.md](./DECISIONS.md) | 一审提出的待裁定事项，**全部未批准** |
| [review.schema.json](./review.schema.json)、[rules.json](./rules.json)、[examples/](./examples) | 审核记录结构、规则和虚构示例 |
| `apps/cloud-api/catalog-data/catalog-audit-v2.json.gz` | 随服务端发布的导入数据 |
| `scripts/build-catalog-audit-import.py` | 由审核包和 GitHub 事实生成上述导入数据 |

审核脚本、原始输入和逐条工作单约 60 MB，保留在审核包内，未进仓库。文中 `inputs/`、`work/`、`scripts/` 均指审核包内路径。
收到的包为 `catalog-v2-reaudit-full-15487-live-2026-12-22.zip`，SHA-256 `a1365e969bbb43b638a2b9d65e2bfcb3bd0b5c17e998f671de386f02ce2e28a0`。

## 2. 一审数据的可信范围

- 结构校验 0 错误，但 15,487 条全部是 `hold` / V0，复核人和证据为空。它只能当线索，不能当审核通过。
- 抽查 40 个标为可访问的仓库，全部存在；抽查 30 个标为不可访问的仓库，全部无法访问。
- **原账本的许可证列不可用**。它按关键词匹配：GPL-3.0 正文提到 Affero，就被记成 AGPL-3.0。本次用 GitHub 接口和许可证原文重查了全部 14,227 个仓库，导入数据只使用重查结果。`DECISIONS.md` 中 D-12、D-16、D-17、D-20 的许可证数字因此仅供追溯，以下表为准。
- 归档状态和改名同样以 GitHub 接口重查。两处把“端口已弃用”“没有被弃用”误读成项目弃用的记录已剔除。
- 开源项目名称使用仓库路径，不使用一审生成的产品名。
- 没有安装、启动或连接过任何条目。22 个新连接器和 15 个已有连接器的说明来自一审，未独立复核。

## 3. 导入结论

结论取该条最严重的一个问题，其他问题保留在 `flags`。

| 结论 | 数量 | 含义 | 能否晋升 |
|---|---:|---|---|
| `retain_candidate` | 11,320 | 来源可访问，许可证可识别且与登记一致 | 人工审核后可以 |
| `no_root_license` | 1,391 | 根目录没有许可证文件 | 人工审核后可以 |
| `source_unavailable` | 965 | 仓库已删除、转私有或地址错误 | **禁止** |
| `license_mismatch` | 754 | 登记的许可证与原文不符 | 人工审核后可以 |
| `archived` | 369 | 上游已归档 | 人工审核后可以 |
| `license_unidentified` | 204 | 有许可证文件，但不是可识别的标准许可证 | 人工审核后可以 |
| `no_readme` | 172 | 根目录没有 README | 人工审核后可以 |
| `manual_review` | 116 | 一审有具体说明，或没有可查的仓库 | 人工审核后可以 |
| `restricted_license` | 102 | 源码可用但限制商用、托管等 | 人工审核后可以 |
| `deprecated_notice` | 69 | 上游声明弃用 | 人工审核后可以 |
| `placeholder_source` | 25 | `yourusername` 一类占位地址 | **禁止** |

“可以”指系统不拦截，不表示许可或质量合格。逐条审核按 [../REVIEW.md](../REVIEW.md) 执行。平台连接器目前没有晋升入口，只能查看。

## 4. 导入

先导入历史基线，再导入核验结论。两步可以合并执行：

```bash
scripts/extract-catalog-baseline.sh <基线目录>
wpmmcc-cloud-api --data-dir <数据目录> [--database-url <PostgreSQL 地址>] \
  --import-fade-catalog <基线目录> --import-catalog-audit
```

- 命令执行完即退出，不启动服务。没有基线时拒绝导入，整批在一个事务内完成。
- 4,131 条关联到已有基线行，11,356 条新增。新增行的序号从 1,000,000 开始，不影响基线对账。
- 基线中仅因旧类型名（`skill`、`mcp_server`）被拒的条目保持原状，核验数据另建一行并使用正确类型。
- 重复执行时新增数为 0。公开目录表和签名序号不变，条目不会因导入而上架。
- 生产数据库需要在部署时执行一次，服务启动时不会自动导入。

后台入口：官网管理员后台 → 开源与 Skill 官方目录 → 待审核池。接口为 `GET /v1/admin/catalog/review-pool`，`recommendation` 参数可按结论筛选，`any` 表示仅看已核验条目。

## 5. 重新生成导入数据

需要已登录的 `gh`，只读访问 GitHub：

```bash
python3 scripts/build-catalog-audit-import.py facts <审核包.zip> --out facts.json
python3 scripts/build-catalog-audit-import.py build <审核包.zip> --facts facts.json
```

上游状态会变化，重新查询的数字可能与本文不同。换成条目不同的审核包时，须为新增行另设起始序号（`AUDIT_ORDINAL_BASE`），否则会与已导入的行错位。

## 6. 待处理

- 一审认为以下**线上连接器种子**的端点已过时，本次未修改，需对照官方文档复核：飞书、Atlassian、Cloudflare（observability 端点）。
- `DECISIONS.md` 中的事项由产品和法务裁定。
- 逐条独立复核按 [../REVIEW.md](../REVIEW.md) 在单独的审核窗口进行，截至 2026-12-23 尚未在正式服务器上开始。
