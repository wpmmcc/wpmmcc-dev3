# 逐条操作与证据规则

## 1. 一条记录如何填

1. 按 `work/QUEUE.csv` 定位 ID；`show` 可看原始 JSON、历史来源、阶段、风险和当前行。先确认这究竟是应用、底层组件、示例、插件或无效来源。
2. 打开对应 `work/reviews/*.json`，不能改 `schema`、`resource_id`、`legacy_id`、`input_sha256`，不删行、不复制同一 ID。旧值永远在 `inputs/incoming.zip`，与首次种子不同的字段另见 VALUE-CHANGES.csv。
3. 按下表填写处置。填写 `editor`、`reviewed_on`（实际日期 YYYY-MM-DD）、`reason`（至少 12 字，说明发现、修改依据、风险处置与待办）。需要复核的必须有不同的真实 `reviewer` 代号。若本人只能做第一轮，先存草案到 notes/，主项 hold，不能代签。
4. 保留时将 `record` 填为完整新对象，不把 V1 所有字段原样复制。每个 `examples/*.record.json` 只示范 **record 子对象**。`V1-only.record.json` 演示无执行规格。所有示例均为虚构，.invalid、零摘要、演示主体及自测伪数据不得作为真实结果。Schema 可以直接用编辑器关联 `work/reviews/*.json`，不要向工作单增加字段。
5. 准备证据并复核。用 check 报告检查全局冲突，只有证据齐全且实际审核后才写 retain。没有结论时不添加自创的 `verified` 字段。

| decision | 具体操作 |
|---|---|
| pending | 完全保留初始化行。草稿仅放 notes/ |
| hold | 暂时不能判断，如证据缺失、许可未知且用途也不清楚、需另一个人复核。填写原因及下一步，可暂缺 reviewer |
| reject | 明确排除。填写依据、复核人、原因和 notes/ 中的记录位置；不删除线上数据 |
| merge | 与另一个同类型保留项是同一产品。merge_into 填其完整 resource_id，禁止环、链、自指及指向待审项，说明相同点与差异 |
| retain | 保留为 V1–V4 草稿。提交真实 record、状态和证据，独立复核。不是向官网发布 |

除 retain 外均不带 record、evidence，维持 V0 初始四项状态；reject、merge 的支持材料放 notes/ 并在 reason 引用，需人工确认。除 merge 外，merge_into=null。

**示例：一个人暂时查到 Next.js 不是 CRM，但尚无独立复核人**。仅把以下字段合回原行，代号与日期换成实际记录，不要复制到其他项目：

```json
{
  "decision": "hold",
  "editor": "editor-A",
  "reviewed_on": "2026-12-21",
  "reason": "原条目把框架子包当成客户管理系统。待核对上游框架版本、许可并安排独立复核。"
}
```

确认可留作资料后改为 retain / V1，content_status=reviewed、source_status=verified、runtime_status=not_tested，license_status 按事实填写。V1 仍然需要固定版本、来源与用途证明，并不允许填未经核实的运行参数。V2 不是 L2，更不表示已经运行过。

## 2. 证据类型与最低要求

证据必须证明对应字段，分发渠道页面不一定能证明产品归属。E1 是可定位的一手原文或本次真实测试记录；E2 公告可补充背景；E3 候选池、聚合站与模型摘要只能作为线索。V2 不让人手填一个 E1 字符串代替证据。原包的评级、HTTP 响应和先前的自测不能作本轮事实证明。

| claim | 何时需要 | 允许的 kind |
|---|---|---|
| source | 所有 retain，证明官方身份、版本、用途、上下游关系，注明重分类依据 | upstream / vendor_docs |
| vendor | vendor_verified=true | vendor_docs，厂商明确认领 |
| license | license_status=verified 或 restricted | license_text（LICENSE、LICENCE、COPYING、COPYRIGHT 原文链接）；纯 SaaS 连接器可 terms |
| install | V2+，官方安装或接入说明 | upstream / vendor_docs / manifest |
| config | V2+，端口、变量名、权限、实际制品及类型专属字段 | manifest / vendor_docs |
| compatibility | V2+ 的 Skill、插件、MCP，覆盖声明的每个宿主 | agent_matrix / vendor_docs |
| tools | V2+ MCP 的工具名及读写语义 | manifest / vendor_docs / tools_list；V3+ 或疑似批造的 `_query`、`_action` 要求真实 tools_list |
| run | V3+ 的安装、初始化、主功能及最小权限实测 | test_log |
| lifecycle | V4，恢复、升级回滚、卸载撤权等实测 | lifecycle_log |

只填写当前档位要求的 claim，可为同一项提供多个证据对象。无法证明的能力降低等级或 hold。级别高不能补救错误分类、上游错配和不实描述。真实安装、外部服务调用、业务授权或部署须另有明确许可和隔离条件，当前脚本只读本地。严禁在未知包里直接运行安装脚本。无法独立核实就保留问题。

## 3. 怎样记录一份证据

- 在 `work/proof/` 中放一个独立 UTF-8 `.txt` 文件（50 字节至 256 KiB，至少 30 个非首尾空白字符；只用英文字母、数字、点、下划线、连字符，不使用路径）。文件名按资源和字段区分。摘录必要的原文、版本、段落或脱敏观察，不要保存完整私有资料或令牌。不得伪造实测或复制相同模板充数。
- `url` 为具体一手 HTTPS 链接。证据可有章节锚点，不用临时查询串、用户信息、IP、本机或占位域名。实测记录的 URL 可填测试所依据的版本化制品说明，实际结果必须在本地文件。公开源码优先用固定提交的永久链接；分支链接在 record.source_url 需同时写完整提交号。无安全可分享的定位方式就 hold。
- `observed_at` 写真实 ISO 8601 时间含时区，不能未来时间；`observer` 写实际核实人代号；`locator` 指路径、行或章节；`finding` 说明原文支持的具体结论（至少 12 字）。不能使用统一成功时间代替逐项观察。
- `file` 为 proof/ 下的文件名，`sha256` 对应**脱敏后**文件的原始字节，`binding` 将证据关联到版本、状态和完整新内容。先填写记录，把 evidence 暂留空数组，然后运行：

```bash
python3 -B scripts/audit.py hash oss_project:vercel-next-js next-source.txt
```

- 把命令给出的三个字段加到 `examples/proof.template.json` 对应对象，补齐其他字段，放入 evidence 数组。hash 不审核真实性、不回写。更改 record、editor、level、审核状态等后，必须重新核对证据再重算 binding；复核人、复核日期、reason 和证据数组不参与 binding。不要通过批量刷摘要掩盖更正。
- tools_list 摘录需包含声明的每个准确工具名。run/lifecycle 使用 `examples/test-log.template.json` 的对象格式，实际保存为 `.txt`。必须有 resource_id、revision、phase（run 或 lifecycle）、platform、steps、expected、observed、result。成功证据只接受 pass；失败另留 notes/，降级或搁置，不伪装成功。

## 4. 校验、合并、交回

- 退出 0：当前结构及已填规则通过。普通模式可有 pending；strict 下无 pending。**hold、reject、merge 都不是核验通过**，strict 不代表全部可上架。报告中单列 hold 和等级，只有 retain 属于草稿候选。
- 退出 1：输入文件、结构、状态、证据、缺失 ID、重复记录、分类、跨批冲突等异常。修正后再查。不完整 JSON 或文件错误可能在生成报告前退出。
- 退出 2：带 --strict 时仍有 pending（参数错误也会显示 usage 并退出 2）。这正是初始工作区的预期结果。
- `--out 新目录` 输出 SUMMARY.json、ERRORS.csv、DECISIONS.csv、RECHECK.csv。无结构错误时另出 CHANGES.csv；如有 retain 则给出 draft-only/ 分类型工作单，每批不超过 50 条。**没有线上请求文件**。CHANGES 按旧/新字段名列出变化，缺失、空值及升级后的新字段要结合原 JSON 阅读。
- RECHECK 是人工复查清单，列出重复详情、共享端点、跨项证据复用、同一核实人同秒批量记录；不是自动定罪。相同证据可能是合法共用条款，需写清适用范围。交付前逐组说明，不能因为退出 0 就忽略。
- 人工另外验：证据 URL 与内容确实对应、许可适用、日志真实、兼容矩阵完整、没有不可公开的内容、别名及安装渠道一致、审核人独立。摘要只能防止误改，不能证明原文真实或人员身份。脚本不做联网判真、法律审查、真实部署，也不替代发布批准。
