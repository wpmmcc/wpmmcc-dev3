---
name: wpmmcc-release
description: 发版前检查清单。准备离线交付包或发布候选时使用：先运行 release.preflight，再调用 prepare_release_artifacts，最后逐项核对交付门禁。
---

# 发版前检查

## 何时使用

- 用户说“准备发版”“打交付包”“出发布候选”时。
- 规格已冻结、验收单已通过，需要产出离线交付包时。

## 步骤

1. 调用 `get_project_brief`，确认当前项目、版本号和验收状态。
2. 运行 `wpmmcc-dev release preflight --json`，把未通过项逐条告诉用户。
3. preflight 全部通过后，调用 MCP 工具 `prepare_release_artifacts` 生成产物清单。
4. 对照下方门禁清单逐项确认，任一项不满足就停下并说明原因。

## 门禁清单

- 交付包内没有 `.env`、私钥、令牌或个人路径。
- `DEPLOY.md` 写明端口、数据卷和回滚方式。
- 版本号与变更说明一致。

## 禁止

- 不要调用导出或远程部署等需要人工确认的 L3 操作，这些由用户在客户端里确认。
- 不要把真实支付、签名密钥写进本文件或产物说明。
