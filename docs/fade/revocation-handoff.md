# FADE 撤权：受控移交与重试

适用于 R01/R02/R03，尚未通过托管回归。只处理目标组织的受管副本。锁定是应用层访问限制，不是磁盘加密，也不能追回已复制的文件。历史仅存摘要且原件已删除时，不能凭摘要恢复。

**当前导入限制**：组织端清单最多 8 MiB，每个文件最多 64 MiB。超限拒绝签回，保留源文件，不得截断、拆改清单或手动清源。大归档尚需分块移交支持。

备份按登记版本校验 `backups/<id>.json`（0）或 `backups/<id>.tar.zst`（1）和原始字节摘要。仅允许空的 `.staging` 目录。缺件须有同一撤权单和设备的原签回清单证明该摘要已移交，否则保持锁定。中断后如缺件与新写入并存，保留原清单和签名，交管理员核查。

远端部署只清本地投影，不向远端发命令。非空容器索引必须能逐条匹配远端主机（或已完成导出的本机 Compose 部署）、应用、部署和容器 ID。本机 Compose 部署先核对应用配置摘要与 `engine-containers.json`，停机后将卷逐个导出到 `.revocation-staging/<deployment_id>/` 并原子移入 `unsynced/compose/<deployment_id>/`（含 `manifest.json` 与 `<logical>.tar`），纳入同一 `handoff.json` 交接清单（仍受组织端单文件 64 MiB 限制）；仅在组织签回 `handoff.sig` 且当前目录清单完全匹配后，才调用受管 `ComposeCleanup` 停删容器与独占卷，复核双引擎 `inspect_volume` 均为不存在并清理本地容器投影，随后再删除受管文件与空的 `.revocation-staging`。迁移遗留的回滚资源（R10）、已安装扩展（R15）、私有镜像/凭据或未知索引仍阻断清理，不会仅靠删记录报清理成功。

## 管理员交接

1. 设备通过 `fade.revocation.sync` 同步撤权单，或在线确认退组。锁定后停止写入，关闭外部编辑器和同步工具。没有项目同步水位时，已登记项目下的文件也按未同步处理。`handoff_pending` 表示仍需交接，原件留在 `fade/workspaces/<workspace_id>/`。
2. 经组织授权的管理员使用受控加密介质，转交根目录下的 `handoff.json` 及其列出的 `unsynced/`、`projects/`、`apps/`、`backups/` 实际文件，保持相对路径和原始字节。不要转交整个用户目录，不要将内容或清单贴入日志、工单或公共服务。无自动上传。遇到未知项目、链接、不可读文件或不允许转交的内容时停止，交组织管理员核实。
3. 在原组织实例的数据目录上使用 `wpmmcc-org-server --data-dir <原组织数据目录> --accept-handoff <受控移交目录>`。仅限具有该组织数据库操作权限的管理员。命令逐文件核对 SHA-256，在同一 SQLite 事务中保存并读回字节，登记批次，提交后输出签名。失败时不要清源。签名丢失可重新接收同一批次。
4. 将成功时标准输出的单行 Base64 以纯文本保存为原工作空间根的 `handoff.sig`，再执行 `fade.revocation.sync`。设备按组织公钥、订单、成员、设备、路径和摘要验签复核。文件有新变化时按最新清单重新交接；不要手动删除清单或原件。没有待移交文件且无遗留交接记录时无需签名。

恢复核对：按撤权单、设备及批次摘要查 `org_handoff_batches.manifest_json`，按清单中每个相对路径和摘要，在同一撤权单及设备下读取 `org_handoff_files.content`，在隔离目录逐项核对 SHA-256。中途中断后可能有多个批次，不要用后一次部分清单覆盖早期归档。此处保存文件内容，不保存权限或空目录，尚无一键恢复工具。数据库、备份和介质须按组织私有数据保护。

## 结果与重试

- `locked_retry_pending`：检查 `failed_asset_ids`。`handoff_io` 需核实文件或清单异常；`unregistered_project` 需核对归属；`<deployment_id>`（`compose_export` 阶段或签回后受管清理失败）表示该本机 Compose 部署的元数据/摘要校验、停机、卷导出、卷删除或投影清理未完成，原卷保持未删；`engine_unavailable` 表示本机 Docker 与 Podman 均不可达，无法确认或导出 Compose 卷；`compose_resources` 表示组织已签回交接清单但本机 Compose 容器或卷记录仍未清理，拒绝提前消耗 `handoff.json` 与 `apps/`；`retained_app_data` 表示该空间存在应用卸载后保留在本机的目录与持久化卷，在保留卷导出移交实现前保持锁定不误删；`.revocation-staging` 表示暂存目录残留未知项；应用、备份或私有状态有残留时不报成功。修复原因后显式同步，重启不会清除待办：已完成卷导出的部署重试时自动跳过，不重复导出；签回并完成引擎资源清理后会先持久化清空容器/卷记录再删文件，中断重启后按原签回清单继续删除剩余文件。
- `LOCAL_CLEANED_RECEIPT_PENDING`：本地清理已持久化，下一次同步只重送回执。刷新列表不清源。`POST /v1/org/revocations/{revocation_id}/receipt` 成功响应含 `ok`、`device_id` 和单设备 `revocation`。客户端核对设备、订单及状态后移除待办。
- 单台设备的 `cleaned_verified` 不代表其他设备完成。组织端按设备记录，所有目标设备确认后才将整单标为已清理。旧版已结束订单不自动重投，历史缺失的设备证据需人工核对。

## 专项回归（仅授权后的 GitHub 托管 Runner）

运行 `cargo test -p wpmmcc-core-bus --lib -- revocation_`、`cargo test -p wpmmcc-org-server --lib -- revocation_`，另检查 `cargo check -p wpmmcc-org-server --bins` 和相关包 Clippy。使用临时组织与合成文件，另按以下步骤检查真实命令链路：

1. 嵌套同名、空文件及二进制交接，逐字节比对归档；缺件、内容不符时整批回滚。
2. 错误签名、清单不可读或项目归属未知时确认原件仍在；刷新列表不得触发清理。
3. 部分清理后改动剩余文件，重启并重新移交，核对新旧批次。
4. 制造目录删除失败或回执断网，检查前者保持锁定，后者重启仅补送回执。
5. 两台设备分别同步，重复确认第一台不影响第二台；其他空间及远端业务不变。
6. 真实容器引擎托管验证（需真实 Docker/Podman，不在单测中模拟）：本机 Compose 部署撤权先停机并导出卷至 `unsynced/compose/<deployment_id>/`，未签回前容器与卷仍存在；签回后经 `ComposeCleanup` 停删容器与独占卷，双引擎 `inspect_volume` 均不存在，本地容器投影与 `.revocation-staging` 清空，重试与中断续办不重复导出或遗留孤立卷。
