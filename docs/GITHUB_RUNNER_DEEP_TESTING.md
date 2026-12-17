# GitHub Actions Runner 深度测试与全栈仿真执行指南（v2.0）

本文档说明 `wpmmcc-dev` v2.0 在**受限云端开发沙箱（无 Docker 守护进程、无图形合成器、单架构 Linux）**已完成的全量实测基线，以及后续推送至 GitHub 仓库后通过 **GitHub Actions Runner** 执行真实容器、真实对象存储、无头浏览器双端 UI 与跨 6 大操作系统打包测试的完整方法。

## 一、已完成实机验证 vs. GitHub Runner 深度验证边界

| 验证域 | 受限 Linux 开发机已完成状态 | GitHub Actions Runner 深度验证内容 | 对应脚本 / 工作流 |
| :--- | :--- | :--- | :--- |
| **Rust / Tauri / Clippy / Specta 绑定** | 已安装 `libwebkit2gtk-4.1-dev`，完成 `wpmmcc-desktop` 原生编译、`export_ts_bindings` 零漂移校验与全工作区 `clippy -D warnings` 零告警 | Linux / macOS / Windows 6 架构交叉编译、二进制符号剥离与 Minisign/Authenticode 签名 | `.github/workflows/ci-fast.yml`、`release-6platform.yml` |
| **PostgreSQL 双后端 + 0014 按需计费** | 已拉起非 Root 真实 PostgreSQL 15 实例，跑通 `0001`..`0014` 迁移、4 阶段生产 E2E（含席位/5 权限/1GB 起充流量/全额与部分退款回滚）及 `backup-postgres.sh` + `restore-drill.sh` 13 表行数对账 | GitHub `postgres:16-alpine` 服务容器自动化回归 + `ISS-01..23` 双线程屏障抢占并发压测 | `scripts/run-postgres-prod-e2e.py`、`v2-github-runner-deep-test.yml` |
| **R2 / OSS 云备份还原与隧道/Git 集成** | 已通过内置纯 Rust `AWS4-HMAC-SHA256` SigV4 Mock 套件跑通配置探活、项目/应用 `.tar.zst` 云端上传、篡改 `403` 拦截与纯远端下载还原 | 对接真实 **`minio/minio` S3/R2 容器**（`:9000`）执行真实跨进程对象存储建桶、上传、`HEAD` 校验与删盘恢复 | `scripts/run-github-runner-v2-deep-suite.py --scope minio-s3-tunnel` |
| **容器管理与开源项目自动安装** | 已完成 6 类预设、27,458 开源项目目录、7,917 Skill 目录、`SEC-001~006` 安全门禁及 `--level instantiate` 模板实例化验证 | 对接真实 **Docker Engine + Docker Compose** 执行 `--level env_live` 容器拉起探活、`D-CONTAINER` 离线交付包容器启动与 `--cap-drop=ALL` 加固容器执行 | `scripts/run-github-runner-v2-deep-suite.py --scope docker-containers` |
| **双端浏览器 UI 与原生 WKWebView** | 已完成桌面端 56 项 SSR/状态机单测、官网 23 项单测及 `--preflight` 静态产物 DOM 契约校验 | 真实 **Headless Chrome CDP** 驱动官网 6 大面板 + 桌面 8 大左侧菜单（`--ui-bridge`），并在 `macos-14` 运行原生 Tauri WKWebView `--ui-e2e` | `scripts/run-github-runner-v2-deep-suite.py --scope browser-ui`、`run-native-window-e2e.py` |

## 二、一键触发 GitHub Actions 深度流水线

将代码推送至 GitHub 仓库后，可通过 GitHub 网页 **Actions** 标签页点击 **Run workflow**，或使用 GitHub CLI（`gh`）按需触发：

```bash
# 1. 运行 v2.0 全量深度流水线（PostgreSQL 16 + 真实 Docker/MinIO S3 + Chrome 双端 UI + 三大 OS 矩阵）
gh workflow run v2-github-runner-deep-test.yml -f scope=all

# 2. 仅单独触发某一个深度测试分片（快速定位单域问题）
gh workflow run v2-github-runner-deep-test.yml -f scope=docker-and-minio
gh workflow run v2-github-runner-deep-test.yml -f scope=browser-ui
gh workflow run v2-github-runner-deep-test.yml -f scope=postgres-prod
gh workflow run v2-github-runner-deep-test.yml -f scope=cross-os-matrix

# 3. 触发完整 6 操作系统 × 架构（macOS arm64/x64、Linux x64/arm64、Windows x64/arm64）安装包打包与门户深测
gh workflow run full-6os-client-portal-e2e.yml

# 4. 触发 6 平台 L-B / L-C 容器化模板流专项测试
gh workflow run template-flow-6platform.yml -f run_env_live=true
```

## 三、在自建 Runner 或本地开发机手动运行分片脚本

```bash
# 1. 无容器/无浏览器快速预检（验证 5 个二进制、桌面 8 菜单产物、官网模块化计费 DOM 与 SigV4 签名算法）
python3 scripts/run-github-runner-v2-deep-suite.py --scope preflight --bin-dir target/debug

# 2. 对接真实 MinIO 容器测试 R2/OSS SigV4 云备份与纯远端还原
python3 scripts/run-github-runner-v2-deep-suite.py \
  --scope minio-s3-tunnel \
  --minio-endpoint http://127.0.0.1:9000 \
  --minio-access-key minioadmin \
  --minio-secret-key minioadmin123

# 3. 对接真实 Docker Engine / Compose 运行容器安全门禁与 L-C 模板实机容器探活
python3 scripts/run-github-runner-v2-deep-suite.py --scope docker-containers --bin-dir target/debug

# 4. 使用本机 Chrome / Edge 运行官网 + 桌面 8 菜单双端无头浏览器 CDP 自动化测试
python3 scripts/run-github-runner-v2-deep-suite.py --scope browser-ui --bin-dir target/debug

# 5. 运行跨 6 平台统一客户端 + 官网门户深度闭环脚本
python3 scripts/run-6os-client-portal-deep.py \
  --bin-dir target/debug \
  --dist-dir apps/web-portal/dist \
  --platform linux-x64 \
  --report reports/6os-deep.json
```
