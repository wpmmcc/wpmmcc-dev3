# Full 6-OS Client + Portal Deep E2E（GitHub 原生 Runner）

| 属性 | 值 |
|---|---|
| Workflow | `.github/workflows/full-6os-client-portal-e2e.yml` |
| Orchestrator | `scripts/run-6os-client-portal-deep.py` |
| 触发 | `workflow_dispatch`；默认分支每日 04:30 UTC |
| 边界 | **不含**生产签名/真实支付/公网 NAT |

## 六个 Runner（与发包矩阵对齐）

| name | runs-on | 客户端打包 | 同机官网 | 客户端深入 |
|---|---|---|---|---|
| win-x64 | `windows-latest` | NSIS verify bundle | Chrome CDP | WebView2 |
| win-arm64 | `windows-11-arm` | NSIS | Edge CDP | WebView2 |
| darwin-x64 | `macos-15-intel` | `.app` + `.dmg` | Chrome CDP | WKWebView |
| darwin-arm64 | `macos-15` | `.app` + `.dmg` | Chrome CDP | WKWebView |
| linux-x64 | `ubuntu-22.04` | `.deb` | Chrome CDP | WebKitGTK + Xvfb |
| linux-arm64 | `ubuntu-24.04-arm` | `.deb` | Chromium CDP | WebKitGTK + Xvfb |

## 同机「官网 ↔ 客户端」模型

每个 cell 本地完成：

1. `pnpm` 构建 `wpmmcc-desktop` + `wpmmcc-web-portal/dist`
2. `cargo build --release --target <triple>`：CLI / MCP / cloud-api / desktop
3. `stage-sidecars` + `tauri build`（`tauri.verify.conf.json`，无签名草稿包）
4. 实际安装 NSIS、从只读挂载的 DMG 复制应用，或用 dpkg 安装 DEB。从安装目录检查 CLI `--version`、MCP `--self-check` 和桌面 `--smoke-test`。
5. 从编译目录运行 PLAT-01..07、cloud-api + 静态 portal 的真实浏览器 CDP 测试、Fit/Skills（含恢复分类及演示测试）及 Beginner。原生窗口使用单独构建的 `ui-e2e` 调试程序，不将测试钩子打入安装包。

Portal 与原生窗口都是六平台硬门禁。缺浏览器、缺 `ui-e2e` 二进制、缺证据、进程超时或断言失败都不能算通过。失败时检查对应 job 的日志和 `6os-client-portal-<platform>` 报告。

`scope=all` 要求同一次运行的六个原生 runner 在同一提交上各自生成 Portal L-C 证据，且 Beginner 零跳过、`D-CONTAINER` 通过。Linux 使用本机 Docker，两台 Mac 使用同机 Colima（Intel VZ、ARM64 QEMU），Windows x64 使用临时 WSL2 引擎和当前用户专用管道。Windows ARM64 使用临时 QEMU，同机公开 ARM64 镜像只读预载；原生客户端通过当前用户专用命名管道访问引擎，容器端口只经 Windows IPv4 回环转发。测试后检查项目资源、中继、引擎和虚拟机关闭，不能借用其他 runner 的证据。

两个交付包 `official-web-vite-api`、`official-monorepo-fullstack` 都要真实构建并启动。仅修改临时解包副本：将端口限制到 IPv4 回环，WSL2 的构建网络设为 `none`。检查解析后的配置、实际绑定、宿主机 `/` 页面标记和 `/health` JSON，停止后检查项目容器、网络和卷无残留。各专项结果不能跨提交拼接验收。

未签名阶段 portal 下载区继续诚实 `available:false`；签名安装包 ↔ manifest 仍由 **Release 6-Platform（tag）** 负责。

## 派发

```bash
gh workflow run full-6os-client-portal-e2e.yml --repo wpmmcc/wpmmcc-dev3 \
  --ref ci/six-platform-baseline -f scope=all
```

单个 Windows 检查修复后，可独立派发两种 Windows 架构，不会取消正在运行的完整矩阵。例如：

```bash
gh workflow run full-6os-client-portal-e2e.yml --repo wpmmcc/wpmmcc-dev3 \
  --ref ci/six-platform-baseline -f scope=windows-fit-skills
```

`windows-portal` 使用其他 runner 的签名证据，仅供诊断。`windows-x64-portal` 和 `windows-x64-delivery` 分别验证同机 Portal 和真实交付。`windows-arm64-docker` 验证同架构 QEMU 内的公开镜像加载、Compose 构建、架构、Windows 回环 HTTP 和清理，不等于真实项目交付；`windows-arm64-portal`、`windows-arm64-delivery` 分别复验原生 Portal 和两个真实项目。

`windows-native-ui` 专项使用仅在此专项构建中开启的 Owner 阶段诊断。报告保留最近 64 条允许的环境动作、阶段和耗时，不收集路径、参数、凭据或操作 ID；不调整排空时限或 L3 确认。

`scope=linux-arm64-portal` 只复验 Linux ARM64 的 Portal：在原生 runner 上运行 Chromium、桌面安装桥与本机 Docker，不下载其他 runner 生成的签名证据，也不替代完整矩阵。

`scope=docker-capabilities` 在同一组六个 GitHub 托管 runner 上独立检查本机 Docker。只查询本地 socket 或命名管道，要求同架构 Linux 容器引擎和 Compose。没有引擎、只有 Windows 容器引擎或架构不同均失败；这个预检不启动交付栈，不能计为 `D-CONTAINER` 通过。

`scope=windows-wsl2` 在两个标准托管 Windows runner 上导入校验过 SHA-256 的临时同架构 Linux 实例，验证真实 WSL2 内核后移除。它不启用系统功能、不修改已有发行版，也不安装 Docker；不能计为容器交付覆盖。

`scope=darwin-x64-docker` 只在 `macos-15-intel` 上尝试启动隔离的 x64 Linux Docker VM，运行带 `--with-containers` 的 Beginner 验证，不允许退回无容器模式。它不替代 `scope=all`。
