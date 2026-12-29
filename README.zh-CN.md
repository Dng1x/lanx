# LANX

**面向「与 Agent 共写、与 Agent 共用」的纯 Rust 便携个人局域网设备 Mesh**  
*Windows · macOS · 免 APK Android*

[English](README.md) · [Agent 协作手册 (`AGENTS.md`)](AGENTS.md) · [系统架构](docs/ARCHITECTURE.md) · [协议规范](docs/PROTOCOL.md) · [安全边界](SECURITY.md)

---

## 核心定位：Coding with Agent × Using with Agent

市面上的通用跨屏键鼠/音频工具往往试图开箱兼容全网所有机型与桌面环境，最终膨胀成重型 Electron 或多语言工程——一旦你自己的桌面遇到特殊怪癖（某款安卓平板横屏、某个管理员权限全屏游戏、特定外接 2K 显示器），个人极难改得动。

**`LANX` 刻意不追求“大众通用泛化”，而是强调在 AI Agent 配合下的极致可用性与可改造性：**

1. **Coding with Agent（构建与改造期：极度易读、易改、易编译）**
   - **100% 纯 Rust 构建链**：零 C/CMake/OpenSSL/`ring`/`aws-lc-rs`，零 Electron/Tauri/Flutter，Android 侧零 APK / 零 JDK / 零 NDK。
   - **零构建内嵌前端**：原生 HTML + CSS + Vanilla ES2022 通过 `rust-embed` 直接编进单个二进制。
   - **清晰的 8-crate 分层与 Mock 隔离**：操作系统差异收敛在 `crates/lanx-pal/`，本地 `cargo test --workspace --locked` 秒级回归验证。
   - **内置面向 Coding Agent 的 [`AGENTS.md`](AGENTS.md)**：直接提供代码地图、修改路由表和全部实机踩坑不变量，拉下仓库交给你的 Claude Code / Codex / Antigravity / Cursor，十几分钟即可按你的桌面硬件定制、编译、上线。
2. **Using with Agent（运行期：把多台设备变成你和 Agent 共用的工作台）**
   - 通过 **WinFsp** 把 macOS 与 Android 目录按需穿透为 Windows 原生盘符（`G:` / `H:` / ...），不占双倍同步空间。
   - 自动合成 **`/.lanx/` 虚拟感知目录**（`status.json`、`recent.json`、`tree.txt`、`clipboard.txt`、`outbox/`），资源管理器和 Agent 一读即懂设备状态。
   - 在本机 `127.0.0.1:52691` 提供 **MCP（HTTP + stdio）/ REST / WebSocket 网关**（内置 **18 个 MCP 工具**），让本机 AI Agent 直接跨设备看状态、传文件、读目录、执行任务。

### 明确的非目标（Non-Goals）
- **不承诺全机型开箱即用**：不对每家安卓 OEM ROM、每个 Linux 桌面合成器做保姆级泛化适配——遇到你本机的特殊表现，直接把现象和 [`AGENTS.md`](AGENTS.md) 交给你的 Coding Agent 改代码即可。
- **不做公网中继 / 云同步**：严格局域网 / 私有组网直连。
- **不做多租户 / 多人共用系统**：面向单人全信任个人设备集群。

---

## 现有能力（已在 Windows 11 + macOS Apple Silicon + Android 16 实机闭环）

- **低延迟跨平台软件 KVM**：Windows ↔ macOS ↔ **免 Root / 免 APK Android**（`/dev/uhid` + `uid=2000` ADB/Shizuku）；分辨率与 DPI 缩放实时自适应；Android 横竖屏坐标仿射旋转与 AOSP 指针速度曲线同步；钩子线程内 `<10 µs` 硬件级紧急夺回热键（`Ctrl+Alt+Shift+Esc`）+ `250 ms` 独立看门狗；可选 Windows 官方 **`uiAccess="true"`**（`asInvoker`，非管理员提权）方案，在管理员权限全屏游戏里直接滑出鼠标且不破坏 WinFsp 盘符可见性。
- **多设备音频汇聚（单副耳机听多机）**：复用加密 Fast-Path UDP (`0x20`) 传输 48 kHz 立体声 PCM 到 Windows 纯 Rust WASAPI 抖动缓冲混音器；macOS 14.2+ 原生 **CoreAudio Process Tap**（零 BlackHole 驱动）；Android 11–16 内嵌纯 Python 生成的 DEX + `app_process64` 采集（零 APK/JDK）；静音抑制、KVM 焦点自动压低、租约看门狗与 **断联前原子级远端自动静音**。
- **跨设备 VFS 与 WinFsp 原生盘符**：纯 Rust 动态加载 WinFsp（零 `winfsp-sys`/`libclang`）；同设备原子重命名（0 流量整理文件）；`.lanx_trash` 软删除安全网；`FILE_ATTRIBUTE_OFFLINE` 避免资源管理器缩略图风暴；离线快照缓存 + 断线发件箱 `/.lanx/outbox/` 重连自动投递。
- **管理控制台、系统托盘与防休眠**：零构建离线 **新粗野主义（Neo-Brutalism）Web 控制台**（2D 拓扑拖拽与双向同步、音频混音台、盘符热挂载、无线 ADB 助手）；单色焦点指示 Windows 托盘（`lanx-tray.exe`）与开机自启；Windows 活跃时单向保持插电 macOS 不休眠。

---

## 内嵌 Web 控制台预览

零构建、纯离线的新粗野主义（Neo-Brutalism）控制台，直接内嵌于单个 Rust 二进制中（`http://127.0.0.1:52691/`，下图为纯虚拟演示数据渲染）：

![LANX 拓扑与设备管理控制台](docs/assets/console-topology.png)

![LANX 多设备音频混音台](docs/assets/console-audio-mixer.png)

---

## 安全模型与内网边界（使用前必读）

> **重要声明**：`LANX` **仅限在受信任的私有局域网**（如家庭 Wi-Fi / 有线内网）或 **私有加密组网**（如 Tailscale / WireGuard）内使用。**严禁将 `52690`（Mesh）或 `52691`（本地 Web/MCP 网关）映射到公网**，也不建议在咖啡馆、酒店、开放校园网等不可信公共 Wi-Fi 上运行（尤其切勿在公共网络开启 Android 无线调试 ADB）。

- **单人全信任模型**：共享同一 `security.cluster_key` 的设备视为全属你本人且完全互信（可接管键鼠、读写已暴露目录、采集音频）。切勿与他人共用同一个 `cluster_key`，也不要在多人公用电脑上部署。
- **代码级安全护栏**：
  - 启动守护进程与网络层会**硬性拒绝**空密钥或公开占位符密钥（`lanx_k1_CHANGE_ME_...`），必须先用 `lanx init` 生成 256-bit 随机密钥。
  - `security.agent_exec_enabled`（远程命令执行）默认 **`false`**，仅允许在目标机本地 `config.toml` 手动开启，远端节点无法通过配置补丁替自己提权。
  - `kvm.telemetry_redact_text_keys` 默认 **`true`**，避免遥测日志记录输入文本/密码。
  - 本地网关默认仅绑定 `127.0.0.1:52691`，带 `Host` 防 DNS 重绑定与 `Origin` / 会话 Token 防 CSRF 保护。
- **平台特权边界**：可选的 Windows `uiAccess="true"` 安装脚本会在本机写入自签名代码签名证书（`CN=LANX Local UIAccess`），**仅限个人独享电脑使用**，随时可通过 [`scripts/uninstall-windows-uiaccess.ps1`](scripts/uninstall-windows-uiaccess.ps1) 一键彻底卸载并删除私钥。

完整安全策略与威胁边界见 [`SECURITY.md`](SECURITY.md)。

---

## 快速开始

### 1. 编译与初始化

```bash
# 运行全量测试
cargo test --workspace --locked

# 编译 Release 版本
cargo build --release -p lanx --locked

# 生成带 256-bit 随机 cluster_key 的初始配置
./target/release/lanx init
```

将生成的 `security.cluster_key` 同步到你其他受信任设备的 `config.toml`（或通过 `LANX_CLUSTER_KEY` 传入），然后启动：

```bash
# 前台运行（Windows / macOS / Android）
./target/release/lanx up

# Windows 无控制台托盘常驻模式
./target/release/lanx-tray.exe
```

浏览器打开 `http://127.0.0.1:52691/` 进入控制中心；如需接入 AI Agent（MCP）：

```json
{
  "mcpServers": {
    "lanx": {
      "command": "lanx",
      "args": ["mcp"]
    }
  }
}
```

### 2. 推荐用法：直接交给你的 Coding Agent 定制与部署

克隆本仓库后，你可以直接对 Claude Code / Codex / Antigravity / Cursor 说：

> 「先阅读 `AGENTS.md` 和 `docs/DEPLOY.md`，帮我把 `LANX` 编译部署到我的 Windows 台式机、Mac 和安卓平板上，按我的屏幕摆放配好拓扑，并验收 KVM、WinFsp 盘符和音频汇聚。」

> 「我的安卓设备在横屏时鼠标边界不对。请看 `AGENTS.md` 和 `crates/lanx-pal/src/android.rs`，读取我设备的 `adb shell dumpsys input` 做适配并补单元测试。」

---

## 文档索引

- [`AGENTS.md`](AGENTS.md) — **Coding Agent 必读手册**：8-crate 架构地图、修改入口、硬性不变量与安全测试/部署规范
- [`SECURITY.md`](SECURITY.md) — 信任边界、内网声明、加密细节与平台特权说明
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — 系统拓扑、依赖 DAG 与硬件级输入防锁死机制
- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — 协议帧格式、能力协商、`config.toml` 字段与 REST/MCP/WS 接口
- [`docs/DEPLOY.md`](docs/DEPLOY.md) — Windows / macOS（Apple Silicon）/ Android（Zig 静态 musl）编译与部署指南
- [`docs/WINDOWS_UIACCESS.md`](docs/WINDOWS_UIACCESS.md) — Windows `uiAccess="true"` 管理员全屏游戏穿屏方案（保留 WinFsp 盘符）
- [`docs/AUDIO_CONVERGENCE.md`](docs/AUDIO_CONVERGENCE.md) — 多机音频汇聚、WASAPI 混音、CoreAudio Tap 与 Android 内嵌 DEX 采集
- [`docs/VFS_AND_AGENT.md`](docs/VFS_AND_AGENT.md) — 远程 VFS、`/.lanx/` Agent 感知层、WinFsp ABI 与 18 个 MCP 工具
- [`docs/PLATFORM_NOTES.md`](docs/PLATFORM_NOTES.md) — 实机工程不变量（坐标系、Wi-Fi 6 QoS、安卓旋转/速度同步、插电防休眠）

---

## 开源协议

本项目采用双协议授权，你可以任选其一使用：

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)
