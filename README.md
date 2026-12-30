# PrivateLink Next 2.4

Windows 10 / 11 x64 桌面客户端。前往 [Releases](https://github.com/2356360027/PrivateLink-Next/releases) 获取便携版，解压到独立可写目录后运行。请先完全退出其他版本。构建未签名，下载后请核对 SHA256SUMS.txt。

[快速开始](快速开始.txt) · [新版使用说明](新版使用说明.md) · [稳定性验证](稳定性验证.md)

![暖色连接中心，模拟数据](preview.png)

主界面下方的「一键诊断」会检查组件、节点、网卡和权限。已连接时还会复查出口。断开后可一键恢复缺失或损坏的运行组件。排查其他问题时，可在「日志管理」导出摘要。源码不含运行目录、日志和个人节点。下载源码后运行 scripts/Download-Runtime.ps1 准备依赖，再运行 scripts/Build-App.ps1。已有节点无需重新部署服务器。

## 上游项目资料

# PrivateLink — 自建 VPS Windows 桌面客户端（干净源码版）

PrivateLink 是基于 `sing-box 1.14` 打造的 Windows 10/11 (x64) 桌面安全隧道客户端，专为自建海外 VPS 使用。

> **隐私说明**：本源码包不包含任何预设节点、IP、密码、密钥、证书、日志或个人数据。你购买自己的 VPS 后，把整个源码文件夹交给 AI 助手即可全自动完成服务端部署、节点校验和客户端构建。

---

## 核心特性

- **多协议直连 + 同 IP 自动回退**：原生支持 **Hysteria2（QUIC/UDP + 端口跳跃 + 证书公钥固定）**、**VLESS REALITY（Vision / h2mux 连接池自动切换）** 和 **TUIC（BBR + 原生 UDP 转发 + 证书公钥固定）**。同一 VPS 导入多个协议时，连接失败会自动回退到同 IP 的其他已存协议。
- **双模式运行**：
  - **TUN 全局模式（推荐）**：以管理员身份运行，创建独立 `PrivateLink` 虚拟网卡（`198.19.0.1/30`），自动接管全机流量与 DNS，检测与其他软件 198.18.x.x 全局 TUN 的冲突。
  - **系统代理模式**：监听本机 `127.0.0.1:17891`，自动设置并带崩溃租约恢复 Windows 系统代理与局域网旁路列表。
- **高精度国内外分流（全自动）**：
  - 内置并经 SHA-256 校验的三份本地二进制规则集（`geosite-cn` + `geosite-noncn` + `geoip-cn`），国内站点与国内 IP 本地直连，不绕路、不消耗 VPS 流量。
  - 国内域名走加密阿里 DoH（`223.5.5.5`）并内置腾讯 DNSPod DoH（`120.53.53.53`）黑洞/异常容灾切换；海外域名走隧道内加密 Cloudflare DoH（`1.1.1.1`），零国内 DNS 泄露。
  - TUN 模式对海外域名启用 FakeIP（`198.19.128.0/17`），连接/断开自动刷新 Windows DNS 缓存。
- **IPv4/IPv6 双栈与防旁路泄漏**：连接前预检自动探测 VPS 是否支持公网 IPv6；支持时启用双栈，仅 IPv4 时若本机有公网 IPv6 则在 TUN 本地拦截防旁路泄漏。
- **安全与隐私防护**：
  - 节点凭据使用 Windows DPAPI 加密存储在 `data\profiles.dpapi`（仅当前 Windows 账户可解密）。
  - 所有本地端口与控制接口仅监听 `127.0.0.1`，连接前强制校验配置（拒绝局域网监听、明文 DNS 或非 TLS 出站）。
  - 内置 Edge `WebRtcIPHandlingUrl` 策略写入与“启动防护 Edge”独立配置窗口，限制 WebRTC 绕过代理泄漏真实 IP。
  - 连接前使用独立带认证回环核心预检出口 IP（需至少两家独立服务一致返回所选 VPS IPv4），连接后每 30 秒复核出口并在异常时自动故障断开。

---

## 快速上手：买了 VPS 后直接发给 AI 配置

### 1. 准备条件

1. **一台海外 Linux VPS**：推荐 **Ubuntu 24.04 / 22.04** 或 **Debian 12**（`x86_64` 或 `arm64` 均可），具有 `root` SSH 登录权限。
   - 如 VPS 厂商自带云防火墙 / 安全组，请放行：**TCP 443、TCP 8443、UDP 443、UDP 20000–20999**（若额外开通 TUIC 再放行 **UDP 8445**）。
2. **本机 Windows 10/11 (x64)**：安装 [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)（在终端运行 `dotnet --version` 应显示 `8.x`）。
3. **AI 编程助手**：任意支持终端操作的 AI 工具（如 Antigravity、Claude Code、Cursor、Codex、Windsurf 等），打开解压后的本源码文件夹。

### 2. 复制以下提示词发给 AI

将下方括号内信息替换为你刚购买的 VPS 信息，直接发送给 AI 即可：

```text
请阅读项目根目录的 AI_SETUP_GUIDE.md，按里面的完整流程帮我把这台新 VPS 的 PrivateLink 服务端和本机 Windows 客户端全部配置好：
- VPS 公网 IPv4：<你的 VPS IP>
- SSH 端口：<默认 22 或厂商给的端口>
- SSH 用户：root
- 登录方式：<我会在终端/弹窗输入密码，或 SSH 私钥路径>

要求：
1. 在 VPS 上部署 VLESS REALITY (Vision + h2mux) 和 Hysteria2（UDP 443 + 端口跳跃 20000-20999），并开启 BBR 优化；
2. 准备好本机 runtime（sing-box.exe 和 wintun.dll），编译 PrivateLink 到 .\app 目录；
3. 对每个节点做独立出口预检，通过后导入加密节点目录（默认首选 Hysteria2，保留 VLESS 作为自动回退），清理本机明文凭据文件；
4. 不要在聊天记录或代码文件里输出密码、私钥或完整分享链接，不要改动我的 SSH 配置。
```

> **提示**：安全起见，建议通过 SSH 密钥或由 AI 在需要时引导你交互输入密码，不要把 root 密码或节点分享链接提交到任何公开仓库。

---

## 手动构建与日常使用

如果你已经通过服务端脚本拿到了分享链接（`hysteria2://...`、`vless://...`、`tuic://...`）：

```powershell
# 1. 下载并校验官方 sing-box 1.14.0 和 Wintun 0.14.1（如直连 GitHub 慢，见 AI_SETUP_GUIDE.md 的 VPS 中转方案）
.\scripts\Download-Runtime.ps1

# 2. 编译并安装到 .\app 目录（可选加 -CreateDesktopShortcut 创建桌面快捷方式）
.\scripts\Build-App.ps1 -CreateDesktopShortcut

# 3. 命令行预检并导入节点（或直接打开 .\app\PrivateLink.exe 点击“导入配置”粘贴分享链接）
.\scripts\Import-Node.ps1 -MetadataPath <服务端下载的私密元数据JSON> -Name "我的 VPS · Hysteria2"

# 4. 运行离线单元测试（验证路由规则、加密存储、QUIC 连接池、WebRTC 校验等）
dotnet build .\tests\PrivateLink.LayoutTests.csproj -c Release -p:UseAppHost=false -o .\bin\layout-tests
dotnet .\bin\layout-tests\PrivateLink.LayoutTests.dll --test
```

打开 `.\app\PrivateLink.exe`（TUN 模式需要 UAC 管理员授权）：
- 在“节点档案”中选择已导入的节点，点击 **连接安全隧道**。
- 可使用 **导入配置** 导入剪贴板或文件中的 `hysteria2://`、`vless://`、`tuic://` 链接或 sing-box JSON；使用 **复制分享链接** 导出当前节点。
- 关闭窗口会最小化到右下角系统托盘，彻底退出请右键托盘图标选择 **退出**。

---

## 项目结构

```text
├── AI_SETUP_GUIDE.md           # 给 AI 的完整端到端部署与排错执行手册
├── AGENTS.md / CLAUDE.md       # AI 助手自动加载入口与安全红线
├── VpsVpnApp.csproj            # .NET 8 Windows 桌面客户端项目文件
├── Program.cs                  # 主流程、连接状态机、配置校验与系统代理管理
├── MainForm.Layout.cs          # WinForms 自适应高 DPI 界面布局
├── Core/                       # 核心逻辑（协议解析、分流规则、QUIC 会话池、预检、DPAPI 存储等）
│   ├── Rules/                  # 内置经 SHA-256 校验的三份二进制规则集 (.srs)
│   └── NodeImporterCli.cs      # 无界面预检与 DPAPI 加密节点导入器
├── scripts/
│   ├── Download-Runtime.ps1    # 下载并 SHA-256 校验官方 sing-box.exe 与 wintun.dll
│   ├── Build-App.ps1           # 构建并更新 .\app 安装目录（保留已有节点与日志）
│   ├── Import-Node.ps1         # 预检并安全导入服务端元数据 JSON / 分享链接
│   ├── Test-QuicPort.ps1       # 免凭据探测 VPS UDP 端口及端口跳跃可达性
│   ├── Set-WebRtcProtection.ps1# 单独应用/恢复 Edge 防 WebRTC 泄漏策略
│   ├── Build-RuleSets.py       # 从 SagerNet 官方规则集复现编译 Core/Rules/*.srs
│   ├── Build-FriendPackage.ps1 # 可选：将已配置节点打包成单文件自包含 EXE 分享给家人/设备
│   └── server/
│       ├── privatelink-bootstrap.sh  # 新 VPS 一键安装 sing-box 1.14.0 + VLESS (Vision & h2mux)
│       ├── privatelink-hy2.sh        # 追加 Hysteria2 (UDP + 端口跳跃 + 16 MiB 缓冲)
│       ├── privatelink-tuic.sh       # 可选：追加 TUIC (UDP 8445, BBR, 证书固定)
│       ├── privatelink-net.sh        # 可选：开启 BBR + fq 与高延迟 TCP 调优（带 15 分钟自动回滚）
│       └── privatelink-ipv6.sh       # 可选：启用 VPS 公网 IPv6 与 sing-box 双栈解析
└── tests/                      # 离线与可选在线回归测试套件
```

---

## 常见问题

- **连接 TUN 时提示检测到另一个全局代理网卡（198.18.x.x）**：请先关闭其他代理软件的 TUN / 虚拟网卡模式，或将 PrivateLink 切换为“系统代理模式”。
- **Windows 网络图标显示“无 Internet 访问”但网页正常**：属于 Windows NCSI 对虚拟 TUN 网卡的常见误报，以客户端显示的出口 IP 和实际访问为准。
- **需要把已配置好的客户端做成单文件 EXE 发给其他 Windows 电脑**：在 `.\app` 导入并测通节点后，使用 PowerShell 7 运行 `pwsh -NoProfile -File .\scripts\Build-FriendPackage.ps1`，会在 `dist\friend-时间戳\` 生成自带运行库和首项节点凭据的单文件 `PrivateLink-Friend.exe`（注意：单文件 EXE 内含节点凭据，切勿公开传播）。

