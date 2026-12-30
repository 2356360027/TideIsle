# PrivateLink — AI 端到端 VPS 节点与客户端配置手册

本手册面向 AI 编程助手（Antigravity / Claude Code / Cursor / Codex 等）。当用户购买一台全新的海外 Linux VPS 并提供连接信息后，严格按照以下步骤完成**服务端部署 → 端口验证 → 客户端构建 → 节点预检导入**。

---

## 0. 安全红线（必须严格遵守）

1. **绝不泄露凭据**：严禁将 SSH 密码、REALITY 私钥、UUID、Hysteria2/TUIC 密码、完整分享链接或 `/root/privatelink-*.json` 明文内容打印到终端日志、聊天回复或提交到 Git。
2. **绝不破坏 SSH**：严禁修改 `/etc/ssh/sshd_config`、关闭 SSH 端口或清空未知防火墙规则。
3. **仅使用官方校验产物**：服务端与 Windows 客户端必须统一使用 **sing-box 1.14.0** 和 **Wintun 0.14.1**，并核验 SHA-256。
4. **先预检再落盘**：导入节点到 `data\profiles.dpapi` 前必须通过独立回环核心的出口 IP 预检（至少两家独立 HTTPS 服务返回该 VPS 的公网 IPv4）。
5. **用完即删明文**：从 VPS 下载到本机的 `privatelink-*.json` 仅可放在临时私有目录（如 `work\`），导入加密目录后立即删除本机明文文件（VPS 上的 `/root/privatelink-*.json` 保持 `0600` 仅 root 可读作为备份）。
6. **禁止在客户端配置中关闭证书校验**：Hysteria2 / TUIC 使用自签证书时必须固定公钥指纹（`pinSHA256` / `certificate_public_key_sha256`），禁止使用 `insecure=1`；VLESS 必须启用 REALITY。

---

## 1. 收集与核对前提信息

向用户确认（如尚未提供）：
- **VPS 公网 IPv4**（记作 `<VPS_IP>`）
- **SSH 端口**（记作 `<SSH_PORT>`，默认 `22`）与 **root 登录方式**（SSH 密钥路径或交互输入密码；若工具不支持交互输密码，引导用户在终端执行或配置临时密钥）
- **VPS 是否已有网站占用 443 端口**（如已有 nginx/caddy 占用 TCP 443，后续 `--vision-port` 改用 `9443`）
- **VPS 内存大小**（若 ≤ 512 MB，部署时加 `--memory-max 256M`）
- **云厂商安全组 / 面板防火墙**：提醒用户放行：
  - `TCP 443`（或自定义 Vision 端口）和 `TCP 8443`（VLESS h2mux）
  - `UDP 443` 和 `UDP 20000-20999`（Hysteria2 端口跳跃，**强烈推荐**）
  - 如额外启用 TUIC：放行 `UDP 8445`

本机 Windows 前提检查：
```powershell
dotnet --version   # 需要 8.x (.NET 8 SDK)
ssh -V             # OpenSSH 客户端
```

---

## 2. 第一阶段：在 VPS 上部署服务端

将 `scripts/server/` 下的脚本上传到 VPS `/root/`（确保 `.sh` 文件为 LF 换行，源码包默认已是 LF）：

```powershell
scp -P <SSH_PORT> scripts/server/privatelink-bootstrap.sh scripts/server/privatelink-hy2.sh scripts/server/privatelink-tuic.sh scripts/server/privatelink-net.sh scripts/server/privatelink-ipv6.sh root@<VPS_IP>:/root/
```

### 2.1 只读环境预检（不改任何文件）

```bash
ssh -p <SSH_PORT> root@<VPS_IP> "bash /root/privatelink-bootstrap.sh --preflight --server <VPS_IP>"
```

- 如果提示 `TCP 443 is already in use`（例如服务器上已有 nginx），改用 `--vision-port 9443` 重新预检。
- 如果提示缺少依赖（如 `curl`/`openssl`/`python3`/`nft`），在征得用户同意后先安装缺失包：`apt-get update && apt-get install -y curl openssl python3 nftables iproute2`。
- 如果 VPS 系统不是 Ubuntu/Debian 或无法访问 GitHub：可查看本手册第 7 节“协议与配置规范”手动适配，或用 `--archive /path/to/sing-box-1.14.0-linux-<arch>.tar.gz` 传入离线包。

### 2.2 安装官方 sing-box 1.14.0 + VLESS REALITY (Vision & h2mux)

```bash
ssh -p <SSH_PORT> root@<VPS_IP> "bash /root/privatelink-bootstrap.sh --deploy --server <VPS_IP>"
# 若 TCP 443 被占用或小内存 VPS，按需追加参数：
# --vision-port 9443 --mux-port 8443 --memory-max 256M
```

成功后会生成仅 root 可读的 `/root/privatelink-vless.json`（含 `vision_share_link` 和 `mux_share_link`），并在非 root 账户 `sing-box` 下开机自启 `sing-box.service`。

### 2.3 追加 Hysteria2 + UDP 端口跳跃（强烈推荐作为默认主节点）

在跨境丢包或 TCP 受限线路上，Hysteria2（QUIC/UDP）+ 端口跳跃（每 30 秒在 `20000-20999` 间轮换并经 nftables NAT 重定向至 UDP 443）吞吐和抗限速表现显著优于纯 TCP，同时脚本会自动将内核 `rmem_max` / `wmem_max` 提升至 16 MiB。

```bash
ssh -p <SSH_PORT> root@<VPS_IP> "bash /root/privatelink-hy2.sh add --server <VPS_IP> --port 443 --hop 20000-20999 --tag init"
```

- 若 VPS 未安装 `nft` 或内核不支持 nftables NAT，先安装 `nftables`；若受限于容器虚拟化（如部分 OpenVZ/LXC），可降级为 `--hop none`。
- 成功后生成 `/root/privatelink-hy2-init.json`（含固定公钥指纹 `pinSHA256` 与 `mport=20000-20999` 的 `share_link`）。
- 只读状态检查：`ssh -p <SSH_PORT> root@<VPS_IP> "bash /root/privatelink-hy2.sh status"`。

### 2.4 可选：追加 TUIC 协议（UDP 8445，BBR）

如需第三种备用直连协议：

```bash
ssh -p <SSH_PORT> root@<VPS_IP> "bash /root/privatelink-tuic.sh add --server <VPS_IP> --port 8445 --tag init"
```

成功后生成 `/root/privatelink-tuic-init.json`。

### 2.5 可选：启用 BBR + fq 与长连接 TCP 调优（改善 VLESS 丢包降速）

```bash
ssh -p <SSH_PORT> root@<VPS_IP> "bash /root/privatelink-net.sh diagnose"
ssh -p <SSH_PORT> root@<VPS_IP> "bash /root/privatelink-net.sh apply"
# 确认 SSH 正常且连接无异常后固定配置（否则 15 分钟后自动回滚）：
ssh -p <SSH_PORT> root@<VPS_IP> "bash /root/privatelink-net.sh confirm"
```

### 2.6 可选：检测并启用 VPS 双栈 IPv6

如果 VPS 带有公网 IPv6，启用后 PrivateLink 预检会自动识别双栈并开启 IPv4/IPv6 双栈隧道：

```bash
ssh -p <SSH_PORT> root@<VPS_IP> "bash /root/privatelink-ipv6.sh status"
# 若需要启用（如无法自动发现，从厂商面板获取 --address 与 --gateway）：
ssh -p <SSH_PORT> root@<VPS_IP> "bash /root/privatelink-ipv6.sh enable"
```

---

## 3. 第二阶段：准备 Windows 客户端运行核心

在 Windows 项目根目录运行：

```powershell
.\scripts\Download-Runtime.ps1
```

该脚本会下载并校验 SHA-256：
- `runtime\sing-box.exe`（官方 `sing-box 1.14.0 windows-amd64`，SHA-256: `AAD0EDE010EAFA7B277E520464F3A66FDE820103D737EFF739F40F3CC9451DCC`）
- `runtime\wintun.dll`（官方 `wintun 0.14.1 amd64`，SHA-256: `E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE`）

### 网络受限兜底方案（本机直连 GitHub 失败时）

因为刚刚买的海外 VPS 可以高速直连 GitHub 和 wintun.net，AI 可以直接在 VPS 上代为下载这两个官方压缩包再 `scp` 回本机并做 SHA-256 校验解压：

```powershell
# 1. 在 VPS 上下载官方 Windows 压缩包到 /tmp
ssh -p <SSH_PORT> root@<VPS_IP> "curl -fSL -o /tmp/sing-box-win.zip https://github.com/SagerNet/sing-box/releases/download/v1.14.0/sing-box-1.14.0-windows-amd64.zip && curl -fSL -o /tmp/wintun.zip https://www.wintun.net/builds/wintun-0.14.1.zip"

# 2. 拉回本机临时目录 work\ 并清理 VPS /tmp 文件
New-Item -ItemType Directory -Path .\work -Force | Out-Null
scp -P <SSH_PORT> root@<VPS_IP>:/tmp/sing-box-win.zip root@<VPS_IP>:/tmp/wintun.zip .\work\
ssh -p <SSH_PORT> root@<VPS_IP> "rm -f /tmp/sing-box-win.zip /tmp/wintun.zip"

# 3. 本地 SHA-256 校验并解压到 runtime\，然后删除压缩包
.\scripts\Download-Runtime.ps1 -SingBoxZip .\work\sing-box-win.zip -WintunZip .\work\wintun.zip
Remove-Item .\work\sing-box-win.zip, .\work\wintun.zip -Force
```

---

## 4. 第三阶段：构建客户端与离线回归检查

```powershell
# 编译并部署客户端到 .\app（并自动复制 runtime\sing-box.exe 和 runtime\wintun.dll）
.\scripts\Build-App.ps1 -CreateDesktopShortcut

# （推荐）运行离线单元测试确认环境与规则集完好
dotnet build .\tests\PrivateLink.LayoutTests.csproj -c Release -p:UseAppHost=false -o .\bin\layout-tests
dotnet .\bin\layout-tests\PrivateLink.LayoutTests.dll --test
```

---

## 5. 第四阶段：端口连通性检查与安全导入节点

### 5.1 免凭据检查 Hysteria2 UDP 端口与端口跳跃可达性

```powershell
.\scripts\Test-QuicPort.ps1 -Server <VPS_IP> -Ports "443,20000-20999"
```

- 如果所有测试端口返回 `Quic = True`：说明 UDP 443 与端口跳跃均可达！
- 如果仅 443 可达、跳跃端口无回应：检查 VPS 云防火墙是否放行了 UDP `20000-20999`，以及 `nft list tables inet` 是否加载了 `privatelink_hy2_init`。
- 如果全部无回应：检查云安全组是否放行 UDP 443 或本地运营商是否阻断 UDP。

### 5.2 拉取服务端元数据到私有临时目录并预检导入（不打印明文）

> **注意**：导入顺序决定了界面默认首选节点。`Import-Node.ps1` 默认将新导入节点置顶（首位），加 `-Append` 则追加到末尾。建议**先导入 VLESS（备用回退），再导入 Hysteria2（成为默认首选项）**，如开通 TUIC 则 `-Append` 追加。

```powershell
# 1. 创建仅当前用户可访问的临时目录（work\ 已被 .gitignore 忽略）
New-Item -ItemType Directory -Path .\work\import -Force | Out-Null

# 2. 从 VPS 安全拉取元数据（不要 cat 或打印文件内容！）
scp -P <SSH_PORT> root@<VPS_IP>:/root/privatelink-vless.json .\work\import\
scp -P <SSH_PORT> root@<VPS_IP>:/root/privatelink-hy2-init.json .\work\import\
# 若开通了 TUIC：
# scp -P <SSH_PORT> root@<VPS_IP>:/root/privatelink-tuic-init.json .\work\import\

# 3. 逐个通过独立回环核心验证真实出口 IP 后加密写入 .\app\data\profiles.dpapi
#    （导入成功后脚本会自动删除本机明文 JSON）
.\scripts\Import-Node.ps1 -MetadataPath .\work\import\privatelink-vless.json -Name "自建 VPS · VLESS"
.\scripts\Import-Node.ps1 -MetadataPath .\work\import\privatelink-hy2-init.json -Name "自建 VPS · Hysteria2"
# 若开通了 TUIC：
# .\scripts\Import-Node.ps1 -MetadataPath .\work\import\privatelink-tuic-init.json -Name "自建 VPS · TUIC" -Append

# 4. 删除临时目录
Remove-Item .\work\import -Recurse -Force -ErrorAction SilentlyContinue
```

> 如果某协议因运营商阻断 TCP 而预检超时（例如仅 UDP 通、TCP 不通）：
> - Hysteria2 会正常通过预检并置顶为默认节点；
> - 若仍希望保留 VLESS 档案备用，可对该协议加 `-SkipPreflight -Append` 导入。

---

## 6. 第五阶段：交付给用户验收

向用户汇总结果（**不要包含密码、UUID、私钥或完整链接**）：
1. 已部署的协议与监听端口（例如：Hysteria2 UDP 443 + 端口跳跃 20000–20999，VLESS Vision TCP 443，VLESS h2mux TCP 8443，是否开启 BBR 与 IPv6 双栈）。
2. 客户端路径 `.\app\PrivateLink.exe` 与桌面快捷方式 `PrivateLink`。
3. 提醒用户使用步骤：
   - 双击桌面 `PrivateLink` 快捷方式（UAC 弹窗点“是”以支持 TUN 全局模式）。
   - 确认节点下拉框已选中 Hysteria2 节点，点击 **连接安全隧道**。
   - 状态变为 **已连接** 且出口 IP 显示为 `<VPS_IP>` 即可正常使用（国内站点自动直连，海外站点走加密隧道）。
   - 如需隐私防泄漏浏览，可点击 **启动防护 Edge** 打开独立防 WebRTC 窗口。
4. 确认本机临时目录 `work\` 中已无任何明文凭据残留。

---

## 7. 协议与客户端约束规范（手动适配非 Ubuntu/Debian VPS 时参考）

如果用户的 VPS 是 Alpine、CentOS/Rocky/AlmaLinux、Arch 或已有自定义 sing-box，手动配置服务端时必须严格符合以下 PrivateLink 客户端约束（源码依据：`Core/Models.cs`、`Core/NetworkTuning.cs`、`Core/RuntimeConfigBuilder.cs`）：

### 7.1 Hysteria2（推荐主力）
- **服务端**：sing-box 1.14 `hysteria2` inbound，开启 TLS + `alpn: ["h3"]`，自签 P-256 证书（SAN 含 `IP:<VPS_IP>`）。
- **证书公钥指纹计算**：
  ```bash
  openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl enc -base64 -A
  ```
- **客户端分享链接格式**：
  ```text
  hysteria2://<URL编码密码>@<VPS_IP>:<PORT>/?pinSHA256=<URL编码Base64指纹>&mport=20000-20999#<节点名>
  ```
- **约束**：密码长度 ≥ 8；有自签证书时必须带 32 字节 SHA-256 Base64 `pinSHA256`；端口跳跃每 30 秒切换一次（服务端需将 `mport` 范围 UDP NAT 重定向到监听端口，且避开 `ip_local_port_range`）。

### 7.2 VLESS + REALITY（TCP 备用与自动回退）
- **服务端**：
  - Vision 入站：`flow: "xtls-rprx-vision"`，推荐端口 `443`（被占用时可用 `9443`）。
  - h2mux 入站：不设 `flow`，设 `multiplex: { "enabled": true, "padding": true }`，端口 **`8443`**（客户端检测到 8443 可达时自动优先走 h2mux 复用连接池）。
  - REALITY：`handshake` 指向支持 TLS 1.3 + ALPN h2 的真实域名（如 `www.microsoft.com:443`），`public_key` 为 43 位 URL-safe Base64，`short_id` 为偶数位十六进制（最长 16 位）。
- **客户端分享链接格式**：
  - Vision：`vless://<UUID>@<VPS_IP>:<PORT>?encryption=none&flow=xtls-rprx-vision&security=reality&sni=<SNI>&pbk=<PUBLIC_KEY>&sid=<SHORT_ID>&type=tcp#<节点名>`
  - h2mux：`vless://<UUID>@<VPS_IP>:8443?encryption=none&multiplex=smux&security=reality&sni=<SNI>&pbk=<PUBLIC_KEY>&sid=<SHORT_ID>&type=tcp#<节点名>`（注：`multiplex=smux` 为本程序兼容标识，客户端底层实际使用 `h2mux`）。

### 7.3 TUIC（可选 QUIC 备用）
- **服务端**：sing-box 1.14 `tuic` inbound，固定参数：`congestion_control: "bbr"`、`zero_rtt_handshake: false`、`tls.alpn: ["h3"]`。
- **客户端分享链接格式**：
  ```text
  tuic://<UUID>:<URL编码密码>@<VPS_IP>:<PORT>/?sni=<VPS_IP>&pinSHA256=<URL编码Base64指纹>&congestion_control=bbr&udp_relay_mode=native&zero_rtt_handshake=0&alpn=h3#<节点名>
  ```
- **约束**：本客户端严格拒绝 `insecure=1`、非 `bbr` 拥塞控制、启用 `0-RTT` 或非 `h3` ALPN 的 TUIC 配置。

### 7.4 通用客户端约束
- `NodeProfile.Server` 必须为公网 **IPv4** 地址（不支持仅 IPv6 地址或域名作为节点入口；VPS 的公网 IPv6 会通过出口预检自动发现并开启双栈出站）。
- 同一 IP 下保存多个协议档案时，客户端会按 `TransportCandidatePolicy` 在连接失败时自动同 IP 回退，不会私自切换到其他 VPS。
