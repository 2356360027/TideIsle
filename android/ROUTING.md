# 智能分流实测 · Android 1.4.0 Beta 2

[中文说明](README.md) · [English](../README.en.md#routing)

在同一台 Android ARM64 手机、同一 Wi-Fi 和同一 VLESS 节点上，先断开 VPN 记录出口，再依次开启、关闭、重新开启智能分流。每轮先断开，切换开关后重新连接，由独立测试应用通过系统当前网络发起新请求。只记录出口是否相同。

| 测试状态 | 国内 2 站 | 海外 4 站 | 手机自身 Wi-Fi 私网地址 TCP 回显 |
| --- | --- | --- | --- |
| VPN 断开 | Wi-Fi | 3 站 Wi-Fi，ipify 未返回 | 通过 |
| 开启分流 | Wi-Fi | VPN | 通过 |
| 关闭分流 | VPN | VPN | 通过 |
| 再次开启 | Wi-Fi | VPN | 通过 |

国内使用 myip.ipip.net、ip.3322.net。海外使用 ipv4.icanhazip.com、ifconfig.me/ip、api.ipify.org、checkip.amazonaws.com。三轮连接的海外出口一致。另有 4.ipw.cn 解析失败、api.ip.sb 返回重定向，均未计入。

## 结论与边界

- Beta 1 的 Android 核心在创建直连出口时可能崩溃，开关两种状态都会触发。Beta 2 更新至 [sing-box 1.14.12](https://github.com/SagerNet/sing-box/blob/v1.14.12/protocol/direct/outbound.go#L94) 后完成上述三轮测试。
- 手机自身的私网地址回显只覆盖本机。有无 VPN 时，默认网关的 80 和 443 端口都未能建立可用连接。仍需一台已知可访问的路由器、NAS 或第二台设备验证跨设备访问。
- 分流依赖域名和 IP 规则，结果仅覆盖本次 IPv4 样本。国内直连服务能看到本地公网出口。应用内出口核验始终经 VPN，判断分流时请分别访问国内、海外站点。
