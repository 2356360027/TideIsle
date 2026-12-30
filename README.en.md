[简体中文](README.md) · **English**

<div align="center">

<img src="./tide.png" width="96" alt="TideIsle island and sunset">

# TideIsle · 汐屿

Run a personal VPN on a server you rent and control.

[Release notes](https://github.com/2356360027/TideIsle/releases/tag/v1.4.0) · [Download Android 1.4.0 Beta 2](https://github.com/2356360027/TideIsle/releases/download/v1.4.0/TideIsle-1.4.0-beta2-arm64.apk) · [Verify SHA-256](https://github.com/2356360027/TideIsle/releases/download/v1.4.0/SHA256SUMS.txt) · [Windows 1.4.0 MSI](https://github.com/2356360027/TideIsle/releases/download/v1.4.0/TideIsle-1.4.0-win-x64.msi) · [Portable ZIP](https://github.com/2356360027/TideIsle/releases/download/v1.4.0/TideIsle-1.4.0-win-x64.zip)

</div>

[Requirements](#requirements) · [Android](#android) · [Routing](#routing) · [Windows](#windows) · [Server setup](#server-setup) · [Troubleshooting](#troubleshooting) · [Privacy](#privacy)

## Requirements

Bring your own compatible VPN profile or rent a Linux VPS with a public IP and administrative SSH access. TideIsle includes no server account or traffic allowance. A dedicated endpoint gives you control over who uses it. IP reputation and speed still depend on the provider and network path.

The app interface is in Chinese. The labels below match the controls on your screen.

## Android

Use an **ARM64 phone running Android 10 or later**. The Android beta connects to an existing node. Server deployment is available on Windows.

1. Download the [signed APK](https://github.com/2356360027/TideIsle/releases/download/v1.4.0/TideIsle-1.4.0-beta2-arm64.apk) and compare its SHA-256 with the [published checksum](https://github.com/2356360027/TideIsle/releases/download/v1.4.0/SHA256SUMS.txt). Open it to install. If prompted, allow the installer for this source temporarily.
2. Tap **导入节点链接** and paste a trusted TideIsle IPv4 VLESS REALITY, Hysteria2 or TUIC link. Clear the clipboard afterwards. You can also import an encrypted `.tide` file with its separate code.
3. Choose **智能分流** if you want split routing. Tap **一键连接** and accept the Android VPN prompt. Allow notifications to see transfer rates and disconnect from the notification shade.
4. Disconnect before changing routing or selecting **切换或新增** to manage up to five profiles.

Beta 2 updates the Android core to sing-box 1.14.12 to fix a startup crash. [Android source and build instructions in Chinese](android/README.md)

## Routing

The Android beta handles IPv4. Split routing is off by default. Reconnect after changing the switch.

| Destination | Split routing on | Split routing off |
| --- | --- | --- |
| Mainland China domain or IP rule match | Direct | VPN |
| Other public destinations | VPN | VPN |
| Private LAN addresses | Direct | Direct |
| Built-in exit check | VPN | VPN |

On one Android phone, two mainland IP check sites and four overseas sites returned the expected exits across three runs with the switch on, off and on again. A TCP echo test to the phone’s own Wi-Fi address passed. The gateway web ports were unavailable even with the VPN disconnected, so access to another LAN device remains unverified. [Test details](android/ROUTING.md)

## Windows

On Windows 10 or 11 x64, download the [MSI](https://github.com/2356360027/TideIsle/releases/download/v1.4.0/TideIsle-1.4.0-win-x64.msi) or [portable ZIP](https://github.com/2356360027/TideIsle/releases/download/v1.4.0/TideIsle-1.4.0-win-x64.zip). These builds are unsigned. Compare the SHA-256 with the [checksum list](https://github.com/2356360027/TideIsle/releases/download/v1.4.0/SHA256SUMS.txt) before installing or extracting into a fresh folder. Exit any other VPN client before connecting. Open TideIsle, import a profile or use the setup wizard for your own VPS. Review the server checks and proposed changes before deploying. System proxy mode covers applications that honor the proxy. TUN mode provides wider coverage.

![Windows setup wizard](welcome.png)

## Server setup

Already have a working node? Import it directly. The Windows dashboard also offers a demo and read-only SSH monitoring.

1. Use an empty Ubuntu or Debian VPS with systemd, a public IPv4 address, x64 or ARM64, and access to package repositories and GitHub. For Docker, allow UDP 24443 in the host and cloud firewall.
2. Open **配置我的服务器**. Enter the IP, SSH port, login and password or private key. Use root or an account with passwordless sudo.
3. Select **Docker 容器部署** and click **检查服务器**. Verify the SSH fingerprint independently through your provider. Stop if it differs or if you find existing services.
4. Review and confirm installation. The wizard installs dependencies, enables Docker and creates a Hysteria2 container. Docker may change firewall rules. After checking the node and exit, TideIsle saves the profile and attempts to connect automatically.
5. If setup fails, check the server before retrying. Partial changes may remain. This flow has passed offline checks only. A live deployment on a fresh VPS is still unverified.

Leave Docker unchecked for the system service option. Follow the ports listed by its preflight. [Illustrated walkthrough in Chinese](windows/SERVER.md)

![Server configuration](setup.png)

## Troubleshooting

- **Cannot connect** — Check normal Internet access first. Run **一键诊断** and verify your profile. Avoid running two VPN clients at once.
- **Unexpected exit** — Close existing connections and test fresh requests to both a mainland and an overseas IP check site. The built-in check always uses the VPN.
- **Update rejected** — Check the CPU architecture and signing identity. Keep your original profile before uninstalling because removal clears saved data.

## Privacy

Android uses the system Keystore to protect local credentials. Exit checks contact ipify and Amazon. Direct destinations see your local public IP. Traffic may resume directly when the VPN disconnects. Keep profile links, import codes and server details out of public issues.

[Android components and licenses](android/README.md#组件) · [Windows privacy notes in Chinese](PRIVACY.md)
