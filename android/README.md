# 汐屿 Android 1.4.0 Beta 2

[简体中文首页](../README.md) · [English](../README.en.md) · [下载 APK](https://github.com/2356360027/TideIsle/releases/download/v1.4.0/TideIsle-1.4.0-beta2-arm64.apk) · [校验值](https://github.com/2356360027/TideIsle/releases/download/v1.4.0/SHA256SUMS.txt) · [实测报告](ROUTING.md)

## 首次连接

1. 下载上方 APK。核对文件名和 SHA-256 后打开安装。如系统提示，可仅为本次打开文件的应用允许安装，完成后关闭该权限。签名冲突时先保管好原始节点，卸载会清除已保存的数据。
2. 准备自己的节点。点「导入节点链接」，粘贴受信任的汐屿 IPv4 VLESS REALITY、Hysteria2 或 TUIC 链接，导入后清理剪贴板。已有加密 .tide 文件也可以配合单独传递的导入码使用。请勿公开文件、链接或导入码。
3. 如希望国内网站直连，在「连接」页打开「智能分流」，默认关闭。变更前先断开。局域网 IPv4 地址在两种模式下均按直连处理。
4. 点「一键连接」，确认 Android VPN 授权。允许通知后可在通知栏查看速率和断开。检测到异常时先看「一键诊断」。应用仅支持 IPv4，不提供断开后的流量阻断保证。
5. 断开后点「切换或新增」管理最多五个节点。手机端需要已有节点，无法直接部署服务器。

节点保存在本机，密钥由 Android Keystore 保护。出口检测会向 ipify 和 Amazon 发送请求，服务可看到出口地址。分享诊断信息前请隐藏地址和凭据。

适用于 Android 10 及以上的 ARM64 手机。使用原生 Java、Android Keystore、系统文件选择器和 VpnService，目标 API 35。支持直接导入汐屿分享链接或 Windows 加密文件，可切换 5 个节点位。应用不带服务器账号、测试凭据或默认节点。

## Windows 本地构建

在新目录用 PowerShell 7，准备 JDK 17 或更新版并将 java、javac、keytool 加入 PATH。先阅读并接受 [Android SDK 条款](https://developer.android.com/studio/terms)。在项目根目录依次执行

~~~powershell
./android/Prepare.ps1
./android/Build.ps1
~~~

Prepare 只使用项目内 bin，校验 SDK Platform 35、Build Tools 35、ARM64 核心和中继库的 SHA-256。Build 使用 aapt2、javac、D8、zipalign 和 apksigner，输出 APK 到 bin。首次构建会生成独立测试签名，密钥与受 Windows 用户保护的口令保留在本机 bin。请妥善保管，不要上传。其他机器生成的签名不能直接覆盖此测试版。

## 离线验证

部分开发测试依赖单独生成的模拟 .tide 和导入码，仓库未附带测试凭据，不能使用真实文件替代。TransferTest.java 仅供桌面 JVM 验证，测试依赖 org.json:json:20250517。test/Build-DeviceCheck.ps1 使用同一份模拟数据构建独立的 app.tideisle.offline 自测包，不申请网络权限，不注册 VPN 服务。自测包包含模拟数据，严禁分发。真机自测覆盖空状态、错误码、导入、Keystore 回读、移除、中继 JNI 和本机核心 check。测试不会启动实际隧道。

## 组件

- [sing-box 1.14.12](https://github.com/SagerNet/sing-box/releases/tag/v1.14.12) 使用上游 Android ARM64 可执行文件，见 [许可证](SING-BOX-LICENSE.txt)。
- [hevtunnel 1.0.1](https://central.sonatype.com/artifact/com.zaneschepke/hevtunnel/1.0.1) 使用 AAR 中的 ARM64 原生库，Java 仅声明对应 JNI 接口。
- [sing-box 对应源码](https://github.com/SagerNet/sing-box/tree/v1.14.12) · [GPL v3](GPL-3.0.txt) · [hevtunnel 组件说明](https://central.sonatype.com/artifact/com.zaneschepke/hevtunnel/1.0.1) · [Apache 2.0](APACHE-2.0.txt)
