using System.Net;
using System.Net.Sockets;
using Renci.SshNet;

namespace VpsVpnApp.Core;

// Only fixed server operations. No editable command field, shell credentials or raw remote logs.
internal sealed class ServerSetup(Func<string, CancellationToken, Task<(bool Ok, string Output)>> execute)
{
    internal const string Discover = """
        set -eu
        test "$(id -u)" = 0 && test -d /run/systemd/system || exit 1
        . /etc/os-release
        case "$ID" in ubuntu|debian) ;; *) exit 1;; esac
        case "$(uname -m)" in x86_64|aarch64|arm64) ;; *) exit 1;; esac
        if test -f /root/privatelink-vless.json; then
            systemctl is-active --quiet sing-box.service || exit 1
            echo installed
            if test -f /root/privatelink-hy2-init.json; then echo udp; fi
            exit 0
        fi
        if test -e /etc/sing-box || test -e /root/privatelink-hy2-init.json || command -v sing-box >/dev/null || systemctl cat sing-box.service >/dev/null 2>&1; then echo conflict; exit 0; fi
        for x in curl openssl python3 nft ss; do command -v "$x" >/dev/null || { echo dependencies; exit 0; }; done
        echo fresh
        if [ -n "$(ss -H -ltn 'sport = :443')" ]; then echo alternate; fi
        awk '/^MemTotal:/ && $2<=524288 {print "small"}' /proc/meminfo
        if [ -z "$(ss -H -lun 'sport = :443')" ]; then
            echo udp
            if nft list tables >/dev/null 2>&1 && awk '$1>20999 || $2<20000 {ok=1} END {exit !ok}' /proc/sys/net/ipv4/ip_local_port_range; then echo hop; fi
        fi
        """;
    private const string Install = "export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l; apt-get update -q && apt-get install -y --no-install-recommends --no-upgrade curl openssl python3 nftables iproute2";
    internal static bool ValidAddress(string host)
    {
        if (!IPAddress.TryParse(host, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() != host) return false;
        var b = ip.GetAddressBytes();
        return b[0] is not (0 or 10 or 127 or >= 224) && !(b[0] == 172 && b[1] is >= 16 and <= 31)
            && !(b[0] == 192 && b[1] == 168) && !(b[0] == 169 && b[1] == 254)
            && !(b[0] == 100 && b[1] is >= 64 and <= 127) && !(b[0] == 198 && b[1] is 18 or 19);
    }

    private static string Bash(string script, string options) =>
        "bash -c '" + SetupRuntime.Script(script).Replace("'", "'\\''") + "' privatelink " + options;

    private async Task<string> Read(string command, string problem, CancellationToken token)
    {
        var result = await execute(command, token);
        if (!result.Ok) throw new SetupIssue(problem);
        return result.Output;
    }

    private async Task<List<NodeProfile>> Metadata(string ip, bool hy, CancellationToken token)
    {
        var path = hy ? "/root/privatelink-hy2-init.json" : "/root/privatelink-vless.json";
        var json = await Read($"p={path}; test -f \"$p\" && test ! -L \"$p\" && test \"$(stat -c %u:%a \"$p\")\" = 0:600 && test \"$(stat -c %s \"$p\")\" -le 65536 && cat -- \"$p\"",
            "服务端节点档案不存在或权限不安全。需要 root 所有、权限 0600 的普通文件。", token);
        List<NodeProfile> nodes;
        try
        {
            nodes = NodeImporterCli.ParseProfiles(json);
            foreach (var n in nodes) n.Validate();
        }
        catch { throw new SetupIssue("无法验证服务端节点档案。没有保存此档案。"); }
        if (nodes.Count == 0 || nodes.Any(n => n.Server != ip || (hy ? !n.IsHysteria2 || n.CertificatePin.Length == 0 : !n.IsVless)))
            throw new SetupIssue("服务端地址、协议或证书指纹不符合预期。");
        return nodes;
    }

    internal async Task<(List<NodeProfile> Nodes, string Note)> Prepare(string ip, Func<string, bool> confirm,
        Action<string> status, Action<bool> writing, CancellationToken token)
    {
        if (!ValidAddress(ip)) throw new SetupIssue("请输入服务器的公网 IPv4 地址。");
        const string unsupported = "请确认使用有 root 权限、运行 systemd 的 Ubuntu 或 Debian 服务器，架构为 x64 或 ARM64。";
        status("检查系统、端口、内存与已有服务…");
        var flags = (await Read(Discover, unsupported, token)).Split(['\r','\n'], StringSplitOptions.RemoveEmptyEntries);
        async Task<bool> Change(string cmd)
        {
            token.ThrowIfCancellationRequested();
            writing(true);
            try
            {
                token.ThrowIfCancellationRequested();
                return (await execute(cmd, CancellationToken.None)).Ok;
            }
            finally { writing(false); }
        }
        if (flags.Contains("dependencies"))
        {
            if (!confirm("服务器缺少部署依赖。允许更新软件包索引并安装缺失的 curl、OpenSSL、Python 3、nftables 和 iproute2 吗？不会清空防火墙。")) throw new OperationCanceledException();
            status("安装服务器依赖，请勿关闭…");
            if (!await Change(Install)) throw new SetupIssue("依赖安装未完成。请检查服务器软件源和磁盘空间后重试。");
            flags = (await Read(Discover, unsupported, token)).Split(['\r','\n'], StringSplitOptions.RemoveEmptyEntries);
        }
        var installed = flags.Contains("installed");
        var udp = flags.Contains("udp");
        var hop = flags.Contains("hop") ? "20000-20999" : "none";
        var note = "";
        if (installed)
        {
            if (!confirm("检测到正在运行的 PrivateLink。只读取该服务器已有的节点并在本机验证，不会重新部署。是否继续？")) throw new OperationCanceledException();
            note = "已复用原服务。";
        }
        else
        {
            if (!flags.Contains("fresh")) throw new SetupIssue("检测到已有服务、残留配置或依赖问题。已停止，不会覆盖原服务。");
            var port = flags.Contains("alternate") ? 9443 : 443;
            var options = $" --server {ip} --vision-port {port} --mux-port 8443" + (flags.Contains("small") ? " --memory-max 256M" : "");
            status($"检查 TCP {port}、8443、服务器出口及 TLS…");
            await Read(Bash("bootstrap", "--preflight" + options),
                $"部署预检失败。请确认 TCP {port} 和 8443 空闲、服务器公网 IPv4 匹配、能访问外网且未安装其他 sing-box。", token);
            var udpPlan = udp ? "UDP 443" + (hop == "none" ? "（固定端口）" : " 和 20000–20999") : "UDP 443 已占用，本次仅部署 TCP";
            token.ThrowIfCancellationRequested();
            if (!confirm($"即将在 {ip} 安装 sing-box 1.14.0 并设为开机启动。\n\nTCP {port} 和 8443\n{udpPlan}\n\n会创建服务账户、证书和节点档案，按需增加 UFW 放行、端口转发和 UDP 缓冲设置。不会更改 SSH。云安全组需放行对应端口。\n\n确认部署吗？")) throw new OperationCanceledException();
            status("安装并校验 VLESS 服务，请勿关闭…");
            if (!await Change(Bash("bootstrap", "--deploy" + options)))
                throw new SetupIssue("VLESS 部署未完成。请检查服务器能否下载官方组件，再重新检查。不会覆盖已有安装。");
            note = $"TCP {port}、8443。";
            if (udp)
            {
                status("配置 Hysteria2 和证书指纹，请勿关闭…");
                udp = await Change(Bash("hy2", $"add --server {ip} --port 443 --hop {hop} --tag init"));
                note += udp ? (hop == "none" ? "UDP 443。" : "UDP 443、20000–20999。") : "UDP 配置失败，仅验证 TCP。";
            }
            else note += "UDP 443 已占用，仅验证 TCP。";
        }
        status("通过加密会话读取节点，不保存服务器登录信息…");
        var nodes = await Metadata(ip, false, token);
        if (udp)
        {
            try { nodes.InsertRange(0, await Metadata(ip, true, token)); }
            catch (SetupIssue) { note += "未能读取 UDP 节点，已跳过。"; }
        }
        return (nodes, note);
    }

    internal async Task<(List<NodeProfile> Nodes,string Note)> Docker(string ip, Func<string,bool> confirm,
        Action<string> status,Action<bool> writing,CancellationToken token)
    {
        if(!ValidAddress(ip))throw new SetupIssue("请输入服务器公网 IPv4。");
        status("检查 Docker、已有服务和 UDP 24443…");
        string flag=(await Read(Bash("docker","check"),"只支持空白 Ubuntu / Debian 或已由汐屿部署的容器。检查 sudo、ss、已有服务及 UDP 24443。",token)).Trim();
        if(flag=="fresh"){
            if(!confirm("仅适用于新服务器。将在 "+ip+" 安装 Docker 和依赖，启用 Docker 服务，下载并校验 sing-box 1.14.0，创建 tideisle-hy2 容器和证书。Docker 可能更改防火墙规则。请先在云防火墙允许 UDP 24443。\n\n出口验证通过后会保存并自动连接，可能切换电脑网络。继续吗？"))throw new OperationCanceledException();
            token.ThrowIfCancellationRequested();
            status("正在安装 Docker 与容器，请勿关闭…");writing(true);
            try{await Read(Bash("docker","deploy"),"容器部署中断。请检查软件源、Docker 和 GitHub 访问。已安装的组件会保留，请勿重复部署。",CancellationToken.None);}
            finally{writing(false);}
        }else if(flag!="existing")throw new SetupIssue("无法识别服务器状态。");
        else if(!confirm("已发现汐屿容器。只读取节点，验证通过后自动连接吗？"))throw new OperationCanceledException();
        token.ThrowIfCancellationRequested();
        var lines=(await Read(Bash("docker","read"),"无法读取容器档案。请检查容器状态和文件权限。",token)).Trim().Split('\n');
        if(lines.Length!=2||!System.Text.RegularExpressions.Regex.IsMatch(lines[0],"^[a-f0-9]{64}$"))
            throw new SetupIssue("容器返回的节点信息不完整。");
        var node=new NodeProfile("我的 Docker 节点",ip,24443,"","tide.internal","","",Protocol:"hysteria2",Password:lines[0],CertificatePin:lines[1]);
        node.Validate();return ([node],"Docker · UDP 24443。");
    }

    internal static async Task<(List<NodeProfile> Nodes, string Note)> Connect(string ip, int port,
        string password, string? keyFile, Func<string, bool> confirm, Action<string> status, Action<bool> writing, CancellationToken token,
        string user="root",bool docker=false)
    {
        if (!ValidAddress(ip) || port is < 1 or > 65535) throw new SetupIssue("请核对 IPv4 地址和 SSH 端口。");
        using var key = keyFile == null ? null : new PrivateKeyFile(keyFile, password.Length == 0 ? null : password);
        using var ssh = key == null ? new SshClient(ip, port, user, password) : new SshClient(ip, port, user, key);
        ssh.ConnectionInfo.Timeout = TimeSpan.FromSeconds(65);
        ssh.KeepAliveInterval = TimeSpan.FromSeconds(20);
        string? approved = null;
        ssh.HostKeyReceived += (_, e) =>
        {
            e.CanTrust = false;
            if (token.IsCancellationRequested) return;
            if (approved == null && confirm($"请与云厂商提供的 SSH 主机指纹核对。无法确认时请取消。\n\n{ip}  ·  {port}\nSHA256:{e.FingerPrintSHA256}\n\n指纹一致，继续登录吗？")) approved = e.FingerPrintSHA256;
            e.CanTrust = !token.IsCancellationRequested && approved == e.FingerPrintSHA256;
        };
        status("连接服务器，等待核对 SSH 主机指纹…");
        await ssh.ConnectAsync(token).ConfigureAwait(false);
        var setup = new ServerSetup(async (command, ct) =>
        {
            if(user!="root") command="sudo -n -- bash -c '" + command.Replace("'", "'\\''") + "'";
            using var cmd = ssh.CreateCommand(command);
            cmd.CommandTimeout = TimeSpan.FromMinutes(12);
            await cmd.ExecuteAsync(ct).ConfigureAwait(false);
            return (cmd.ExitStatus == 0, cmd.ExitStatus == 0 ? cmd.Result : "");
        });
        if(docker)return await setup.Docker(ip,confirm,status,writing,token).ConfigureAwait(false);
        return await setup.Prepare(ip, confirm, status, writing, token).ConfigureAwait(false);
    }
}
