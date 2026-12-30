using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace VpsVpnApp.Core;

public static class CoreReadiness
{
    public static async Task WaitAsync(Func<bool> isRunning, ConnectionMode mode,
        int port = AppPaths.ProxyPort, TimeSpan? timeout = null, CancellationToken cancellationToken = default,
        bool expectIpv6 = false)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout ?? TimeSpan.FromSeconds(8));
        try
        {
            while (true)
            {
                if (!isRunning()) throw new InvalidOperationException("VPN 核心启动后立即退出，请检查运行记录。");
                using var probe = new TcpClient();
                using var attempt = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
                attempt.CancelAfter(TimeSpan.FromMilliseconds(250));
                try
                {
                    await probe.ConnectAsync(IPAddress.Loopback, port, attempt.Token);
                    if (mode == ConnectionMode.Proxy || TunIsReady(expectIpv6)) return;
                }
                catch (SocketException) { }
                catch (OperationCanceledException) when (!deadline.IsCancellationRequested) { }
                await Task.Delay(100, deadline.Token);
            }
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("等待 VPN 本地端口或 TUN 网卡就绪超时。");
        }
    }

    private static bool TunIsReady(bool expectIpv6)
    {
        // Adapter readiness replaces the unconditional four-second delay.
        // The existing system-path exit-IP check still decides connection success.
        var adapter = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(x =>
            x.Name == RuntimeConfigBuilder.TunInterfaceName && x.OperationalStatus == OperationalStatus.Up);
        if (adapter is null) return false;
        var addresses = adapter.GetIPProperties().UnicastAddresses.Select(x => x.Address).ToHashSet();
        if (!addresses.Contains(IPAddress.Parse(RuntimeConfigBuilder.TunAddressV4.Split('/')[0]))) return false;
        return !expectIpv6 || addresses.Contains(IPAddress.Parse(RuntimeConfigBuilder.TunAddressV6.Split('/')[0]));
    }
}
