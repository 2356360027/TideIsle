using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace VpsVpnApp.Core;

public sealed record AdapterAddresses(string Name, IReadOnlyList<IPAddress> Addresses,
    IReadOnlyList<IPAddress> Gateways, IReadOnlyList<IPAddress> DnsServers);

// Another program's global tunnel that is up while this app is asked for TUN mode.
// When another Clash/mihomo-style TUN adapter is active (address 198.18.0.1, DNS and
// gateway 198.18.0.2), Windows keeps taking synthetic 198.18.x.x DNS answers from the
// other adapter, causing TUN connections to fail after passing preflight.
// System proxy mode beside the same adapter connects normally.
public static class TunConflict
{
    // 198.18.0.0/15, the benchmark range Clash/mihomo-based clients use for their tunnel address
    // and synthetic DNS answers. This app's own adapter (198.19.0.1) is in it and is excluded by name.
    public static bool IsSynthetic(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork) return false;
        var bytes = address.GetAddressBytes();
        return bytes[0] == 198 && (bytes[1] & 0xFE) == 18;
    }

    // The name of an adapter that holds a synthetic address and also acts as the system's route
    // or resolver; an address alone (a lab network, an idle adapter) is not a conflict.
    public static string? Find(IEnumerable<AdapterAddresses> upAdapters) => upAdapters
        .Where(adapter => adapter.Name != RuntimeConfigBuilder.TunInterfaceName && adapter.Addresses.Any(IsSynthetic) &&
            (adapter.Gateways.Count > 0 || adapter.DnsServers.Any(IsSynthetic)))
        .Select(adapter => adapter.Name).FirstOrDefault();

    public static string? FindActive()
    {
        try
        {
            return Find(NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up &&
                    adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .Select(adapter =>
                {
                    var properties = adapter.GetIPProperties();
                    return new AdapterAddresses(adapter.Name,
                        properties.UnicastAddresses.Select(x => x.Address).ToArray(),
                        properties.GatewayAddresses.Select(x => x.Address).ToArray(),
                        properties.DnsAddresses.ToArray());
                }).ToArray());
        }
        // An adapter that disappears while it is being read is not a reason to refuse a connection.
        catch (NetworkInformationException) { return null; }
    }

    public static string Describe(string adapter) =>
        $"检测到另一个全局代理网卡“{adapter}”正在运行，它用 198.18.x.x 合成地址接管了系统 DNS。" +
        "两个全局隧道同时开启时域名解析会被对方覆盖，连接后无法上网。" +
        "请先退出该软件或关闭它的 TUN/全局模式再连接；也可以把本程序切换到“系统代理模式”，该模式可以与它同时使用。";
}
