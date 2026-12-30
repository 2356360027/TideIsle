using System.Net;
using VpsVpnApp.Core;

internal static class TunConflictChecks
{
    // Adapter descriptions only; nothing is read from or changed on this machine except one
    // enumeration of its adapters, whose result is not asserted.
    internal static void RunOffline()
    {
        static IPAddress Ip(string text) => IPAddress.Parse(text);
        var wlan = new AdapterAddresses("WLAN", [Ip("192.168.0.10")], [Ip("192.168.0.1")], [Ip("192.168.0.1")]);
        var vmnet = new AdapterAddresses("VMware Network Adapter VMnet8", [Ip("192.168.67.1")], [], []);
        var otherVpn = new AdapterAddresses("OtherVpnTun", [Ip("198.18.0.1")], [Ip("198.18.0.2")], [Ip("198.18.0.2")]);
        var own = new AdapterAddresses(RuntimeConfigBuilder.TunInterfaceName, [Ip("198.19.0.1")], [], [Ip("198.19.0.2")]);

        Assert(TunConflict.Find([wlan, vmnet]) is null, "Ordinary adapters were reported as another tunnel");
        Assert(TunConflict.Find([wlan, vmnet, otherVpn]) == "OtherVpnTun", "Another program's global tunnel was not detected");
        Assert(TunConflict.Find([wlan, own]) is null, "This app's own adapter was reported as a conflict");
        Assert(TunConflict.Find([otherVpn with { Name = "resolver only", Gateways = [] }]) == "resolver only",
            "A tunnel that only takes over DNS was not detected");
        Assert(TunConflict.Find([otherVpn with { Name = "route only", DnsServers = [Ip("223.5.5.5")] }]) == "route only",
            "A tunnel that only takes the default route was not detected");
        Assert(TunConflict.Find([new AdapterAddresses("lab", [Ip("198.18.5.9")], [], [Ip("192.168.1.1")])]) is null,
            "An adapter that merely has a benchmark-range address was reported");
        Assert(TunConflict.Find([new AdapterAddresses("vpn", [Ip("10.8.0.2")], [Ip("10.8.0.1")], [Ip("10.8.0.1")])]) is null,
            "A VPN without synthetic addresses was reported");

        Assert(TunConflict.IsSynthetic(Ip("198.18.0.0")) && TunConflict.IsSynthetic(Ip("198.19.255.255")) &&
            !TunConflict.IsSynthetic(Ip("198.17.255.255")) && !TunConflict.IsSynthetic(Ip("198.20.0.0")) &&
            !TunConflict.IsSynthetic(Ip("::ffff:198.18.0.1")) && !TunConflict.IsSynthetic(Ip("fd00::1")),
            "The synthetic range is not exactly 198.18.0.0/15");
        var message = TunConflict.Describe("OtherVpnTun");
        Assert(message.Contains("“OtherVpnTun”", StringComparison.Ordinal) && message.Contains("系统代理模式", StringComparison.Ordinal),
            "The message does not name the adapter or the mode that still works");
        _ = TunConflict.FindActive();
        Console.WriteLine("PASS tunnel conflict: other global tunnels by address plus route or resolver, own adapter and plain adapters ignored");
    }

    private static void Assert(bool condition, string message)
    { if (!condition) throw new InvalidOperationException(message); }
}
