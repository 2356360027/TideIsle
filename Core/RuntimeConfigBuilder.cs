using System.Text.Json.Nodes;

namespace VpsVpnApp.Core;

public static class RuntimeConfigBuilder
{
    public const string TunAddressV4 = "198.19.0.1/30";
    public const string TunAddressV6 = "fdfe:dcba:9876::1/126";
    public const string TunInterfaceName = "PrivateLink";
    // Outer TCP MSS on this path was ~1400. A 1500-byte inner packet plus
    // TLS/mux framing spans multiple segments, so a single loss stalls more data.
    public const int TunMtu = 1280;

    public static JsonObject CreateTun(string server) => CreateTun(server, enableIpv6: false, blockIpv6Leak: false);

    public static JsonObject CreateTun(string server, bool enableIpv6) => CreateTun(server, enableIpv6, blockIpv6Leak: false);

    // When the VPS exit is IPv4-only (`enableIpv6 == false`) but the local Windows host has a
    // public IPv6 route (typical on Chinese home broadband), `blockIpv6Leak == true` attaches an
    // IPv6 address and captures 2000::/3 into TUN so `route.rules` rejects IPv6 locally instead
    // of letting browser DoH/apps bypass TUN over the physical adapter's public IPv6.
    public static JsonObject CreateTun(string server, bool enableIpv6, bool blockIpv6Leak)
    {
        var attachIpv6 = enableIpv6 || blockIpv6Leak;
        var routeAddress = enableIpv6
            ? new JsonArray("0.0.0.0/1", "128.0.0.0/1", "2000::/3", NetworkTuning.FakeIpV6)
            : blockIpv6Leak
                ? new JsonArray("0.0.0.0/1", "128.0.0.0/1", "2000::/3")
                : new JsonArray("0.0.0.0/1", "128.0.0.0/1");
        return new JsonObject
        {
            ["type"] = "tun", ["tag"] = "vpn-tun", ["interface_name"] = TunInterfaceName,
            ["address"] = attachIpv6
                ? new JsonArray(TunAddressV4, TunAddressV6)
                : new JsonArray(TunAddressV4),
            ["mtu"] = TunMtu, ["auto_route"] = true, ["strict_route"] = true,
            ["stack"] = "mixed", ["dns_mode"] = "hijack",
            ["udp_timeout"] = NetworkTuning.UdpTimeout,
            ["route_address"] = routeAddress,
            ["route_exclude_address"] = new JsonArray(
                "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
                server + "/32")
        };
    }

    // The GUI and regression tests use the same migration, including old
    // templates shipped beside the desktop shortcut. Never mutate the template.
    public static JsonObject Build(JsonObject template, NodeProfile? profile, ConnectionMode mode, string cachePath) =>
        Build(template, profile, mode, cachePath, enableIpv6: false, blockIpv6Leak: false);

    public static JsonObject Build(JsonObject template, NodeProfile? profile, ConnectionMode mode, string cachePath, bool enableIpv6) =>
        Build(template, profile, mode, cachePath, enableIpv6, blockIpv6Leak: false);

    public static JsonObject Build(JsonObject template, NodeProfile? profile, ConnectionMode mode, string cachePath, bool enableIpv6, bool blockIpv6Leak, bool smartRouting = true)
    {
        var root = template.DeepClone().AsObject();
        QuicPoolConfig.Collapse(root);
        // A previous runtime config may be the template; Apply splits the pools again.
        NetworkTuning.CollapseMuxPools(root);
        var node = profile ?? NodeProfile.ImportSingBox(root.ToJsonString());
        node.Validate();

        var outbounds = root["outbounds"] as JsonArray ?? throw new InvalidDataException("配置缺少 outbounds。");
        var exitIndex = outbounds.ToList().FindIndex(x => (string?)x?["tag"] == NetworkTuning.ExitTag);
        if (exitIndex < 0) throw new InvalidDataException("配置缺少 usa-vps 出站。");

        // Switching protocols must replace the whole outbound: a VLESS object cannot be turned
        // into Hysteria2 by editing fields (and vice versa), while keeping the same `usa-vps` tag
        // means route.final, DNS detour and the mux-pool logic need no special cases.
        if (!node.IsVless || (string?)outbounds[exitIndex]?["type"] != "vless")
        {
            outbounds[exitIndex] = ConfigFactory.CreateOutbound(node);
        }
        else
        {
            var outbound = outbounds[exitIndex]!.AsObject();
            var tls = outbound["tls"]?.AsObject() ?? throw new InvalidDataException("配置缺少 TLS。");
            var reality = tls["reality"]?.AsObject() ?? throw new InvalidDataException("配置缺少 REALITY。");
            outbound["server"] = node.Server;
            outbound["server_port"] = node.Port;
            outbound["uuid"] = node.Uuid;
            tls["server_name"] = node.ServerName;
            reality["public_key"] = node.PublicKey;
            reality["short_id"] = node.ShortId;
            NetworkTuning.SetTransport(outbound, node.Multiplex);
        }

        var inbounds = new JsonArray(new JsonObject
        {
            ["type"] = "mixed", ["tag"] = "system-proxy",
            ["listen"] = "127.0.0.1", ["listen_port"] = AppPaths.ProxyPort
        });
        // Rebuild instead of inheriting an obsolete 198.18.0.1 address,
        // dns_address or route exclusion from a previous release.
        if (mode == ConnectionMode.Tun) inbounds.Add(CreateTun(node.Server, enableIpv6, blockIpv6Leak));
        root["inbounds"] = inbounds;

        var route = root["route"]?.AsObject() ?? throw new InvalidDataException("配置缺少路由。");
        var rules = route["rules"] as JsonArray ?? new JsonArray();
        if (route["rules"] is null) route["rules"] = rules;
        // Idempotent migration; application DNS must precede LAN rules.
        for (var i = rules.Count - 1; i >= 0; i--)
            if ((string?)rules[i]?["action"] == "hijack-dns" &&
                rules[i]?["port"] is JsonValue port && port.TryGetValue<int>(out var value) && value == 53)
                rules.RemoveAt(i);
        rules.Insert(0, new JsonObject { ["port"] = 53, ["action"] = "hijack-dns" });
        NetworkTuning.Apply(root, cachePath, enableIpv6, smartRouting);
        return root;
    }
}
