using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace VpsVpnApp.Core;

public static class NetworkTuning
{
    public const string ConnectTimeout = "5s";
    public const string HysteriaHandshakeTimeout = "10s";
    // How long a Hysteria2 connection stays on one of NodeProfile.HopPorts (the core's default).
    public const string HysteriaHopInterval = "30s";
    public const string TcpKeepAlive = "15s";
    public const string TcpKeepAliveInterval = "5s";
    public const string UdpTimeout = "5m";
    public const string FakeIpV4 = "198.19.128.0/17";
    public const string FakeIpV6 = "fc00::/18";
    public const string FakeIpTag = "fakeip";
    public const string RemoteDnsTag = "remote-dns";
    public const string Ipv6OnlyProbeRegex = @"^(?:ipv6|v6|6|api6)\.";
    public const string CnDnsTag = "cn-dns";
    public const string CnDnsServer = "223.5.5.5";
    public const string CnDnsBackupTag = "cn-dns-backup";
    public const string CnDnsBackupServer = "120.53.53.53";
    public const int MultiplexPort = 8443;
    // Not smux: sing-mux runs smux v1, which has no per-stream flow control. One stream whose
    // reader pauses (a paused video, a busy app) fills the session's shared receive buffer and
    // freezes every stream on that TCP connection; server BBR then reads the stall as path
    // capacity and needs 20+ s to ramp back. On 2026-09-20, beside one paused stream on a single
    // session, a second download got 0 bytes in 20 s over smux and 39 Mbps over h2mux, whose
    // HTTP/2 windows are per stream. The server's multiplex inbound accepts either protocol.
    public const string MultiplexProtocol = "h2mux";
    public const int MuxMaxConnections = 8;

    // sing-mux keeps every session until its TCP connection dies and never replaces a slow one.
    // On 2026-09-22 the live core had opened all 8 sessions in its first 4 s and would carry the
    // whole PC on them for up to 22 h; this path throttles single TCP flows at random and the
    // throttling sticks, and a session that finally died took 13-93 app connections with it.
    // Two identical pools behind a selector let MuxPoolSwitcher move new connections to a fresh
    // pool when the active one has gone slow, while existing connections finish on the old one.
    // The selector keeps the `usa-vps` tag for route.final and DNS.
    public const string ExitTag = "usa-vps";
    public const string MuxPoolA = "usa-vps-a";
    public const string MuxPoolB = "usa-vps-b";
    // Connections left on the old pool that move no bytes for this long are closed, so their
    // apps reconnect through the active pool.
    public static readonly TimeSpan MuxIdleClose = TimeSpan.FromSeconds(60);

    // Same credentials, matching server multiplex listener. Does not probe the
    // network; the GUI only applies this after the port accepts a TCP connect.
    public static NodeProfile PreferMultiplex(NodeProfile node) =>
        !node.IsVless || node.Multiplex ? node : node with { Port = MultiplexPort, Multiplex = true };

    public static async Task<bool> PortReachableAsync(string host, int port, TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        using var client = new TcpClient();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        try
        {
            await client.ConnectAsync(host, port, deadline.Token);
            return true;
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return false;
        }
    }

    // Select only a server-supported profile. Existing profiles keep Vision;
    // a multiplex profile must point at its matching authenticated listener.
    public static void SetTransport(JsonObject outbound, bool multiplex)
    {
        if (multiplex)
        {
            outbound.Remove("flow");
            outbound.Remove("packet_encoding");
            outbound["multiplex"] = new JsonObject
            {
                ["enabled"] = true, ["protocol"] = MultiplexProtocol, ["max_connections"] = MuxMaxConnections,
                ["min_streams"] = 1, ["padding"] = true
            };
        }
        else
        {
            outbound.Remove("multiplex");
            outbound["flow"] = "xtls-rprx-vision";
            outbound["packet_encoding"] = "xudp";
        }
    }

    // These settings affect real traffic, not the displayed latency result.
    public static void Apply(JsonObject root, string cachePath) => Apply(root, cachePath, enableIpv6: null);

    public static void Apply(JsonObject root, string cachePath, bool? enableIpv6, bool smartRouting = true)
    {
        CollapseMuxPools(root);
        var vless = root["outbounds"]?.AsArray().FirstOrDefault(x => x?["type"]?.GetValue<string>() == "vless")?.AsObject();
        if (vless is not null)
        {
            // `network` selects allowed application traffic, NOT the VLESS transport.
            // Omitting it permits TCP and XUDP over the same encrypted REALITY link.
            vless.Remove("network");
            if ((bool?)vless["multiplex"]?["enabled"] == true)
            {
                vless.Remove("flow");
                vless.Remove("packet_encoding");
            }
            else vless["packet_encoding"] = "xudp";
            vless["connect_timeout"] = ConnectTimeout;
            vless["tcp_fast_open"] = true;
            vless["tcp_keep_alive"] = TcpKeepAlive;
            vless["tcp_keep_alive_interval"] = TcpKeepAliveInterval;
            vless["udp_fragment"] = true;
        }

        var primary = root["outbounds"]?.AsArray().FirstOrDefault(x => (string?)x?["tag"] == ExitTag)?.AsObject();
        // Opening a UDP socket and authenticating over QUIC have independent budgets.
        if ((string?)primary?["type"] is "hysteria2" or "tuic")
        {
            primary["connect_timeout"] = ConnectTimeout;
            if (primary["tls"] is JsonObject tls) tls["handshake_timeout"] = HysteriaHandshakeTimeout;
        }

        if (root["inbounds"] is JsonArray inbounds)
        {
            foreach (var inbound in inbounds)
            {
                var obj = inbound?.AsObject();
                if ((string?)obj?["type"] is "tun" or "mixed") obj!["udp_timeout"] = UdpTimeout;
            }
        }

        if (root["dns"] is not JsonObject dns) { ExpandMuxPools(root); return; }
        var dualStack = enableIpv6 ?? ((string?)dns["strategy"] == "prefer_ipv4");
        dns["strategy"] = dualStack ? "prefer_ipv4" : "ipv4_only";
        dns["timeout"] = "3s";
        dns["cache_capacity"] = 8192;
        dns["disable_cache"] = false;
        dns["disable_expire"] = false;
        // Preserve authoritative TTLs. Briefly serve stale answers while sing-box
        // refreshes them in the background, rather than blocking on a US DNS RTT.
        dns["optimistic"] = new JsonObject { ["enabled"] = true, ["timeout"] = "5m" };

        var tun = HasTun(root);
        ApplyFakeIp(dns, tun, dualStack);
        ApplyIpVersionPolicy(root, dns, dualStack);
        ApplyLocalhostDns(dns, dualStack);
        ApplyPrivateDirectRouting(root);
        if (smartRouting) ApplyChinaRouting(root, dns, dualStack);
        else RemoveChinaRouting(root, dns);
        // TUIC uses native UDP relay; do not inherit the legacy browser QUIC block
        // intended for the older transports when migrating a TUN template to TUIC.
        ApplyQuicFallback(root, tun && (string?)primary?["type"] != "tuic");

        var experimental = root["experimental"] as JsonObject;
        if (experimental is null) root["experimental"] = experimental = new JsonObject();
        var cache = experimental["cache_file"] as JsonObject;
        if (cache is null) experimental["cache_file"] = cache = new JsonObject();
        cache["enabled"] = true;
        cache["path"] = Path.GetFullPath(cachePath);
        cache["store_dns"] = true;
        cache["store_fakeip"] = tun;
        // Separate entries when the exit or DNS policy changes; never put node
        // credentials or raw DNS configuration into the on-disk namespace name.
        var identity = $"{primary?["server"]}:{primary?["server_port"]}|{dns.ToJsonString()}";
        cache["cache_id"] = "dns-v1-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity)))[..24];
        ExpandMuxPools(root);
    }

    public static bool HasMuxPools(JsonObject root) => FindPoolSelector(root) is not null;

    // Undo ExpandMuxPools so a generated config can be rebuilt, or switched back to Vision,
    // from itself. Pool A becomes the single exit again, in place.
    public static void CollapseMuxPools(JsonObject root)
    {
        RemoveWarmRouting(root);
        if (root["outbounds"] is not JsonArray outbounds || FindPoolSelector(root) is not { } selector) return;
        outbounds.Remove(selector);
        for (var i = outbounds.Count - 1; i >= 0; i--)
        {
            var tag = (string?)outbounds[i]?["tag"];
            if (tag == MuxPoolB) outbounds.RemoveAt(i);
            else if (tag == MuxPoolA) outbounds[i]!["tag"] = ExitTag;
        }
    }

    private static void ExpandMuxPools(JsonObject root)
    {
        if (root["outbounds"] is not JsonArray outbounds || FindPoolSelector(root) is not null) return;
        var index = outbounds.ToList().FindIndex(x => (string?)x?["type"] == "vless" && (string?)x?["tag"] == ExitTag);
        if (index < 0 || (bool?)outbounds[index]!["multiplex"]?["enabled"] != true) return;
        var poolA = outbounds[index]!.AsObject();
        poolA["tag"] = MuxPoolA;
        var poolB = poolA.DeepClone().AsObject();
        poolB["tag"] = MuxPoolB;
        outbounds.Insert(index + 1, poolB);
        outbounds.Insert(index + 2, new JsonObject
        {
            ["type"] = "selector", ["tag"] = ExitTag, ["outbounds"] = new JsonArray(MuxPoolA, MuxPoolB),
            ["default"] = MuxPoolA, ["interrupt_exist_connections"] = false
        });
    }

    private static JsonNode? FindPoolSelector(JsonObject root) =>
        root["outbounds"] is JsonArray outbounds
            ? outbounds.FirstOrDefault(x => (string?)x?["type"] == "selector" && (string?)x?["tag"] == ExitTag &&
                x?["outbounds"] is JsonArray members && members.Select(m => (string?)m).SequenceEqual([MuxPoolA, MuxPoolB]))
            : null;

    public static string WarmInboundTag(string pool) => "warm-" + pool;

    // What MuxPoolSwitcher needs from the core: the loopback control API (a new secret for every
    // core start) and one loopback proxy per pool, routed to that pool only, through which it
    // opens and measures a pool's sessions.
    public static void EnableMuxPools(JsonObject root, MuxControl control)
    {
        var experimental = root["experimental"] as JsonObject;
        if (experimental is null) root["experimental"] = experimental = new JsonObject();
        experimental["clash_api"] = new JsonObject
        {
            ["external_controller"] = "127.0.0.1:" + control.ApiPort, ["secret"] = control.Secret
        };
        RemoveWarmRouting(root);
        var inbounds = root["inbounds"] as JsonArray ?? new JsonArray();
        if (root["inbounds"] is null) root["inbounds"] = inbounds;
        var route = root["route"] as JsonObject ?? new JsonObject();
        if (root["route"] is null) root["route"] = route;
        var rules = route["rules"] as JsonArray ?? new JsonArray();
        if (route["rules"] is null) route["rules"] = rules;
        var insertAt = rules.Count > 0 && (string?)rules[0]?["action"] == "hijack-dns" ? 1 : 0;
        foreach (var pool in new[] { MuxPoolB, MuxPoolA })
        {
            inbounds.Add(new JsonObject
            {
                ["type"] = "mixed", ["tag"] = WarmInboundTag(pool), ["listen"] = "127.0.0.1", ["listen_port"] = control.WarmPort(pool)
            });
            rules.Insert(insertAt, new JsonObject
            {
                ["inbound"] = new JsonArray(WarmInboundTag(pool)), ["action"] = "route", ["outbound"] = pool
            });
        }
    }

    private static void RemoveWarmRouting(JsonObject root)
    {
        static bool IsWarm(string? tag) => tag == WarmInboundTag(MuxPoolA) || tag == WarmInboundTag(MuxPoolB);
        if (root["inbounds"] is JsonArray inbounds)
            for (var i = inbounds.Count - 1; i >= 0; i--)
                if (IsWarm((string?)inbounds[i]?["tag"])) inbounds.RemoveAt(i);
        if (root["route"]?["rules"] is JsonArray rules)
            for (var i = rules.Count - 1; i >= 0; i--)
                if (rules[i]?["inbound"] is JsonArray tags && tags.Any(t => IsWarm((string?)t))) rules.RemoveAt(i);
    }

    public static bool HasTun(JsonObject root) =>
        root["inbounds"]?.AsArray().Any(x => (string?)x?["type"] == "tun") == true;

    // TUN-only: answer A/AAAA records locally so apps start connecting without waiting
    // for a US DNS round trip. Proxy mode must not use FakeIP, because apps that
    // skip the system proxy would try to reach the synthetic addresses directly.
    private static void ApplyFakeIp(JsonObject dns, bool tun, bool dualStack)
    {
        var servers = dns["servers"] as JsonArray ?? new JsonArray();
        if (dns["servers"] is null) dns["servers"] = servers;
        for (var i = servers.Count - 1; i >= 0; i--)
            if ((string?)servers[i]?["type"] == "fakeip" || (string?)servers[i]?["tag"] == FakeIpTag)
                servers.RemoveAt(i);

        var rules = dns["rules"] as JsonArray ?? new JsonArray();
        if (dns["rules"] is null) dns["rules"] = rules;
        for (var i = rules.Count - 1; i >= 0; i--)
            if ((string?)rules[i]?["server"] == FakeIpTag || IsIpv6OnlyProbeDnsRule(rules[i]?.AsObject()))
                rules.RemoveAt(i);

        if (!tun)
        {
            if (rules.Count == 0) dns.Remove("rules");
            return;
        }

        var fakeServer = new JsonObject
        {
            ["type"] = "fakeip", ["tag"] = FakeIpTag, ["inet4_range"] = FakeIpV4
        };
        if (dualStack) fakeServer["inet6_range"] = FakeIpV6;
        servers.Add(fakeServer);
        rules.Insert(0, new JsonObject
        {
            ["query_type"] = dualStack ? new JsonArray("A", "AAAA") : new JsonArray("A"),
            ["action"] = "route",
            ["server"] = FakeIpTag
        });
        if (!dualStack)
        {
            // On an IPv4-only exit, IPv6-only probe domains (ipv6.icanhazip.com, api6.ipify.org, etc.)
            // have no A records. Routing them to real encrypted DNS returns an authentic empty NOERROR
            // instead of a synthetic FakeIPv4, preventing doomed TCP dials to the VPS.
            rules.Insert(0, new JsonObject
            {
                ["domain_regex"] = new JsonArray(Ipv6OnlyProbeRegex),
                ["action"] = "route",
                ["server"] = RemoteDnsTag
            });
        }
    }

    // When the VPS exit is IPv4-only, answer AAAA locally with NOERROR (0 records) and reject IPv6
    // flows before they reach the tunnel. When dual-stack is verified, permit both AAAA and IPv6.
    // Note: IPv6-only probe domain rejections are placed after geosite-cn inside ApplyChinaRouting
    // so domestic domains starting with "6." / "v6." (e.g. 6.cn) are never falsely rejected.
    private static void ApplyIpVersionPolicy(JsonObject root, JsonObject dns, bool dualStack)
    {
        var dnsRules = dns["rules"] as JsonArray ?? new JsonArray();
        if (dns["rules"] is null) dns["rules"] = dnsRules;
        for (var i = dnsRules.Count - 1; i >= 0; i--)
            if (IsAaaaRule(dnsRules[i]?.AsObject()))
                dnsRules.RemoveAt(i);
        if (!dualStack)
        {
            // "No IPv6 address" (NOERROR, no records), answered here. A reject replies REFUSED, and
            // Windows then asks every other DNS server it knows, which strict_route blocks: on
            // 2026-09-23 `Resolve-DnsName -Type AAAA` took 12 s. Browsers were unaffected, but any
            // program that asks for IPv6 addresses itself waited that long.
            dnsRules.Insert(0, new JsonObject
            {
                ["query_type"] = new JsonArray("AAAA"),
                ["action"] = "predefined",
                ["rcode"] = "NOERROR"
            });
        }
        else if (dnsRules.Count == 0)
        {
            dns.Remove("rules");
        }

        if (root["route"] is not JsonObject route) return;
        var rules = route["rules"] as JsonArray ?? new JsonArray();
        if (route["rules"] is null) route["rules"] = rules;
        for (var i = rules.Count - 1; i >= 0; i--)
        {
            var rule = rules[i]?.AsObject();
            if ((string?)rule?["action"] != "reject") continue;
            if ((int?)rule["ip_version"] == 6 || IsMsftIpv6Probe(rule)) rules.RemoveAt(i);
        }
        if (dualStack) return;
        var insertAt = LeadingPreambleCount(rules);
        rules.Insert(insertAt, new JsonObject { ["ip_version"] = 6, ["action"] = "reject" });
    }

    // Answer `localhost` directly as loopback so TUN FakeIP never synthesizes a 198.19.x.x address
    // for local developer servers or IPC, and Proxy mode never sends `localhost` to remote DNS.
    private static void ApplyLocalhostDns(JsonObject dns, bool dualStack)
    {
        var dnsRules = dns["rules"] as JsonArray ?? new JsonArray();
        if (dns["rules"] is null) dns["rules"] = dnsRules;
        for (var i = dnsRules.Count - 1; i >= 0; i--)
            if (IsLocalhostDnsRule(dnsRules[i]?.AsObject()))
                dnsRules.RemoveAt(i);
        var answers = dualStack
            ? new JsonArray("localhost. 300 IN A 127.0.0.1", "localhost. 300 IN AAAA ::1")
            : new JsonArray("localhost. 300 IN A 127.0.0.1");
        var insertAt = dnsRules.Count > 0 && IsAaaaRule(dnsRules[0]?.AsObject()) ? 1 : 0;
        dnsRules.Insert(insertAt, new JsonObject
        {
            ["domain"] = new JsonArray("localhost"),
            ["action"] = "predefined",
            ["answer"] = answers
        });
    }

    // Route loopback (127.0.0.0/8, ::1), RFC1918 LAN, link-local, CGNAT (100.64.0.0/10),
    // multicast/broadcast and local mDNS hostnames directly, never through the US VPS.
    // Replaces the legacy narrow 10/172.16/192.168-only rule that let 127.0.0.1 reach the VPS.
    private static void ApplyPrivateDirectRouting(JsonObject root)
    {
        var directTag = FindDirectTag(root);
        if (directTag is null || root["route"] is not JsonObject route) return;
        var rules = route["rules"] as JsonArray ?? new JsonArray();
        if (route["rules"] is null) route["rules"] = rules;
        for (var i = rules.Count - 1; i >= 0; i--)
        {
            var rule = rules[i]?.AsObject();
            if (IsPrivateDirectRule(rule) || IsLegacyLanRule(rule))
                rules.RemoveAt(i);
        }
        var insertAt = LeadingPreambleCount(rules);
        rules.Insert(insertAt, new JsonObject
        {
            ["ip_is_private"] = true, ["action"] = "route", ["outbound"] = directTag
        });
        rules.Insert(insertAt + 1, new JsonObject
        {
            ["ip_cidr"] = new JsonArray("100.64.0.0/10", "224.0.0.0/4", "255.255.255.255/32", "ff00::/8"),
            ["action"] = "route", ["outbound"] = directTag
        });
        rules.Insert(insertAt + 2, new JsonObject
        {
            ["domain"] = new JsonArray("localhost"),
            ["domain_suffix"] = new JsonArray(".local", ".lan", ".home.arpa"),
            ["action"] = "route", ["outbound"] = directTag
        });
    }

    // Domestic mainland domains and IPv4/IPv6 blocks go direct with encrypted domestic DoH so Chinese
    // apps/websites never detour through the US VPS (avoiding ~360 ms round trips and TCP blocks
    // on the VPS -> China return leg). Known overseas domains (geosite-noncn) keep 0ms FakeIP speed
    // and never fall into geoip-cn even when cached/Anycast/poisoned to a CN IP. Unknown long-tail
    // domains resolve via encrypted remote-dns (zero domestic DNS leak) so geoip-cn can accurately
    // catch unlisted Chinese sites/apps (e.g. imeitools.com, niche domestic APIs).
    private static void ApplyChinaRouting(JsonObject root, JsonObject dns, bool dualStack)
    {
        RemoveChinaRouting(root, dns);
        var directOutbound = root["outbounds"]?.AsArray()
            .FirstOrDefault(x => (string?)x?["type"] == "direct")?.AsObject();
        if (directOutbound is null || root["route"] is not JsonObject route) return;
        var directTag = (string?)directOutbound["tag"];
        if (string.IsNullOrWhiteSpace(directTag)) throw new InvalidDataException("本地直连出站缺少 tag。");

        var (geositePath, geositeNonCnPath, geoipPath) = ChinaRuleSets.EnsureExtracted();
        var strategy = dualStack ? "prefer_ipv4" : "ipv4_only";
        // Domestic route rules resolve via dns.rules (evaluate + sinkhole/outage fallback) before dialing.
        // Point directOutbound's fallback resolver at DNSPod so even unresolved direct dials avoid AliDNS 0.0.0.0 sinkholes.
        directOutbound["domain_resolver"] = new JsonObject
        {
            ["server"] = CnDnsBackupTag, ["strategy"] = strategy
        };

        var servers = dns["servers"] as JsonArray ?? new JsonArray();
        if (dns["servers"] is null) dns["servers"] = servers;
        var serverInsertAt = Math.Min(1, servers.Count);
        servers.Insert(serverInsertAt, new JsonObject
        {
            ["type"] = "https", ["tag"] = CnDnsTag, ["server"] = CnDnsServer, ["server_port"] = 443,
            ["path"] = "/dns-query", ["tls"] = new JsonObject { ["enabled"] = true }
        });
        servers.Insert(serverInsertAt + 1, new JsonObject
        {
            ["type"] = "https", ["tag"] = CnDnsBackupTag, ["server"] = CnDnsBackupServer, ["server_port"] = 443,
            ["path"] = "/dns-query", ["tls"] = new JsonObject { ["enabled"] = true }
        });

        var dnsRules = dns["rules"] as JsonArray ?? new JsonArray();
        if (dns["rules"] is null) dns["rules"] = dnsRules;
        var dnsRuleInsertAt = 0;
        while (dnsRuleInsertAt < dnsRules.Count &&
               (IsAaaaRule(dnsRules[dnsRuleInsertAt]?.AsObject()) || IsLocalhostDnsRule(dnsRules[dnsRuleInsertAt]?.AsObject())))
            dnsRuleInsertAt++;
        // Primary domestic lookup uses fast AliDNS DoH via sing-box 1.14 `evaluate`. If AliDNS
        // sinkholes a legitimate domain to 0.0.0.0 / :: / loopback (e.g. www.16688.com.cn) or
        // returns SERVFAIL/REFUSED/NXDOMAIN, re-evaluate via encrypted Tencent DNSPod DoH; if
        // both domestic resolvers sinkhole it, fall back to encrypted remote-dns; if AliDNS is
        // unreachable (no evaluated response), the trailing geosite-cn rule fails over to DNSPod.
        static JsonArray SinkholeCidrs() => new("0.0.0.0/32", "127.0.0.0/8", "::/128", "::1/128");
        var cnDnsRules = new JsonObject[]
        {
            new()
            {
                ["rule_set"] = new JsonArray(ChinaRuleSets.GeositeCnTag),
                ["action"] = "evaluate",
                ["server"] = CnDnsTag
            },
            new()
            {
                ["match_response"] = true,
                ["ip_cidr"] = SinkholeCidrs(),
                ["action"] = "evaluate",
                ["server"] = CnDnsBackupTag
            },
            new()
            {
                ["match_response"] = true,
                ["response_rcode"] = "SERVFAIL",
                ["action"] = "evaluate",
                ["server"] = CnDnsBackupTag
            },
            new()
            {
                ["match_response"] = true,
                ["response_rcode"] = "REFUSED",
                ["action"] = "evaluate",
                ["server"] = CnDnsBackupTag
            },
            new()
            {
                ["match_response"] = true,
                ["response_rcode"] = "NXDOMAIN",
                ["action"] = "evaluate",
                ["server"] = CnDnsBackupTag
            },
            new()
            {
                ["match_response"] = true,
                ["ip_cidr"] = SinkholeCidrs(),
                ["action"] = "route",
                ["server"] = RemoteDnsTag
            },
            new()
            {
                ["match_response"] = true,
                ["action"] = "respond"
            },
            new()
            {
                ["rule_set"] = new JsonArray(ChinaRuleSets.GeositeCnTag),
                ["action"] = "route",
                ["server"] = CnDnsBackupTag
            }
        };
        for (var i = 0; i < cnDnsRules.Length; i++)
            dnsRules.Insert(dnsRuleInsertAt + i, cnDnsRules[i]);

        var ruleSets = route["rule_set"] as JsonArray ?? new JsonArray();
        if (route["rule_set"] is null) route["rule_set"] = ruleSets;
        ruleSets.Add(new JsonObject
        {
            ["type"] = "local", ["tag"] = ChinaRuleSets.GeositeCnTag,
            ["format"] = "binary", ["path"] = geositePath
        });
        ruleSets.Add(new JsonObject
        {
            ["type"] = "local", ["tag"] = ChinaRuleSets.GeositeNonCnTag,
            ["format"] = "binary", ["path"] = geositeNonCnPath
        });
        ruleSets.Add(new JsonObject
        {
            ["type"] = "local", ["tag"] = ChinaRuleSets.GeoipCnTag,
            ["format"] = "binary", ["path"] = geoipPath
        });

        var routeRules = route["rules"] as JsonArray ?? new JsonArray();
        if (route["rules"] is null) route["rules"] = routeRules;
        // Sniff HTTP/TLS/QUIC across all ports (private/LAN already bypassed above, so local DB/SSH
        // never pay sniff latency, while non-standard app ports 8080/8443/465/993/5222 get SNI routing).
        routeRules.Add(new JsonObject
        {
            ["action"] = "sniff",
            ["sniffer"] = new JsonArray("http", "tls", "quic"),
            ["timeout"] = "100ms"
        });
        // Resolve geosite-cn through dns.rules (omitting `server`) so Proxy-mode domain dials also
        // benefit from the AliDNS -> DNSPod sinkhole/outage fallback chain instead of bypassing dns.rules.
        routeRules.Add(new JsonObject
        {
            ["rule_set"] = new JsonArray(ChinaRuleSets.GeositeCnTag),
            ["action"] = "resolve",
            ["strategy"] = strategy
        });
        routeRules.Add(new JsonObject
        {
            ["rule_set"] = new JsonArray(ChinaRuleSets.GeositeCnTag),
            ["action"] = "route", ["outbound"] = directTag
        });
        if (!dualStack)
        {
            routeRules.Add(new JsonObject
            {
                ["domain"] = new JsonArray("ipv6.msftconnecttest.com", "ipv6.msftncsi.com"),
                ["domain_regex"] = new JsonArray(Ipv6OnlyProbeRegex),
                ["action"] = "reject"
            });
        }
        // Resolve only unknown domains (neither geosite-cn nor geosite-noncn) via encrypted remote-dns
        // so geoip-cn can direct unlisted China-hosted sites/apps without leaking domains to CN DNS
        // or adding any lookup latency to known overseas domains.
        routeRules.Add(new JsonObject
        {
            ["rule_set"] = new JsonArray(ChinaRuleSets.GeositeNonCnTag),
            ["invert"] = true,
            ["action"] = "resolve",
            ["server"] = RemoteDnsTag,
            ["strategy"] = strategy
        });
        routeRules.Add(new JsonObject
        {
            ["type"] = "logical",
            ["mode"] = "and",
            ["rules"] = new JsonArray(
                new JsonObject { ["rule_set"] = new JsonArray(ChinaRuleSets.GeositeNonCnTag), ["invert"] = true },
                new JsonObject { ["rule_set"] = new JsonArray(ChinaRuleSets.GeoipCnTag) }),
            ["action"] = "route", ["outbound"] = directTag
        });
    }

    public static void StripTemplateLocalState(JsonObject root)
    {
        ArgumentNullException.ThrowIfNull(root);
        if (root["experimental"] is JsonObject experimental)
        {
            experimental.Remove("clash_api");
            experimental.Remove("cache_file");
        }
        RemoveChinaRouting(root, root["dns"] as JsonObject);
    }

    private static void RemoveChinaRouting(JsonObject root, JsonObject? dns)
    {
        if (root["outbounds"] is JsonArray outbounds)
        {
            foreach (var outbound in outbounds)
                if ((string?)outbound?["type"] == "direct" &&
                    (string?)outbound?["domain_resolver"]?["server"] is CnDnsTag or CnDnsBackupTag)
                    outbound!.AsObject().Remove("domain_resolver");
        }
        if (dns is not null)
        {
            if (dns["servers"] is JsonArray servers)
                for (var i = servers.Count - 1; i >= 0; i--)
                    if ((string?)servers[i]?["tag"] is CnDnsTag or CnDnsBackupTag)
                        servers.RemoveAt(i);
            if (dns["rules"] is JsonArray dnsRules)
            {
                for (var i = dnsRules.Count - 1; i >= 0; i--)
                    if ((string?)dnsRules[i]?["server"] is CnDnsTag or CnDnsBackupTag ||
                        (bool?)dnsRules[i]?["match_response"] == true ||
                        IsChinaRuleSetEntry(dnsRules[i]?.AsObject()))
                        dnsRules.RemoveAt(i);
                if (dnsRules.Count == 0) dns.Remove("rules");
            }
        }
        if (root["route"] is JsonObject route)
        {
            if (route["rules"] is JsonArray routeRules)
                for (var i = routeRules.Count - 1; i >= 0; i--)
                    if (IsChinaRuleSetEntry(routeRules[i]?.AsObject()) || IsChinaSniffRule(routeRules[i]?.AsObject()))
                        routeRules.RemoveAt(i);
            if (route["rule_set"] is JsonArray ruleSets)
            {
                for (var i = ruleSets.Count - 1; i >= 0; i--)
                    if ((string?)ruleSets[i]?["tag"] is ChinaRuleSets.GeositeCnTag or ChinaRuleSets.GeositeNonCnTag or ChinaRuleSets.GeoipCnTag)
                        ruleSets.RemoveAt(i);
                if (ruleSets.Count == 0) route.Remove("rule_set");
            }
        }
    }

    // TUN-only: browsers otherwise send QUIC (UDP 443) into the tunnel, where it rides
    // inside the outer TCP link. On this lossy ~180 ms path QUIC's congestion control
    // stacks on TCP retransmits and stalls video/downloads. A local reject makes
    // Chromium and Firefox fall back to HTTP/2 over TCP at once. Placed after domestic
    // bypass rules so domestic HTTP/3 stays native. Proxy mode never carries browser QUIC.
    private static void ApplyQuicFallback(JsonObject root, bool tun)
    {
        if (root["route"] is not JsonObject route || route["rules"] is not JsonArray rules) return;
        for (var i = rules.Count - 1; i >= 0; i--)
            if (IsQuicReject(rules[i]?.AsObject()))
                rules.RemoveAt(i);
        if (!tun) return;
        rules.Add(new JsonObject { ["network"] = "udp", ["port"] = 443, ["action"] = "reject" });
    }

    private static string? FindDirectTag(JsonObject root)
    {
        var direct = root["outbounds"]?.AsArray().FirstOrDefault(x => (string?)x?["type"] == "direct")?.AsObject();
        var tag = (string?)direct?["tag"];
        return string.IsNullOrWhiteSpace(tag) ? null : tag;
    }

    private static int LeadingPreambleCount(JsonArray rules)
    {
        var index = 0;
        while (index < rules.Count &&
               ((string?)rules[index]?["action"] == "hijack-dns" || rules[index]?["inbound"] is not null))
            index++;
        return index;
    }

    private static bool IsChinaRuleSetEntry(JsonObject? rule)
    {
        if (rule is null) return false;
        if (rule["rule_set"] is JsonArray sets &&
            sets.Any(x => (string?)x is ChinaRuleSets.GeositeCnTag or ChinaRuleSets.GeositeNonCnTag or ChinaRuleSets.GeoipCnTag))
            return true;
        if ((string?)rule["type"] == "logical" && rule["rules"] is JsonArray subRules)
            return subRules.Any(sub => IsChinaRuleSetEntry(sub?.AsObject()));
        return false;
    }

    private static bool IsChinaSniffRule(JsonObject? rule) =>
        (string?)rule?["action"] == "sniff";

    private static bool IsPrivateDirectRule(JsonObject? rule)
    {
        if (rule is null || (string?)rule["action"] != "route") return false;
        if ((bool?)rule["ip_is_private"] == true) return true;
        if (rule["ip_cidr"] is JsonArray cidrs &&
            cidrs.Select(x => (string?)x).SequenceEqual(["100.64.0.0/10", "224.0.0.0/4", "255.255.255.255/32", "ff00::/8"]))
            return true;
        return rule["domain"] is JsonArray domains && domains.Select(x => (string?)x).SequenceEqual(["localhost"]) &&
               rule["domain_suffix"] is JsonArray suffixes && suffixes.Select(x => (string?)x).SequenceEqual([".local", ".lan", ".home.arpa"]);
    }

    private static bool IsLegacyLanRule(JsonObject? rule) =>
        (string?)rule?["action"] == "route" &&
        rule!["ip_cidr"] is JsonArray cidrs &&
        cidrs.Select(x => (string?)x).SequenceEqual(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]);

    private static bool IsLocalhostDnsRule(JsonObject? rule) =>
        (string?)rule?["action"] == "predefined" &&
        rule!["domain"] is JsonArray domains &&
        domains.Select(x => (string?)x).SequenceEqual(["localhost"]);

    private static bool IsQuicReject(JsonObject? rule) =>
        (string?)rule?["action"] == "reject" && (string?)rule["network"] == "udp" &&
        rule["port"] is JsonValue port && port.TryGetValue<int>(out var value) && value == 443;

    // This app's AAAA rule, current or from a release that still rejected AAAA.
    private static bool IsAaaaRule(JsonObject? rule) =>
        (string?)rule?["action"] is "reject" or "predefined" &&
        rule!["query_type"] is JsonArray types && types.Any(x => (string?)x == "AAAA");

    private static bool IsIpv6OnlyProbeDnsRule(JsonObject? rule) =>
        (string?)rule?["server"] == RemoteDnsTag &&
        rule!["domain_regex"] is JsonArray patterns && patterns.Any(x => (string?)x == Ipv6OnlyProbeRegex);

    private static bool IsMsftIpv6Probe(JsonObject? rule) =>
        rule?["domain"] is JsonArray domains &&
        domains.Any(x => (string?)x is "ipv6.msftconnecttest.com" or "ipv6.msftncsi.com");
}
