using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using VpsVpnApp.Core;

internal static class NetworkChecks
{
    internal static void RunOffline()
    {
        var node = new NodeProfile("test", "203.0.113.42", 443, Guid.Empty.ToString(), "example.com", new string('A', 43), "");
        foreach (var mode in new[] { ConnectionMode.Tun, ConnectionMode.Proxy })
        {
            var root = ConfigFactory.Build(node, mode, new string('x', 32));
            var vless = root["outbounds"]![0]!;
            Assert(vless["network"] is null && (string?)vless["packet_encoding"] == "xudp", "UDP was disabled");
            Assert((string?)vless["flow"] == "xtls-rprx-vision" && (bool)vless["tls"]!["enabled"]!, "TLS/flow changed");
            Assert((string?)vless["connect_timeout"] == NetworkTuning.ConnectTimeout, "Connect timeout lost");
            Assert((string?)vless["tcp_keep_alive"] == NetworkTuning.TcpKeepAlive, "TCP keep-alive lost");
            Assert((string?)vless["tcp_keep_alive_interval"] == NetworkTuning.TcpKeepAliveInterval, "Keep-alive interval lost");
            Assert((bool)vless["udp_fragment"]!, "UDP fragmentation disabled");
            Assert((string?)root["inbounds"]![0]!["udp_timeout"] == NetworkTuning.UdpTimeout, "Proxy UDP timeout lost");
            Assert((string?)root["route"]!["final"] == "usa-vps", "Default exit changed");
            Assert((string?)root["dns"]!["servers"]![0]!["detour"] == "usa-vps", "DNS bypasses tunnel");
            Assert((string?)root["dns"]!["servers"]![0]!["type"] == "https", "DNS is no longer encrypted");
            Assert((bool)root["experimental"]!["cache_file"]!["store_dns"]!, "DNS persistence missing");
            Assert((string?)root["dns"]!["optimistic"]!["timeout"] == "5m", "Wrong stale window");
            if (mode == ConnectionMode.Tun)
            {
                Assert((bool)root["inbounds"]![1]!["strict_route"]!, "Strict TUN routing disabled");
                Assert((int)root["inbounds"]![1]!["mtu"]! == RuntimeConfigBuilder.TunMtu, "TUN MTU not applied");
                Assert((string?)root["inbounds"]![1]!["udp_timeout"] == NetworkTuning.UdpTimeout, "TUN UDP timeout lost");
                AssertFakeIp(root, enabled: true);
            }
            else AssertFakeIp(root, enabled: false);
            AssertIpv4OnlyPolicy(root);
            AssertQuicFallback(root, enabled: mode == ConnectionMode.Tun);
            var original = root.ToJsonString();
            NetworkTuning.Apply(root, Path.Combine(AppPaths.Data, "dns-cache.db"));
            Assert(root.ToJsonString() == original, "Tuning is not idempotent");
            var oldId = (string?)root["experimental"]!["cache_file"]!["cache_id"];
            vless["server"] = "203.0.113.43";
            NetworkTuning.Apply(root, Path.Combine(AppPaths.Data, "dns-cache.db"));
            Assert(oldId != (string?)root["experimental"]!["cache_file"]!["cache_id"], "Node caches not isolated");
            oldId = (string?)root["experimental"]!["cache_file"]!["cache_id"];
            root["dns"]!["servers"]![0]!["server"] = "1.0.0.1";
            NetworkTuning.Apply(root, Path.Combine(AppPaths.Data, "dns-cache.db"));
            Assert(oldId != (string?)root["experimental"]!["cache_file"]!["cache_id"], "DNS policy caches not isolated");
            Assert(root["experimental"]!["clash_api"]!["secret"]!.GetValue<string>() == new string('x', 32), "API settings lost");
        }
        VerifyHysteria2(node);
        VerifyDualStack(node);
        VerifyLegacyMigration(node);
        VerifyMultiplexProfiles(node);
        Task.Run(VerifyCoreReadinessAsync).GetAwaiter().GetResult();
        Console.WriteLine("PASS network tuning: TCP/XUDP, TLS, routes, encrypted DNS, cache isolation and idempotency");
    }

    private static void VerifyMultiplexProfiles(NodeProfile original)
    {
        var lowLatency = original with { Name = "same VPS low latency", Port = 8443, Multiplex = true };
        Assert(NodeProfile.ImportVless(lowLatency.ToVlessUri()) == lowLatency, "Multiplex link lost its transport");
        var autoMux = NetworkTuning.PreferMultiplex(original);
        Assert(autoMux.Port == NetworkTuning.MultiplexPort && autoMux.Multiplex && autoMux.Server == original.Server
            && autoMux.Uuid == original.Uuid && autoMux.Name == original.Name, "Automatic multiplex changed identity");
        Assert(ReferenceEquals(NetworkTuning.PreferMultiplex(lowLatency), lowLatency) ||
            NetworkTuning.PreferMultiplex(lowLatency) == lowLatency, "Already-multiplexed profile was rewritten");
        Assert(!Task.Run(() => NetworkTuning.PortReachableAsync("127.0.0.1", FreePort(), TimeSpan.FromMilliseconds(250)))
            .GetAwaiter().GetResult(), "Closed local port was treated as a live multiplex port");
        var legacyJson = System.Text.Json.JsonSerializer.Serialize(original);
        var legacyObject = JsonNode.Parse(legacyJson)!.AsObject();
        legacyObject.Remove("Multiplex");
        Assert(!System.Text.Json.JsonSerializer.Deserialize<NodeProfile>(legacyObject.ToJsonString())!.Multiplex,
            "Existing profile unexpectedly enabled multiplex");
        foreach (var mode in new[] { ConnectionMode.Proxy, ConnectionMode.Tun })
        {
            var baseline = ConfigFactory.Build(original, mode, new string('x', 32));
            var tuned = RuntimeConfigBuilder.Build(baseline, lowLatency, mode, Path.Combine(AppPaths.Data, "dns-cache.db"));
            var outbound = tuned["outbounds"]![0]!;
            Assert((int)outbound["server_port"]! == 8443 && (string?)outbound["server"] == original.Server, "Multiplex moved servers");
            Assert((bool)outbound["multiplex"]!["enabled"]!, "Multiplex missing");
            // smux froze whole sessions behind one paused stream; see NetworkTuning.MultiplexProtocol.
            Assert((string?)outbound["multiplex"]!["protocol"] == "h2mux", "Multiplex lost per-stream flow control");
            Assert((int)outbound["multiplex"]!["max_connections"]! == 8 && (int)outbound["multiplex"]!["min_streams"]! == 1,
                "Multiplex pool no longer isolates streams onto separate connections");
            Assert(outbound["flow"] is null && outbound["packet_encoding"] is null && outbound["network"] is null,
                "Vision/XUDP setting conflicts with multiplex or UDP is disabled");
            Assert((bool)outbound["udp_fragment"]!, "Multiplex UDP forwarding lost fragment setting");
            Assert((string?)tuned["inbounds"]![0]!["udp_timeout"] == NetworkTuning.UdpTimeout, "Multiplex UDP timeout lost");
            AssertFakeIp(tuned, enabled: mode == ConnectionMode.Tun);
            Assert((bool)outbound["tls"]!["enabled"]! && (bool)outbound["tls"]!["reality"]!["enabled"]!, "TLS/REALITY disabled");
            Assert((string?)tuned["dns"]!["servers"]![0]!["detour"] == "usa-vps", "DNS bypasses tunnel");
            var imported = NodeProfile.ImportSingBox(tuned.ToJsonString());
            Assert(imported.Multiplex && imported.Port == 8443, "Config import lost multiplex");
            var factory = ConfigFactory.Build(lowLatency, mode, new string('x', 32));
            Assert((bool)factory["outbounds"]![0]!["multiplex"]!["enabled"]!, "Factory omitted multiplex");
            var unchanged = tuned.ToJsonString();
            NetworkTuning.Apply(tuned, Path.Combine(AppPaths.Data, "dns-cache.db"));
            Assert(tuned.ToJsonString() == unchanged, "Multiplex tuning is not idempotent");
            VerifyMuxPools(tuned);
            Assert(RuntimeConfigBuilder.Build(tuned, lowLatency, mode, Path.Combine(AppPaths.Data, "dns-cache.db")).ToJsonString() == unchanged,
                "Rebuilding a pooled config from itself changed it");
            VerifyMuxPools(factory);
            var restored = RuntimeConfigBuilder.Build(tuned, original, mode, Path.Combine(AppPaths.Data, "dns-cache.db"));
            Assert(restored["outbounds"]![0]!["multiplex"] is null &&
                (string?)restored["outbounds"]![0]!["flow"] == "xtls-rprx-vision", "Switching back retained incompatible transport");
            Assert(!NetworkTuning.HasMuxPools(restored) && (string?)restored["outbounds"]![0]!["tag"] == NetworkTuning.ExitTag &&
                restored["outbounds"]!.AsArray().Count(x => (string?)x?["type"] == "vless") == 1, "Vision config kept multiplex pools");
            Assert(!NetworkTuning.HasMuxPools(ConfigFactory.Build(original, mode, new string('x', 32))), "Vision factory config has pools");
            VerifyExitValidation(tuned, restored);
        }
        Console.WriteLine("PASS multiplex profile import/export, legacy compatibility, TLS/DNS preservation, transport switching and pool rotation layout");
    }

    // Two identical pools behind the `usa-vps` selector; see NetworkTuning.MuxPoolPeriod.
    private static void VerifyMuxPools(JsonObject root)
    {
        var outbounds = root["outbounds"]!.AsArray();
        Assert(NetworkTuning.HasMuxPools(root), "Multiplex config has no rotation pools");
        var poolA = outbounds[0]!.AsObject();
        var poolB = outbounds[1]!.AsObject();
        var selector = outbounds[2]!.AsObject();
        Assert((string?)poolA["tag"] == NetworkTuning.MuxPoolA && (string?)poolB["tag"] == NetworkTuning.MuxPoolB,
            "Pool outbounds missing or out of order");
        var compare = poolB.DeepClone().AsObject();
        compare["tag"] = NetworkTuning.MuxPoolA;
        Assert(compare.ToJsonString() == poolA.ToJsonString(), "Pools differ in more than their tag");
        Assert((string?)selector["type"] == "selector" && (string?)selector["tag"] == NetworkTuning.ExitTag &&
            (string?)selector["default"] == NetworkTuning.MuxPoolA && !(bool)selector["interrupt_exist_connections"]!,
            "Pool selector would interrupt connections or lost the exit tag");
        Assert(outbounds.Count(x => (string?)x?["tag"] == NetworkTuning.ExitTag) == 1, "Duplicate exit tag");
        Assert((string?)root["route"]!["final"] == NetworkTuning.ExitTag, "Pools moved the default exit");
        Assert((string?)root["dns"]!["servers"]![0]!["detour"] == NetworkTuning.ExitTag, "Pools moved DNS off the tunnel");
    }

    // Each pool's warm-up entry is loopback-only and reaches that pool and nothing else.
    private static void VerifyWarmRouting(JsonObject root)
    {
        var rules = root["route"]!["rules"]!.AsArray();
        Assert((string?)rules[0]!["action"] == "hijack-dns", "Warm-up routing displaced DNS capture");
        foreach (var pool in new[] { NetworkTuning.MuxPoolA, NetworkTuning.MuxPoolB })
        {
            var tag = NetworkTuning.WarmInboundTag(pool);
            var inbound = root["inbounds"]!.AsArray().Single(x => (string?)x?["tag"] == tag)!;
            Assert((string?)inbound["listen"] == "127.0.0.1" && (string?)inbound["type"] == "mixed", "Warm-up entry is not loopback-only");
            var rule = rules.Single(x => x?["inbound"] is JsonArray tags && tags.Any(t => (string?)t == tag))!;
            var index = rules.IndexOf(rule);
            Assert((string?)rule["outbound"] == pool && (string?)rule["action"] == "route" &&
                rules.Take(index).All(x => (string?)x?["action"] == "hijack-dns" || x?["inbound"] is not null),
                "Warm-up traffic can reach another outbound");
        }
    }

    private static void VerifyExitValidation(JsonObject pooled, JsonObject vision)
    {
        var validate = typeof(VpsVpnApp.MainForm).GetMethod("ValidateRuntimeConfig",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        var path = Path.Combine(Path.GetTempPath(), "privatelink-validate-" + Guid.NewGuid().ToString("N") + ".json");
        bool Accepts(JsonObject config)
        {
            File.WriteAllText(path, config.ToJsonString());
            try { validate.Invoke(null, [path]); return true; }
            catch (System.Reflection.TargetInvocationException ex) when (ex.InnerException is InvalidDataException) { return false; }
        }
        try
        {
            var withApi = pooled.DeepClone().AsObject();
            NetworkTuning.EnableMuxPools(withApi, new MuxControl(50000, new string('a', 64), 50001, 50002));
            VerifyWarmRouting(withApi);
            var rebuilt = withApi.DeepClone().AsObject();
            NetworkTuning.CollapseMuxPools(rebuilt);
            Assert(rebuilt["inbounds"]!.AsArray().All(x => !((string?)x?["tag"])!.StartsWith("warm-")) &&
                rebuilt["route"]!["rules"]!.AsArray().All(x => x?["inbound"] is null), "Collapsing pools left warm-up routing behind");
            Assert(Accepts(withApi) && Accepts(vision), "Valid pooled or Vision config rejected");
            var plainPool = withApi.DeepClone().AsObject();
            plainPool["outbounds"]![1]!["tls"]!["enabled"] = false;
            Assert(!Accepts(plainPool), "A pool without TLS was accepted");
            var foreignPool = withApi.DeepClone().AsObject();
            foreignPool["outbounds"]![2]!["outbounds"]![1] = "lan";
            Assert(!Accepts(foreignPool), "A selector member outside the VLESS pools was accepted");
            var lanApi = withApi.DeepClone().AsObject();
            lanApi["experimental"]!["clash_api"]!["external_controller"] = "0.0.0.0:50000";
            Assert(!Accepts(lanApi), "A LAN-reachable control API was accepted");
        }
        finally { File.Delete(path); }
    }

    private static void VerifyHysteria2(NodeProfile vless)
    {
        var pin = Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(new byte[32]));
        var hy2 = new NodeProfile("测试节点（Hysteria2）", "203.0.113.44", 8444, "", "203.0.113.44", "", "",
            false, NodeProfile.Hysteria2Protocol, "correct-horse-battery", pin);
        hy2.Validate();
        var link = hy2.ToShareUri();
        Assert(link.StartsWith("hysteria2://", StringComparison.Ordinal) && link.Contains("pinSHA256="), "Hysteria2 link is not shareable");
        var fromLink = NodeProfile.ImportUri(link);
        Assert(fromLink.Server == hy2.Server && fromLink.Port == hy2.Port && fromLink.Password == hy2.Password &&
            fromLink.CertificatePin == hy2.CertificatePin && fromLink.IsHysteria2, "Hysteria2 link round trip lost fields");
        var path = Path.Combine(AppPaths.Data, "dns-cache.db");
        foreach (var mode in new[] { ConnectionMode.Tun, ConnectionMode.Proxy })
        {
            var config = ConfigFactory.Build(hy2, mode, new string('x', 32));
            var outbound = config["outbounds"]![0]!;
            Assert((string?)outbound["type"] == "hysteria2", "Factory did not emit Hysteria2");
            Assert((string?)outbound["connect_timeout"] == NetworkTuning.ConnectTimeout &&
                (string?)outbound["tls"]!["handshake_timeout"] == NetworkTuning.HysteriaHandshakeTimeout,
                "Socket connection and Hysteria2 authentication budgets were not configured independently");
            Assert((string?)outbound["password"] == hy2.Password && (int)outbound["server_port"]! == 8444, "Hysteria2 credentials lost");
            Assert((string?)outbound["tls"]!["certificate_public_key_sha256"] == pin && (bool?)outbound["tls"]!["insecure"] != true, "Certificate pin lost");
            Assert(outbound["flow"] is null && outbound["multiplex"] is null && outbound["packet_encoding"] is null,
                "Hysteria2 inherited a VLESS-only transport field");
            Assert((string?)config["route"]!["final"] == NetworkTuning.ExitTag &&
                (string?)config["dns"]!["servers"]![0]!["detour"] == NetworkTuning.ExitTag, "Hysteria2 bypasses the tunnel");
            Assert(!NetworkTuning.HasMuxPools(config), "Hysteria2 config has TCP multiplex pools");
            Assert(NetworkTuning.PreferMultiplex(hy2) == hy2, "Hysteria2 profile was rewritten as a multiplex node");
            var imported = NodeProfile.ImportSingBox(config.ToJsonString());
            Assert(imported.IsHysteria2 && imported.Password == hy2.Password && imported.CertificatePin == pin,
                "Hysteria2 config import lost fields");
            var switched = RuntimeConfigBuilder.Build(ConfigFactory.Build(vless, mode, new string('x', 32)), hy2, mode, path);
            Assert((string?)switched["outbounds"]![0]!["type"] == "hysteria2" &&
                (string?)switched["outbounds"]![0]!["tag"] == NetworkTuning.ExitTag, "Runtime switch to Hysteria2 failed");
            switched["outbounds"]![0]!["tls"]!.AsObject().Remove("handshake_timeout");
            NetworkTuning.Apply(switched, path);
            Assert((string?)switched["outbounds"]![0]!["tls"]!["handshake_timeout"] == NetworkTuning.HysteriaHandshakeTimeout,
                "Legacy Hysteria2 runtime did not receive the explicit authentication budget");
            var restored = RuntimeConfigBuilder.Build(switched, vless, mode, path);
            Assert((string?)restored["outbounds"]![0]!["type"] == "vless" &&
                (string?)restored["outbounds"]![0]!["flow"] == "xtls-rprx-vision", "Switch back to VLESS failed");
            Assert(restored.ToJsonString() == RuntimeConfigBuilder.Build(restored, vless, mode, path).ToJsonString(),
                "Hysteria2/VLESS switching is not idempotent");
        }
        VerifyHysteria2PortHopping(hy2, vless);
        Console.WriteLine("PASS Hysteria2 profile import/export, certificate pin, handshake budget, port hopping and protocol configuration switching");
    }

    // The hop ports travel with the profile: share links (this app's `mport` and the official
    // port list), sing-box configuration in both directions, the preflight, and catalogs saved
    // before the field existed. A fixed-port profile must stay exactly as it was.
    private static void VerifyHysteria2PortHopping(NodeProfile hy2, NodeProfile vless)
    {
        var hopping = hy2 with { Name = "hop", HopPorts = "20000-20999" };
        hopping.Validate();
        Assert(hopping.HasPortHopping && !hy2.HasPortHopping && !vless.HasPortHopping, "Port hopping detected on the wrong profile");
        var link = hopping.ToShareUri();
        Assert(link.Contains("mport=20000-20999", StringComparison.Ordinal), "Hop ports missing from the share link");
        Assert(NodeProfile.ImportUri(link) == hopping, "Hop link round trip changed the profile");
        Assert(!hy2.ToShareUri().Contains("mport", StringComparison.Ordinal) && NodeProfile.ImportUri(hy2.ToShareUri()) == hy2,
            "A fixed-port link gained hop ports");
        var pinQuery = "pinSHA256=" + Uri.EscapeDataString(hy2.CertificatePin);
        var official = NodeProfile.ImportUri($"hysteria2://{hy2.Password}@{hy2.Server}:443,20000-20999/?{pinQuery}#official");
        Assert(official.Port == 443 && official.HopPorts == "443,20000-20999" && official.Password == hy2.Password &&
            official.CertificatePin == hy2.CertificatePin && official.Name == "official", "Official multi-port link was not understood");
        var rangeOnly = NodeProfile.ImportUri($"hysteria2://{hy2.Password}@{hy2.Server}:20000-20999?{pinQuery}");
        Assert(rangeOnly.Port == 20000 && rangeOnly.HopPorts == "20000-20999", "Range-only authority was not understood");
        var colonPassword = NodeProfile.ImportUri($"hysteria2://ab:12-34567@{hy2.Server}:8444/?{pinQuery}");
        Assert(colonPassword.Password == "ab:12-34567" && colonPassword.Port == 8444 && !colonPassword.HasPortHopping,
            "A password containing digits and a dash was read as a port list");
        var explicitQuery = NodeProfile.ImportUri($"hysteria2://{hy2.Password}@{hy2.Server}:443,20000-20999/?mport=30000-30009&{pinQuery}");
        Assert(explicitQuery.HopPorts == "30000-30009", "An explicit mport did not take precedence");

        var several = hy2 with { HopPorts = "443,20000-20999" };
        var path = Path.Combine(AppPaths.Data, "dns-cache.db");
        foreach (var mode in new[] { ConnectionMode.Tun, ConnectionMode.Proxy })
        {
            var config = ConfigFactory.Build(hopping, mode, new string('x', 32));
            var outbound = config["outbounds"]![0]!;
            Assert(outbound["server_ports"] is JsonArray ports && ports.Count == 1 && (string?)ports[0] == "20000:20999" &&
                (string?)outbound["hop_interval"] == NetworkTuning.HysteriaHopInterval && (int)outbound["server_port"]! == hy2.Port,
                "Hop ports were not written in the core's range syntax");
            Assert((string?)outbound["tls"]!["certificate_public_key_sha256"] == hy2.CertificatePin &&
                (string?)outbound["tls"]!["handshake_timeout"] == NetworkTuning.HysteriaHandshakeTimeout, "Port hopping dropped TLS settings");
            Assert(NodeProfile.ImportSingBox(config.ToJsonString()) is { HopPorts: "20000-20999", Port: var port } && port == hy2.Port,
                "Config import lost the hop ports");
            var ranges = ConfigFactory.Build(several, mode, new string('x', 32))["outbounds"]![0]!["server_ports"]!.AsArray();
            Assert(ranges.Count == 2 && (string?)ranges[0] == "443:443" && (string?)ranges[1] == "20000:20999",
                "A single port in the hop list was not written as a range");
            var fixedPort = RuntimeConfigBuilder.Build(config, hy2, mode, path);
            Assert(fixedPort["outbounds"]![0]!["server_ports"] is null && fixedPort["outbounds"]![0]!["hop_interval"] is null,
                "Switching to the fixed-port profile kept hop ports");
            var again = RuntimeConfigBuilder.Build(fixedPort, hopping, mode, path);
            Assert((string?)again["outbounds"]![0]!["server_ports"]![0] == "20000:20999" &&
                again.ToJsonString() == RuntimeConfigBuilder.Build(again, hopping, mode, path).ToJsonString(),
                "Rebuilding a hopping config is not idempotent");
            var preflight = OutboundPreflight.BuildConfiguration(config, hopping, 23456,
                Path.Combine(Path.GetTempPath(), "unused-preflight-cache.db"), "loopback-test-password");
            Assert((string?)preflight["outbounds"]![0]!["server_ports"]![0] == "20000:20999", "The preflight would not test the hop ports");
        }
        var portsOnly = ConfigFactory.Build(hopping, ConnectionMode.Proxy, new string('x', 32));
        portsOnly["outbounds"]![0]!.AsObject().Remove("server_port");
        Assert(NodeProfile.ImportSingBox(portsOnly.ToJsonString()) is { Port: 20000, HopPorts: "20000-20999" },
            "A config with only server_ports was not imported");

        foreach (var invalid in new[] { "20999-20000", "0-10", "70000", "abc", "1-2-3", "20000-", ",", "20000,,20001",
            string.Join(",", Enumerable.Range(1, 17)) })
        {
            try { (hy2 with { HopPorts = invalid }).Validate(); }
            catch (InvalidDataException) { continue; }
            throw new InvalidOperationException("Invalid hop ports were accepted: " + invalid);
        }
        (hy2 with { HopPorts = " " }).Validate();
        (hy2 with { HopPorts = "20000-20999, 30000" }).Validate();
        try { (vless with { HopPorts = "20000-20999" }).Validate(); throw new InvalidOperationException("VLESS accepted hop ports"); }
        catch (InvalidDataException) { }

        var saved = JsonNode.Parse(System.Text.Json.JsonSerializer.Serialize(hy2))!.AsObject();
        Assert(saved.Remove("HopPorts"), "The catalog does not store hop ports");
        var legacy = System.Text.Json.JsonSerializer.Deserialize<NodeProfile>(saved.ToJsonString())!;
        Assert(legacy == hy2 && legacy.HopPorts == "" && !legacy.HasPortHopping, "A profile saved before port hopping changed");
        saved["HopPorts"] = null;
        Assert(System.Text.Json.JsonSerializer.Deserialize<NodeProfile>(saved.ToJsonString()) == hy2, "A null hop list was not treated as empty");
        Assert(System.Text.Json.JsonSerializer.Deserialize<NodeProfile>(System.Text.Json.JsonSerializer.Serialize(hopping)) == hopping,
            "The catalog lost the hop ports");
    }
    private static void VerifyLegacyMigration(NodeProfile node)
    {
        var legacy = ConfigFactory.Build(node, ConnectionMode.Tun, new string('x', 32));
        legacy["outbounds"]![0]!["network"] = "tcp";
        legacy["experimental"]!.AsObject().Remove("cache_file");
        var oldTun = legacy["inbounds"]![1]!;
        oldTun["address"] = new JsonArray("198.18.0.1/30", "fd42:9173:9912::1/126");
        oldTun["dns_address"] = new JsonArray("198.18.0.2");
        oldTun["route_exclude_address"] = new JsonArray("198.18.0.0/15");
        oldTun["mtu"] = 9000;
        var original = legacy.ToJsonString();
        var selected = node with { Server = "203.0.113.43", Port = 8443 };
        foreach (var mode in new[] { ConnectionMode.Tun, ConnectionMode.Proxy })
        {
            var path = Path.Combine(AppPaths.Data, "dns-cache.db");
            var migrated = RuntimeConfigBuilder.Build(legacy, selected, mode, path);
            Assert(original == legacy.ToJsonString(), "Migration mutated the shipped template");
            Assert(migrated["outbounds"]![0]!["network"] is null, "Migrated outbound still rejects UDP");
            Assert((string?)migrated["outbounds"]![0]!["server"] == selected.Server, "Selected node lost");
            Assert((int)migrated["outbounds"]![0]!["server_port"]! == selected.Port, "Selected port lost");
            Assert((string?)migrated["dns"]!["servers"]![0]!["detour"] == "usa-vps", "DNS bypasses VPS");
            Assert((string?)migrated["route"]!["final"] == "usa-vps", "Final route changed");
            Assert((bool)migrated["experimental"]!["cache_file"]!["store_dns"]!, "Migration omitted DNS persistence");
            Assert((string?)migrated["route"]!["rules"]![0]!["action"] == "hijack-dns", "Application DNS rule lost");
            Assert(migrated.ToJsonString() == RuntimeConfigBuilder.Build(migrated, selected, mode, path).ToJsonString(),
                "Repeated migration changes config or duplicates DNS rules");
            if (mode == ConnectionMode.Tun)
            {
                var tun = migrated["inbounds"]![1]!;
                Assert((string?)tun["address"]![0] == RuntimeConfigBuilder.TunAddressV4, "Legacy TUN address survived");
                Assert(tun["address"]!.AsArray().Count == 1 && !tun["address"]!.AsArray().Any(x => ((string?)x)?.Contains(':') == true), "IPv6 TUN address survived");
                Assert(tun["dns_address"] is null, "Stale DNS address survived");
                Assert((int)tun["mtu"]! == RuntimeConfigBuilder.TunMtu && (bool)tun["strict_route"]!, "TUN normalization failed");
                Assert((string?)tun["udp_timeout"] == NetworkTuning.UdpTimeout, "TUN UDP timeout not normalized");
                AssertFakeIp(migrated, enabled: true);
                Assert(tun["route_exclude_address"]!.AsArray().Any(x => (string?)x == selected.Server + "/32"), "VPS exclusion stale");
                Assert(tun["route_exclude_address"]!.AsArray().Select(x => (string?)x).ToHashSet().IsSupersetOf(
                    ["10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32"]),
                    "TUN route exclusions missed loopback/CGNAT/link-local/multicast/broadcast");
                Assert(!tun["route_exclude_address"]!.AsArray().Any(x => (string?)x == "198.18.0.0/15"), "TUN range excluded");
            }
            else Assert(migrated["inbounds"]!.AsArray().Count == 1, "Proxy mode created a TUN");
            if (mode == ConnectionMode.Proxy) AssertFakeIp(migrated, enabled: false);
        }
        Console.WriteLine("PASS legacy release migration, address conflict regression and selected-node isolation");
    }

    private static async Task VerifyCoreReadinessAsync()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var start = Stopwatch.GetTimestamp();
            await CoreReadiness.WaitAsync(() => true, ConnectionMode.Proxy, port, TimeSpan.FromSeconds(1));
            Assert(Stopwatch.GetElapsedTime(start) < TimeSpan.FromSeconds(1), "Ready core still incurs fixed startup delay");
            try
            {
                await CoreReadiness.WaitAsync(() => false, ConnectionMode.Proxy, port);
                throw new Exception("Exited core was accepted");
            }
            catch (InvalidOperationException) { }
        }
        finally { listener.Stop(); }
        try
        {
            await CoreReadiness.WaitAsync(() => true, ConnectionMode.Proxy, FreePort(), TimeSpan.FromMilliseconds(200));
            throw new Exception("Missing listener was accepted");
        }
        catch (TimeoutException) { }
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        try
        {
            await CoreReadiness.WaitAsync(() => true, ConnectionMode.Proxy, FreePort(), cancellationToken: cancelled.Token);
            throw new Exception("Readiness swallowed caller cancellation");
        }
        catch (OperationCanceledException) when (cancelled.IsCancellationRequested) { }
        Console.WriteLine("PASS startup readiness: immediate ready, exited process, bounded timeout and cancellation");
    }

    // Explicit opt-in only. No TUN, registry changes, real-client restart or LAN
    // listeners. The only remote requests are public DNS and an exit-IP check.
    internal static async Task RunLiveAsync(string projectDirectory)
    {
        RunOffline();
        var corePath = Path.Combine(projectDirectory, "runtime", "sing-box.exe");
        var source = JsonNode.Parse(await File.ReadAllTextAsync(Path.Combine(projectDirectory, "runtime", "client-tun.json")))!.AsObject();
        var folder = Path.Combine(projectDirectory, "bin", "network-check-" + Guid.NewGuid().ToString("N"));
        SecureFiles.EnsureDirectory(folder);
        var node = NodeProfile.ImportSingBox(source.ToJsonString());
        try
        {
            // Validate both actual ConfigFactory modes with this installed core.
            foreach (var mode in new[] { ConnectionMode.Tun, ConnectionMode.Proxy })
            {
                var config = ConfigFactory.Build(node, mode, new string('x', 32));
                var path = Path.Combine(folder, "check-" + mode + ".json");
                SecureFiles.Write(path, config.ToJsonString());
                await CheckConfigAsync(corePath, path);
                var migratedPath = Path.Combine(folder, "migrated-" + mode + ".json");
                SecureFiles.Write(migratedPath, RuntimeConfigBuilder.Build(source, node, mode,
                    Path.Combine(folder, "migration-dns-cache.db")).ToJsonString());
                await CheckConfigAsync(corePath, migratedPath);
            }
            foreach (var optimized in new[] { false, true })
            {
                var config = source.DeepClone().AsObject();
                var proxyPort = FreePort();
                var dnsPort = FreePort();
                var udpPort = FreePort();
                var name = optimized ? "optimized" : "baseline";
                config.Remove("experimental");
                config["inbounds"] = new JsonArray(
                    new JsonObject { ["type"] = "mixed", ["tag"] = "test-proxy", ["listen"] = "127.0.0.1", ["listen_port"] = proxyPort },
                    new JsonObject { ["type"] = "direct", ["tag"] = "test-dns", ["listen"] = "127.0.0.1", ["listen_port"] = dnsPort },
                    new JsonObject { ["type"] = "direct", ["tag"] = "test-udp", ["listen"] = "127.0.0.1", ["listen_port"] = udpPort,
                        ["override_address"] = "1.1.1.1", ["override_port"] = 53 });
                config["route"]!["rules"] = new JsonArray(
                    new JsonObject { ["inbound"] = "test-dns", ["action"] = "hijack-dns" },
                    new JsonObject { ["inbound"] = "test-udp", ["action"] = "route", ["outbound"] = "usa-vps" });
                if (optimized) NetworkTuning.Apply(config, Path.Combine(folder, "dns-cache.db"));
                var path = Path.Combine(folder, name + ".json");
                SecureFiles.Write(path, config.ToJsonString());
                await CheckConfigAsync(corePath, path);
                var domains = new[] { "example.com", "www.gstatic.com", "cloudflare.com" };
                using (var process = await StartCoreAsync(corePath, path, proxyPort))
                {
                    try
                    {
                        foreach (var domain in domains)
                            Console.WriteLine($"{name} DNS cold {domain}: {await QueryDnsAsync(dnsPort, domain):F1} ms");
                        if (optimized) await VerifyEmptyAaaaAsync(dnsPort, name);
                        using var handler = new HttpClientHandler { UseProxy = true, Proxy = new WebProxy($"http://127.0.0.1:{proxyPort}") };
                        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
                        var ip = (await http.GetStringAsync("https://api.ipify.org")).Trim();
                        Assert(ip == node.Server, "Isolated proxy exit does not match VPS");
                        Console.WriteLine($"{name} HTTPS exit verified");
                        try
                        {
                            var udpMs = await QueryDnsAsync(udpPort, "example.com");
                            Console.WriteLine($"{name} XUDP DNS forwarding: {udpMs:F1} ms");
                            Assert(optimized, "Baseline unexpectedly permits UDP; re-evaluate comparison");
                        }
                        catch (OperationCanceledException) when (!optimized)
                        {
                            Console.WriteLine("baseline XUDP DNS forwarding: timed out (TCP-only outbound)");
                        }
                    }
                    finally { await StopTestCoreAsync(process); }
                }
                using (var process = await StartCoreAsync(corePath, path, proxyPort))
                {
                    try
                    {
                        foreach (var domain in domains)
                            Console.WriteLine($"{name} DNS after core restart {domain}: {await QueryDnsAsync(dnsPort, domain):F1} ms");
                    }
                    finally { await StopTestCoreAsync(process); }
                }
            }
            Console.WriteLine("PASS live checks; existing VPN and system settings unchanged");
        }
        finally
        {
            // Only exact files inside our unique private test directory are removed.
            foreach (var path in Directory.EnumerateFiles(folder)) File.Delete(path);
            Directory.Delete(folder, recursive: false);
        }
    }

    internal static async Task RunMultiplexLiveAsync(string projectDirectory, string sourcePath, int serverPort)
    {
        RunOffline();
        var source = JsonNode.Parse(await File.ReadAllTextAsync(sourcePath))!.AsObject();
        var node = NodeProfile.ImportSingBox(source.ToJsonString()) with { Port = serverPort, Multiplex = true };
        source.Remove("experimental");
        var core = Path.Combine(projectDirectory, "runtime", "sing-box.exe");
        var folder = Path.Combine(projectDirectory, "work", "mux-network-" + Guid.NewGuid().ToString("N"));
        SecureFiles.EnsureDirectory(folder);
        try
        {
            foreach (var mode in new[] { ConnectionMode.Proxy, ConnectionMode.Tun })
            {
                var path = Path.Combine(folder, "factory-" + mode + ".json");
                SecureFiles.Write(path, ConfigFactory.Build(node, mode, new string('x', 32)).ToJsonString());
                await CheckConfigAsync(core, path);
                path = Path.Combine(folder, "gui-" + mode + ".json");
                SecureFiles.Write(path, RuntimeConfigBuilder.Build(source, node, mode, Path.Combine(folder, "dns.db")).ToJsonString());
                await CheckConfigAsync(core, path);
            }
            var proxyPort = FreePort(); var dnsPort = FreePort(); var udpPort = FreePort();
            var config = RuntimeConfigBuilder.Build(source, node, ConnectionMode.Proxy, Path.Combine(folder, "dns.db"));
            config["inbounds"] = new JsonArray(
                new JsonObject { ["type"] = "mixed", ["tag"] = "test-proxy", ["listen"] = "127.0.0.1", ["listen_port"] = proxyPort },
                new JsonObject { ["type"] = "direct", ["tag"] = "test-dns", ["listen"] = "127.0.0.1", ["listen_port"] = dnsPort },
                new JsonObject { ["type"] = "direct", ["tag"] = "test-udp", ["listen"] = "127.0.0.1", ["listen_port"] = udpPort,
                    ["override_address"] = "1.1.1.1", ["override_port"] = 53 });
            config["route"]!["rules"] = new JsonArray(
                new JsonObject { ["inbound"] = "test-dns", ["action"] = "hijack-dns" },
                new JsonObject { ["inbound"] = "test-udp", ["action"] = "route", ["outbound"] = "usa-vps" });
            var livePath = Path.Combine(folder, "live.json");
            SecureFiles.Write(livePath, config.ToJsonString());
            await CheckConfigAsync(core, livePath);
            for (var round = 0; round < 2; round++)
            {
                using var process = await StartCoreAsync(core, livePath, proxyPort);
                try
                {
                    foreach (var domain in new[] { "example.com", "www.gstatic.com", "cloudflare.com" })
                        Console.WriteLine($"multiplex DNS round {round} {domain}: {await QueryDnsAsync(dnsPort, domain):F1} ms");
                    await VerifyEmptyAaaaAsync(dnsPort, "multiplex round " + round);
                    Console.WriteLine($"multiplex actual UDP forwarding round {round}: {await QueryDnsAsync(udpPort, "example.com"):F1} ms");
                    using var handler = new HttpClientHandler { Proxy = new WebProxy($"http://127.0.0.1:{proxyPort}"), UseProxy = true };
                    using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };
                    Assert((await http.GetStringAsync("https://api.ipify.org")).Trim() == node.Server, "Multiplex exit mismatch");
                    Console.WriteLine("PASS multiplex HTTPS exit and UDP after core restart round " + round);
                }
                finally { await StopTestCoreAsync(process); }
            }
            await VerifyPausedStreamIsolationAsync(core, folder, source, node);
        }
        finally
        {
            foreach (var path in Directory.EnumerateFiles(folder)) File.Delete(path);
            Directory.Delete(folder, recursive: false);
        }
    }

    // 2026-09-20 regression: with smux, one stream whose reader paused froze every stream on
    // its TCP connection (a second request got nothing for 20 s). Forces a single session, pauses
    // a large download mid-body, then requires another request on that session to complete.
    private static async Task VerifyPausedStreamIsolationAsync(string core, string folder, JsonObject source, NodeProfile node)
    {
        var port = FreePort();
        var config = RuntimeConfigBuilder.Build(source, node, ConnectionMode.Proxy, Path.Combine(folder, "pause-dns.db"));
        config["inbounds"]![0]!["listen_port"] = port;
        config["outbounds"]![0]!["multiplex"]!["max_connections"] = 1;
        var path = Path.Combine(folder, "pause.json");
        SecureFiles.Write(path, config.ToJsonString());
        using var process = await StartCoreAsync(core, path, port);
        try
        {
            using var paused = new HttpClient(new HttpClientHandler { Proxy = new WebProxy($"http://127.0.0.1:{port}"), UseProxy = true });
            using var response = await paused.GetAsync($"https://speed.cloudflare.com/__down?bytes={64 * 1024 * 1024}&probe={Guid.NewGuid():N}",
                HttpCompletionOption.ResponseHeadersRead);
            await using var body = await response.Content.ReadAsStreamAsync();
            var buffer = new byte[64 * 1024];
            for (var read = 0; read < 256 * 1024;)
            {
                var n = await body.ReadAsync(buffer);
                if (n == 0) throw new InvalidDataException("Paused-stream download ended early");
                read += n;
            }
            // Stop reading; the server keeps sending until every buffer toward this stream is full
            // (about 5 MB, which takes ~8 s even when the path is down to 5 Mbps).
            await Task.Delay(TimeSpan.FromSeconds(15));
            using var other = new HttpClient(new HttpClientHandler { Proxy = new WebProxy($"http://127.0.0.1:{port}"), UseProxy = true });
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var started = Stopwatch.GetTimestamp();
            try
            {
                using var reply = await other.GetAsync("https://www.gstatic.com/generate_204", timeout.Token);
                Assert(reply.StatusCode == HttpStatusCode.NoContent, "Unexpected reply beside a paused stream");
            }
            catch (OperationCanceledException)
            {
                throw new InvalidOperationException("A paused stream froze its multiplex session: no reply within 10 s");
            }
            Console.WriteLine($"PASS paused stream leaves its mux session usable: other request {Stopwatch.GetElapsedTime(started).TotalMilliseconds:F0} ms");
        }
        finally { await StopTestCoreAsync(process); }
    }

    internal static async Task CheckConfigAsync(string corePath, string configPath)
    {
        using var process = Process.Start(StartInfo(corePath, "check", "-c", configPath))!;
        var errors = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        // Never echo generated configuration or potentially credential-bearing errors.
        Assert(process.ExitCode == 0, "sing-box configuration check failed: " + Path.GetFileName(configPath));
        await errors;
        Console.WriteLine("PASS sing-box check " + Path.GetFileName(configPath));
    }

    internal static async Task<Process> StartCoreAsync(string corePath, string configPath, int port)
    {
        var process = Process.Start(StartInfo(corePath, "run", "-c", configPath))!;
        process.ErrorDataReceived += (_, _) => { };
        process.BeginErrorReadLine();
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            while (!process.HasExited)
            {
                using var client = new TcpClient();
                try { await client.ConnectAsync(IPAddress.Loopback, port, timeout.Token); return process; }
                catch (SocketException) { await Task.Delay(50, timeout.Token); }
            }
            throw new InvalidOperationException("Isolated core exited during startup");
        }
        catch { await StopTestCoreAsync(process); process.Dispose(); throw; }
    }

    private static ProcessStartInfo StartInfo(string corePath, params string[] args)
    {
        var info = new ProcessStartInfo(corePath) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true };
        foreach (var arg in args) info.ArgumentList.Add(arg);
        return info;
    }

    internal static async Task StopTestCoreAsync(Process process)
    {
        if (!process.HasExited) process.Kill(entireProcessTree: true);
        await process.WaitForExitAsync();
    }

    internal static int FreePort()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }

    private static async Task<double> QueryDnsAsync(int port, string domain)
    {
        var (elapsed, rcode, answers) = await ExchangeDnsAsync(port, domain, type: 1);
        Assert(rcode == 0 && answers > 0, "DNS returned no successful answers");
        return elapsed;
    }

    // The core answers AAAA itself with "no IPv6 address" (see NetworkTuning.ApplyIpv4Only).
    private static async Task VerifyEmptyAaaaAsync(int port, string label)
    {
        var (elapsed, rcode, answers) = await ExchangeDnsAsync(port, "www.bing.com", type: 28);
        Assert(rcode == 0 && answers == 0, $"{label}: AAAA was not answered with no address (rcode {rcode}, {answers} answers)");
        Assert(elapsed < 1000, $"{label}: AAAA took {elapsed:F0} ms; it should be answered locally");
        Console.WriteLine($"PASS {label} AAAA answered locally with no address: {elapsed:F1} ms");
    }

    private static async Task<(double Elapsed, int Rcode, int Answers)> ExchangeDnsAsync(int port, string domain, ushort type)
    {
        var id = Random.Shared.Next(ushort.MaxValue);
        var query = new List<byte> { (byte)(id >> 8), (byte)id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (var label in domain.Split('.')) { query.Add((byte)label.Length); query.AddRange(Encoding.ASCII.GetBytes(label)); }
        query.AddRange(new byte[] { 0, (byte)(type >> 8), (byte)type, 0, 1 });
        using var socket = new UdpClient();
        socket.Connect(IPAddress.Loopback, port);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var start = Stopwatch.GetTimestamp();
        await socket.SendAsync(query.ToArray(), timeout.Token);
        var response = (await socket.ReceiveAsync(timeout.Token)).Buffer;
        var elapsed = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        Assert(response.Length >= 12 && response[0] == query[0] && response[1] == query[1], "Invalid DNS response");
        return (elapsed, response[3] & 15, (response[6] << 8) | response[7]);
    }

    private static void AssertFakeIp(JsonObject root, bool enabled)
    {
        var servers = root["dns"]!["servers"]!.AsArray();
        var fake = servers.FirstOrDefault(x => (string?)x?["type"] == "fakeip");
        var tunAddress = IPAddress.Parse(RuntimeConfigBuilder.TunAddressV4.Split('/')[0]);
        Assert(!NetworkTuning.FakeIpV4.StartsWith("198.18.", StringComparison.Ordinal),
            "FakeIP range overlaps the 198.18.0.0/16 block");
        var prefix = int.Parse(NetworkTuning.FakeIpV4.Split('/')[1], System.Globalization.CultureInfo.InvariantCulture);
        var range = IPAddress.Parse(NetworkTuning.FakeIpV4.Split('/')[0]).GetAddressBytes();
        var tunBytes = tunAddress.GetAddressBytes();
        var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        static uint Addr(byte[] b) => ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        Assert((Addr(range) & mask) != (Addr(tunBytes) & mask),
            "FakeIP range overlaps the TUN interface address");
        if (!enabled)
        {
            Assert(fake is null, "Proxy mode must not synthesize FakeIP addresses");
            Assert(!(bool)root["experimental"]!["cache_file"]!["store_fakeip"]!, "Proxy mode stored FakeIP");
            return;
        }
        Assert((string?)fake?["inet4_range"] == NetworkTuning.FakeIpV4, "TUN FakeIP range missing");
        Assert((bool)root["experimental"]!["cache_file"]!["store_fakeip"]!, "FakeIP persistence missing");
        var rule = root["dns"]!["rules"]!.AsArray().FirstOrDefault(x => (string?)x?["server"] == NetworkTuning.FakeIpTag);
        Assert((string?)rule?["action"] == "route" && rule?["query_type"]?.AsArray().Count == 1 &&
            (string?)rule?["query_type"]?[0] == "A", "FakeIP DNS rule missing");
        Assert((string?)root["route"]!["default_domain_resolver"] == "remote-dns", "FakeIP has no real resolver");
        Assert((string?)root["dns"]!["servers"]![0]!["type"] == "https", "Encrypted DNS replaced by FakeIP");
    }

    private static void AssertIpv4OnlyPolicy(JsonObject root)
    {
        // Answered here as "no IPv6 address"; a reject (REFUSED) made Windows try every other DNS
        // server and wait 12 s (2026-09-23).
        var aaaa = root["dns"]!["rules"]!.AsArray()
            .Where(x => x?["query_type"]?.AsArray().Any(q => (string?)q == "AAAA") == true).ToArray();
        Assert(aaaa.Length == 1 && (string?)aaaa[0]!["action"] == "predefined" && (string?)aaaa[0]!["rcode"] == "NOERROR" &&
            aaaa[0]!["answer"] is null, "AAAA queries are forwarded or refused instead of answered with no address");
        var rules = root["route"]!["rules"]!.AsArray();
        Assert((string?)rules[0]?["action"] == "hijack-dns", "IPv6 reject displaced DNS capture");
        Assert(rules.Any(x => (int?)x?["ip_version"] == 6 && (string?)x?["action"] == "reject"),
            "IPv6 connections still go to the VPS");
        Assert(rules.Any(x => x?["domain"] is JsonArray domains &&
            domains.Any(d => (string?)d == "ipv6.msftconnecttest.com")),
            "Windows IPv6 NCSI probe is not rejected locally");
    }

    private static void AssertQuicFallback(JsonObject root, bool enabled)
    {
        var rules = root["route"]!["rules"]!.AsArray();
        var quic = rules.Count(x => (string?)x?["action"] == "reject" && (string?)x?["network"] == "udp" &&
            (int?)x?["port"] == 443);
        Assert(quic == (enabled ? 1 : 0), enabled ? "TUN QUIC is not rejected for TCP fallback" : "Proxy mode rejects UDP 443");
        Assert((string?)rules[0]?["action"] == "hijack-dns", "QUIC reject displaced DNS capture");
    }

    private static void VerifyDualStack(NodeProfile node)
    {
        var cachePath = Path.Combine(AppPaths.Data, "dns-cache.db");
        foreach (var mode in new[] { ConnectionMode.Tun, ConnectionMode.Proxy })
        {
            var v4Only = ConfigFactory.Build(node, mode, new string('x', 32), enableIpv6: false);
            var dual = ConfigFactory.Build(node, mode, new string('x', 32), enableIpv6: true);
            Assert((string?)dual["dns"]!["strategy"] == "prefer_ipv4", "Dual-stack DNS strategy not applied");
            Assert(!dual["route"]!["rules"]!.AsArray().Any(x => (int?)x?["ip_version"] == 6 && (string?)x?["action"] == "reject"),
                "Dual-stack route still rejects IPv6");
            Assert((string?)v4Only["experimental"]!["cache_file"]!["cache_id"] !=
                (string?)dual["experimental"]!["cache_file"]!["cache_id"],
                "IPv4-only and dual-stack DNS caches were not isolated");
            var snapshot = dual.ToJsonString();
            NetworkTuning.Apply(dual, cachePath);
            Assert(dual.ToJsonString() == snapshot, "Dual-stack NetworkTuning.Apply is not idempotent");
            if (mode == ConnectionMode.Tun)
            {
                var tun = dual["inbounds"]![1]!;
                Assert(tun["address"]!.AsArray().Select(x => (string?)x).SequenceEqual(
                    [RuntimeConfigBuilder.TunAddressV4, RuntimeConfigBuilder.TunAddressV6]),
                    "Dual-stack TUN lacks IPv4+IPv6 addresses");
                Assert(tun["route_address"]!.AsArray().Select(x => (string?)x).SequenceEqual(
                    ["0.0.0.0/1", "128.0.0.0/1", "2000::/3", NetworkTuning.FakeIpV6]),
                    "Dual-stack TUN lacks global IPv6 and FakeIPv6 routes");
                var fake = dual["dns"]!["servers"]!.AsArray().Single(x => (string?)x?["type"] == "fakeip")!;
                Assert((string?)fake["inet4_range"] == NetworkTuning.FakeIpV4 &&
                    (string?)fake["inet6_range"] == NetworkTuning.FakeIpV6,
                    "Dual-stack FakeIP lacks inet6_range");

                var ipv6Blocked = RuntimeConfigBuilder.Build(v4Only, node, mode, cachePath, enableIpv6: false, blockIpv6Leak: true);
                var blockedTun = ipv6Blocked["inbounds"]![1]!;
                Assert(blockedTun["address"]!.AsArray().Select(x => (string?)x).SequenceEqual(
                    [RuntimeConfigBuilder.TunAddressV4, RuntimeConfigBuilder.TunAddressV6]),
                    "IPv6 leak-block TUN lacks IPv6 interface address");
                Assert(blockedTun["route_address"]!.AsArray().Select(x => (string?)x).SequenceEqual(
                    ["0.0.0.0/1", "128.0.0.0/1", "2000::/3"]),
                    "IPv6 leak-block TUN did not capture 2000::/3 without FakeIPv6");
                AssertIpv4OnlyPolicy(ipv6Blocked);
            }
            var downgraded = RuntimeConfigBuilder.Build(dual, node, mode, cachePath, enableIpv6: false);
            AssertIpv4OnlyPolicy(downgraded);
            var upgraded = RuntimeConfigBuilder.Build(v4Only, node, mode, cachePath, enableIpv6: true);
            Assert((string?)upgraded["dns"]!["strategy"] == "prefer_ipv4", "Migration to dual-stack failed");
        }
        Console.WriteLine("PASS dual-stack IPv4+IPv6 configuration, TUN routes, FakeIPv6, cache isolation and bidirectional migration");
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
