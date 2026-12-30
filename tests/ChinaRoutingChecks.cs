using System.Diagnostics;
using System.Reflection;
using System.Text.Json.Nodes;
using VpsVpnApp.Core;

internal static class ChinaRoutingChecks
{
    private static readonly string TestUuid = Guid.NewGuid().ToString();
    private static readonly string TestPin = Convert.ToBase64String(Enumerable.Repeat((byte)0x5a, 32).ToArray());

    internal static void RunOffline()
    {
        var tempRules = Path.Combine(Path.GetTempPath(), "PrivateLink-cn-rules-" + Guid.NewGuid().ToString("N"));
        try
        {
            var (geosite, geositeNonCn, geoip) = ChinaRuleSets.EnsureExtracted(tempRules);
            Assert(File.Exists(geosite) && File.Exists(geositeNonCn) && File.Exists(geoip),
                "China/Non-CN rule-sets were not materialized");
            ChinaRuleSets.VerifyRuleSetFile(ChinaRuleSets.GeositeCnTag, geosite);
            ChinaRuleSets.VerifyRuleSetFile(ChinaRuleSets.GeositeNonCnTag, geositeNonCn);
            ChinaRuleSets.VerifyRuleSetFile(ChinaRuleSets.GeoipCnTag, geoip);

            var tampered = Path.Combine(tempRules, "tampered.srs");
            File.WriteAllBytes(tampered, [1, 2, 3, 4]);
            ExpectInvalid(() => ChinaRuleSets.VerifyRuleSetFile(ChinaRuleSets.GeositeCnTag, tampered),
                "Tampered rule-set passed hash verification");
            ExpectInvalid(() => ChinaRuleSets.VerifyRuleSetFile(ChinaRuleSets.GeositeNonCnTag, tampered),
                "Tampered non-CN rule-set passed hash verification");
            ExpectInvalid(() => ChinaRuleSets.VerifyRuleSetFile("unknown-tag", geosite),
                "Unknown rule-set tag was accepted");
        }
        finally
        {
            if (Directory.Exists(tempRules))
            {
                foreach (var file in Directory.EnumerateFiles(tempRules)) File.Delete(file);
                Directory.Delete(tempRules, recursive: false);
            }
        }

        var vless = new NodeProfile("vless-vision", "203.0.113.42", 443, TestUuid, "example.com", new string('A', 43), "abcd");
        var mux = vless with { Name = "vless-mux", Port = NetworkTuning.MultiplexPort, Multiplex = true };
        var hy2 = new NodeProfile("hy2-hop", "203.0.113.42", 443, "", "203.0.113.42", "", "",
            Protocol: NodeProfile.Hysteria2Protocol, Password: "test-password-only", CertificatePin: TestPin, HopPorts: "20000-20999");
        var tuic = new NodeProfile("tuic-bbr", "203.0.113.42", 8445, TestUuid, "example.com", "", "",
            Protocol: NodeProfile.TuicProtocol, Password: "test-password-only", CertificatePin: TestPin);

        var legacyTemplate = ConfigFactory.Build(vless, ConnectionMode.Tun, new string('x', 32));
        legacyTemplate["outbounds"]![1]!["tag"] = "local-direct";
        foreach (var rule in legacyTemplate["route"]!["rules"]!.AsArray())
            if ((string?)rule?["outbound"] == "lan") rule!["outbound"] = "local-direct";
        NetworkTuning.StripTemplateLocalState(legacyTemplate);
        var templateSnapshot = legacyTemplate.ToJsonString();
        Assert(!templateSnapshot.Contains(ChinaRuleSets.GeositeCnTag, StringComparison.Ordinal) &&
            !templateSnapshot.Contains(ChinaRuleSets.GeositeNonCnTag, StringComparison.Ordinal) &&
            !templateSnapshot.Contains(ChinaRuleSets.GeoipCnTag, StringComparison.Ordinal) &&
            !templateSnapshot.Contains(NetworkTuning.CnDnsTag, StringComparison.Ordinal) &&
            !templateSnapshot.Contains(NetworkTuning.CnDnsBackupTag, StringComparison.Ordinal),
            "Stripped template still carried local rule-set paths or domestic DNS state");

        var cachePath = Path.Combine(Path.GetTempPath(), "PrivateLink-cn-offline-dns.db");
        foreach (var profile in new[] { vless, mux, hy2, tuic })
        foreach (var mode in new[] { ConnectionMode.Tun, ConnectionMode.Proxy })
        foreach (var dualStack in new[] { false, true })
        {
            var factory = ConfigFactory.Build(profile, mode, new string('S', 32), dualStack);
            VerifyChinaRoutingShape(factory, profile, mode, expectedDirectTag: "lan", dualStack);
            ValidateWithMainForm(factory, accept: true);

            var migrated = RuntimeConfigBuilder.Build(legacyTemplate, profile, mode, cachePath, dualStack);
            Assert(legacyTemplate.ToJsonString() == templateSnapshot, "Migration mutated stripped template");
            VerifyChinaRoutingShape(migrated, profile, mode, expectedDirectTag: "local-direct", dualStack);
            ValidateWithMainForm(migrated, accept: true);

            if (mode == ConnectionMode.Tun && !dualStack)
            {
                var leakBlocked = RuntimeConfigBuilder.Build(legacyTemplate, profile, mode, cachePath, enableIpv6: false, blockIpv6Leak: true);
                VerifyChinaRoutingShape(leakBlocked, profile, mode, expectedDirectTag: "local-direct", dualStack: false);
                ValidateWithMainForm(leakBlocked, accept: true);
            }

            if (profile.UsesQuic)
            {
                var pooled = migrated.DeepClone().AsObject();
                QuicPoolConfig.Apply(pooled, new QuicPoolPlan(24000, [24001, 24002, 24003, 24004], new string('Q', 64)));
                QuicPoolConfig.Validate(pooled);
                ValidateWithMainForm(pooled, accept: true);
                var pooledRules = pooled["route"]!["rules"]!.AsArray();
                var cnDomainIndex = IndexOfGeositeCnRoute(pooledRules);
                var cnIpIndex = IndexOfGeoipCnRoute(pooledRules);
                var poolCatchallIndex = pooledRules.Select((r, idx) => (r, idx))
                    .Single(x => (string?)x.r?["outbound"] == QuicPoolConfig.PoolTag).idx;
                Assert(cnDomainIndex > 4 && cnDomainIndex < cnIpIndex && cnIpIndex < poolCatchallIndex,
                    "China domain and IP direct routes must follow QUIC member loopbacks and precede the TCP pool catch-all");
            }

            if (profile.IsHysteria2)
            {
                var calibrated = migrated.DeepClone().AsObject();
                var policy = new NodePerformancePolicy(NodePerformancePolicy.KeyFor(profile), 1, 144, 144, DateTimeOffset.UtcNow);
                NodePerformancePolicy.Apply(calibrated, profile, policy);
                VerifyChinaRoutingShape(calibrated, profile, mode, expectedDirectTag: "local-direct", dualStack);
                ValidateWithMainForm(calibrated, accept: true);
            }
        }

        VerifySecurityRejections(ConfigFactory.Build(hy2, ConnectionMode.Tun, new string('S', 32), enableIpv6: true));
        Console.WriteLine("PASS China domestic optimization: all 4 node transports, both modes, DNS/FakeIP ordering, QUIC pool ordering and integrity checks");
    }

    internal static async Task CheckCoreAsync(string sourceDirectory)
    {
        var core = Path.Combine(Path.GetFullPath(sourceDirectory), "runtime", "sing-box.exe");
        if (!File.Exists(core)) throw new FileNotFoundException("sing-box core not found.", core);

        var (geosite, geositeNonCn, geoip) = ChinaRuleSets.EnsureExtracted();
        foreach (var cnDomain in new[]
        {
            "www.baidu.com", "www.qq.com", "weixin.qq.com", "www.bilibili.com",
            "www.taobao.com", "www.jd.com", "www.douyin.com", "personal.local.wps.cn", "www.gov.cn",
            "www.16688.com.cn", "feishu.cn", "larkoffice.com", "deepseek.com", "kimi.ai", "doubao.com",
            "api.siliconflow.com", "futunn.com", "flomoapp.com", "didiglobal.com",
            "pcmgrapi.imeitools.com", "pcmgrapi.mtzcenter.com", "www.tonghuashun.com", "www.xianyu.com"
        })
        {
            Assert(await MatchesRuleSetAsync(core, geosite, cnDomain), "Expected CN domain did not match geosite-cn: " + cnDomain);
            Assert(!await MatchesRuleSetAsync(core, geositeNonCn, cnDomain), "CN domain unexpectedly matched geosite-noncn: " + cnDomain);
        }

        foreach (var tunnelDomain in new[]
        {
            "www.gstatic.com", "fonts.gstatic.com", "www.google.com", "www.bing.com", "cn.bing.com",
            "ntp.msn.com", "api.ipify.org", "ifconfig.me", "icanhazip.com", "v4.ident.me", "checkip.amazonaws.com",
            "lax-ca-us-ping.vultr.com", "speed.cloudflare.com", "cloudflare-dns.com", "github.com", "claude.ai",
            "chatgpt.com", "openai.com", "api2.cursor.sh", "www.apple.com", "amp-api.apps.apple.com",
            "developer.microsoft.com", "statics.teams.cdn.office.net", "larksuite.com", "v2ex.com"
        })
        {
            Assert(!await MatchesRuleSetAsync(core, geosite, tunnelDomain), "Tunnel/overseas domain unexpectedly matched geosite-cn: " + tunnelDomain);
            Assert(await MatchesRuleSetAsync(core, geositeNonCn, tunnelDomain), "Tunnel/overseas domain missing from geosite-noncn: " + tunnelDomain);
        }

        foreach (var cnIp in new[] { "58.42.62.81", "183.60.230.236", "183.47.118.145", "119.147.19.225", "27.155.118.60", "223.5.5.5",
            "2408:8000::1", "2409:8000::1", "240e::1", "2400:3200::1" })
            Assert(await MatchesRuleSetAsync(core, geoip, cnIp), "Expected CN IPv4/IPv6 did not match geoip-cn: " + cnIp);

        foreach (var nonCnIp in new[] { "9.9.9.9", "1.1.1.1", "8.8.8.8", "198.19.0.1", "198.19.128.1", "192.168.1.1",
            "2606:4700::6810:b8f1", "2001:4860:4860::8888", "fc00::1", "fdfe:dcba:9876::1" })
            Assert(!await MatchesRuleSetAsync(core, geoip, nonCnIp), "Non-CN IPv4/IPv6 unexpectedly matched geoip-cn: " + nonCnIp);

        var folder = Path.Combine(Path.GetTempPath(), "PrivateLink-cn-core-check-" + Guid.NewGuid().ToString("N"));
        SecureFiles.EnsureDirectory(folder);
        try
        {
            var cache = Path.Combine(folder, "dns.db");
            var vless = new NodeProfile("vless", "203.0.113.42", 443, TestUuid, "example.com", new string('A', 43), "abcd");
            var mux = vless with { Port = NetworkTuning.MultiplexPort, Multiplex = true };
            var hy2 = new NodeProfile("hy2", "203.0.113.42", 443, "", "203.0.113.42", "", "",
                Protocol: NodeProfile.Hysteria2Protocol, Password: "test-password-only", CertificatePin: TestPin, HopPorts: "20000-20999");
            var tuic = new NodeProfile("tuic", "203.0.113.42", 8445, TestUuid, "example.com", "", "",
                Protocol: NodeProfile.TuicProtocol, Password: "test-password-only", CertificatePin: TestPin);

            foreach (var profile in new[] { vless, mux, hy2, tuic })
            foreach (var mode in new[] { ConnectionMode.Proxy, ConnectionMode.Tun })
            foreach (var dualStack in new[] { false, true })
            {
                var root = ConfigFactory.Build(profile, mode, new string('C', 64), dualStack);
                root["experimental"]!["cache_file"]!["path"] = cache;
                if (profile.Multiplex)
                    NetworkTuning.EnableMuxPools(root, new MuxControl(51000, new string('m', 64), 51001, 51002));
                var path = Path.Combine(folder, $"{profile.Protocol}-{(profile.Multiplex ? "mux" : "base")}-{mode}-{(dualStack ? "v46" : "v4")}.json");
                SecureFiles.Write(path, root.ToJsonString());
                await NetworkChecks.CheckConfigAsync(core, path);

                if (mode == ConnectionMode.Tun && !dualStack)
                {
                    var blocked = RuntimeConfigBuilder.Build(root, profile, mode, cache, enableIpv6: false, blockIpv6Leak: true);
                    var blockedPath = Path.Combine(folder, $"{profile.Protocol}-{(profile.Multiplex ? "mux" : "base")}-tun-v4-blockv6.json");
                    SecureFiles.Write(blockedPath, blocked.ToJsonString());
                    await NetworkChecks.CheckConfigAsync(core, blockedPath);
                }
            }
        }
        finally
        {
            foreach (var file in Directory.EnumerateFiles(folder)) File.Delete(file);
            Directory.Delete(folder, recursive: false);
        }
        Console.WriteLine("PASS China domestic optimization: real sing-box rule-set matches and multi-protocol configuration checks");
    }

    // Explicit opt-in live verification across every saved node in --source using isolated
    // loopback proxies. Never touches TUN, system proxy, running client, credentials or logs home IP.
    internal static async Task RunLiveAsync(string sourceDirectory)
    {
        var installation = Path.GetFullPath(sourceDirectory);
        var core = Path.Combine(installation, "runtime", "sing-box.exe");
        var templatePath = Path.Combine(installation, "runtime", "client-tun.json");
        var policyPath = Path.Combine(installation, "data", "node-performance.json");
        var baseProperty = typeof(FriendPackage).GetProperty(nameof(FriendPackage.BaseDirectory))!;
        var previousBase = FriendPackage.BaseDirectory;
        IReadOnlyList<NodeProfile> profiles;
        try
        {
            baseProperty.SetValue(null, installation);
            profiles = ProfileStore.LoadAll();
        }
        finally { baseProperty.SetValue(null, previousBase); }
        Assert(profiles.Count > 0, "No saved profiles found in --source installation");

        var template = JsonNode.Parse(await File.ReadAllTextAsync(templatePath))!.AsObject();
        var (_, _, geoip) = ChinaRuleSets.EnsureExtracted();

        for (var index = 0; index < profiles.Count; index++)
        {
            var node = profiles[index];
            var folder = Path.Combine(Path.GetTempPath(), "PrivateLink-cn-live-" + Guid.NewGuid().ToString("N"));
            SecureFiles.EnsureDirectory(folder);
            QuicSessionPool? quicPool = null;
            try
            {
                var proxyPort = NetworkChecks.FreePort();
                var dnsPort = NetworkChecks.FreePort();
                var cachePath = Path.Combine(folder, "dns.db");
                var root = RuntimeConfigBuilder.Build(template, node, ConnectionMode.Proxy, cachePath);
                root["inbounds"] = new JsonArray(
                    new JsonObject { ["type"] = "mixed", ["tag"] = "isolated-proxy", ["listen"] = "127.0.0.1", ["listen_port"] = proxyPort },
                    new JsonObject { ["type"] = "direct", ["tag"] = "isolated-dns", ["listen"] = "127.0.0.1", ["listen_port"] = dnsPort });
                root["route"]!["rules"]!.AsArray().Insert(0, new JsonObject
                {
                    ["inbound"] = new JsonArray("isolated-dns"), ["action"] = "hijack-dns"
                });
                // If an existing TUN session is currently active on the machine, bind the
                // isolated proxy-only test core's default interface to the physical NIC,
                // mirroring how a real TUN core excludes its own PrivateLink adapter.
                if (FindPhysicalGatewayInterface() is { } physicalNic)
                {
                    root["route"]!.AsObject().Remove("auto_detect_interface");
                    root["route"]!["default_interface"] = physicalNic;
                }
                root.Remove("experimental");

                var policy = NodePerformancePolicy.LoadFor(policyPath, node);
                if (policy is not null) NodePerformancePolicy.Apply(root, node, policy);
                var sessions = policy?.Sessions ?? QuicPoolPreference.DefaultSessionCount;
                if (node.UsesQuic && sessions > 1)
                {
                    var plan = QuicPoolPlan.Create(sessions);
                    QuicPoolConfig.Apply(root, plan);
                    quicPool = new QuicSessionPool(plan);
                    quicPool.Start();
                }

                var configPath = Path.Combine(folder, "live.json");
                SecureFiles.Write(configPath, root.ToJsonString());
                await NetworkChecks.CheckConfigAsync(core, configPath);

                using var process = await NetworkChecks.StartCoreAsync(core, configPath, proxyPort);
                try
                {
                    if (quicPool is not null)
                    {
                        var ready = await quicPool.VerifyMembersAsync(node.Server, CancellationToken.None);
                        Assert(ready >= 1, $"QUIC session pool failed exit verification on profile #{index}");
                    }

                    using var handler = new HttpClientHandler
                    {
                        UseProxy = true,
                        Proxy = new System.Net.WebProxy($"http://127.0.0.1:{proxyPort}"),
                        AllowAutoRedirect = true
                    };
                    using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };

                    var overseasIp1 = (await http.GetStringAsync("https://api.ipify.org")).Trim();
                    var overseasIp2 = (await http.GetStringAsync("https://icanhazip.com")).Trim();
                    Assert(overseasIp1 == node.Server && overseasIp2 == node.Server,
                        $"Overseas exit IP mismatch on profile #{index} ({node.ProtocolDisplayName})");

                    var tunnelWatch = Stopwatch.StartNew();
                    using (var gstatic = await http.GetAsync("https://www.gstatic.com/generate_204"))
                        Assert((int)gstatic.StatusCode == 204, "Tunnel latency probe failed");
                    var tunnelMs = tunnelWatch.ElapsedMilliseconds;

                    using (var browserHandler = new HttpClientHandler
                    {
                        UseProxy = true,
                        Proxy = new System.Net.WebProxy($"http://127.0.0.1:{proxyPort}"),
                        UseCookies = false,
                        AllowAutoRedirect = false,
                        AutomaticDecompression = System.Net.DecompressionMethods.All
                    })
                    using (var browserHttp = new HttpClient(browserHandler) { Timeout = TimeSpan.FromSeconds(12) })
                    {
                        var compat = await BrowserCompatibility.CheckAsync(browserHttp);
                        Assert(compat.All(c => c.Status == BrowserCompatibilityStatus.Healthy),
                            $"Browser compatibility check did not stay healthy on profile #{index}");
                    }

                    var domesticIpWatch = Stopwatch.StartNew();
                    var zoneJson = JsonNode.Parse(await http.GetStringAsync("https://api.bilibili.com/x/web-interface/zone"))!;
                    var domesticEchoMs = domesticIpWatch.ElapsedMilliseconds;
                    var domesticIpText = ((string?)zoneJson["data"]?["addr"] ?? "").Trim();
                    var domesticCountry = ((string?)zoneJson["data"]?["country"] ?? "").Trim();
                    Assert(domesticCountry == "中国" &&
                        System.Net.IPAddress.TryParse(domesticIpText, out var parsedDomestic) &&
                        parsedDomestic.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                        domesticIpText != node.Server &&
                        await MatchesRuleSetAsync(core, geoip, domesticIpText),
                        $"Domestic traffic did not exit via local mainland IPv4 on profile #{index} (country={domesticCountry})");

                    var baiduWatch = Stopwatch.StartNew();
                    using (var baidu = await http.GetAsync("https://www.baidu.com/", HttpCompletionOption.ResponseHeadersRead))
                        Assert(baidu.IsSuccessStatusCode, "Domestic Baidu check failed");
                    var baiduMs = baiduWatch.ElapsedMilliseconds;

                    var qqWatch = Stopwatch.StartNew();
                    using (var qq = await http.GetAsync("https://www.qq.com/", HttpCompletionOption.ResponseHeadersRead))
                        Assert(qq.IsSuccessStatusCode, "Domestic QQ check failed");
                    var qqMs = qqWatch.ElapsedMilliseconds;

                    // www.16688.com.cn is sinkholed to 0.0.0.0 by AliDNS (223.5.5.5); verify
                    // automatic fallback to Tencent DNSPod DoH (120.53.53.53) loads it cleanly.
                    var fallbackWatch = Stopwatch.StartNew();
                    using (var fallbackResp = await http.GetAsync("https://www.16688.com.cn/about", HttpCompletionOption.ResponseHeadersRead))
                        Assert(fallbackResp.IsSuccessStatusCode, "AliDNS-sinkholed domestic domain fallback check failed (www.16688.com.cn)");
                    var fallbackMs = fallbackWatch.ElapsedMilliseconds;

                    Console.WriteLine($"PASS live node #{index} [{node.Name}] ({node.ProtocolDisplayName}): " +
                        $"overseas exit={overseasIp1}, gstatic={tunnelMs} ms, Bing/MSN=Healthy, " +
                        $"domestic exit=geoip-cn verified ({domesticEchoMs} ms), baidu={baiduMs} ms, qq={qqMs} ms, 16688={fallbackMs} ms");
                }
                finally
                {
                    await NetworkChecks.StopTestCoreAsync(process);
                }
            }
            finally
            {
                quicPool?.Dispose();
                foreach (var file in Directory.EnumerateFiles(folder)) File.Delete(file);
                Directory.Delete(folder, recursive: false);
            }
        }
    }

    private static void VerifyChinaRoutingShape(JsonObject root, NodeProfile profile, ConnectionMode mode, string expectedDirectTag, bool dualStack)
    {
        var direct = root["outbounds"]!.AsArray().Single(x => (string?)x?["type"] == "direct")!;
        var expectedStrategy = dualStack ? "prefer_ipv4" : "ipv4_only";
        Assert((string?)direct["tag"] == expectedDirectTag &&
            (string?)direct["domain_resolver"]?["server"] == NetworkTuning.CnDnsBackupTag &&
            (string?)direct["domain_resolver"]?["strategy"] == expectedStrategy,
            "Direct outbound is missing the expected domestic backup domain resolver strategy");

        var dns = root["dns"]!.AsObject();
        var servers = dns["servers"]!.AsArray();
        Assert((string?)servers[0]?["tag"] == "remote-dns" && (string?)servers[0]?["detour"] == NetworkTuning.ExitTag,
            "Primary encrypted tunnel DNS moved from index 0");
        Assert((string?)servers[1]?["tag"] == NetworkTuning.CnDnsTag &&
            (string?)servers[1]?["type"] == "https" &&
            (string?)servers[1]?["server"] == NetworkTuning.CnDnsServer &&
            (bool?)servers[1]?["tls"]?["enabled"] == true &&
            servers[1]?["detour"] is null,
            "Primary domestic DoH server is missing or misconfigured");
        Assert((string?)servers[2]?["tag"] == NetworkTuning.CnDnsBackupTag &&
            (string?)servers[2]?["type"] == "https" &&
            (string?)servers[2]?["server"] == NetworkTuning.CnDnsBackupServer &&
            (bool?)servers[2]?["tls"]?["enabled"] == true &&
            servers[2]?["detour"] is null,
            "Backup domestic DoH server is missing or misconfigured");
        Assert((string?)dns["final"] == "remote-dns" && (string?)root["route"]?["default_domain_resolver"] == "remote-dns" &&
            (string?)dns["strategy"] == expectedStrategy,
            "Default DNS fallback escaped the encrypted tunnel or strategy mismatched");

        var dnsRules = dns["rules"]!.AsArray();
        var cnDnsStart = dualStack ? 1 : 2;
        if (!dualStack)
        {
            Assert((string?)dnsRules[0]?["action"] == "predefined" &&
                dnsRules[0]?["query_type"]?.AsArray().Select(x => (string?)x).SequenceEqual(["AAAA"]) == true,
                "AAAA local answer must remain first in IPv4-only mode");
            Assert((string?)dnsRules[1]?["action"] == "predefined" &&
                dnsRules[1]?["domain"]?.AsArray().Select(x => (string?)x).SequenceEqual(["localhost"]) == true,
                "localhost local answer must follow AAAA before geosite-cn and FakeIP");
        }
        else
        {
            Assert((string?)dnsRules[0]?["action"] == "predefined" &&
                dnsRules[0]?["domain"]?.AsArray().Select(x => (string?)x).SequenceEqual(["localhost"]) == true,
                "Dual-stack localhost local answer must be first");
        }

        // Verify the 8-rule geosite-cn evaluate + sinkhole/rcode fallback + outage failover sequence.
        var expectedSinkholes = new[] { "0.0.0.0/32", "127.0.0.0/8", "::/128", "::1/128" };
        Assert((string?)dnsRules[cnDnsStart]?["action"] == "evaluate" &&
            (string?)dnsRules[cnDnsStart]?["server"] == NetworkTuning.CnDnsTag &&
            dnsRules[cnDnsStart]?["rule_set"]?.AsArray().Select(x => (string?)x).SequenceEqual([ChinaRuleSets.GeositeCnTag]) == true,
            "geosite-cn primary evaluate rule must precede sinkhole fallbacks and FakeIP");
        Assert((bool?)dnsRules[cnDnsStart + 1]?["match_response"] == true &&
            (string?)dnsRules[cnDnsStart + 1]?["action"] == "evaluate" &&
            (string?)dnsRules[cnDnsStart + 1]?["server"] == NetworkTuning.CnDnsBackupTag &&
            dnsRules[cnDnsStart + 1]?["ip_cidr"]?.AsArray().Select(x => (string?)x).SequenceEqual(expectedSinkholes) == true,
            "Sinkhole IP fallback rule to cn-dns-backup is missing or misconfigured");
        Assert((bool?)dnsRules[cnDnsStart + 2]?["match_response"] == true &&
            (string?)dnsRules[cnDnsStart + 2]?["response_rcode"] == "SERVFAIL" &&
            (string?)dnsRules[cnDnsStart + 2]?["server"] == NetworkTuning.CnDnsBackupTag &&
            (bool?)dnsRules[cnDnsStart + 3]?["match_response"] == true &&
            (string?)dnsRules[cnDnsStart + 3]?["response_rcode"] == "REFUSED" &&
            (string?)dnsRules[cnDnsStart + 3]?["server"] == NetworkTuning.CnDnsBackupTag &&
            (bool?)dnsRules[cnDnsStart + 4]?["match_response"] == true &&
            (string?)dnsRules[cnDnsStart + 4]?["response_rcode"] == "NXDOMAIN" &&
            (string?)dnsRules[cnDnsStart + 4]?["server"] == NetworkTuning.CnDnsBackupTag,
            "DNS rcode fallback rules (SERVFAIL/REFUSED/NXDOMAIN) to cn-dns-backup are missing");
        Assert((bool?)dnsRules[cnDnsStart + 5]?["match_response"] == true &&
            (string?)dnsRules[cnDnsStart + 5]?["action"] == "route" &&
            (string?)dnsRules[cnDnsStart + 5]?["server"] == NetworkTuning.RemoteDnsTag &&
            dnsRules[cnDnsStart + 5]?["ip_cidr"]?.AsArray().Select(x => (string?)x).SequenceEqual(expectedSinkholes) == true,
            "Dual-sinkhole fallback rule to remote-dns is missing");
        Assert((bool?)dnsRules[cnDnsStart + 6]?["match_response"] == true &&
            (string?)dnsRules[cnDnsStart + 6]?["action"] == "respond",
            "match_response respond terminator is missing");
        Assert((string?)dnsRules[cnDnsStart + 7]?["action"] == "route" &&
            (string?)dnsRules[cnDnsStart + 7]?["server"] == NetworkTuning.CnDnsBackupTag &&
            dnsRules[cnDnsStart + 7]?["rule_set"]?.AsArray().Select(x => (string?)x).SequenceEqual([ChinaRuleSets.GeositeCnTag]) == true,
            "geosite-cn outage failover route to cn-dns-backup is missing");

        var afterCnDns = cnDnsStart + 8;
        if (!dualStack)
        {
            if (mode == ConnectionMode.Tun)
            {
                Assert(dnsRules.Count == afterCnDns + 2 &&
                    (string?)dnsRules[afterCnDns]?["server"] == NetworkTuning.RemoteDnsTag &&
                    (string?)dnsRules[afterCnDns + 1]?["server"] == NetworkTuning.FakeIpTag,
                    "IPv4-only TUN must bypass FakeIP for IPv6-only probe names then route A to FakeIP");
            }
            else
                Assert(dnsRules.Count == afterCnDns, "IPv4-only Proxy mode must only have AAAA, localhost and geosite-cn DNS rules");
        }
        else
        {
            if (mode == ConnectionMode.Tun)
            {
                Assert(dnsRules.Count == afterCnDns + 1 && (string?)dnsRules[afterCnDns]?["server"] == NetworkTuning.FakeIpTag &&
                    dnsRules[afterCnDns]?["query_type"]?.AsArray().Select(x => (string?)x).SequenceEqual(["A", "AAAA"]) == true,
                    "Dual-stack TUN FakeIP rule must capture both A and AAAA after geosite-cn");
            }
            else
                Assert(dnsRules.Count == afterCnDns, "Dual-stack Proxy mode must only have localhost and geosite-cn DNS rules");
        }

        var ruleSets = root["route"]!["rule_set"]!.AsArray();
        Assert(ruleSets.Count == 3 &&
            (string?)ruleSets[0]?["tag"] == ChinaRuleSets.GeositeCnTag &&
            (string?)ruleSets[1]?["tag"] == ChinaRuleSets.GeositeNonCnTag &&
            (string?)ruleSets[2]?["tag"] == ChinaRuleSets.GeoipCnTag,
            "Route rule_set definitions are missing");

        var routeRules = root["route"]!["rules"]!.AsArray();
        var privateIndex = routeRules.Select((r, idx) => (r, idx))
            .Single(x => (bool?)x.r?["ip_is_private"] == true && (string?)x.r?["outbound"] == expectedDirectTag).idx;
        var sniffIndex = routeRules.Select((r, idx) => (r, idx))
            .Single(x => (string?)x.r?["action"] == "sniff").idx;
        var sniffRule = routeRules[sniffIndex]!.AsObject();
        Assert(sniffRule["port"] is null &&
            sniffRule["sniffer"]?.AsArray().Select(x => (string?)x).SequenceEqual(["http", "tls", "quic"]) == true,
            "Sniff rule must inspect HTTP/TLS/QUIC across all ports");
        var cnResolveIndex = routeRules.Select((r, idx) => (r, idx))
            .Single(x => (string?)x.r?["action"] == "resolve" &&
                x.r?["server"] is null &&
                x.r?["rule_set"]?.AsArray().Select(s => (string?)s).SequenceEqual([ChinaRuleSets.GeositeCnTag]) == true).idx;
        var cnDomainIndex = IndexOfGeositeCnRoute(routeRules);
        var resolveIndex = routeRules.Select((r, idx) => (r, idx))
            .Single(x => (string?)x.r?["action"] == "resolve" &&
                (bool?)x.r?["invert"] == true &&
                x.r?["rule_set"]?.AsArray().Select(s => (string?)s).SequenceEqual([ChinaRuleSets.GeositeNonCnTag]) == true &&
                (string?)x.r?["server"] == NetworkTuning.RemoteDnsTag).idx;
        var cnIpIndex = IndexOfGeoipCnRoute(routeRules);
        Assert(privateIndex < sniffIndex, "Private/loopback direct routing must precede sniffing");
        Assert(sniffIndex + 1 == cnResolveIndex && cnResolveIndex + 1 == cnDomainIndex,
            "HTTP/TLS/QUIC sniffing must immediately precede geosite-cn resolve and direct routing");
        Assert(cnDomainIndex < resolveIndex && resolveIndex + 1 == cnIpIndex,
            "Unknown-domain remote resolve must follow geosite-cn and immediately precede logical geoip-cn direct routing");
        if (!dualStack)
        {
            var ipv6Index = routeRules.Select((r, idx) => (r, idx))
                .Single(x => (int?)x.r?["ip_version"] == 6 && (string?)x.r?["action"] == "reject").idx;
            Assert(privateIndex < ipv6Index && ipv6Index < sniffIndex, "IPv4-only IPv6 rejection must follow private direct and precede sniffing");
            var probeRejectIndex = routeRules.Select((r, idx) => (r, idx))
                .Single(x => (string?)x.r?["action"] == "reject" && x.r?["domain"] is JsonArray d &&
                    d.Any(v => (string?)v == "ipv6.msftconnecttest.com")).idx;
            Assert(cnDomainIndex < probeRejectIndex && probeRejectIndex < resolveIndex,
                "IPv6 probe domain reject must follow geosite-cn so domestic 6.*/v6.* domains are not rejected");
        }
        else
        {
            Assert(!routeRules.Any(r => (int?)r?["ip_version"] == 6 && (string?)r?["action"] == "reject"),
                "Dual-stack configuration still rejected IPv6 connections");
        }
        Assert((string?)routeRules[cnDomainIndex]?["outbound"] == expectedDirectTag &&
            (string?)routeRules[cnIpIndex]?["outbound"] == expectedDirectTag,
            "China route rules point at the wrong direct outbound");

        if (mode == ConnectionMode.Tun && !profile.IsTuic)
        {
            var quicRejectIndex = routeRules.Select((r, idx) => (r, idx))
                .Single(x => (string?)x.r?["action"] == "reject" && (string?)x.r?["network"] == "udp" && (int?)x.r?["port"] == 443).idx;
            Assert(cnIpIndex < quicRejectIndex, "Browser UDP 443 reject must follow both geosite-cn and geoip-cn direct rules so domestic HTTP/3 stays native");
        }
    }

    private static void VerifySecurityRejections(JsonObject valid)
    {
        foreach (var mutate in new Action<JsonObject>[]
        {
            cfg => cfg["route"]!["rule_set"]![0]!["type"] = "remote",
            cfg => cfg["route"]!["rule_set"]![0]!["path"] = Path.Combine(Path.GetTempPath(), "missing-" + Guid.NewGuid().ToString("N") + ".srs"),
            cfg => cfg["route"]!["rule_set"]![1]!["path"] = Path.Combine(Path.GetTempPath(), "missing-noncn-" + Guid.NewGuid().ToString("N") + ".srs"),
            cfg => cfg["route"]!["rule_set"]!.AsArray().RemoveAt(1),
            cfg => cfg["route"]!["rule_set"]!.AsArray().RemoveAt(2),
            cfg => cfg["route"]!.AsObject().Remove("rule_set"),
            cfg => cfg["dns"]!["servers"]![1]!["type"] = "udp",
            cfg => cfg["dns"]!["servers"]![1]!["tls"]!["enabled"] = false,
            cfg => cfg["dns"]!["servers"]![1]!["tls"]!["insecure"] = true,
            cfg => cfg["dns"]!["servers"]![2]!["type"] = "udp",
            cfg => cfg["dns"]!["servers"]![2]!["tls"]!["enabled"] = false,
            cfg => cfg["dns"]!["servers"]![2]!["tls"]!["insecure"] = true,
            cfg => cfg["dns"]!["final"] = NetworkTuning.CnDnsTag,
            cfg => cfg["dns"]!["final"] = NetworkTuning.CnDnsBackupTag,
            cfg => cfg["dns"]!["servers"]![0]!.AsObject().Remove("detour"),
            cfg => cfg["inbounds"]![1]!["route_address"] = new JsonArray("0.0.0.0/1", "128.0.0.0/1"),
            cfg => cfg["inbounds"]![1]!["route_exclude_address"]!.AsArray().Add("2000::/3")
        })
        {
            var bad = valid.DeepClone().AsObject();
            mutate(bad);
            ValidateWithMainForm(bad, accept: false);
        }
    }

    private static void ValidateWithMainForm(JsonObject config, bool accept)
    {
        var validate = typeof(VpsVpnApp.MainForm).GetMethod("ValidateRuntimeConfig",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        var path = Path.Combine(Path.GetTempPath(), "PrivateLink-cn-validate-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(path, config.ToJsonString());
            try
            {
                validate.Invoke(null, [path]);
                if (!accept) throw new InvalidOperationException("Unsafe China routing configuration was accepted");
            }
            catch (TargetInvocationException ex) when (!accept && ex.InnerException is InvalidDataException) { }
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    private static string? FindPhysicalGatewayInterface() =>
        System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .FirstOrDefault(nic =>
                nic.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up &&
                nic.NetworkInterfaceType is System.Net.NetworkInformation.NetworkInterfaceType.Wireless80211
                    or System.Net.NetworkInformation.NetworkInterfaceType.Ethernet &&
                !nic.Name.Equals(RuntimeConfigBuilder.TunInterfaceName, StringComparison.OrdinalIgnoreCase) &&
                !nic.Description.Contains("VMware", StringComparison.OrdinalIgnoreCase) &&
                !nic.Description.Contains("Virtual", StringComparison.OrdinalIgnoreCase) &&
                nic.GetIPProperties().GatewayAddresses.Any(g =>
                    g.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                    !g.Address.Equals(System.Net.IPAddress.Any)))?.Name;

    private static int IndexOfGeositeCnRoute(JsonArray rules) =>
        rules.Select((r, idx) => (r, idx))
            .Single(x => (string?)x.r?["action"] == "route" &&
                x.r?["rule_set"] is JsonArray sets &&
                sets.Select(s => (string?)s).SequenceEqual([ChinaRuleSets.GeositeCnTag])).idx;

    private static int IndexOfGeoipCnRoute(JsonArray rules) =>
        rules.Select((r, idx) => (r, idx))
            .Single(x => (string?)x.r?["type"] == "logical" &&
                (string?)x.r?["mode"] == "and" &&
                x.r?["rules"] is JsonArray subs && subs.Count == 2 &&
                subs[0]?["rule_set"]?.AsArray().Select(s => (string?)s).SequenceEqual([ChinaRuleSets.GeositeNonCnTag]) == true &&
                (bool?)subs[0]?["invert"] == true &&
                subs[1]?["rule_set"]?.AsArray().Select(s => (string?)s).SequenceEqual([ChinaRuleSets.GeoipCnTag]) == true).idx;

    private static async Task<bool> MatchesRuleSetAsync(string corePath, string srsPath, string target)
    {
        var info = new ProcessStartInfo(corePath)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (var arg in new[] { "rule-set", "match", "-f", "binary", srsPath, target }) info.ArgumentList.Add(arg);
        using var process = Process.Start(info)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        var text = ((await stdout) + (await stderr)).Trim();
        Assert(process.ExitCode == 0, $"sing-box rule-set match failed for {target}: {text}");
        return text.Length > 0;
    }

    private static void ExpectInvalid(Action action, string message)
    {
        try { action(); }
        catch (InvalidDataException) { return; }
        throw new InvalidOperationException(message);
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
