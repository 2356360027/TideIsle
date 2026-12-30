using System.Text.Json;
using System.Text.Json.Nodes;
using VpsVpnApp.Core;

internal static class TuicChecks
{
    private static readonly string TestUuid = Guid.NewGuid().ToString();
    private static readonly string TestPin = Convert.ToBase64String(Enumerable.Repeat((byte)0xfb, 32).ToArray());

    // Synthetic profiles only. This never opens a tunnel, reads saved credentials, changes
    // routes/proxy settings, or contacts the test address from RFC 5737.
    internal static void RunOffline()
    {
        var tuic = Tuic();
        tuic.Validate();
        Assert(tuic.IsTuic && tuic.UsesQuic && !tuic.IsVless && !tuic.IsHysteria2,
            "TUIC transport classification is incorrect");
        var link = tuic.ToShareUri();
        Assert(link.StartsWith("tuic://", StringComparison.Ordinal) && link.Contains("pinSHA256="),
            "TUIC did not produce a pinned share link");
        Assert(NodeProfile.ImportUri(link) == tuic, "TUIC share link round trip lost fields");
        var reserved = tuic with { Name = "TUIC / 测试 #1", Password = "test-only:p@ss/?#%+word中文" };
        Assert(NodeProfile.ImportUri(reserved.ToShareUri()) == reserved,
            "TUIC share link did not preserve escaped credentials or display name");
        Assert(JsonSerializer.Deserialize<NodeProfile>(JsonSerializer.Serialize(tuic)) == tuic,
            "TUIC profile persistence lost fields");
        var pinnedIp = tuic with { ServerName = tuic.Server };
        Assert(NodeProfile.ImportUri(pinnedIp.ToShareUri()) == pinnedIp,
            "TUIC share link did not preserve pinned-IP TLS");
        var publicCertificate = tuic with { CertificatePin = "" };
        publicCertificate.Validate();
        Assert(NodeProfile.ImportUri(publicCertificate.ToShareUri()) == publicCertificate,
            "TUIC share link did not preserve normal domain certificate verification");

        VerifyRejections(tuic);
        VerifyLegacyProfiles();
        VerifyConfigurations(tuic);
        VerifyIsolatedConfigurations(tuic);
        VerifyCandidates(tuic);
        VerifyPinnedCandidatesWithoutSni(tuic);
        VerifyQuicFallbackMigration(tuic);
        VerifyCredentialSensitiveProfileStore(tuic);
        Console.WriteLine("PASS TUIC: profile/URI/JSON round trips, strict TLS and transport validation, " +
            "BBR/native/disabled 0-RTT, protocol switching, isolated preflight/maintenance, " +
            "same-IP fallback, QUIC route migration and case-sensitive DPAPI catalog");
    }

    internal static async Task CheckCoreAsync(string installationDirectory)
    {
        var core = Path.Combine(Path.GetFullPath(installationDirectory), "runtime", "sing-box.exe");
        if (!File.Exists(core)) throw new FileNotFoundException("The explicit --source installation has no sing-box core.", core);
        var folder = Path.Combine(Path.GetTempPath(), "PrivateLink-tuic-check-" + Guid.NewGuid().ToString("N"));
        SecureFiles.EnsureDirectory(folder);
        try
        {
            var cache = Path.Combine(folder, "dns.db");
            var tuic = Tuic();
            var vless = Vless();
            var hy2 = Hysteria2();
            foreach (var mode in new[] { ConnectionMode.Proxy, ConnectionMode.Tun })
            {
                var direct = ConfigFactory.Build(tuic, mode, new string('x', 32));
                var vision = ConfigFactory.Build(vless, mode, new string('x', 32));
                var hysteria = ConfigFactory.Build(hy2, mode, new string('x', 32));
                var mux = ConfigFactory.Build(vless with { Port = NetworkTuning.MultiplexPort, Multiplex = true },
                    mode, new string('x', 32));
                var configs = new (string Name, JsonObject Root)[]
                {
                    ("tuic-factory", direct),
                    ("vless-to-tuic", RuntimeConfigBuilder.Build(vision, tuic, mode, cache)),
                    ("hy2-to-tuic", RuntimeConfigBuilder.Build(hysteria, tuic, mode, cache)),
                    ("mux-to-tuic", RuntimeConfigBuilder.Build(mux, tuic, mode, cache)),
                    ("tuic-to-vless", RuntimeConfigBuilder.Build(direct, vless, mode, cache)),
                    ("tuic-to-hy2", RuntimeConfigBuilder.Build(direct, hy2, mode, cache)),
                    ("tuic-preflight", OutboundPreflight.BuildConfiguration(vision, tuic, 23456, cache, "test-preflight-password")),
                    ("tuic-maintenance", NodeRelay.BuildConfiguration(vision, tuic, 23457, cache))
                };
                foreach (var (name, root) in configs)
                {
                    if (root["experimental"]?["cache_file"] is JsonObject cacheFile) cacheFile["path"] = cache;
                    var path = Path.Combine(folder, $"{name}-{mode.ToString().ToLowerInvariant()}.json");
                    SecureFiles.Write(path, root.ToJsonString());
                    await NetworkChecks.CheckConfigAsync(core, path);
                }
            }
        }
        finally
        {
            foreach (var path in Directory.EnumerateFiles(folder)) File.Delete(path);
            Directory.Delete(folder, recursive: false);
        }
        Console.WriteLine("PASS TUIC core checks: both modes and all protocol migrations (check only; no network)");
    }

    private static void VerifyRejections(NodeProfile tuic)
    {
        foreach (var bad in new[]
        {
            tuic with { Uuid = "not-a-uuid" },
            tuic with { Password = "" },
            tuic with { CertificatePin = "not-a-sha256-pin" },
            tuic with { CertificatePin = "", ServerName = tuic.Server },
            tuic with { TlsInsecure = true },
            tuic with { Multiplex = true },
            tuic with { HopPorts = "20000-20999" },
            tuic with { Protocol = "unsupported" },
            tuic with { Protocol = null! },
            tuic with { Uuid = null! },
            tuic with { Password = null! },
            tuic with { ServerName = null!, CertificatePin = "" },
            tuic with { Port = 0 }
        })
            ExpectInvalid(bad.Validate, "Invalid TUIC profile was accepted");

        // Values that change transport/security semantics must not disappear on import.
        foreach (var parameter in new[]
        {
            "insecure=1", "zero_rtt_handshake=1", "udp_relay_mode=quic",
            "congestion_control=cubic", "alpn=h2", "mport=20000-20999"
        })
        {
            var baseLink = "tuic://" + TestUuid + ":test-password-only@203.0.113.44:8445/?sni=example.com";
            ExpectInvalid(() => NodeProfile.ImportUri(baseLink + "&" + parameter),
                "Unsupported TUIC share-link semantics were silently ignored: " + parameter);
        }

        var outbound = ConfigFactory.CreateOutbound(tuic);
        foreach (var mutate in new Action<JsonObject>[]
        {
            item => item["zero_rtt_handshake"] = true,
            item => item["congestion_control"] = "cubic",
            item => item["udp_relay_mode"] = "quic",
            item => item["tls"]!["insecure"] = true,
            item => item["tls"]!["enabled"] = false,
            item => item["tls"]!["alpn"] = new JsonArray("h2"),
            item => item["multiplex"] = new JsonObject { ["enabled"] = true }
        })
        {
            var unsupported = outbound.DeepClone().AsObject();
            mutate(unsupported);
            var root = new JsonObject { ["outbounds"] = new JsonArray(unsupported) };
            ExpectInvalid(() => NodeProfile.ImportSingBox(root.ToJsonString()),
                "Unsupported TUIC JSON semantics were silently ignored");
        }
    }

    private static void VerifyLegacyProfiles()
    {
        var vless = Vless();
        var legacy = JsonNode.Parse(JsonSerializer.Serialize(vless))!.AsObject();
        foreach (var name in new[] { "Protocol", "Password", "CertificatePin", "TlsInsecure", "HopPorts" })
            legacy.Remove(name);
        var restored = JsonSerializer.Deserialize<NodeProfile>(legacy.ToJsonString())!;
        restored.Validate();
        Assert(restored.IsVless && !restored.IsTuic && !restored.UsesQuic,
            "A legacy VLESS profile changed protocol");
        Assert(NodeProfile.ImportUri(vless.ToShareUri()) == vless, "Existing VLESS URI behavior changed");
        var hy2 = Hysteria2();
        Assert(NodeProfile.ImportUri(hy2.ToShareUri()) == hy2, "Existing HY2 URI behavior changed");
        foreach (var malformed in new[]
        {
            vless with { PublicKey = null! }, vless with { ShortId = null! },
            hy2 with { ServerName = null!, CertificatePin = "" }
        })
            ExpectInvalid(malformed.Validate, "Malformed legacy profile did not fail with a validation error");

        var sparse = new JsonObject { ["outbounds"] = new JsonArray(null, JsonValue.Create(1),
            new JsonObject { ["type"] = null }, ConfigFactory.CreateOutbound(Tuic())) };
        Assert(NodeProfile.ImportSingBox(sparse.ToJsonString()).IsTuic,
            "TUIC JSON import crashed on unrelated null or non-object entries");

        var mixed = new JsonObject { ["outbounds"] = new JsonArray(
            ConfigFactory.CreateOutbound(Tuic()), ConfigFactory.CreateOutbound(vless), ConfigFactory.CreateOutbound(hy2)) };
        Assert(NodeProfile.ImportSingBox(mixed.ToJsonString()).IsHysteria2,
            "Adding TUIC changed the historical HY2-first import preference");
        mixed["outbounds"]!.AsArray().RemoveAt(2);
        Assert(NodeProfile.ImportSingBox(mixed.ToJsonString()).IsVless,
            "Adding TUIC changed the historical VLESS import preference");
    }

    private static void VerifyConfigurations(NodeProfile tuic)
    {
        var cache = Path.Combine(Path.GetTempPath(), "PrivateLink-tuic-offline-dns.db");
        foreach (var mode in new[] { ConnectionMode.Proxy, ConnectionMode.Tun })
        {
            var root = ConfigFactory.Build(tuic, mode, new string('x', 32));
            AssertTuicConfig(root, tuic, mode);
            var imported = NodeProfile.ImportSingBox(root.ToJsonString());
            Assert(imported.IsTuic && imported.Server == tuic.Server && imported.Port == tuic.Port &&
                imported.Uuid == tuic.Uuid && imported.Password == tuic.Password &&
                imported.CertificatePin == tuic.CertificatePin && imported.ServerName == tuic.ServerName,
                "TUIC sing-box JSON round trip lost fields");
            Assert(NetworkTuning.PreferMultiplex(tuic) == tuic, "TUIC was rewritten into a VLESS multiplex candidate");

            foreach (var previous in new[] { Vless(), Vless() with { Port = NetworkTuning.MultiplexPort, Multiplex = true }, Hysteria2() })
            {
                var source = ConfigFactory.Build(previous, mode, new string('x', 32));
                var unchanged = source.ToJsonString();
                var switched = RuntimeConfigBuilder.Build(source, tuic, mode, cache);
                Assert(source.ToJsonString() == unchanged, "TUIC migration mutated the source template");
                AssertTuicConfig(switched, tuic, mode);
                Assert(RuntimeConfigBuilder.Build(switched, tuic, mode, cache).ToJsonString() == switched.ToJsonString(),
                    "TUIC runtime migration is not idempotent");
                var restored = RuntimeConfigBuilder.Build(switched, previous, mode, cache);
                var exit = NetworkTuning.HasMuxPools(restored)
                    ? restored["outbounds"]!.AsArray().First(x => (string?)x?["tag"] == NetworkTuning.MuxPoolA)!
                    : restored["outbounds"]!.AsArray().First(x => (string?)x?["tag"] == NetworkTuning.ExitTag)!;
                Assert((string?)exit["type"] == previous.Protocol && (string?)exit["server"] == previous.Server,
                    "Switching from TUIC back to an existing protocol failed");
            }
        }
    }

    private static void AssertTuicConfig(JsonObject root, NodeProfile tuic, ConnectionMode mode)
    {
        var outbound = root["outbounds"]!.AsArray().Single(x => (string?)x?["tag"] == NetworkTuning.ExitTag)!;
        Assert((string?)outbound["type"] == "tuic" && (string?)outbound["uuid"] == tuic.Uuid &&
            (string?)outbound["password"] == tuic.Password && (int?)outbound["server_port"] == tuic.Port,
            "TUIC outbound credentials or listener changed");
        Assert((string?)outbound["congestion_control"] == "bbr" &&
            (string?)outbound["udp_relay_mode"] == "native" && (bool?)outbound["zero_rtt_handshake"] == false,
            "TUIC BBR/native/disabled 0-RTT settings are missing");
        Assert((bool?)outbound["tls"]?["enabled"] == true && (bool?)outbound["tls"]?["insecure"] != true &&
            (string?)outbound["tls"]?["certificate_public_key_sha256"] == tuic.CertificatePin &&
            outbound["tls"]?["alpn"] is JsonArray alpn && alpn.Select(x => (string?)x).SequenceEqual(["h3"]),
            "TUIC TLS certificate verification or ALPN was lost");
        foreach (var field in new[] { "flow", "multiplex", "packet_encoding", "server_ports", "hop_interval", "up_mbps", "down_mbps" })
            Assert(outbound[field] is null, "TUIC inherited a foreign protocol field: " + field);
        Assert(outbound["tls"]?["reality"] is null && outbound["tls"]?["utls"] is null,
            "TUIC inherited VLESS TLS transport fields");
        Assert(!NetworkTuning.HasMuxPools(root) && root["outbounds"]!.AsArray().All(item =>
            (string?)item?["tag"] != NetworkTuning.MuxPoolA && (string?)item?["tag"] != NetworkTuning.MuxPoolB),
            "TUIC retained TCP multiplex pools");
        Assert((string?)root["route"]?["final"] == NetworkTuning.ExitTag &&
            (string?)root["dns"]?["servers"]?[0]?["detour"] == NetworkTuning.ExitTag,
            "TUIC default traffic or DNS bypasses the selected VPS");
        Assert(NetworkTuning.HasTun(root) == (mode == ConnectionMode.Tun), "TUIC changed the selected connection mode");
        Assert(root["inbounds"]!.AsArray().Where(x => (string?)x?["type"] == "mixed")
            .All(x => (string?)x?["listen"] == "127.0.0.1"), "TUIC exposed a local proxy beyond loopback");
    }

    private static void VerifyIsolatedConfigurations(NodeProfile tuic)
    {
        // Exercise the GUI's actual preflight builder using a different-protocol TUN
        // template containing inherited bypass and DNS settings that must be stripped.
        var source = ConfigFactory.Build(Vless() with { Multiplex = true, Port = NetworkTuning.MultiplexPort },
            ConnectionMode.Tun, new string('x', 32));
        source["route"]!["rules"]!.AsArray().Add(new JsonObject
        {
            ["domain_suffix"] = new JsonArray("example.com"), ["action"] = "route", ["outbound"] = "lan"
        });
        source["dns"]!["servers"]!.AsArray().Add(new JsonObject { ["type"] = "local", ["tag"] = "inherited-local" });
        source["dns"]!["final"] = "inherited-local";
        var before = source.ToJsonString();
        var cache = Path.Combine(Path.GetTempPath(), "PrivateLink-tuic-unused-cache.db");
        var preflight = OutboundPreflight.BuildConfiguration(source, tuic, 23456, cache, "test-preflight-password");
        Assert(source.ToJsonString() == before, "TUIC preflight mutated the production template");
        AssertTuicConfig(preflight, tuic, ConnectionMode.Proxy);
        var inbound = preflight["inbounds"]!.AsArray();
        Assert(inbound.Count == 1 && (string?)inbound[0]?["type"] == "mixed" &&
            (string?)inbound[0]?["listen"] == "127.0.0.1" && (int?)inbound[0]?["listen_port"] == 23456 &&
            inbound[0]?["users"] is JsonArray users && users.Count == 1 &&
            (string?)users[0]?["username"] == "preflight" && (string?)users[0]?["password"] == "test-preflight-password",
            "TUIC GUI preflight is not one private authenticated loopback listener");
        Assert(preflight["outbounds"]!.AsArray().Count == 1 && preflight["experimental"] is null &&
            preflight["route"]?["rule_set"] is null &&
            preflight["route"]?["rules"] is JsonArray rules && rules.Count == 0,
            "TUIC GUI preflight inherited a bypass outbound, routing rule, cache or API");
        Assert(preflight["dns"]?["servers"] is JsonArray servers && servers.Count == 1 &&
            (string?)servers[0]?["type"] == "https" && (string?)servers[0]?["detour"] == NetworkTuning.ExitTag &&
            (bool?)servers[0]?["tls"]?["enabled"] == true &&
            (string?)preflight["dns"]?["final"] == "remote-dns" && preflight["dns"]?["rules"] is null,
            "TUIC GUI preflight can resolve through inherited local DNS or FakeIP");

        var maintenance = NodeRelay.BuildConfiguration(source, tuic, 23457, cache);
        Assert(source.ToJsonString() == before, "TUIC maintenance configuration mutated the production template");
        var local = maintenance["inbounds"]!.AsArray();
        Assert(local.Count == 1 && (string?)local[0]?["type"] == "mixed" &&
            (string?)local[0]?["listen"] == "127.0.0.1" && (int?)local[0]?["listen_port"] == 23457,
            "TUIC maintenance configuration exposes more than one loopback listener");
        var exits = maintenance["outbounds"]!.AsArray();
        Assert(exits.Count == 1 && (string?)exits[0]?["type"] == NodeProfile.TuicProtocol &&
            (string?)exits[0]?["tag"] == NetworkTuning.ExitTag && (string?)exits[0]?["server"] == tuic.Server &&
            (string?)exits[0]?["uuid"] == tuic.Uuid && (string?)exits[0]?["password"] == tuic.Password &&
            (bool?)exits[0]?["tls"]?["enabled"] == true &&
            (string?)exits[0]?["tls"]?["certificate_public_key_sha256"] == tuic.CertificatePin,
            "TUIC maintenance configuration changed credentials, lost the pin or added a direct outbound");
        var maintenanceRules = maintenance["route"]!["rules"]!.AsArray();
        Assert(maintenanceRules.Count == 2 && (string?)maintenanceRules[0]?["action"] == "route" &&
            (string?)maintenanceRules[0]?["network"] == "tcp" &&
            (string?)maintenanceRules[0]?["outbound"] == NetworkTuning.ExitTag &&
            maintenanceRules[0]?["ip_cidr"] is JsonArray destinations &&
            destinations.Select(value => (string?)value).SequenceEqual([tuic.Server + "/32"]) &&
            (string?)maintenanceRules[1]?["action"] == "reject" &&
            maintenanceRules[1]?["network"] is JsonArray networks &&
            networks.Select(value => (string?)value).SequenceEqual(["tcp", "udp"]),
            "TUIC maintenance configuration permits destinations beyond TCP to the VPS itself");
        Assert(maintenance["dns"] is null && maintenance["experimental"] is null,
            "TUIC maintenance configuration inherited DNS, cache or the control API");
    }

    private static void VerifyCandidates(NodeProfile tuic)
    {
        var hy2 = Hysteria2();
        var vless = Vless();
        var otherExit = tuic with { Server = "203.0.113.45", Name = "different exit" };
        var result = TransportCandidatePolicy.Build(tuic, [vless, hy2, otherExit], muxReachable: true);
        Assert(result[0] == tuic && result.Contains(vless) && result.Contains(hy2),
            "TUIC selection was replaced by synthetic mux or lost saved alternatives");
        Assert(result.All(node => node.Server == tuic.Server), "TUIC fallback crossed exit IPs");
        Assert(TransportCandidatePolicy.Build(vless, [tuic, otherExit], false).Contains(tuic) &&
            TransportCandidatePolicy.Build(hy2, [tuic, otherExit], false).Contains(tuic),
            "Existing protocols cannot fall back to saved same-IP TUIC credentials");
        Assert(TransportCandidatePolicy.Build(tuic, [], true).SequenceEqual([tuic]),
            "TUIC fallback invented credentials or listeners");
        var renamed = tuic with { Name = "renamed", Protocol = "TUIC", ServerName = tuic.ServerName.ToUpperInvariant(), Uuid = tuic.Uuid.ToUpperInvariant() };
        var anotherPassword = tuic with { Password = "different-test-password" };
        result = TransportCandidatePolicy.Build(vless, [tuic, renamed, tuic, anotherPassword, otherExit], false);
        Assert(result.Count(node => node.IsTuic) == 2 && result.Contains(tuic) && result.Contains(anotherPassword),
            "TUIC fallback deduplication lost credentials or treated display/case changes as new nodes");
        Assert(!TransportCandidatePolicy.Build(vless, [tuic with { TlsInsecure = true }], false).Any(node => node.IsTuic),
            "An invalid saved TUIC profile was selected as fallback");
    }

    private static void VerifyPinnedCandidatesWithoutSni(NodeProfile tuic)
    {
        foreach (var serverName in new[] { null, "", " " })
        {
            var pinned = tuic with { ServerName = serverName! };
            pinned.Validate();
            var selected = TransportCandidatePolicy.Build(pinned, [Vless(), Hysteria2()], true);
            Assert(selected[0] == pinned && selected.All(node => node.Server == tuic.Server),
                "A pinned TUIC selection without SNI crashed or changed exit");
            var alternatives = TransportCandidatePolicy.Build(Vless(), [pinned], false);
            Assert(alternatives.Contains(pinned), "A valid pinned TUIC backup without SNI was dropped");
            var explicitIpSni = pinned with { Name = "equivalent IP SNI", ServerName = pinned.Server };
            alternatives = TransportCandidatePolicy.Build(Vless(), [pinned, explicitIpSni], false);
            Assert(alternatives.Count(node => node.IsTuic) == 1 && alternatives.Contains(pinned),
                "Absent and explicit-IP SNI did not share the same pinned TUIC fallback identity");
        }
    }

    private static void VerifyQuicFallbackMigration(NodeProfile tuic)
    {
        static bool IsUdp443Reject(JsonNode? rule) => rule is JsonObject value &&
            (string?)value["action"] == "reject" && (string?)value["network"] == "udp" &&
            (int?)value["port"] == 443;
        static int Rejects(JsonObject root) => root["route"]!["rules"]!.AsArray().Count(IsUdp443Reject);

        var cache = Path.Combine(Path.GetTempPath(), "PrivateLink-tuic-quic-rule-cache.db");
        var vless = ConfigFactory.Build(Vless(), ConnectionMode.Tun, new string('x', 32));
        Assert(Rejects(vless) == 1, "Existing VLESS TUN no longer applies its browser QUIC fallback rule");
        var switched = RuntimeConfigBuilder.Build(vless, tuic, ConnectionMode.Tun, cache);
        Assert(Rejects(switched) == 0, "TUIC TUN inherited the legacy VLESS UDP 443 reject rule");
        switched["route"]!["rules"]!.AsArray().Add(new JsonObject
        {
            ["network"] = "udp", ["port"] = 443, ["action"] = "reject"
        });
        NetworkTuning.Apply(switched, cache);
        Assert(Rejects(switched) == 0, "Applying TUIC tuning did not remove an old UDP 443 reject rule");
        Assert(Rejects(ConfigFactory.Build(tuic, ConnectionMode.Tun, new string('x', 32))) == 0,
            "A new TUIC TUN configuration rejects browser QUIC");
        var restored = RuntimeConfigBuilder.Build(switched, Vless(), ConnectionMode.Tun, cache);
        Assert(Rejects(restored) == 1, "Switching back to VLESS TUN lost its existing QUIC fallback behavior");
        NetworkTuning.Apply(restored, cache);
        Assert(Rejects(restored) == 1, "Repeated VLESS tuning duplicates or removes its QUIC fallback rule");
    }

    private static void VerifyCredentialSensitiveProfileStore(NodeProfile tuic)
    {
        var baseProperty = typeof(FriendPackage).GetProperty(nameof(FriendPackage.BaseDirectory))!;
        var previousBase = FriendPackage.BaseDirectory;
        var folder = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "PrivateLink-tuic-catalog-" + Guid.NewGuid().ToString("N")));
        var data = Path.Combine(folder, "data");
        var catalog = Path.Combine(data, "profiles.dpapi");
        SecureFiles.EnsureDirectory(folder);
        try
        {
            baseProperty.SetValue(null, folder);
            // Verify redirection before the first ProfileStore operation. The real catalog
            // is never queried; all persisted credentials below are synthetic test values.
            Assert(Path.GetFullPath(AppPaths.Base) == folder && Path.GetFullPath(AppPaths.Data) == data,
                "The synthetic profile catalog was not isolated from the actual installation");
            Assert(!File.Exists(catalog), "The isolated TUIC catalog unexpectedly already exists");
            var first = tuic with { Name = "same stored node", Password = "case-sensitive-password",
                CertificatePin = Convert.ToBase64String(new byte[32]) };
            var passwordCase = first with { Password = "Case-sensitive-password" };
            var pinCase = first with { CertificatePin = "a" + first.CertificatePin[1..] };
            foreach (var alternative in new[] { passwordCase, pinCase })
                Assert(first.ToShareUri().Equals(alternative.ToShareUri(), StringComparison.OrdinalIgnoreCase) &&
                    !first.ToShareUri().Equals(alternative.ToShareUri(), StringComparison.Ordinal),
                    "The credential case regression fixture does not exercise case-only share-link differences");

            ProfileStore.SaveAll([first, passwordCase, pinCase, first]);
            var saved = ProfileStore.LoadAll();
            Assert(File.Exists(catalog) && saved.Count == 3 && saved.Contains(first) &&
                saved.Contains(passwordCase) && saved.Contains(pinCase),
                "Saving the DPAPI catalog merged case-distinct passwords or certificate pins");

            var previous = catalog + ".old";
            File.Move(catalog, previous);
            ProfileStore.ImportLegacy(previous);
            Assert(ProfileStore.LoadAll().SequenceEqual(saved), "Encrypted migration changed the node list.");
            Assert(File.ReadAllBytes(previous).SequenceEqual(File.ReadAllBytes(catalog)), "Migration changed original bytes.");
            ProfileStore.SaveAll([first]);
            bool refused = false;
            try { ProfileStore.ImportLegacy(previous); }
            catch (IOException) { refused = true; }
            Assert(refused && ProfileStore.LoadAll().Count == 1, "Migration overwrote existing nodes.");
            File.WriteAllBytes(catalog, [1, 2, 3]);
            refused = false;
            try { ProfileStore.Upsert(first); }
            catch (InvalidDataException) { refused = true; }
            Assert(refused && new FileInfo(catalog).Length == 3, "Unreadable catalog was replaced.");
            Console.WriteLine("PASS encrypted migration, existing and unreadable catalog protection");
            ProfileStore.SaveAll([first]);
            ProfileStore.Upsert(passwordCase);
            ProfileStore.Upsert(pinCase);
            ProfileStore.Upsert(passwordCase);
            saved = ProfileStore.LoadAll();
            Assert(saved.Count == 3 && saved[0] == passwordCase && saved.Contains(first) && saved.Contains(pinCase),
                "Upserting the DPAPI catalog replaced a case-distinct credential or duplicated an exact match");
        }
        finally
        {
            try { baseProperty.SetValue(null, previousBase); }
            finally
            {
                // Delete only the two known files inside this newly-created test directory.
                foreach (var path in new[] { catalog, catalog + ".tmp", catalog + ".old" })
                    if (File.Exists(path)) File.Delete(path);
                if (Directory.Exists(data)) Directory.Delete(data, recursive: false);
                Directory.Delete(folder, recursive: false);
            }
        }
    }

    private static NodeProfile Tuic() => new("TUIC test", "203.0.113.44", 8445, TestUuid, "example.com", "", "",
        false, NodeProfile.TuicProtocol, "test-password-only", TestPin);

    private static NodeProfile Vless() => new("VLESS test", "203.0.113.44", 443, TestUuid, "example.com", new string('A', 43), "abcd");

    private static NodeProfile Hysteria2() => new("HY2 test", "203.0.113.44", 8444, "", "example.com", "", "",
        false, NodeProfile.Hysteria2Protocol, "test-password-only", TestPin);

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
