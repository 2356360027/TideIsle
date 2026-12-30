using System.Text.Json.Nodes;
using VpsVpnApp.Core;

internal static class QuicPoolChecks
{
    internal static void RunOffline()
    {
        var secret = new string('Q', 64);
        var pin = Convert.ToBase64String(new byte[32]);
        var profiles = new[]
        {
            new NodeProfile("synthetic-hy2", "203.0.113.42", 443, "", "example.com", "", "",
                Protocol: "hysteria2", Password: "synthetic-only", CertificatePin: pin, HopPorts: "20000-20999"),
            new NodeProfile("synthetic-tuic", "203.0.113.42", 8445, Guid.Empty.ToString(), "example.com", "", "",
                Protocol: "tuic", Password: "synthetic-only", CertificatePin: pin)
        };
        foreach (var profile in profiles)
        foreach (var mode in new[] { ConnectionMode.Proxy, ConnectionMode.Tun })
        foreach (var count in new[] { 2, 4, 8 })
        {
            var root = ConfigFactory.Build(profile, mode, secret);
            var original = root.ToJsonString();
            var ports = Enumerable.Range(23001, count).ToArray();
            var plan = new QuicPoolPlan(23000, ports, secret);
            ports[0] = 12345;
            var copy = plan.MemberPorts;
            copy[0] = 54321;
            Assert(plan.MemberPorts[0] == 23001 && !plan.ToString().Contains(secret), "Mutable plan or credential disclosure");
            QuicPoolConfig.Apply(root, plan);
            QuicPoolConfig.Validate(root);
            Assert((string?)root["route"]?["final"] == NetworkTuning.ExitTag, "Default/UDP route changed");
            Assert((string?)root["dns"]?["servers"]?[0]?["detour"] == NetworkTuning.ExitTag, "DNS entered dispatcher");
            Assert(root["outbounds"]!.AsArray().Count(value => (string?)value?["type"] == profile.Protocol) == count,
                "Wrong number of independent QUIC clients");
            Assert((string?)root["route"]?["rules"]?[0]?["action"] == "hijack-dns", "DNS capture moved");
            var once = root.ToJsonString();
            QuicPoolConfig.Apply(root, plan);
            Assert(root.ToJsonString() == once, "Pool expansion not idempotent");
            foreach (var mutate in new Action<JsonObject>[]
            {
                value => value["inbounds"]!.AsArray().Single(item => (string?)item?["tag"] == QuicPoolConfig.InboundTag(0))!["listen"] = "0.0.0.0",
                value => value["outbounds"]!.AsArray().Single(item => (string?)item?["tag"] == QuicPoolConfig.PoolTag)!["server"] = "203.0.113.99",
                value => value["outbounds"]!.AsArray().Single(item => (string?)item?["tag"] == QuicPoolConfig.PoolTag)!["password"] = "",
                value => value["outbounds"]!.AsArray().Single(item => (string?)item?["tag"] == QuicPoolConfig.MemberTag(1))!["server"] = "203.0.113.99",
                value => value["route"]!["rules"]!.AsArray().RemoveAt(1),
                value => value["route"]!["rules"]![1]!["outbound"] = QuicPoolConfig.PoolTag,
                value => value["route"]!["rules"]!.AsArray().Add(new JsonObject { ["network"]="tcp", ["action"]="route", ["outbound"]=NetworkTuning.ExitTag })
            })
            {
                var bad = root.DeepClone().AsObject();
                mutate(bad);
                Reject(() => QuicPoolConfig.Validate(bad));
            }
            var preflight = OutboundPreflight.BuildConfiguration(root, profile, 23456, "unused-cache.db", secret);
            Assert(preflight["outbounds"]!.AsArray().Count == 1 && preflight["inbounds"]!.AsArray().Count == 1,
                "Preflight retained pool/listeners");
            var migrated = RuntimeConfigBuilder.Build(root, profiles.First(value => value.Protocol != profile.Protocol), mode, "unused-cache.db");
            Assert(migrated["outbounds"]!.AsArray().All(value => (string?)value?["tag"] != QuicPoolConfig.PoolTag),
                "Protocol migration retained old local dispatcher");
            QuicPoolConfig.Collapse(root);
            Assert(root.ToJsonString() == original, "Pool collapse changed unrelated configuration");
        }
        Reject(() => new QuicPoolPlan(23000, [23000, 23001], secret));
        Reject(() => new QuicPoolPlan(23000, [23001, 23002], "weak"));
        Reject(() => QuicPoolPlan.Create(3));
        Console.WriteLine("PASS QUIC pool: 2/4/8 sessions, both protocols/modes, immutable credentials, strict local chain, idempotence and isolated migrations");
    }

    internal static async Task CheckCoreAsync(string source)
    {
        var core = Path.Combine(Path.GetFullPath(source), "runtime", "sing-box.exe");
        var folder = Path.Combine(Path.GetTempPath(), "PrivateLink-pool-check-" + Guid.NewGuid().ToString("N"));
        SecureFiles.EnsureDirectory(folder);
        try
        {
            foreach (var protocol in new[] { "hysteria2", "tuic" })
            foreach (var mode in new[] { ConnectionMode.Proxy, ConnectionMode.Tun })
            foreach (var count in new[] { 2, 4, 8 })
            {
                var profile = new NodeProfile("test", "203.0.113.42", 443, Guid.Empty.ToString(), "example.com", "", "",
                    Protocol: protocol, Password: "synthetic-only", CertificatePin: Convert.ToBase64String(new byte[32]));
                var root = ConfigFactory.Build(profile, mode, new string('T', 64));
                QuicPoolConfig.Apply(root, new QuicPoolPlan(23000, Enumerable.Range(23001, count).ToArray(), new string('T', 64)));
                root["experimental"]!["cache_file"]!["path"] = Path.Combine(folder, "dns.db");
                var path = Path.Combine(folder, $"{protocol}-{mode}-{count}.json");
                SecureFiles.Write(path, root.ToJsonString());
                await NetworkChecks.CheckConfigAsync(core, path);
            }
        }
        finally
        {
            foreach (var path in Directory.EnumerateFiles(folder)) File.Delete(path);
            Directory.Delete(folder, false);
        }
        Console.WriteLine("PASS QUIC pool: 12 real sing-box configuration checks (no network)");
    }

    private static void Reject(Action action)
    {
        try { action(); }
        catch (Exception error) when (error is ArgumentException or InvalidDataException or InvalidOperationException) { return; }
        throw new InvalidOperationException("Unsafe pool configuration was accepted");
    }
    private static void Assert(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); }
}
