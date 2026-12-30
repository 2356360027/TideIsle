using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using VpsVpnApp.Core;

internal static class NodePerformanceChecks
{
    internal static void RunOffline()
    {
        var node = new NodeProfile("synthetic-policy", "203.0.113.42", 443, "", "example.com", "", "",
            Protocol: "hysteria2", Password: "synthetic-only", CertificatePin: Convert.ToBase64String(new byte[32]));
        var now = DateTimeOffset.UtcNow;
        var policy = new NodePerformancePolicy(NodePerformancePolicy.KeyFor(node), 1, 144, 144, now);
        var folder = Path.Combine(Path.GetTempPath(), "PrivateLink-node-policy-" + Guid.NewGuid().ToString("N"));
        var path = Path.Combine(folder, "policy.json");
        Directory.CreateDirectory(folder);
        try
        {
            Assert(policy.NodeKey.Length == 64 && policy.NodeKey.All(char.IsAsciiHexDigit), "The node key is not a SHA-256 identity.");
            Assert(NodePerformancePolicy.KeyFor(node with { Protocol = "HYSTERIA2" }) == policy.NodeKey,
                "Protocol case changed the endpoint identity.");
            var hostname = node with { Server = "VPS.Example.COM." };
            Assert(NodePerformancePolicy.KeyFor(hostname) == NodePerformancePolicy.KeyFor(hostname with { Server = "vps.example.com" }),
                "DNS spelling changed the endpoint identity.");
            Assert(NodePerformancePolicy.KeyFor(hostname) != policy.NodeKey, "A DNS endpoint was confused with an IP without resolving it.");
            Reject(() => NodePerformancePolicy.KeyFor(node with { Server = "not a server" }));
            Reject(() => NodePerformancePolicy.KeyFor(node with { Port = 0 }));
            Assert(NodePerformancePolicy.KeyFor(node with
            {
                Name = "another name", Password = "changed-secret", ServerName = "other.example", CertificatePin = "different-pin"
            }) == policy.NodeKey, "Credentials or display/TLS fields entered the endpoint identity.");
            foreach (var other in new[]
            {
                node with { Server = "203.0.113.43" }, node with { Port = 444 },
                node with { Protocol = "tuic" }, node with { Protocol = "vless" }
            }) Assert(NodePerformancePolicy.KeyFor(other) != policy.NodeKey, "A distinct protocol endpoint reused the policy identity.");
            Assert(!policy.ToString().Contains(policy.NodeKey) && !policy.ToString().Contains(node.Server) &&
                !policy.ToString().Contains(node.Password), "The policy display contains an endpoint or credential.");

            Assert(NodePerformancePolicy.LoadFor(path, node) is null, "A missing policy did not fall back.");
            NodePerformancePolicy.Save(path, policy);
            Assert(NodePerformancePolicy.LoadFor(path, node) == policy && new FileInfo(path).Length <= 4096,
                "A fresh saved policy did not load.");
            var text = File.ReadAllText(path);
            Assert(!text.Contains(node.Server) && !text.Contains(node.Password), "The persisted policy includes raw endpoint/credentials.");
            foreach (var other in new[] { node with { Server = "203.0.113.43" }, node with { Port = 444 }, node with { Protocol = "tuic" } })
                Assert(NodePerformancePolicy.LoadFor(path, other) is null, "A policy loaded for an unmeasured endpoint.");
            NodePerformancePolicy.Save(path, policy with { NodeKey = policy.NodeKey.ToLowerInvariant() });
            Assert(NodePerformancePolicy.LoadFor(path, node) is not null, "Hex key case changed matching.");

            foreach (var invalidTime in new[] { now.AddDays(-8), now.AddMinutes(6) })
            {
                NodePerformancePolicy.Save(path, policy with { MeasuredUtc = invalidTime });
                Assert(NodePerformancePolicy.LoadFor(path, node) is null, "A stale/future policy was accepted.");
            }
            foreach (var invalid in new[]
            {
                policy with { NodeKey = "" }, policy with { NodeKey = new string('G', 64) },
                policy with { NodeKey = new string('A', 63) }, policy with { Sessions = 0 }, policy with { Sessions = 4 },
                policy with { UpMbps = 0 }, policy with { UpMbps = -1 }, policy with { UpMbps = 145 },
                policy with { DownMbps = 0 }, policy with { DownMbps = 145 },
                policy with { MeasuredUtc = default }, policy with { MeasuredUtc = now.ToOffset(TimeSpan.FromHours(8)) }
            })
            {
                Reject(invalid.Validate);
                File.WriteAllText(path, JsonSerializer.Serialize(invalid), new UTF8Encoding(false));
                Assert(NodePerformancePolicy.LoadFor(path, node) is null, "A structurally unsafe policy loaded.");
            }
            foreach (var malformed in new[]
            {
                "", "null", "[]", "{", "{}", "{\"Sessions\":1}",
                JsonSerializer.Serialize(policy).Replace("\"Sessions\":1", "\"Sessions\":1,\"Sessions\":1", StringComparison.Ordinal),
                JsonSerializer.Serialize(policy).Replace("\"Sessions\":1", "\"Sessions\":1,\"Unknown\":1", StringComparison.Ordinal),
                JsonSerializer.Serialize(policy) + new string(' ', 4097)
            })
            {
                File.WriteAllText(path, malformed, new UTF8Encoding(false));
                Assert(NodePerformancePolicy.LoadFor(path, node) is null, "Malformed/oversized policy did not fall back.");
            }

            foreach (var mode in new[] { ConnectionMode.Proxy, ConnectionMode.Tun })
            {
                var root = ConfigFactory.Build(node, mode, new string('P', 64));
                var before = root.DeepClone().AsObject();
                NodePerformancePolicy.Apply(root, node, policy);
                var primary = root["outbounds"]!.AsArray().Single(value => (string?)value?["tag"] == NetworkTuning.ExitTag)!.AsObject();
                Assert((int?)primary["up_mbps"] == 144 && (int?)primary["down_mbps"] == 144, "The measured rates were not applied exactly.");
                primary.Remove("up_mbps"); primary.Remove("down_mbps");
                Assert(JsonNode.DeepEquals(root, before), "Applying a policy changed TLS, DNS, peer or another config field.");
                NodePerformancePolicy.Apply(root, node, policy with { UpMbps = 120, DownMbps = 132 });
                NodePerformancePolicy.Apply(root, node, policy with { UpMbps = 120, DownMbps = 132 });
                Assert((int?)primary["up_mbps"] == 120 && (int?)primary["down_mbps"] == 132, "Applying a policy is not exact/idempotent.");

                foreach (var mutate in new Action<JsonObject>[]
                {
                    value => value["outbounds"]![0]!["server"] = "203.0.113.99",
                    value => value["outbounds"]![0]!["server_port"] = 444,
                    value => value["outbounds"]![0]!["type"] = "tuic",
                    value => value["outbounds"]![0]!["tag"] = "other-tag",
                    value => value["outbounds"]![0]!["detour"] = "other-tag",
                    value => value["route"]!["final"] = "other-tag",
                    value => value["outbounds"]!.AsArray().Add(value["outbounds"]![0]!.DeepClone())
                })
                {
                    var bad = before.DeepClone().AsObject();
                    mutate(bad);
                    var unchanged = bad.ToJsonString();
                    Reject(() => NodePerformancePolicy.Apply(bad, node, policy));
                    Assert(bad.ToJsonString() == unchanged, "A rejected policy partially mutated configuration.");
                }
                foreach (var rejected in new[]
                {
                    policy with { NodeKey = new string('0', 64) }, policy with { UpMbps = 145 },
                    policy with { MeasuredUtc = now.AddDays(-8) }, policy with { MeasuredUtc = now.AddMinutes(6) }
                }) Reject(() => NodePerformancePolicy.Apply(before.DeepClone().AsObject(), node, rejected));
                var pooled = before.DeepClone().AsObject();
                QuicPoolConfig.Apply(pooled, new QuicPoolPlan(23000, [23001, 23002], new string('Q', 64)));
                Reject(() => NodePerformancePolicy.Apply(pooled, node, policy));
                Reject(() => NodePerformancePolicy.Apply(before.DeepClone().AsObject(), node with { Protocol = "tuic" }, policy));
                var namedRoot = before.DeepClone().AsObject();
                namedRoot["outbounds"]![0]!["server"] = "vps.example.com";
                var namedPolicy = policy with { NodeKey = NodePerformancePolicy.KeyFor(hostname) };
                NodePerformancePolicy.Apply(namedRoot, hostname, namedPolicy);
                Assert((int?)namedRoot["outbounds"]![0]!["up_mbps"] == 144, "A valid DNS endpoint policy failed to apply.");
            }
        }
        finally
        {
            foreach (var file in Directory.EnumerateFiles(folder)) File.Delete(file);
            Directory.Delete(folder, recursive: false);
        }
        Console.WriteLine("PASS node performance: endpoint-only identity, bounded private cache, expiry/future checks, strict HY2 single-session rates and unchanged TLS/DNS.");
    }

    internal static async Task CheckCoreAsync(string source)
    {
        var core = Path.Combine(Path.GetFullPath(source), "runtime", "sing-box.exe");
        var folder = Path.Combine(Path.GetTempPath(), "PrivateLink-node-policy-check-" + Guid.NewGuid().ToString("N"));
        SecureFiles.EnsureDirectory(folder);
        try
        {
            var node = new NodeProfile("synthetic-policy-check", "203.0.113.42", 443, "", "example.com", "", "",
                Protocol: "hysteria2", Password: "synthetic-only", CertificatePin: Convert.ToBase64String(new byte[32]));
            var policy = new NodePerformancePolicy(NodePerformancePolicy.KeyFor(node), 1, 144, 144, DateTimeOffset.UtcNow);
            foreach (var mode in new[] { ConnectionMode.Proxy, ConnectionMode.Tun })
            {
                var root = ConfigFactory.Build(node, mode, new string('P', 64));
                NodePerformancePolicy.Apply(root, node, policy);
                root["experimental"]!["cache_file"]!["path"] = Path.Combine(folder, "dns.db");
                var path = Path.Combine(folder, $"policy-{mode}.json");
                SecureFiles.Write(path, root.ToJsonString());
                await NetworkChecks.CheckConfigAsync(core, path).ConfigureAwait(false);
            }
        }
        finally
        {
            foreach (var path in Directory.EnumerateFiles(folder)) File.Delete(path);
            Directory.Delete(folder, recursive: false);
        }
        Console.WriteLine("PASS node performance: 2 real sing-box policy checks (synthetic HY2, Proxy/TUN, no network).");
    }

    private static void Reject(Action action)
    {
        try { action(); }
        catch (InvalidDataException) { return; }
        throw new InvalidOperationException("Invalid node performance policy unexpectedly passed.");
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
