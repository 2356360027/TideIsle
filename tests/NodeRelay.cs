using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using VpsVpnApp.Core;

// Maintenance tool, not a test. While the VPS address is TCP-blocked from this network its SSH
// port cannot be reached directly, but a saved Hysteria2 node still reaches the VPS over UDP.
// This opens a loopback proxy through that node which forwards TCP to the VPS's own address
// and nothing else, so SSH can use the node itself as its relay:
//   dotnet .\bin\layout-tests\PrivateLink.LayoutTests.dll --node-relay --source .\app
//   ssh -o ProxyCommand="connect -S 127.0.0.1:17893 %h %p" -p <SSH port> root@<VPS>
//   dotnet .\bin\layout-tests\PrivateLink.LayoutTests.dll --node-relay-stop
// No TUN, system proxy, catalog or server change. The temporary configuration holds the
// node credentials in a private folder, deleted on exit.
internal static class NodeRelay
{
    internal const int DefaultPort = 17893;
    internal const string InboundTag = "node-relay";

    private static string StopName(int port) => $@"Local\PrivateLink-NodeRelay-{port}";

    internal static int Run(string installation, int profileIndex, int port, int minutes)
    {
        installation = Path.GetFullPath(installation);
        var baseProperty = typeof(FriendPackage).GetProperty(nameof(FriendPackage.BaseDirectory))!;
        var previousBase = FriendPackage.BaseDirectory;
        try
        {
            baseProperty.SetValue(null, installation);
            var profiles = ProfileStore.LoadAll();
            if (profileIndex < 0 || profileIndex >= profiles.Count) throw new ArgumentOutOfRangeException(nameof(profileIndex));
            var node = profiles[profileIndex];
            var core = Path.Combine(installation, "runtime", "sing-box.exe");
            var templatePath = Path.Combine(installation, "runtime", "client-tun.json");
            var template = File.Exists(templatePath)
                ? JsonNode.Parse(File.ReadAllText(templatePath))!.AsObject()
                : ConfigFactory.Build(node, ConnectionMode.Proxy,
                    Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)));
            NetworkTuning.StripTemplateLocalState(template);
            using var stop = new EventWaitHandle(false, EventResetMode.ManualReset, StopName(port), out var created);
            if (!created || !PortIsFree(port))
                throw new InvalidOperationException($"127.0.0.1:{port} is in use; a relay may already be running (--node-relay-stop ends it).");
            var folder = Path.Combine(Path.GetTempPath(), "PrivateLink-relay-" + Guid.NewGuid().ToString("N"));
            SecureFiles.EnsureDirectory(folder);
            Process? process = null;
            try
            {
                var path = Path.Combine(folder, "relay.json");
                SecureFiles.Write(path, BuildConfiguration(template, node, port, Path.Combine(folder, "unused-cache.db")).ToJsonString());
                var info = new ProcessStartInfo(core) { WorkingDirectory = folder, UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true };
                foreach (var argument in new[] { "run", "-c", path }) info.ArgumentList.Add(argument);
                process = Process.Start(info) ?? throw new InvalidOperationException("The relay core did not start.");
                // Core diagnostics can quote the configuration; they are read and dropped.
                process.ErrorDataReceived += (_, _) => { };
                process.BeginErrorReadLine();
                WaitUntilListening(process, port);
                Console.WriteLine(JsonSerializer.Serialize(new
                {
                    relay = "ready", listen = $"127.0.0.1:{port}", forwardsOnlyTo = node.Server, through = node.Protocol, minutes
                }));
                Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Set(); };
                var running = Stopwatch.StartNew();
                while (!stop.WaitOne(500))
                {
                    if (process.HasExited) throw new InvalidOperationException($"The relay core exited (code {process.ExitCode}).");
                    if (running.Elapsed >= TimeSpan.FromMinutes(minutes)) break;
                }
                Console.WriteLine(JsonSerializer.Serialize(new { relay = "stopped" }));
                return 0;
            }
            finally
            {
                if (process is { HasExited: false }) { process.Kill(entireProcessTree: true); process.WaitForExit(3000); }
                process?.Dispose();
                try { Directory.Delete(folder, recursive: true); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
        finally { baseProperty.SetValue(null, previousBase); }
    }

    internal static int Stop(int port)
    {
        if (!EventWaitHandle.TryOpenExisting(StopName(port), out var stop))
        {
            Console.WriteLine(JsonSerializer.Serialize(new { relay = "not running", port }));
            return 1;
        }
        using (stop) stop.Set();
        Console.WriteLine(JsonSerializer.Serialize(new { relay = "stop requested", port }));
        return 0;
    }

    // One loopback inbound, the node as the only outbound, and two rules: TCP to the node's own
    // address goes through it, everything else (other addresses, host names, UDP) is refused.
    // A local program that finds the port therefore cannot use it as a general proxy.
    internal static JsonObject BuildConfiguration(JsonObject template, NodeProfile node, int port, string cachePath)
    {
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        var runtime = RuntimeConfigBuilder.Build(template, node, ConnectionMode.Proxy, cachePath);
        NetworkTuning.CollapseMuxPools(runtime);
        var exit = runtime["outbounds"]!.AsArray().Single(value => (string?)value?["tag"] == NetworkTuning.ExitTag)!.DeepClone();
        return new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "error", ["timestamp"] = false },
            ["inbounds"] = new JsonArray(new JsonObject
            {
                ["type"] = "mixed", ["tag"] = InboundTag, ["listen"] = "127.0.0.1", ["listen_port"] = port
            }),
            ["outbounds"] = new JsonArray(exit),
            ["route"] = new JsonObject
            {
                ["auto_detect_interface"] = true,
                ["rules"] = new JsonArray(
                    new JsonObject
                    {
                        ["ip_cidr"] = new JsonArray(node.Server + "/32"), ["network"] = "tcp",
                        ["action"] = "route", ["outbound"] = NetworkTuning.ExitTag
                    },
                    new JsonObject { ["network"] = new JsonArray("tcp", "udp"), ["action"] = "reject" }),
                ["final"] = NetworkTuning.ExitTag
            }
        };
    }

    internal static void RunOffline()
    {
        var vless = new NodeProfile("relay-vless", "203.0.113.44", 8443, Guid.NewGuid().ToString(), "example.com",
            new string('a', 43), "00", true);
        var hysteria = new NodeProfile("relay-hy2", "203.0.113.44", 443, "", "203.0.113.44", "", "", false,
            NodeProfile.Hysteria2Protocol, "test-password-only", Convert.ToBase64String(new byte[32]), false, "20000-20999");
        foreach (var node in new[] { vless, hysteria })
        {
            var template = ConfigFactory.Build(node, ConnectionMode.Tun, new string('x', 32));
            var before = template.ToJsonString();
            var config = BuildConfiguration(template, node, 23457, Path.Combine(Path.GetTempPath(), "unused-relay-cache.db"));
            Assert(template.ToJsonString() == before, "The relay changed the client configuration it was built from");
            var inbounds = config["inbounds"]!.AsArray();
            Assert(inbounds.Count == 1 && (string?)inbounds[0]!["listen"] == "127.0.0.1" && (int?)inbounds[0]!["listen_port"] == 23457 &&
                (string?)inbounds[0]!["type"] == "mixed", "The relay is not a single loopback listener");
            var outbounds = config["outbounds"]!.AsArray();
            Assert(outbounds.Count == 1 && (string?)outbounds[0]!["tag"] == NetworkTuning.ExitTag &&
                (string?)outbounds[0]!["server"] == node.Server && (string?)outbounds[0]!["type"] == node.Protocol &&
                (bool)outbounds[0]!["tls"]!["enabled"]!, "The relay has a direct outbound or lost the node's TLS");
            if (node.HasPortHopping)
                Assert((string?)outbounds[0]!["server_ports"]![0] == "20000:20999", "The relay dropped the node's hop ports");
            var rules = config["route"]!["rules"]!.AsArray();
            Assert(rules.Count == 2 && rules[0]!["ip_cidr"]!.AsArray().Select(x => (string?)x).SequenceEqual([node.Server + "/32"]) &&
                (string?)rules[0]!["network"] == "tcp" && (string?)rules[0]!["outbound"] == NetworkTuning.ExitTag,
                "The relay forwards more than TCP to the node's own address");
            Assert((string?)rules[1]!["action"] == "reject" && rules[1]!["ip_cidr"] is null && rules[1]!["domain"] is null &&
                rules[1]!["network"]!.AsArray().Select(x => (string?)x).SequenceEqual(["tcp", "udp"]),
                "Other destinations are not refused");
            Assert(config["dns"] is null && config["experimental"] is null, "The relay kept DNS or the control API");
        }
        Console.WriteLine("PASS node relay: loopback only, node as sole outbound, TCP to the node's address only, everything else refused");
    }

    private static bool PortIsFree(int port)
    {
        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(IPAddress.Loopback, port));
            return true;
        }
        catch (SocketException) { return false; }
    }

    private static void WaitUntilListening(Process process, int port)
    {
        var started = Stopwatch.StartNew();
        while (true)
        {
            if (process.HasExited) throw new InvalidOperationException($"The relay core exited during startup (code {process.ExitCode}).");
            if (started.Elapsed > TimeSpan.FromSeconds(8)) throw new TimeoutException("The relay did not start listening.");
            using var client = new TcpClient();
            try { client.Connect(IPAddress.Loopback, port); return; }
            catch (SocketException) { Thread.Sleep(100); }
        }
    }

    private static void Assert(bool condition, string message)
    { if (!condition) throw new InvalidOperationException(message); }
}
