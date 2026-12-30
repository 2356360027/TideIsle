using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json.Nodes;
using VpsVpnApp.Core;

// Short live checks for the multiplex pools (about 2-3 minutes each). Loopback proxy cores
// only: no TUN, routes, registry or GUI state. Run with the working directory set to the
// installation that holds runtime\sing-box.exe (e.g. .\app).
internal static class PoolChecks
{
    private const string ProbeUrl = "https://www.gstatic.com/generate_204";

    // Fills pool B through its loopback entry and checks that the pinned sessions stay: the
    // session count must not change and no new connection may pay a handshake.
    internal static async Task RunWarmAsync(string sourcePath)
    {
        var (source, node, core, folder) = await PrepareAsync(sourcePath, "warm");
        try
        {
            var (process, port, mux) = await StartAsync(core, folder, source, node);
            try
            {
                await VerifyExitAsync(port, node);
                await Task.Delay(TimeSpan.FromSeconds(35));
                Console.WriteLine($"before warm-up: mux sessions {TcpTable.Established(process.Id, node)}");
                var started = Stopwatch.GetTimestamp();
                using var hold = await MuxWarmHold.OpenAsync(mux.WarmPort(NetworkTuning.MuxPoolB), new CancellationTokenSource(TimeSpan.FromSeconds(30)).Token);
                Console.WriteLine($"warm-up took {Stopwatch.GetElapsedTime(started).TotalMilliseconds:F0} ms, {hold.Count} tunnels, " +
                    $"128 KB probes {Format(hold.Opening)} ms; mux sessions {TcpTable.Established(process.Id, node)}");
                Assert(hold.Count == NetworkTuning.MuxMaxConnections, "Warm-up did not pin every session");
                Assert(hold.MeasuresThroughput, "The throughput probe target was not reachable; tunnels fell back to round trips only");
                Assert(hold.Opening.Count(x => x is not null) >= NetworkTuning.MuxMaxConnections / 2, "The opening probe round did not complete");
                using var control = new ClashApiClient(mux.ApiPort, mux.Secret);
                await control.SelectAsync(NetworkTuning.ExitTag, NetworkTuning.MuxPoolB, CancellationToken.None);
                for (var round = 0; round < 3; round++)
                {
                    var probes = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => ProbeAsync(port, CancellationToken.None)));
                    var sessions = TcpTable.Established(process.Id, node);
                    Console.WriteLine($"+{round * 40}s 4 parallel new connections {Format(probes)} ms; mux sessions {sessions}");
                    Assert(sessions == NetworkTuning.MuxMaxConnections, "New connections dialed extra sessions despite the pinned pool");
                    await Task.Delay(TimeSpan.FromSeconds(40));
                    Console.WriteLine($"keep-alive round trips {Format(await hold.KeepAliveAsync(CancellationToken.None))} ms, " +
                        $"128 KB probes {Format(await hold.ProbeAsync(CancellationToken.None))} ms");
                }
                Console.WriteLine("PASS pinned pool kept its 8 sessions and took new connections without dialing");
            }
            finally { await NetworkChecks.StopTestCoreAsync(process); process.Dispose(); }
        }
        finally { Cleanup(folder); }
    }

    // Forces one replacement (every round counts as slow and any fresh pool is accepted) and
    // checks the whole switch: pinned pool at start, new connections on the new pool, existing
    // connections kept, idle ones on the old pool closed, active-pool connections untouched.
    internal static async Task RunSwitchAsync(string sourcePath)
    {
        var (source, node, core, folder) = await PrepareAsync(sourcePath, "switch");
        try
        {
            var (process, port, mux) = await StartAsync(core, folder, source, node);
            var events = new List<string>();
            var options = new MuxHealthOptions(SlowSessions: 1, Rounds: 2, SlowMs: 0, RequireBetter: false)
                { Cooldown = TimeSpan.FromMinutes(30) };
            using var control = new ClashApiClient(mux.ApiPort, mux.Secret);
            using var switcher = new MuxPoolSwitcher(mux, text => Record(events, text), options);
            try
            {
                await VerifyExitAsync(port, node);
                switcher.Start();
                await WaitAsync(() => switcher.Pinned == NetworkTuning.MuxMaxConnections, TimeSpan.FromSeconds(30), "The active pool was not filled");
                Console.WriteLine($"active pool filled: mux sessions {TcpTable.Established(process.Id, node)}");
                var stale = await Holder.OpenAsync(port, "www.cloudflare.com");
                var before = await control.GetConnectionsAsync(CancellationToken.None);
                Assert(before.Connections.Any(c => c.Pool == NetworkTuning.MuxPoolA) && before.Connections.All(c => c.Pool != NetworkTuning.MuxPoolB),
                    "New connections did not start on pool A");

                await WaitAsync(() => switcher.Switches >= 1, TimeSpan.FromSeconds(150), "The switcher never replaced the pool");
                var sessions = TcpTable.Established(process.Id, node);
                var probes = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => ProbeAsync(port, CancellationToken.None)));
                Console.WriteLine($"after switch: mux sessions {sessions}, 4 parallel new connections {Format(probes)} ms");
                var active = await Holder.OpenAsync(port, "www.cloudflare.com");
                var after = await control.GetConnectionsAsync(CancellationToken.None);
                Assert(after.Connections.Any(c => c.Pool == NetworkTuning.MuxPoolB), "New connections did not move to pool B");
                Console.WriteLine("PASS new connections moved to the fresh pool");

                await WaitAsync(() => stale.IsClosed, TimeSpan.FromSeconds(90), "The idle connection left on the old pool was not closed");
                Assert(events.Any(e => e.Contains("已关闭旧连接组中")), "Closing the old pool's idle connection was not logged");
                Assert(!active.IsClosed, "A connection on the active pool was closed");
                Console.WriteLine("PASS idle connection on the old pool closed; the active pool left alone");
                await Task.Delay(TimeSpan.FromSeconds(35));
                Console.WriteLine($"mux sessions 35 s later: {TcpTable.Established(process.Id, node)} (old pool retired on the server's idle timeout)");
                await stale.DisposeAsync();
                await active.DisposeAsync();
            }
            finally { await NetworkChecks.StopTestCoreAsync(process); process.Dispose(); }
        }
        finally { Cleanup(folder); }
    }

    // Runs the real switcher with its default thresholds and light traffic until two probe rounds
    // after the opening have run, and checks that the probe tunnels survive between requests:
    // every round measures all 8 sessions and no tunnel has to be reopened. On 2026-09-22/23 the
    // probe server closed every tunnel before each round, so rounds came back unmeasured and the
    // pool was replaced about every 5 minutes.
    internal static async Task RunSteadyAsync(string sourcePath)
    {
        var (source, node, core, folder) = await PrepareAsync(sourcePath, "steady");
        try
        {
            var (process, port, mux) = await StartAsync(core, folder, source, node);
            var events = new List<string>();
            using var switcher = new MuxPoolSwitcher(mux, text => Record(events, text));
            try
            {
                await VerifyExitAsync(port, node);
                switcher.Start();
                await WaitAsync(() => switcher.Pinned == NetworkTuning.MuxMaxConnections, TimeSpan.FromSeconds(40), "The active pool was not filled");
                Console.WriteLine($"{DateTime.Now:HH:mm:ss} active pool filled: opening median {switcher.LastMedianMs:F0} ms, " +
                    $"measured {switcher.LastMeasured}/{NetworkTuning.MuxMaxConnections}");
                using var traffic = new CancellationTokenSource();
                var load = LoadAsync(port, traffic.Token);
                var measured = new List<int>();
                var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(200);
                while (measured.Count < 2 && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(1000);
                    if (switcher.ProbeRounds <= measured.Count) continue;
                    measured.Add(switcher.LastMeasured);
                    Console.WriteLine($"{DateTime.Now:HH:mm:ss} probe round {measured.Count}: measured {switcher.LastMeasured}/{NetworkTuning.MuxMaxConnections}, " +
                        $"slow {switcher.LastSlow}, median {switcher.LastMedianMs:F0} ms; tunnels opened {switcher.TunnelsOpened}, switches {switcher.Switches}");
                }
                traffic.Cancel();
                await load;
                Assert(measured.Count >= 2, "Fewer than 2 probe rounds ran");
                Assert(measured.All(count => count == NetworkTuning.MuxMaxConnections), "A probe round found closed tunnels");
                Assert(switcher.TunnelsOpened == NetworkTuning.MuxMaxConnections, "Probe tunnels had to be reopened between rounds");
                Console.WriteLine("PASS probe tunnels stayed open and every round measured all 8 sessions");
            }
            finally { await NetworkChecks.StopTestCoreAsync(process); process.Dispose(); }
        }
        finally { Cleanup(folder); }
    }

    // About 2 MB a minute through the proxy, so the switcher probes on every round.
    private static async Task LoadAsync(int port, CancellationToken token)
    {
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = true, Proxy = new WebProxy($"http://127.0.0.1:{port}") })
            { Timeout = TimeSpan.FromSeconds(15) };
        while (true)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, "https://lax-ca-us-ping.vultr.com/vultr.com.100MB.bin");
                request.Headers.Range = new System.Net.Http.Headers.RangeHeaderValue(0, 512 * 1024 - 1);
                using var response = await http.SendAsync(request, token);
                await response.Content.ReadAsByteArrayAsync(token);
            }
            catch (Exception) when (token.IsCancellationRequested) { return; }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { }
            try { await Task.Delay(TimeSpan.FromSeconds(15), token); }
            catch (OperationCanceledException) { return; }
        }
    }

    private static string Format(IEnumerable<double?> values) =>
        string.Join("/", values.Select(v => v is { } ms ? $"{ms:F0}" : "fail"));

    // A new connection per probe: CONNECT, TLS to Google and the 204, which is what a first
    // request to a site costs through the tunnel.
    private static async Task<double?> ProbeAsync(int port, CancellationToken token)
    {
        using var http = new HttpClient(new SocketsHttpHandler
        {
            UseProxy = true, Proxy = new WebProxy($"http://127.0.0.1:{port}"), ConnectTimeout = TimeSpan.FromSeconds(10)
        }) { Timeout = TimeSpan.FromSeconds(10) };
        var started = Stopwatch.GetTimestamp();
        try
        {
            using var response = await http.GetAsync(ProbeUrl, HttpCompletionOption.ResponseHeadersRead, token);
            return response.StatusCode == HttpStatusCode.NoContent ? Stopwatch.GetElapsedTime(started).TotalMilliseconds : null;
        }
        catch (Exception ex) when (ex is HttpRequestException || ex is TaskCanceledException && !token.IsCancellationRequested) { return null; }
    }

    private static async Task<(JsonObject Source, NodeProfile Node, string CorePath, string Folder)> PrepareAsync(string sourcePath, string label)
    {
        var source = JsonNode.Parse(await File.ReadAllTextAsync(sourcePath))!.AsObject();
        source.Remove("experimental");
        var node = NetworkTuning.PreferMultiplex(NodeProfile.ImportSingBox(source.ToJsonString()));
        var core = Path.Combine(Environment.CurrentDirectory, "runtime", "sing-box.exe");
        if (!File.Exists(core)) throw new FileNotFoundException("Run from the installation directory that holds runtime\\sing-box.exe.");
        var folder = Path.Combine(Environment.CurrentDirectory, "work", $"{label}-" + Guid.NewGuid().ToString("N"));
        SecureFiles.EnsureDirectory(folder);
        return (source, node, core, folder);
    }

    private static async Task<(Process Process, int Port, MuxControl Mux)> StartAsync(string core, string folder, JsonObject source, NodeProfile node)
    {
        var port = NetworkChecks.FreePort();
        var config = RuntimeConfigBuilder.Build(source, node, ConnectionMode.Proxy, Path.Combine(folder, "dns.db"));
        config["inbounds"]![0]!["listen_port"] = port;
        var mux = MuxControl.CreateLocal();
        NetworkTuning.EnableMuxPools(config, mux);
        var path = Path.Combine(folder, "pools.json");
        SecureFiles.Write(path, config.ToJsonString());
        await NetworkChecks.CheckConfigAsync(core, path);
        return (await NetworkChecks.StartCoreAsync(core, path, port), port, mux);
    }

    private static async Task VerifyExitAsync(int port, NodeProfile node)
    {
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = true, Proxy = new WebProxy($"http://127.0.0.1:{port}") })
            { Timeout = TimeSpan.FromSeconds(12) };
        Assert((await http.GetStringAsync("https://api.ipify.org")).Trim() == node.Server, "Core exit does not match the VPS");
    }

    private static void Record(List<string> events, string text)
    {
        lock (events) events.Add(text);
        Console.WriteLine($"{DateTime.Now:HH:mm:ss} {text}");
    }

    private static async Task WaitAsync(Func<bool> condition, TimeSpan timeout, string failure)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow > deadline) throw new InvalidOperationException(failure);
            await Task.Delay(500);
        }
    }

    private static void Cleanup(string folder)
    {
        foreach (var file in Directory.EnumerateFiles(folder)) File.Delete(file);
        Directory.Delete(folder, recursive: false);
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class Holder : IAsyncDisposable
    {
        private readonly TcpClient _tcp;
        private readonly SslStream _tls;
        private readonly Task _closed;

        private Holder(TcpClient tcp, SslStream tls)
        {
            _tcp = tcp;
            _tls = tls;
            _closed = WaitClosedAsync();
        }

        public bool IsClosed => _closed.IsCompleted;

        public static async Task<Holder> OpenAsync(int proxyPort, string host, CancellationToken token = default)
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(15));
            var tcp = new TcpClient();
            try
            {
                await tcp.ConnectAsync(IPAddress.Loopback, proxyPort, deadline.Token);
                var stream = tcp.GetStream();
                await stream.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"), deadline.Token);
                if (!(await ReadHeadersAsync(stream, deadline.Token)).Contains(" 200")) throw new IOException("Proxy refused CONNECT");
                var tls = new SslStream(stream);
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, deadline.Token);
                await tls.WriteAsync(Encoding.ASCII.GetBytes($"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: PrivateLink-soak\r\nConnection: keep-alive\r\n\r\n"), deadline.Token);
                await ReadHeadersAsync(tls, deadline.Token);
                return new Holder(tcp, tls);
            }
            catch { tcp.Dispose(); throw; }
        }

        private async Task WaitClosedAsync()
        {
            var buffer = new byte[4096];
            try { while (await _tls.ReadAsync(buffer) > 0) { } }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or SocketException) { }
        }

        private static async Task<string> ReadHeadersAsync(Stream stream, CancellationToken token)
        {
            var bytes = new List<byte>();
            var one = new byte[1];
            while (bytes.Count < 16384)
            {
                if (await stream.ReadAsync(one, token) == 0) throw new IOException("Connection closed during headers");
                bytes.Add(one[0]);
                if (bytes.Count >= 4 && bytes[^4] == '\r' && bytes[^3] == '\n' && bytes[^2] == '\r' && bytes[^1] == '\n') break;
            }
            return Encoding.ASCII.GetString(bytes.ToArray());
        }

        public async ValueTask DisposeAsync()
        {
            await _tls.DisposeAsync();
            _tcp.Dispose();
            await _closed;
        }
    }

    // Established TCP connections from one process to the VPS multiplex port, i.e. mux sessions.
    private static class TcpTable
    {
        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved);

        public static int Established(int pid, NodeProfile node)
        {
            var server = BitConverter.ToUInt32(IPAddress.Parse(node.Server).GetAddressBytes(), 0);
            for (var attempt = 0; attempt < 3; attempt++)
            {
                var size = 0;
                GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 4, 0);
                size += 4096;
                var buffer = Marshal.AllocHGlobal(size);
                try
                {
                    // AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS; rows are MIB_TCPROW_OWNER_PID (24 bytes).
                    if (GetExtendedTcpTable(buffer, ref size, false, 2, 4, 0) != 0) continue;
                    var rows = Marshal.ReadInt32(buffer);
                    var count = 0;
                    for (var i = 0; i < rows; i++)
                    {
                        var row = buffer + 4 + i * 24;
                        var remotePort = (ushort)IPAddress.NetworkToHostOrder((short)(Marshal.ReadInt32(row + 16) & 0xFFFF));
                        if (Marshal.ReadInt32(row) == 5 && (uint)Marshal.ReadInt32(row + 12) == server &&
                            remotePort == node.Port && Marshal.ReadInt32(row + 20) == pid) count++;
                    }
                    return count;
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            return -1;
        }
    }
}
