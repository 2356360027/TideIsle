using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using VpsVpnApp.Core;

internal static class LatencyChecks
{
    private const string SmallUrl = "https://www.gstatic.com/generate_204";
    private const int MiB = 1024 * 1024;
    private sealed record Sample(string Kind, double Milliseconds, bool Success, long Bytes = 0, string? Error = null);

    // Explicit diagnostic: loopback proxy only, validated VPS exit, fresh cache,
    // bounded payload, normal TLS verification, no system networking changes.
    internal static async Task RunAsync(string sourcePath, string outputPath, string label, bool noFastOpen,
        int? serverPort = null, string? multiplex = null, bool withoutVision = false)
    {
        var output = Path.GetFullPath(outputPath);
        if (File.Exists(output)) throw new IOException("Choose a new report filename; existing results are preserved.");
        var source = JsonNode.Parse(await File.ReadAllTextAsync(sourcePath))!.AsObject();
        var node = NodeProfile.ImportSingBox(source.ToJsonString());
        if (serverPort is not null) node = node with { Port = serverPort.Value };
        if (multiplex is not null && multiplex is not ("smux" or "yamux" or "h2mux"))
            throw new ArgumentException("Unsupported multiplex protocol.");
        if (multiplex is not null) node = node with { Multiplex = true };
        source.Remove("experimental");
        var folder = Path.Combine(Environment.CurrentDirectory, "work", "latency-probe-" + Guid.NewGuid().ToString("N"));
        SecureFiles.EnsureDirectory(folder);
        var samples = new List<Sample>();
        var start = DateTimeOffset.UtcNow;
        try
        {
            var port = NetworkChecks.FreePort();
            var config = RuntimeConfigBuilder.Build(source, node, ConnectionMode.Proxy, Path.Combine(folder, "dns.db"));
            config["inbounds"]![0]!["listen_port"] = port;
            if (noFastOpen) config["outbounds"]![0]!["tcp_fast_open"] = false;
            if (multiplex is not null || withoutVision)
            {
                var outbound = config["outbounds"]![0]!.AsObject();
                outbound.Remove("flow");
                outbound.Remove("packet_encoding");
            }
            // The named protocol wins over the client default, so smux stays comparable.
            if (multiplex is not null) config["outbounds"]![0]!["multiplex"]!["protocol"] = multiplex;
            var path = Path.Combine(folder, "proxy.json");
            SecureFiles.Write(path, config.ToJsonString());
            var core = Path.Combine(Environment.CurrentDirectory, "runtime", "sing-box.exe");
            await NetworkChecks.CheckConfigAsync(core, path);
            using var process = await NetworkChecks.StartCoreAsync(core, path, port);
            try
            {
                using var exitHttp = CreateClient(port);
                using var exitTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
                if ((await exitHttp.GetStringAsync("https://api.ipify.org", exitTimeout.Token)).Trim() != node.Server)
                    throw new InvalidOperationException("Diagnostic exit does not match the configured VPS.");
                Console.WriteLine("VPS_EXIT_VERIFIED " + label);

                for (var i = 0; i < 9; i++) samples.Add(await TcpAsync(node));
                for (var i = 0; i < 9; i++)
                {
                    using var cold = CreateClient(port);
                    samples.Add(await RequestAsync(cold, "cold-https", SmallUrl, 0, HttpStatusCode.NoContent));
                }
                var warmConnections = 0;
                using var warm = CreateClient(port, () => Interlocked.Increment(ref warmConnections));
                samples.Add(await RequestAsync(warm, "warmup-https", SmallUrl, 0, HttpStatusCode.NoContent));
                for (var i = 0; i < 15; i++)
                    samples.Add(await RequestAsync(warm, "reused-https", SmallUrl, 0, HttpStatusCode.NoContent));
                var warmConnectionsBeforeLoad = warmConnections;
                PrintSummary(samples);

                using var download = CreateClient(port);
                samples.Add(await RequestAsync(download, "single-cf", CloudflareUrl(4 * MiB), 4 * MiB, HttpStatusCode.OK));
                samples.Add(await RequestAsync(download, "single-leaseweb", "http://speedtest.lax12.us.leaseweb.net/10mb.bin",
                    4 * MiB, HttpStatusCode.PartialContent, range: true));

                // New TCP handshakes and warm HTTPS requests run during the same
                // four bounded downloads. Only samples finishing while at least
                // one download is still active count as loaded latency.
                var loadStart = Stopwatch.GetTimestamp();
                var loadTasks = Enumerable.Range(0, 4).Select(_ => RequestAsync(download,
                    "load-cf", CloudflareUrl(4 * MiB), 4 * MiB, HttpStatusCode.OK)).ToArray();
                var load = Task.WhenAll(loadTasks);
                while (!load.IsCompleted)
                {
                    var tcp = TcpAsync(node, "loaded-tcp");
                    var http = RequestAsync(warm, "loaded-reused-https", SmallUrl, 0, HttpStatusCode.NoContent);
                    await Task.WhenAll(tcp, http);
                    if (!load.IsCompleted) { samples.Add(tcp.Result); samples.Add(http.Result); }
                    await Task.Delay(150);
                }
                samples.AddRange(await load);
                var loadSeconds = Stopwatch.GetElapsedTime(loadStart).TotalSeconds;
                using var finalTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
                if ((await exitHttp.GetStringAsync("https://api.ipify.org", finalTimeout.Token)).Trim() != node.Server)
                    throw new InvalidOperationException("Exit validation failed after the load test.");
                var report = new
                {
                    Label = label, StartedUtc = start, EndedUtc = DateTimeOffset.UtcNow,
                    NoFastOpen = noFastOpen, ServerPort = node.Port,
                    Multiplex = (string?)config["outbounds"]![0]!["multiplex"]?["protocol"],
                    WithoutVision = config["outbounds"]![0]!["flow"] is null,
                    MuxMaxConnections = (int?)config["outbounds"]![0]!["multiplex"]?["max_connections"],
                    MuxMinStreams = (int?)config["outbounds"]![0]!["multiplex"]?["min_streams"],
                    ExitVerifiedBeforeAndAfter = true,
                    Scope = "Isolated loopback proxy; no TUN; cold HTTPS includes TCP/TLS, but server DNS caches may be warm.",
                    Samples = samples, Summary = Summary(samples),
                    WarmConnectionsBeforeLoad = warmConnectionsBeforeLoad, WarmConnectionsAfterLoad = warmConnections,
                    LoadMbps = (await load).Sum(x => x.Bytes) * 8 / loadSeconds / 1_000_000,
                    LoadSeconds = loadSeconds,
                    Complete = samples.All(x => x.Success)
                };
                Directory.CreateDirectory(Path.GetDirectoryName(output)!);
                // Reports have timings only. Do not overwrite an earlier result.
                await using (var file = new FileStream(output, FileMode.CreateNew, FileAccess.Write))
                    await JsonSerializer.SerializeAsync(file, report, new JsonSerializerOptions { WriteIndented = true });
                PrintSummary(samples);
                Console.WriteLine($"LOAD {report.LoadMbps:F2} Mbps; report={output}; complete={report.Complete}");
                if (!report.Complete) throw new InvalidOperationException("Some measurements failed; partial results are saved, not treated as successful tests.");
            }
            finally { await NetworkChecks.StopTestCoreAsync(process); }
        }
        finally
        {
            foreach (var file in Directory.EnumerateFiles(folder)) File.Delete(file);
            Directory.Delete(folder, recursive: false);
        }
    }

    private static string CloudflareUrl(int bytes) => $"https://speed.cloudflare.com/__down?bytes={bytes}&probe={Guid.NewGuid():N}";

    private static HttpClient CreateClient(int port, Action? connected = null) => new(new SocketsHttpHandler
    {
        Proxy = new WebProxy($"http://127.0.0.1:{port}"), UseProxy = true,
        AllowAutoRedirect = false, AutomaticDecompression = DecompressionMethods.None,
        ConnectTimeout = TimeSpan.FromSeconds(8), MaxConnectionsPerServer = 4,
        PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
        ConnectCallback = async (context, cancellationToken) =>
        {
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(context.DnsEndPoint, cancellationToken);
                connected?.Invoke();
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch { socket.Dispose(); throw; }
        }
    })
    {
        Timeout = Timeout.InfiniteTimeSpan,
        DefaultRequestVersion = HttpVersion.Version11,
        DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact
    };

    private static async Task<Sample> TcpAsync(NodeProfile node, string kind = "idle-tcp")
    {
        using var socket = new TcpClient();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var started = Stopwatch.GetTimestamp();
        try
        {
            await socket.ConnectAsync(node.Server, node.Port, deadline.Token);
            return new(kind, Stopwatch.GetElapsedTime(started).TotalMilliseconds, true);
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException)
        { return new(kind, Stopwatch.GetElapsedTime(started).TotalMilliseconds, false, Error: e.GetType().Name); }
    }

    private static async Task<Sample> RequestAsync(HttpClient client, string kind, string url, int expectedBytes,
        HttpStatusCode expectedStatus, bool range = false)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (range) request.Headers.Range = new(0, expectedBytes - 1);
        var started = Stopwatch.GetTimestamp();
        long bytes = 0;
        try
        {
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode != expectedStatus) throw new InvalidDataException("Unexpected HTTP status");
            await using var body = await response.Content.ReadAsStreamAsync(deadline.Token);
            var buffer = new byte[64 * 1024];
            int read;
            while ((read = await body.ReadAsync(buffer, deadline.Token)) != 0)
            {
                bytes += read;
                if (bytes > expectedBytes) throw new InvalidDataException("Payload limit exceeded");
            }
            if (bytes != expectedBytes) throw new InvalidDataException("Incomplete payload");
            return new(kind, Stopwatch.GetElapsedTime(started).TotalMilliseconds, true, bytes);
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or IOException or InvalidDataException)
        { return new(kind, Stopwatch.GetElapsedTime(started).TotalMilliseconds, false, bytes, e.GetType().Name); }
    }

    private static object[] Summary(List<Sample> samples) => samples.GroupBy(x => x.Kind).Select(g =>
    {
        var values = g.Where(x => x.Success).Select(x => x.Milliseconds).Order().ToArray();
        double? Percentile(double p) => values.Length == 0 ? null : values[(int)Math.Ceiling(p * values.Length) - 1];
        return (object)new { Kind = g.Key, Count = g.Count(), Failures = g.Count(x => !x.Success),
            P50Ms = Percentile(0.5), P95Ms = Percentile(0.95), MinMs = values.Length == 0 ? (double?)null : values[0] };
    }).ToArray();

    private static void PrintSummary(List<Sample> samples) => Console.WriteLine(JsonSerializer.Serialize(Summary(samples)));
}
