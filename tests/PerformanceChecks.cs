using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using VpsVpnApp.Core;

internal static class PerformanceChecks
{
    // Explicit, bounded test: 32 MiB total download payload, no TUN or system
    // proxy changes. Cloudflare's public speed test API, no user traffic.
    private const int MiB = 1024 * 1024;
    private const string DownloadUrl = "https://speed.cloudflare.com/__down?bytes=";

    internal static async Task RunAsync(string projectDirectory, string sourcePath)
    {
        var source = JsonNode.Parse(await File.ReadAllTextAsync(sourcePath))!.AsObject();
        var node = NodeProfile.ImportSingBox(source.ToJsonString());
        // Never open the production cache or API in the isolated processes.
        source.Remove("experimental");
        var folder = Path.Combine(projectDirectory, "bin", "network-check-" + Guid.NewGuid().ToString("N"));
        SecureFiles.EnsureDirectory(folder);
        var corePath = Path.Combine(projectDirectory, "runtime", "sing-box.exe");
        var samples = new List<(string Name, double Single, double Parallel, bool Complete)>();
        try
        {
            var tcp = new List<double>();
            for (var i = 0; i < 7; i++)
            {
                using var client = new TcpClient();
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                var start = Stopwatch.GetTimestamp();
                await client.ConnectAsync(node.Server, node.Port, deadline.Token);
                tcp.Add(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
            }
            Console.WriteLine($"VPS TCP current route: min={tcp.Min():F1}, median={tcp.Order().ElementAt(3):F1}, max={tcp.Max():F1} ms");
            // ABBA limits ordering bias. This compares isolated proxy traffic;
            // it deliberately does not claim to measure Windows TUN performance.
            foreach (var optimized in new[] { false, true, true, false })
            {
                var name = optimized ? "current" : "last-run";
                var port = NetworkChecks.FreePort();
                var config = optimized
                    ? RuntimeConfigBuilder.Build(source, node, ConnectionMode.Proxy, Path.Combine(folder, "dns-cache.db"))
                    : source.DeepClone().AsObject();
                config["inbounds"] = new JsonArray(new JsonObject
                {
                    ["type"] = "mixed", ["tag"] = "system-proxy", ["listen"] = "127.0.0.1", ["listen_port"] = port
                });
                var path = Path.Combine(folder, name + ".json");
                SecureFiles.Write(path, config.ToJsonString());
                await NetworkChecks.CheckConfigAsync(corePath, path);
                using var process = await NetworkChecks.StartCoreAsync(corePath, path, port);
                try
                {
                    using var handler = new SocketsHttpHandler
                    {
                        UseProxy = true, Proxy = new WebProxy($"http://127.0.0.1:{port}"),
                        MaxConnectionsPerServer = 4, ConnectTimeout = TimeSpan.FromSeconds(8),
                        AutomaticDecompression = DecompressionMethods.None, AllowAutoRedirect = false
                    };
                    using var http = new HttpClient(handler)
                    {
                        Timeout = Timeout.InfiniteTimeSpan, DefaultRequestVersion = HttpVersion.Version11,
                        DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact
                    };
                    http.DefaultRequestHeaders.UserAgent.ParseAdd("PrivateLink-Diagnostics/1.0");
                    using (var exitDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(12)))
                    {
                        var exit = (await http.GetStringAsync("https://api.ipify.org", exitDeadline.Token)).Trim();
                        if (exit != node.Server) throw new InvalidOperationException("Benchmark exit is not the selected VPS.");
                    }
                    var cold = await DownloadAsync(http, 0);
                    var warm = await DownloadAsync(http, 0);
                    Console.WriteLine($"{name}: cold HTTPS headers={cold.HeadersMs:F1} ms, reused headers={warm.HeadersMs:F1} ms");
                    var single = await DownloadAsync(http, 4 * MiB);
                    var singleMbps = single.Bytes * 8 / single.Seconds / 1_000_000;
                    Console.WriteLine($"{name}: single {single.Bytes}/{4 * MiB} bytes in {single.Seconds:F2}s = {singleMbps:F2} Mbps; complete={single.Complete}");
                    var start = Stopwatch.GetTimestamp();
                    var parallel = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => DownloadAsync(http, MiB)));
                    var parallelMbps = parallel.Sum(x => x.Bytes) * 8 / Stopwatch.GetElapsedTime(start).TotalSeconds / 1_000_000;
                    var complete = single.Complete && parallel.All(x => x.Complete);
                    samples.Add((name, singleMbps, parallelMbps, complete));
                    Console.WriteLine($"{name}: four streams {parallel.Sum(x => x.Bytes)}/{4 * MiB} bytes = {parallelMbps:F2} Mbps; complete={parallel.All(x => x.Complete)}");
                }
                catch (Exception error) when (error is HttpRequestException or OperationCanceledException)
                {
                    // A failing measurement must not prevent testing the other config.
                    Console.WriteLine($"{name}: measurement failed ({error.GetType().Name}); no bandwidth result for this sample");
                }
                finally { await NetworkChecks.StopTestCoreAsync(process); }
            }
            foreach (var group in samples.GroupBy(x => x.Name))
                Console.WriteLine($"SUMMARY {group.Key}: single={group.Average(x => x.Single):F2} Mbps, four-stream={group.Average(x => x.Parallel):F2} Mbps ({group.Count()} samples, {group.Count(x => x.Complete)} complete; partial bytes included when timed out; not line capacity)");
            if (samples.Count != 4 || samples.Any(x => !x.Complete))
                throw new InvalidOperationException("Benchmark incomplete: one or more transfers failed or exceeded 25 seconds; see partial measurements above.");
            Console.WriteLine("PASS bounded performance checks; existing VPN unchanged; no TUN throughput/leak claim");
        }
        finally
        {
            foreach (var path in Directory.EnumerateFiles(folder)) File.Delete(path);
            Directory.Delete(folder, recursive: false);
        }
    }

    private static async Task<(long Bytes, double Seconds, double HeadersMs, bool Complete)> DownloadAsync(HttpClient http, int bytes)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var start = Stopwatch.GetTimestamp();
        using var response = await http.GetAsync(DownloadUrl + bytes + "&test=" + Guid.NewGuid().ToString("N"),
            HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        response.EnsureSuccessStatusCode();
        var headersMs = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        await using var body = await response.Content.ReadAsStreamAsync(deadline.Token);
        var buffer = new byte[64 * 1024];
        long count = 0;
        int read;
        try
        {
            while ((read = await body.ReadAsync(buffer, deadline.Token)) != 0)
            {
                count += read;
                if (count > bytes) throw new InvalidDataException("Speed endpoint exceeded requested payload size.");
            }
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested)
        {
            return (count, Stopwatch.GetElapsedTime(start).TotalSeconds, headersMs, false);
        }
        if (count != bytes) throw new InvalidDataException("Speed endpoint returned an incomplete payload.");
        return (count, Stopwatch.GetElapsedTime(start).TotalSeconds, headersMs, true);
    }
}
