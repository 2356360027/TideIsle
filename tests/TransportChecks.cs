using System.Diagnostics;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using VpsVpnApp.Core;

internal static class TransportChecks
{
    private const string SmallUrl = "https://www.gstatic.com/generate_204";
    private const int PayloadBytes = 8 * 1024 * 1024;
    private const int DeadlineSeconds = 20;
    private const double CollapsedMbps = 2;
    private sealed record Sample(string Transport, int Round, DateTimeOffset At, double? FirstByteMs,
        long Bytes, double Seconds, double Mbps, bool Complete, string? Error);

    // Explicit peak-hour diagnostic. On this lossy path a single TCP connection
    // collapses at random, and a long-lived mux connection keeps that collapse for
    // every later request, so one core per transport yields correlated samples.
    // Every sample here starts a fresh isolated core instead. Loopback proxy only,
    // GUI-generated transport settings, verified VPS exit, bounded payload.
    internal static async Task RunAsync(string sourcePath, string outputPath, int rounds)
    {
        if (rounds is < 1 or > 20) throw new ArgumentOutOfRangeException(nameof(rounds), "Use 1-20 rounds.");
        var output = Path.GetFullPath(outputPath);
        if (File.Exists(output)) throw new IOException("Choose a new report filename; existing results are preserved.");
        var source = JsonNode.Parse(await File.ReadAllTextAsync(sourcePath))!.AsObject();
        source.Remove("experimental");
        var vision = NodeProfile.ImportSingBox(source.ToJsonString());
        if (vision.Multiplex) throw new ArgumentException("Pass the original Vision template; the multiplex variant is derived from it.");
        (string Name, NodeProfile Node)[] transports =
            [($"vision-{vision.Port}", vision),
             ($"{NetworkTuning.MultiplexProtocol}-{NetworkTuning.MultiplexPort}", NetworkTuning.PreferMultiplex(vision))];
        var core = Path.Combine(Environment.CurrentDirectory, "runtime", "sing-box.exe");
        var folder = Path.Combine(Environment.CurrentDirectory, "work", "transport-probe-" + Guid.NewGuid().ToString("N"));
        SecureFiles.EnsureDirectory(folder);
        var samples = new List<Sample>();
        var started = DateTimeOffset.Now;
        try
        {
            foreach (var (name, node) in transports)
                await NetworkChecks.CheckConfigAsync(core, WriteConfig(folder, source, node, NetworkChecks.FreePort(), name + "-check"));
            for (var round = 1; round <= rounds; round++)
            {
                // Alternate the order so neither transport always runs first.
                foreach (var (name, node) in round % 2 == 1 ? transports : transports.Reverse().ToArray())
                {
                    var sample = await MeasureAsync(core, folder, source, name, node, round);
                    samples.Add(sample);
                    Console.WriteLine($"{sample.At:HH:mm:ss} round {round} {name}: first byte {sample.FirstByteMs:F0} ms, " +
                        $"{sample.Bytes}/{PayloadBytes} bytes in {sample.Seconds:F1}s = {sample.Mbps:F2} Mbps" +
                        (sample.Error is null ? "" : $" ({sample.Error})"));
                }
            }
        }
        finally
        {
            foreach (var file in Directory.EnumerateFiles(folder)) File.Delete(file);
            Directory.Delete(folder, recursive: false);
        }

        var summary = transports.Select(t => Summarize(t.Name, samples.Where(x => x.Transport == t.Name).ToArray())).ToArray();
        var report = new
        {
            StartedLocal = started, EndedLocal = DateTimeOffset.Now, Rounds = rounds, PayloadBytes, DeadlineSeconds,
            CollapsedBelowMbps = CollapsedMbps,
            Scope = "Fresh isolated loopback core per sample; no TUN. Compare runs taken at the same local hour.",
            Summary = summary, Samples = samples
        };
        Directory.CreateDirectory(Path.GetDirectoryName(output)!);
        // Reports have timings only. Do not overwrite an earlier result.
        await using (var file = new FileStream(output, FileMode.CreateNew, FileAccess.Write))
            await JsonSerializer.SerializeAsync(file, report, new JsonSerializerOptions { WriteIndented = true });
        foreach (var line in summary) Console.WriteLine("SUMMARY " + JsonSerializer.Serialize(line));
        Console.WriteLine("report=" + output);
    }

    private static string WriteConfig(string folder, JsonObject source, NodeProfile node, int port, string name)
    {
        var config = RuntimeConfigBuilder.Build(source, node, ConnectionMode.Proxy, Path.Combine(folder, "dns.db"));
        config["inbounds"]![0]!["listen_port"] = port;
        var path = Path.Combine(folder, name + ".json");
        SecureFiles.Write(path, config.ToJsonString());
        return path;
    }

    private static async Task<Sample> MeasureAsync(string core, string folder, JsonObject source, string name, NodeProfile node, int round)
    {
        var port = NetworkChecks.FreePort();
        using var process = await NetworkChecks.StartCoreAsync(core, WriteConfig(folder, source, node, port, $"{name}-{round}"), port);
        double? firstByte = null;
        try
        {
            // Separate clients close their tunnels, so idle mux streams are reused
            // the way a warmed GUI connection reuses them.
            using (var exit = CreateClient(port))
            using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12)))
                if ((await exit.GetStringAsync("https://api.ipify.org", deadline.Token)).Trim() != node.Server)
                    throw new InvalidOperationException("Transport probe exit does not match the configured VPS.");
            using (var small = CreateClient(port))
            using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
            {
                var begin = Stopwatch.GetTimestamp();
                using var response = await small.GetAsync(SmallUrl, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
                firstByte = Stopwatch.GetElapsedTime(begin).TotalMilliseconds;
            }
            return await DownloadAsync(port, name, round, firstByte);
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or IOException)
        {
            return new(name, round, DateTimeOffset.Now, firstByte, 0, 0, 0, false, e.GetType().Name);
        }
        finally { await NetworkChecks.StopTestCoreAsync(process); }
    }

    private static async Task<Sample> DownloadAsync(int port, string name, int round, double? firstByte)
    {
        using var http = CreateClient(port);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(DeadlineSeconds));
        var url = $"https://speed.cloudflare.com/__down?bytes={PayloadBytes}&probe={Guid.NewGuid():N}";
        var begin = Stopwatch.GetTimestamp();
        long bytes = 0;
        string? error = null;
        try
        {
            using var response = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode != HttpStatusCode.OK) throw new InvalidDataException("Unexpected HTTP status");
            await using var body = await response.Content.ReadAsStreamAsync(deadline.Token);
            var buffer = new byte[64 * 1024];
            int read;
            while ((read = await body.ReadAsync(buffer, deadline.Token)) != 0)
                if ((bytes += read) > PayloadBytes) throw new InvalidDataException("Payload limit exceeded");
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or IOException or InvalidDataException)
        {
            error = e.GetType().Name;
        }
        var seconds = Stopwatch.GetElapsedTime(begin).TotalSeconds;
        // Timed-out transfers keep their partial bytes; they are never counted as complete.
        return new(name, round, DateTimeOffset.Now, firstByte, bytes, seconds, bytes * 8 / seconds / 1_000_000,
            error is null && bytes == PayloadBytes, error);
    }

    private static HttpClient CreateClient(int port) => new(new SocketsHttpHandler
    {
        Proxy = new WebProxy($"http://127.0.0.1:{port}"), UseProxy = true,
        AllowAutoRedirect = false, AutomaticDecompression = DecompressionMethods.None,
        ConnectTimeout = TimeSpan.FromSeconds(8)
    })
    { Timeout = Timeout.InfiniteTimeSpan };

    private static object Summarize(string name, Sample[] runs)
    {
        static double? Median(IEnumerable<double> values)
        {
            var sorted = values.Order().ToArray();
            return sorted.Length == 0 ? null : sorted[(sorted.Length - 1) / 2];
        }
        return new
        {
            Transport = name, Samples = runs.Length, Complete = runs.Count(x => x.Complete),
            Collapsed = runs.Count(x => x.Mbps < CollapsedMbps),
            MedianMbps = Median(runs.Select(x => x.Mbps)),
            MedianFirstByteMs = Median(runs.Where(x => x.FirstByteMs is not null).Select(x => x.FirstByteMs!.Value))
        };
    }
}
