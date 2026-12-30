using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace VpsVpnApp.Core;

public sealed record MuxConnection(string Id, string? Pool, long Bytes);

// TotalBytes: the core's traffic counter since start, uploads plus downloads.
public sealed record MuxSnapshot(IReadOnlyList<MuxConnection> Connections, long MemoryBytes, long TotalBytes = 0);

// Remembers when each connection last moved bytes, from successive Clash API snapshots.
public sealed class MuxIdleTracker
{
    private readonly Dictionary<string, (long Bytes, DateTime Changed)> _seen = new();

    public void Observe(DateTime now, IReadOnlyList<MuxConnection> connections)
    {
        var present = new HashSet<string>();
        foreach (var connection in connections)
        {
            present.Add(connection.Id);
            // A connection first seen now counts as active: its history is unknown.
            if (!_seen.TryGetValue(connection.Id, out var last) || last.Bytes != connection.Bytes)
                _seen[connection.Id] = (connection.Bytes, now);
        }
        foreach (var gone in _seen.Keys.Where(id => !present.Contains(id)).ToArray()) _seen.Remove(gone);
    }

    public IReadOnlyList<string> Idle(DateTime now, IReadOnlyList<MuxConnection> connections, string pool, TimeSpan idle) =>
        connections.Where(c => c.Pool == pool && _seen.TryGetValue(c.Id, out var seen) && now - seen.Changed >= idle)
            .Select(c => c.Id).ToArray();
}

// SlowMs: at 22:30 on 2026-09-22 healthy sessions took 350-1100 ms for the 128 KB probe (eight
// at once); a session throttled to 0.2-0.5 Mbps needs over 2 s.
public sealed record MuxHealthOptions(int SlowSessions = 2, int Rounds = 2, double SlowMs = 1600, bool RequireBetter = true)
{
    public TimeSpan Cooldown { get; init; } = TimeSpan.FromMinutes(5);
}

// Judges a pool from one timed probe per session (MuxWarmHold.ProbeAsync: 128 KB downloaded
// through each session). A session is slow when its probe took longer than SlowMs or hit the
// probe timeout; the active pool is replaced only after SlowSessions of them stay slow for
// Rounds rounds, and only by a freshly opened pool that probes better. Why throughput and not
// round trips: on 2026-09-22 22:10 the live pool's sessions answered small requests normally
// while 4 of 6 downloads through them ran at 0.2-0.7 Mbps; at the same minute a fresh pool in
// the same core gave 4.6-13.4 Mbps. Why not a timer: new TCP connections on this path draw their
// quality at random, and in a 40-minute side-by-side test 10-minute rotation got 0-6 Mbps on 7
// of 12 downloads while the untouched pool got 20-45 Mbps on all 12.
// A null time is a session that was not measured (its probe tunnel broke or was never opened)
// and never counts as slow. Counting it as slow made the switcher replace a healthy pool about
// every 5 minutes on 2026-09-22/23: the probe server drops keep-alive connections idle for 65 s,
// every round found all 8 tunnels closed, and each switch also closed the old pool's idle app
// connections.
public sealed class MuxPoolHealth
{
    private readonly MuxHealthOptions _options;
    private int _degradedRounds;
    private DateTime _nextAttempt = DateTime.MinValue;

    public MuxPoolHealth(MuxHealthOptions? options = null) => _options = options ?? new MuxHealthOptions();

    public MuxHealthOptions Options => _options;
    public int LastSlow { get; private set; }
    public int LastMeasured { get; private set; }
    public double? LastMedian { get; private set; }

    public int CountSlow(IReadOnlyList<double?> times) => times.Count(time => time > _options.SlowMs);

    public static int CountMeasured(IReadOnlyList<double?> times) => times.Count(time => time is not null);

    // Records one probe round of the active pool; true when it should be replaced now.
    public bool Observe(DateTime now, IReadOnlyList<double?> times)
    {
        Record(times);
        _degradedRounds = LastSlow >= _options.SlowSessions ? _degradedRounds + 1 : 0;
        return _degradedRounds >= _options.Rounds && now >= _nextAttempt;
    }

    // A replacement must be good in its own right, not merely less bad, and measured on at least
    // half of its sessions: a pool that could not be measured proves nothing.
    public bool Accept(IReadOnlyList<double?> candidate) =>
        !_options.RequireBetter ||
        (CountMeasured(candidate) * 2 >= candidate.Count && CountSlow(candidate) < Math.Min(LastSlow, _options.SlowSessions));

    public void Attempted(DateTime now, bool switched, IReadOnlyList<double?> candidate)
    {
        _degradedRounds = 0;
        _nextAttempt = now + _options.Cooldown;
        if (switched) Record(candidate);
    }

    private void Record(IReadOnlyList<double?> times)
    {
        LastMedian = Median(times);
        LastSlow = CountSlow(times);
        LastMeasured = CountMeasured(times);
    }

    public static double? Median(IReadOnlyList<double?> times)
    {
        var values = times.Where(x => x is not null).Select(x => x!.Value).Order().ToArray();
        return values.Length == 0 ? null : values[values.Length / 2];
    }

    // For log lines: "412/530/≥5000/未测" in ms.
    public static string Format(IReadOnlyList<double?> times) => string.Join("/", times.Select(time => time switch
    {
        null => "未测",
        >= MuxWarmHold.TimeoutMs => $"≥{MuxWarmHold.TimeoutMs:F0}",
        { } ms => $"{ms:F0}"
    }));
}

// Minimal sing-box Clash API client. It talks to the loopback controller directly and must
// never go through a proxy, including the system proxy this app sets.
public sealed class ClashApiClient : IDisposable
{
    private readonly HttpClient _http;

    public ClashApiClient(int port, string secret)
    {
        _http = new HttpClient(new SocketsHttpHandler { UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{port}/"),
            Timeout = TimeSpan.FromSeconds(5)
        };
        _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", secret);
    }

    public async Task<MuxSnapshot> GetConnectionsAsync(CancellationToken token)
    {
        using var response = await _http.GetAsync("connections", token);
        response.EnsureSuccessStatusCode();
        using var document = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(token));
        return ParseConnections(document.RootElement);
    }

    public static MuxSnapshot ParseConnections(JsonElement root)
    {
        var list = new List<MuxConnection>();
        if (root.TryGetProperty("connections", out var connections) && connections.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in connections.EnumerateArray())
            {
                if (!item.TryGetProperty("id", out var id) || id.GetString() is not { } value) continue;
                string? pool = null;
                if (item.TryGetProperty("chains", out var chains) && chains.ValueKind == JsonValueKind.Array)
                    pool = chains.EnumerateArray().Select(x => x.GetString())
                        .FirstOrDefault(x => x is NetworkTuning.MuxPoolA or NetworkTuning.MuxPoolB);
                list.Add(new MuxConnection(value, pool, Number(item, "upload") + Number(item, "download")));
            }
        }
        return new MuxSnapshot(list, Number(root, "memory"), Number(root, "downloadTotal") + Number(root, "uploadTotal"));
    }

    private static long Number(JsonElement item, string name) =>
        item.TryGetProperty(name, out var value) && value.TryGetInt64(out var number) ? number : 0;

    public async Task CloseAsync(string id, CancellationToken token)
    {
        using var response = await _http.DeleteAsync("connections/" + Uri.EscapeDataString(id), token);
        response.EnsureSuccessStatusCode();
    }

    public async Task<string?> GetSelectedAsync(string group, CancellationToken token)
    {
        using var response = await _http.GetAsync("proxies/" + Uri.EscapeDataString(group), token);
        response.EnsureSuccessStatusCode();
        using var document = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(token));
        return document.RootElement.TryGetProperty("now", out var now) ? now.GetString() : null;
    }

    public async Task SelectAsync(string group, string outbound, CancellationToken token)
    {
        using var body = new StringContent(JsonSerializer.Serialize(new { name = outbound }), Encoding.UTF8, "application/json");
        using var response = await _http.PutAsync("proxies/" + Uri.EscapeDataString(group), body, token);
        if (response.StatusCode != HttpStatusCode.NoContent) response.EnsureSuccessStatusCode();
    }

    public void Dispose() => _http.Dispose();
}

// Loopback endpoints of one core for MuxPoolSwitcher; see NetworkTuning.EnableMuxPools.
public sealed record MuxControl(int ApiPort, string Secret, int WarmPortA, int WarmPortB)
{
    public int WarmPort(string pool) => pool == NetworkTuning.MuxPoolB ? WarmPortB : WarmPortA;

    public static MuxControl CreateLocal() =>
        new(FreeLoopbackPort(), Convert.ToHexString(RandomNumberGenerator.GetBytes(32)), FreeLoopbackPort(), FreeLoopbackPort());

    private static int FreeLoopbackPort()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }
}

// Tunnels that pin a pool's sessions and measure each of them. sing-mux (max_connections 8,
// min_streams 1) dials a new session whenever every live one carries a stream and fewer than 8
// exist, so a pool whose sessions go idle loses them to the server's 30 s idle timeout and later
// connections pay a REALITY handshake each. Holding one idle stream on each of 8 sessions keeps
// the pool full and sing-mux then always reuses them, as long-lived app connections used to do
// for the single pool. Tunnels are opened one after another, each kept open while the next is
// made, so each lands on its own session; a burst would pile onto one session (5 of 8 in a live
// test) because sing-box answers CONNECT before dialing and sing-mux counts a stream only once
// it is under way. Each tunnel is an HTTP/1.1 keep-alive connection to a speed-test server in
// Los Angeles, next to the VPS: a HEAD keeps it open, and a 128 KB range download times the
// session's throughput. If that server is unreachable the tunnels fall back to Google's 204
// endpoint, which only supports the HEAD round trip. The server closes a keep-alive connection
// that goes TargetIdleTimeout without a request, so the owner must use every tunnel more often.
public sealed class MuxWarmHold : IDisposable
{
    public const int ProbeBytes = 128 * 1024;
    // A request cut off at this point counts as taking this long.
    public const double TimeoutMs = 5000;
    // lax-ca-us-ping.vultr.com (nginx) closed idle keep-alive connections after 65.0 s, 3 of 3,
    // through the tunnel on 2026-09-23.
    public static readonly TimeSpan TargetIdleTimeout = TimeSpan.FromSeconds(65);
    private static readonly TimeSpan RoundTripTimeout = TimeSpan.FromMilliseconds(TimeoutMs);
    private static readonly (string Host, string Path, bool Ranges)[] Targets =
        [("lax-ca-us-ping.vultr.com", "/vultr.com.100MB.bin", true), ("www.gstatic.com", "/generate_204", false)];
    private readonly int _proxyPort;
    private readonly List<(TcpClient Tcp, SslStream Tls)> _tunnels = new();
    private (string Host, string Path, bool Ranges) _target;

    private MuxWarmHold(int proxyPort, (string, string, bool) target)
    {
        _proxyPort = proxyPort;
        _target = target;
    }

    public int Count => _tunnels.Count;
    // Tunnels opened so far, replacements included; more than MuxMaxConnections means churn.
    public int Opened { get; private set; }
    public bool MeasuresThroughput => _target.Ranges;
    // One measurement per session from the opening: probe times when MeasuresThroughput,
    // otherwise round trips; null for a session that could not be opened or measured.
    public IReadOnlyList<double?> Opening { get; private set; } = [];

    // Never throws: a partly filled pool still saves handshakes, and KeepAliveAsync tops it up.
    public static async Task<MuxWarmHold> OpenAsync(int proxyPort, CancellationToken token)
    {
        MuxWarmHold? hold = null;
        foreach (var target in Targets)
        {
            hold?.Dispose();
            hold = new MuxWarmHold(proxyPort, target);
            try { await hold.TopUpAsync(token); } catch { }
            if (hold.Count > 0 || token.IsCancellationRequested) break;
        }
        if (hold!.MeasuresThroughput)
        {
            // New connections start slow (5 of 8 fresh sessions over 1.2 s in a live test), so
            // the first round only opens up each session's sending rate and the second counts.
            try
            {
                await hold.ProbeAsync(token);
                hold.Opening = await hold.ProbeAsync(token);
            }
            catch { }
        }
        else
        {
            try { hold.Opening = await hold.KeepAliveAsync(token); } catch { }
        }
        if (hold.Opening.Count == 0) hold.Opening = Enumerable.Repeat<double?>(null, NetworkTuning.MuxMaxConnections).ToArray();
        return hold;
    }

    // One HEAD per tunnel, in parallel. Returns each session's round trip in ms; see
    // EachTunnelAsync for failures.
    public async Task<IReadOnlyList<double?>> KeepAliveAsync(CancellationToken token) =>
        await EachTunnelAsync(HeadAsync, token);

    // Downloads ProbeBytes through every session at once and returns how long each took; see
    // EachTunnelAsync for failures.
    public async Task<IReadOnlyList<double?>> ProbeAsync(CancellationToken token)
    {
        if (!MeasuresThroughput) throw new InvalidOperationException("The probe target does not serve byte ranges.");
        return await EachTunnelAsync(RangeAsync, token);
    }

    // Runs one request on every tunnel at once, each cut off after TimeoutMs. A request that was
    // cut off returns TimeoutMs: its session stalled, and that counts as slow. One whose tunnel
    // broke before the answer returns null, as do missing tunnels: that measures nothing about
    // the session (the far server drops idle connections, for one). Tunnels that did not answer,
    // or that the server closes after answering, are replaced afterwards (the replacement takes
    // the session left idle, or dials a new one); an unanswered request would leave its response
    // in the stream for the next request to misread.
    private async Task<IReadOnlyList<double?>> EachTunnelAsync(Func<SslStream, CancellationToken, Task<Answer>> request, CancellationToken token)
    {
        var answers = await Task.WhenAll(_tunnels.Select(async tunnel =>
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(RoundTripTimeout);
            try { return await request(tunnel.Tls, deadline.Token); }
            catch when (deadline.IsCancellationRequested && !token.IsCancellationRequested) { return new Answer(TimeoutMs, KeepOpen: false); }
            catch { return new Answer(null, KeepOpen: false); }
        }));
        for (var i = _tunnels.Count - 1; i >= 0; i--)
        {
            if (answers[i].KeepOpen) continue;
            _tunnels[i].Tls.Dispose();
            _tunnels[i].Tcp.Dispose();
            _tunnels.RemoveAt(i);
        }
        var results = answers.Select(answer => answer.Ms).ToList();
        while (results.Count < NetworkTuning.MuxMaxConnections) results.Add(null);
        token.ThrowIfCancellationRequested();
        try { await TopUpAsync(token); } catch (Exception) when (!token.IsCancellationRequested) { }
        return results;
    }

    // One answered request: how long it took, and whether the server keeps the connection.
    private readonly record struct Answer(double? Ms, bool KeepOpen);

    private async Task TopUpAsync(CancellationToken token)
    {
        while (_tunnels.Count < NetworkTuning.MuxMaxConnections)
        {
            var tcp = new TcpClient();
            SslStream? tls = null;
            try
            {
                await tcp.ConnectAsync(IPAddress.Loopback, _proxyPort, token);
                var stream = tcp.GetStream();
                await stream.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT {_target.Host}:443 HTTP/1.1\r\nHost: {_target.Host}:443\r\n\r\n"), token);
                if (!(await ReadHeadersAsync(stream, token)).Contains(" 200")) throw new HttpRequestException("Warm-up tunnel refused");
                tls = new SslStream(stream);
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = _target.Host }, token);
                using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(token))
                {
                    deadline.CancelAfter(RoundTripTimeout);
                    if (!(await HeadAsync(tls, deadline.Token)).KeepOpen) throw new HttpRequestException("Warm-up tunnel not kept open");
                }
                _tunnels.Add((tcp, tls));
                Opened++;
            }
            catch
            {
                tls?.Dispose();
                tcp.Dispose();
                throw;
            }
        }
    }

    private async Task<Answer> HeadAsync(SslStream tls, CancellationToken token)
    {
        var started = Stopwatch.GetTimestamp();
        await tls.WriteAsync(Encoding.ASCII.GetBytes($"HEAD {_target.Path} HTTP/1.1\r\nHost: {_target.Host}\r\nUser-Agent: PrivateLink\r\n\r\n"), token);
        var headers = await ReadHeadersAsync(tls, token);
        if (!headers.StartsWith("HTTP/1.1 2", StringComparison.Ordinal)) throw new HttpRequestException("Keep-alive request failed");
        return new Answer(Stopwatch.GetElapsedTime(started).TotalMilliseconds, KeepsOpen(headers));
    }

    private async Task<Answer> RangeAsync(SslStream tls, CancellationToken token)
    {
        var started = Stopwatch.GetTimestamp();
        await tls.WriteAsync(Encoding.ASCII.GetBytes(
            $"GET {_target.Path} HTTP/1.1\r\nHost: {_target.Host}\r\nRange: bytes=0-{ProbeBytes - 1}\r\nUser-Agent: PrivateLink\r\n\r\n"), token);
        var headers = await ReadHeadersAsync(tls, token);
        // Only a 206 of exactly the requested size can be read to the end and reused; anything
        // else (a full 100 MB 200, chunked encoding) fails this tunnel, which is then replaced.
        if (!headers.StartsWith("HTTP/1.1 206", StringComparison.Ordinal) ||
            !long.TryParse(Header(headers, "Content-Length"), out var length) || length != ProbeBytes)
            throw new HttpRequestException("Probe range not served");
        var buffer = new byte[16 * 1024];
        for (long read = 0; read < length;)
        {
            var n = await tls.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, length - read)), token);
            if (n == 0) throw new HttpRequestException("Probe cut short");
            read += n;
        }
        return new Answer(Stopwatch.GetElapsedTime(started).TotalMilliseconds, KeepsOpen(headers));
    }

    // HTTP/1.1 keeps the connection unless the server says otherwise, as nginx does once a
    // connection reaches its keepalive_requests or keepalive_time limit.
    private static bool KeepsOpen(string headers) =>
        Header(headers, "Connection")?.Contains("close", StringComparison.OrdinalIgnoreCase) != true;

    private static string? Header(string headers, string name) =>
        headers.Split("\r\n").Select(line => line.Split(':', 2))
            .Where(parts => parts.Length == 2 && parts[0].Trim().Equals(name, StringComparison.OrdinalIgnoreCase))
            .Select(parts => parts[1].Trim()).FirstOrDefault();

    private static async Task<string> ReadHeadersAsync(Stream stream, CancellationToken token)
    {
        var header = new List<byte>();
        var one = new byte[1];
        while (header.Count < 8192 && !(header.Count >= 4 && header[^4] == '\r' && header[^3] == '\n' && header[^2] == '\r' && header[^1] == '\n'))
        {
            if (await stream.ReadAsync(one, token) == 0) throw new HttpRequestException("Tunnel closed");
            header.Add(one[0]);
        }
        return Encoding.ASCII.GetString(header.ToArray());
    }

    public void Dispose()
    {
        foreach (var (tcp, tls) in _tunnels)
        {
            tls.Dispose();
            tcp.Dispose();
        }
        _tunnels.Clear();
    }
}

// Keeps the active pool full and measured, and replaces it with a fresh pool only when it has
// gone slow (MuxPoolHealth). Existing connections finish where they are; connections on the
// standby pool that sit idle for MuxIdleClose are closed so their apps reconnect to the active
// pool. Failures never touch the tunnel: they are logged once and retried on the next poll.
public sealed class MuxPoolSwitcher : IDisposable
{
    public static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(15);
    // Every tunnel gets a request (keep-alive or probe) within this plus one poll, which must stay
    // under MuxWarmHold.TargetIdleTimeout. A probe used to push the next request back a whole
    // ProbeInterval, 70-75 s with the poll, so the server had closed every tunnel by then.
    public static readonly TimeSpan KeepAliveInterval = TimeSpan.FromSeconds(30);
    // A probe round downloads about 1 MB, so it runs only while the tunnel carries traffic
    // (ProbeActivityBytes since the last round) or to confirm a round that met the switch condition.
    public static readonly TimeSpan ProbeInterval = TimeSpan.FromSeconds(60);
    private const long ProbeActivityBytes = 1024 * 1024;
    // Opening 8 tunnels one after another took about 15 s at peak, and the opening probe runs
    // after that.
    private static readonly TimeSpan WarmTimeout = TimeSpan.FromSeconds(30);
    private readonly ClashApiClient _api;
    private readonly MuxControl _control;
    private readonly Action<string> _log;
    private readonly MuxPoolHealth _health;
    private readonly MuxIdleTracker _idle = new();
    private readonly CancellationTokenSource _stop = new();
    private MuxWarmHold? _hold;
    private DateTime _nextKeepAlive;
    private DateTime _nextProbe;
    private long _probedAtBytes;
    private Task? _loop;

    public MuxPoolSwitcher(MuxControl control, Action<string> log, MuxHealthOptions? options = null)
    {
        _control = control;
        _api = new ClashApiClient(control.ApiPort, control.Secret);
        _log = log;
        _health = new MuxPoolHealth(options);
    }

    public string? ActivePool { get; private set; }
    public MuxSnapshot? LastSnapshot { get; private set; }
    public int Switches { get; private set; }
    public int LastSlow => _health.LastSlow;
    public int LastMeasured => _health.LastMeasured;
    public double? LastMedianMs => _health.LastMedian;
    public bool MeasuresThroughput => _hold?.MeasuresThroughput ?? false;
    public int Pinned => _hold?.Count ?? 0;
    // Probe rounds run on the active pool since start, and tunnels the active pool's hold has
    // opened (8 when none had to be replaced).
    public int ProbeRounds { get; private set; }
    public int TunnelsOpened => _hold?.Opened ?? 0;

    public void Start() => _loop ??= Task.Run(() => RunAsync(_stop.Token));

    private static string Other(string pool) => pool == NetworkTuning.MuxPoolA ? NetworkTuning.MuxPoolB : NetworkTuning.MuxPoolA;

    private async Task RunAsync(CancellationToken token)
    {
        var failing = false;
        try
        {
            using var timer = new PeriodicTimer(PollInterval);
            do
            {
                try
                {
                    if (ActivePool is null)
                    {
                        // The core restores the last selection from its cache file.
                        var active = await _api.GetSelectedAsync(NetworkTuning.ExitTag, token) == NetworkTuning.MuxPoolB
                            ? NetworkTuning.MuxPoolB : NetworkTuning.MuxPoolA;
                        _hold = await WarmAsync(active, token);
                        _health.Observe(DateTime.UtcNow, _hold.Opening);
                        _nextKeepAlive = DateTime.UtcNow + KeepAliveInterval;
                        _nextProbe = DateTime.UtcNow + ProbeInterval;
                        ActivePool = active;
                    }
                    var snapshot = await _api.GetConnectionsAsync(token);
                    LastSnapshot = snapshot;
                    _idle.Observe(DateTime.UtcNow, snapshot.Connections);
                    var closed = 0;
                    foreach (var id in _idle.Idle(DateTime.UtcNow, snapshot.Connections, Other(ActivePool), NetworkTuning.MuxIdleClose))
                    {
                        try { await _api.CloseAsync(id, token); closed++; }
                        catch (HttpRequestException) { }
                    }
                    if (closed > 0) _log($"已关闭旧连接组中 {closed} 条空闲连接，应用会自动重连到当前连接组。");
                    if (_hold is not null && DateTime.UtcNow >= _nextProbe &&
                        (snapshot.TotalBytes - _probedAtBytes >= ProbeActivityBytes || _health.LastSlow >= _health.Options.SlowSessions))
                    {
                        IReadOnlyList<double?> times;
                        using (var probe = CancellationTokenSource.CreateLinkedTokenSource(token))
                        {
                            probe.CancelAfter(WarmTimeout);
                            times = _hold.MeasuresThroughput ? await _hold.ProbeAsync(probe.Token) : await _hold.KeepAliveAsync(probe.Token);
                        }
                        _probedAtBytes = snapshot.TotalBytes + NetworkTuning.MuxMaxConnections * MuxWarmHold.ProbeBytes;
                        _nextProbe = DateTime.UtcNow + ProbeInterval;
                        _nextKeepAlive = DateTime.UtcNow + KeepAliveInterval;
                        var replace = _health.Observe(DateTime.UtcNow, times);
                        ProbeRounds++;
                        if (replace) await ReplaceAsync(times, token);
                    }
                    else if (_hold is not null && DateTime.UtcNow >= _nextKeepAlive)
                    {
                        using var keepAlive = CancellationTokenSource.CreateLinkedTokenSource(token);
                        keepAlive.CancelAfter(WarmTimeout);
                        await _hold.KeepAliveAsync(keepAlive.Token);
                        _nextKeepAlive = DateTime.UtcNow + KeepAliveInterval;
                    }
                    if (failing) { failing = false; _log("复用连接检测已恢复。"); }
                }
                // Anything else would end the loop for the rest of the session.
                catch (Exception ex) when (!token.IsCancellationRequested)
                {
                    if (!failing) { failing = true; _log("复用连接检测暂时不可用，隧道保持运行：" + ex.Message); }
                }
            } while (await timer.WaitForNextTickAsync(token));
        }
        // Stopping mid-request can surface as any request error; the core is going away anyway.
        catch (Exception) when (token.IsCancellationRequested) { }
        finally
        {
            _hold?.Dispose();
            _api.Dispose();
        }
    }

    // Opens the standby pool through its own loopback entry, which uses that pool's own mux
    // client and never delays connections on the active pool, and moves new connections to it
    // if it is better.
    private async Task ReplaceAsync(IReadOnlyList<double?> current, CancellationToken token)
    {
        var slow = _health.LastSlow;
        var next = Other(ActivePool!);
        var candidate = await WarmAsync(next, token);
        var accept = _health.Accept(candidate.Opening);
        var measured = $"{current.Count} 条中 {slow} 条超过 {_health.Options.SlowMs:F0} ms：{MuxPoolHealth.Format(current)} ms";
        if (accept)
        {
            try { await _api.SelectAsync(NetworkTuning.ExitTag, next, token); }
            catch { candidate.Dispose(); throw; }
            _hold?.Dispose();
            _hold = candidate;
            ActivePool = next;
            Switches++;
            _nextKeepAlive = DateTime.UtcNow + KeepAliveInterval;
            _nextProbe = DateTime.UtcNow + ProbeInterval;
            _log($"测速发现当前复用连接变慢（{measured}），已换用新的一组连接（新组 {MuxPoolHealth.Format(candidate.Opening)} ms）；" +
                "正在传输的连接不受影响，旧组的空闲连接会转到新组。");
        }
        else
        {
            candidate.Dispose();
            _log($"测速发现当前复用连接变慢（{measured}），但新建的一组也不理想（{MuxPoolHealth.Format(candidate.Opening)} ms），" +
                $"暂不切换，{_health.Options.Cooldown.TotalMinutes:F0} 分钟后再测。");
        }
        _health.Attempted(DateTime.UtcNow, accept, candidate.Opening);
    }

    private async Task<MuxWarmHold> WarmAsync(string pool, CancellationToken token)
    {
        using var warm = CancellationTokenSource.CreateLinkedTokenSource(token);
        warm.CancelAfter(WarmTimeout);
        return await MuxWarmHold.OpenAsync(_control.WarmPort(pool), warm.Token);
    }

    public void Dispose()
    {
        _stop.Cancel();
        if (_loop is null) _api.Dispose();
    }
}
