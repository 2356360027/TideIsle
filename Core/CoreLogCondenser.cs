using System.Text.RegularExpressions;

namespace VpsVpnApp.Core;

// A burst is reported once it has been quiet for Quiet, and at least every Longest while it
// lasts; sites the VPS could not reach are listed once per SiteWindow.
public sealed record CoreLogTiming(TimeSpan Quiet, TimeSpan Longest, TimeSpan SiteWindow)
{
    public static CoreLogTiming Default { get; } = new(TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(60), TimeSpan.FromMinutes(5));
}

// Core stderr on its way to app.log. sing-box writes a line for every connection that fails, and
// those lines buried everything else: on 2026-09-18 a one-minute Wi-Fi drop wrote 8,096 "no route
// to internet" lines (97% from one app retrying), which filled app.log and its only backup and
// erased days of history, and 95% of the rest of app.log was per-connection noise. Errors on the
// leg between an app on this PC and the core are dropped, bursts become one line each, and every
// other line passes through unchanged. The core's fatal error is kept for the exit message.
public sealed partial class CoreLogCondenser : IDisposable
{
    private readonly Action<string> _emit;
    private readonly Burst _drops;
    private readonly Burst _offline;
    private readonly Burst _sites;
    private readonly CoreLogTiming _timing;
    private readonly string? _nodeEndpoint;
    private readonly Dictionary<string, Burst> _outbounds = new();
    // Add, timer emission and shutdown share one lock order. Dispose never waits
    // for a timer callback while holding a lock that callback needs.
    private readonly object _lifecycle = new();
    private bool _disposed;
    private string? _fatal;

    public CoreLogCondenser(Action<string> emit, CoreLogTiming? timing = null, string? nodeEndpoint = null)
    {
        _emit = emit;
        _nodeEndpoint = nodeEndpoint;
        timing ??= CoreLogTiming.Default;
        _timing = timing;
        // When an h2mux session's TCP connection dies, sing-mux closes every stream on it and the
        // core logs one "force closed" error per app connection: 93 within one minute on 2026-09-21.
        _drops = new Burst(emit, timing.Quiet, timing.Longest, (count, _, _) =>
            $"复用 TCP 连接中断：{count} 个应用连接随之断开（应用会自动重连）。", _lifecycle);
        _offline = new Burst(emit, timing.Quiet, timing.Longest, (count, span, targets) =>
            $"本机网络不通：{Seconds(span)}内 {count:N0} 个连接无法建立（{Top(targets, 3)}）。", _lifecycle);
        _sites = new Burst(emit, null, timing.SiteWindow, (count, _, targets) =>
            $"服务器转发失败：{targets.Count} 个目标，共 {count:N0} 次（具体原因见各目标记录）：{Top(targets, 5)}。", _lifecycle);
    }

    // The last fatal error or panic the core wrote, such as why it refused to start.
    public string? ExitReason => Volatile.Read(ref _fatal);

    public void Add(string raw)
    {
        lock (_lifecycle)
        {
            if (_disposed) return;
            AddCore(raw);
        }
    }

    private void AddCore(string raw)
    {
        var line = CoreClock().Replace(StripAnsi(raw).Trim(), "");
        if (line.Length == 0) return;
        if (Fatal().Match(line) is { Success: true } fatal)
        {
            Volatile.Write(ref _fatal, fatal.Groups["text"].Value);
            _emit(line);
            return;
        }
        if (IsHarmless(line)) return;
        if (IsSessionDrop(line)) _drops.Add("", null);
        else if (SiteFailure().Match(line) is { Success: true } site) _sites.Add(site.Groups["host"].Value, Reason(site.Groups["error"].Value));
        else if (line.Contains("no route to internet", StringComparison.OrdinalIgnoreCase))
            _offline.Add(Target().Match(line) is { Success: true } target ? target.Groups["host"].Value : "DNS 查询", null);
        else if (!TryAddOutboundFailure(line)) _emit(line);
    }

    // These are failures reported by the local outbound, not a remote server's forwarding
    // response. QUIC errors omit the server address, so the caller supplies the actual node;
    // without it, identify only the outbound tag rather than mistaking a website for the node.
    private bool TryAddOutboundFailure(string line)
    {
        var match = OutboundFailure().Match(line);
        if (!match.Success) return false;
        var error = match.Groups["error"].Value;
        var dial = DialTimeout().Match(error);
        var reason = error.Equals("context deadline exceeded", StringComparison.OrdinalIgnoreCase) || dial.Success ? "超时"
            : error.Contains("reality verification failed", StringComparison.OrdinalIgnoreCase) ||
              error.Contains("REALITY: failed to verify certificate", StringComparison.OrdinalIgnoreCase) ||
              error.StartsWith("tls: failed to verify certificate", StringComparison.OrdinalIgnoreCase) ||
              error.StartsWith("x509:", StringComparison.OrdinalIgnoreCase) ||
              error.Contains("certificate public key sha256 mismatch", StringComparison.OrdinalIgnoreCase) ? "未通过 TLS 认证"
            : null;
        if (reason is null) return false;
        var protocol = match.Groups["protocol"].Value;
        var tag = match.Groups["tag"].Value;
        var endpoint = dial.Success ? dial.Groups["node"].Value : _nodeEndpoint;
        var node = endpoint is null ? $"outbound/{protocol}[{tag}]" : $"{endpoint}（{protocol}[{tag}]）";
        var key = $"{node}|{reason}";
        Burst burst;
        lock (_outbounds)
        {
            if (_disposed) return true;
            if (!_outbounds.TryGetValue(key, out burst!))
            {
                burst = new Burst(_emit, _timing.Quiet, _timing.Longest, (count, span, _) =>
                    $"节点出站连接失败：{node}，{Seconds(span)}内 {count:N0} 个连接{reason}（首条原始错误已记录）。", _lifecycle);
                _outbounds.Add(key, burst);
            }
        }
        // Preserve the first original line of every burst immediately; only repeated
        // connection errors are held until quiet, the maximum interval, or disposal.
        if (burst.Add("", null)) _emit(line);
        return true;
    }

    public static string StripAnsi(string text) => Ansi().Replace(text, "");

    public static bool IsSessionDrop(string line) =>
        line.Contains("client connection force closed", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("http2: client connection lost", StringComparison.OrdinalIgnoreCase);

    // An app on this PC closed or reset its side (a tab closed mid-download, a probe given up):
    // the error is on the leg between the app and the core, the TUN pair 198.19.0.x
    // (RuntimeConfigBuilder.TunAddressV4) or loopback, and says nothing about the tunnel.
    // After China-direct, sing-box also logs the same RST when a website's keep-alive timer
    // closes the LAN TCP socket it opened (raw-read 192.168.x.x -> CDN:443, ~2 min). That is
    // not the Hysteria2/TUIC/VLESS tunnel; only a reset whose destination is the known node
    // still passes through.
    private bool IsHarmless(string line) =>
        line.Contains("connection upload closed", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("ipv6.msftconnecttest.com", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("ipv6.msftncsi.com", StringComparison.OrdinalIgnoreCase) ||
        LocalLeg().IsMatch(line) ||
        IsWebsiteSocketClose(line);

    // Direct outbound (geosite-cn / geoip-cn) and other non-node TCP sockets. Requires the
    // connected node, otherwise a VLESS reset to the VPS would look the same as a CDN close.
    private bool IsWebsiteSocketClose(string line)
    {
        if (_nodeEndpoint is not { Length: > 0 }) return false;
        var match = TcpCopy().Match(line);
        if (!match.Success || IsNodeEndpoint(match.Groups["dest"].Value, _nodeEndpoint)) return false;
        var error = match.Groups["error"].Value;
        return error.Contains("forcibly closed by the remote host", StringComparison.OrdinalIgnoreCase) ||
               error.Contains("connection reset by peer", StringComparison.OrdinalIgnoreCase) ||
               error.Contains("aborted by the software in your host machine", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsNodeEndpoint(string dest, string node)
    {
        if (dest.Equals(node, StringComparison.OrdinalIgnoreCase)) return true;
        return TrySplitEndpoint(dest, out var destHost, out var destPort) &&
               TrySplitEndpoint(node, out var nodeHost, out var nodePort) &&
               destPort == nodePort &&
               destHost.Equals(nodeHost, StringComparison.OrdinalIgnoreCase);
    }

    private static bool TrySplitEndpoint(string value, out string host, out int port)
    {
        host = "";
        port = 0;
        if (value.StartsWith('['))
        {
            var close = value.IndexOf(']');
            return close > 1 && close + 2 < value.Length && value[close + 1] == ':' &&
                   int.TryParse(value.AsSpan(close + 2), System.Globalization.NumberStyles.None,
                       System.Globalization.CultureInfo.InvariantCulture, out port) &&
                   ((host = value[1..close]).Length > 0);
        }
        var colon = value.LastIndexOf(':');
        return colon > 0 && int.TryParse(value.AsSpan(colon + 1), System.Globalization.NumberStyles.None,
                   System.Globalization.CultureInfo.InvariantCulture, out port) &&
               ((host = value[..colon]).Length > 0);
    }

    private static string Reason(string error) =>
        error.Contains("NXDOMAIN", StringComparison.OrdinalIgnoreCase) ? "域名不存在"
        : error.Contains("empty result", StringComparison.OrdinalIgnoreCase) ? "DNS 无有效记录"
        : error.Contains("i/o timeout", StringComparison.OrdinalIgnoreCase) ? "超时"
        : error.Contains("connection refused", StringComparison.OrdinalIgnoreCase) ? "拒绝连接"
        : error.Contains("network is unreachable", StringComparison.OrdinalIgnoreCase) ? "网络不可达"
        : "服务端未提供具体原因";

    private static string Top(IReadOnlyList<(string Key, int Count, string? Note)> targets, int take) =>
        string.Join("、", targets.Take(take).Select(t => $"{t.Key} {t.Count:N0} 次" + (t.Note is null ? "" : $"（{t.Note}）"))) +
        (targets.Count > take ? " 等" : "");

    private static string Seconds(TimeSpan span) => $"{Math.Max(1, Math.Round(span.TotalSeconds)):F0} 秒";

    [GeneratedRegex(@"\x1B\[[0-?]*[ -/]*[@-~]")]
    private static partial Regex Ansi();

    // sing-box's own "+0800 2026-09-23 00:30:08 " stamp; app.log stamps every line itself.
    [GeneratedRegex(@"^[+-]\d{4} \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} ")]
    private static partial Regex CoreClock();

    [GeneratedRegex(@"\b(?:raw-read|raw-write|write|read|close) tcp[46]? (?:198\.19\.0\.\d+|127\.0\.0\.1|\[(?:fdfe:dcba:9876::[0-9a-fA-F]+|::1)\]):\d+->(?:198\.19\.0\.\d+|127\.0\.0\.1|\[(?:fdfe:dcba:9876::[0-9a-fA-F]+|::1)\]):\d+:")]
    private static partial Regex LocalLeg();

    [GeneratedRegex(@"\b(?:raw-read|raw-write|write|read|close) tcp[46]? \S+->(?<dest>\[[^\]]+\]:\d+|[\d.]+:\d+): (?<error>.+)$")]
    private static partial Regex TcpCopy();

    [GeneratedRegex(@"open connection to (?<host>\[[^\]]+\]|[^\s:]+):\d+")]
    private static partial Regex Target();

    // The server reported a forwarding failure. This does not establish whether the cause
    // is the destination, DNS, server routing, or the network; only report a reason it supplied.
    [GeneratedRegex(@"remote error: open connection to (?<host>\[[^\]]+\]|[^\s:]+):\d+ using \S+:\s*(?<error>.*)$")]
    private static partial Regex SiteFailure();

    [GeneratedRegex(@"^ERROR(?:\[\d+\])?\s+(?:\[[^\]]+\]\s+)?connection: open connection to \S+ using outbound/(?<protocol>hysteria2|tuic|vless)\[(?<tag>[^\]]+)\]: (?<error>.+)$")]
    private static partial Regex OutboundFailure();

    [GeneratedRegex(@"^dial tcp[46]? (?<node>\[[^\]]+\]:\d+|[^\s:]+:\d+): (?:connect: )?i/o timeout$")]
    private static partial Regex DialTimeout();

    // "FATAL[0000] start service: ..." when the core gives up, or a Go panic.
    [GeneratedRegex(@"^(?:FATAL(?:\[\d+\])?\s*(?<text>.+)|(?<text>panic: .+))$")]
    private static partial Regex Fatal();

    public void Dispose()
    {
        lock (_lifecycle)
        {
            if (_disposed) return;
            _disposed = true;
            Burst[] outbounds;
            lock (_outbounds)
            {
                outbounds = _outbounds.Values.ToArray();
                _outbounds.Clear();
            }
            _drops.Dispose();
            _offline.Dispose();
            _sites.Dispose();
            foreach (var burst in outbounds) burst.Dispose();
        }
    }

    // Counts one kind of line per target and emits them as one line when the burst is over.
    private sealed class Burst : IDisposable
    {
        private readonly Action<string> _emit;
        private readonly TimeSpan? _quiet;
        private readonly TimeSpan _longest;
        private readonly Func<int, TimeSpan, IReadOnlyList<(string Key, int Count, string? Note)>, string> _format;
        private readonly object _lifecycle;
        private readonly Dictionary<string, (int Count, string? Note)> _targets = new();
        private readonly System.Threading.Timer _timer;
        private int _count;
        private DateTime _first, _last;
        private bool _disposed;

        public Burst(Action<string> emit, TimeSpan? quiet, TimeSpan longest,
            Func<int, TimeSpan, IReadOnlyList<(string Key, int Count, string? Note)>, string> format, object lifecycle)
        {
            _emit = emit;
            _quiet = quiet;
            _longest = longest;
            _format = format;
            _lifecycle = lifecycle;
            _timer = new System.Threading.Timer(_ => Flush());
        }

        public bool Add(string target, string? note)
        {
            var now = DateTime.UtcNow;
            lock (_targets)
            {
                if (_disposed) return false;
                var first = _count++ == 0;
                if (first) _first = now;
                _last = now;
                _targets[target] = _targets.TryGetValue(target, out var seen) ? (seen.Count + 1, seen.Note) : (1, note);
                var due = _first + _longest - now;
                if (_quiet is { } quiet && quiet < due) due = quiet;
                _timer.Change(due > TimeSpan.Zero ? due : TimeSpan.Zero, Timeout.InfiniteTimeSpan);
                return first;
            }
        }

        private void Flush()
        {
            lock (_lifecycle)
            {
                string line;
                lock (_targets)
                {
                    if (_count == 0) return;
                    var targets = _targets.Select(t => (t.Key, t.Value.Count, t.Value.Note)).OrderByDescending(t => t.Count).ToArray();
                    line = _format(_count, _last - _first, targets);
                    _count = 0;
                    _targets.Clear();
                }
                _emit(line);
            }
        }

        public void Dispose()
        {
            lock (_lifecycle)
            {
                lock (_targets)
                {
                    if (_disposed) return;
                    _disposed = true;
                }
                _timer.Dispose();
                Flush();
            }
        }
    }
}
