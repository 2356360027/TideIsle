using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace VpsVpnApp.Core;

public sealed record OutboundPreflightResult(string Ipv4Exit, string? Ipv6Exit);

// Authenticate and verify a candidate before its TUN can receive desktop traffic. This core
// has no TUN, cache or control API, and every HTTP request explicitly uses its private proxy.
public static class OutboundPreflight
{
    internal static readonly TimeSpan TotalTimeout = TimeSpan.FromSeconds(18);
    internal static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(12);
    internal static readonly TimeSpan Ipv6ProbeTimeout = TimeSpan.FromSeconds(5);
    private static readonly string[] Endpoints =
    [
        "https://api.ipify.org", "https://ipv4.icanhazip.com",
        "https://checkip.amazonaws.com", "https://v4.ident.me"
    ];
    public static readonly IReadOnlyList<string> Ipv6Endpoints =
    [
        "https://api6.ipify.org", "https://ipv6.icanhazip.com", "https://v6.ident.me"
    ];

    public static async Task<OutboundPreflightResult> VerifyAsync(string corePath, JsonObject runtimeConfig, NodeProfile node,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(corePath);
        ArgumentNullException.ThrowIfNull(runtimeConfig);
        ArgumentNullException.ThrowIfNull(node);
        corePath = Path.GetFullPath(corePath);
        if (!File.Exists(corePath)) throw new FileNotFoundException("预检核心文件不存在。", corePath);
        node.Validate();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TotalTimeout);
        var token = deadline.Token;
        var folder = Path.Combine(Path.GetTempPath(), "PrivateLink-preflight-" + Guid.NewGuid().ToString("N"));
        Process? core = null;
        var diagnostics = new CoreDiagnostics();
        try
        {
            SecureFiles.EnsureDirectory(folder);
            var port = FindLoopbackPort();
            var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
            var configuration = BuildConfiguration(runtimeConfig, node, port, Path.Combine(folder, "unused-cache.db"), password);
            var path = Path.Combine(folder, "preflight.json");
            SecureFiles.Write(path, configuration.ToJsonString());
            token.ThrowIfCancellationRequested();
            using (var check = StartCore(corePath, folder, "check", path, diagnostics))
            {
                try
                {
                    await check.WaitForExitAsync(token).ConfigureAwait(false);
                    if (check.ExitCode != 0)
                        throw new InvalidOperationException($"预检配置检查失败（退出码 {check.ExitCode}）{diagnostics.Suffix}。");
                }
                finally { await StopOwnedProcessAsync(check).ConfigureAwait(false); }
            }
            token.ThrowIfCancellationRequested();
            core = StartCore(corePath, folder, "run", path, diagnostics);
            await WaitReadyAsync(core, port, token).ConfigureAwait(false);
            using var client = CreateHttpClient(port, password);
            string? verifiedIpv6;
            try
            {
                var ipv6Probe = ProbeIpv6ExitAsync(client, token);
                await VerifyExitAsync(client, node.Server, token).ConfigureAwait(false);
                verifiedIpv6 = await ipv6Probe.ConfigureAwait(false);
            }
            catch (InvalidOperationException ex)
            {
                throw new InvalidOperationException(ex.Message + diagnostics.Suffix, ex);
            }
            token.ThrowIfCancellationRequested();
            if (core.HasExited) throw new InvalidOperationException($"预检核心提前退出（退出码 {core.ExitCode}）{diagnostics.Suffix}。");
            return new OutboundPreflightResult(node.Server, verifiedIpv6);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && deadline.IsCancellationRequested)
        {
            throw new TimeoutException($"节点预检超过 {TotalTimeout.TotalSeconds:F0} 秒{diagnostics.Suffix}。");
        }
        finally
        {
            try
            {
                if (core is not null)
                {
                    try { await StopOwnedProcessAsync(core).ConfigureAwait(false); }
                    finally { core.Dispose(); }
                }
            }
            finally { await DeletePrivateDirectoryAsync(folder).ConfigureAwait(false); }
        }
    }

    internal static HttpClient CreateHttpClient(int port, string proxyPassword)
    {
        var handler = new HttpClientHandler
        {
            UseProxy = true,
            // Send RFC1929 authentication during SOCKS negotiation. An authenticated HTTP
            // CONNECT may otherwise be closed before HttpClient receives a 407 challenge.
            // SOCKS5 also carries the destination hostname to the core for remote DNS.
            Proxy = new WebProxy(new Uri($"socks5://127.0.0.1:{port}"), false)
            { Credentials = new NetworkCredential("preflight", proxyPassword) },
            UseCookies = false,
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None
        };
        var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("PrivateLink/1.0");
        return client;
    }

    internal static JsonObject BuildConfiguration(JsonObject runtimeConfig, NodeProfile node, int port,
        string cachePath, string proxyPassword)
    {
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        if (string.IsNullOrWhiteSpace(proxyPassword)) throw new ArgumentException("预检代理需要独立凭据。", nameof(proxyPassword));
        var root = RuntimeConfigBuilder.Build(runtimeConfig, node, ConnectionMode.Proxy, cachePath);
        NetworkTuning.CollapseMuxPools(root);
        var outbound = root["outbounds"]!.AsArray().Single(value => (string?)value?["tag"] == NetworkTuning.ExitTag)!.DeepClone();
        if ((string?)outbound["type"] is not ("vless" or "hysteria2" or "tuic"))
            throw new InvalidDataException("预检只接受已认证的 VPS 出站。");
        // Remove LAN/direct outbounds and inherited routing rules as well: an imported rule
        // must not turn a preflight failure into a successful direct Internet request.
        root["outbounds"] = new JsonArray(outbound);
        root["inbounds"] = new JsonArray(new JsonObject
        {
            ["type"] = "mixed", ["tag"] = "preflight-local", ["listen"] = "127.0.0.1", ["listen_port"] = port,
            ["users"] = new JsonArray(new JsonObject { ["username"] = "preflight", ["password"] = proxyPassword })
        });
        root["route"]!["final"] = NetworkTuning.ExitTag;
        root["route"]!["rules"] = new JsonArray();
        root["route"]!.AsObject().Remove("rule_set");
        root["route"]!["default_domain_resolver"] = "remote-dns";
        // Do not inherit an imported local resolver, DNS rule or bootstrap fallback. The
        // production factory already uses this resolver, reached only through the candidate.
        root["dns"] = new JsonObject
        {
            ["servers"] = new JsonArray(new JsonObject
            {
                ["type"] = "https", ["tag"] = "remote-dns", ["server"] = "1.1.1.1", ["server_port"] = 443,
                ["path"] = "/dns-query", ["detour"] = NetworkTuning.ExitTag,
                ["tls"] = new JsonObject { ["enabled"] = true, ["server_name"] = "cloudflare-dns.com" }
            }),
            ["final"] = "remote-dns", ["strategy"] = "prefer_ipv4", ["timeout"] = "2s"
        };
        root.Remove("experimental");
        root["log"] = new JsonObject { ["level"] = "error", ["timestamp"] = false };
        return root;
    }

    internal static async Task VerifyExitAsync(HttpClient client, string expectedIp,
        CancellationToken cancellationToken = default, TimeSpan? requestTimeout = null)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var timeout = requestTimeout ?? RequestTimeout;
        if (timeout <= TimeSpan.Zero || timeout > RequestTimeout) throw new ArgumentOutOfRangeException(nameof(requestTimeout));
        var results = await Task.WhenAll(Endpoints.Select(endpoint => QueryAsync(client, endpoint, AddressFamily.InterNetwork, timeout, cancellationToken)))
            .ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        try { ValidateExitAddresses(results.Select(result => result.Address), expectedIp); }
        catch (InvalidOperationException ex)
        {
            var failures = results.Where(result => result.Failure is not null)
                .Select(result => $"{result.Host}：{result.Failure}");
            var detail = string.Join("；", failures);
            throw new InvalidOperationException(ex.Message + (detail.Length == 0 ? "" : "（" + detail + "）"), ex);
        }
    }

    internal static async Task<string?> ProbeIpv6ExitAsync(HttpClient client,
        CancellationToken cancellationToken = default, TimeSpan? requestTimeout = null)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var timeout = requestTimeout ?? Ipv6ProbeTimeout;
        if (timeout <= TimeSpan.Zero || timeout > RequestTimeout) throw new ArgumentOutOfRangeException(nameof(requestTimeout));
        var results = await Task.WhenAll(Ipv6Endpoints.Select(endpoint => QueryAsync(client, endpoint, AddressFamily.InterNetworkV6, timeout, cancellationToken)))
            .ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        return ValidateIpv6ExitAddresses(results.Select(result => result.Address));
    }

    internal static void ValidateExitAddresses(IEnumerable<string?> addresses, string expectedIp)
    {
        if (!IPAddress.TryParse(expectedIp, out var expected) || expected.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("预检期望出口必须是 IPv4 地址。", nameof(expectedIp));
        var valid = addresses.Select(value => IPAddress.TryParse(value?.Trim(), out var parsed) ? parsed : null)
            .Where(value => value?.AddressFamily == AddressFamily.InterNetwork).Select(value => value!).ToArray();
        var unexpected = valid.FirstOrDefault(value => !value.Equals(expected));
        if (unexpected is not null)
            throw new InvalidOperationException($"预检出口 IP 不符：{unexpected}（期望 {expected}），已拒绝连接。");
        if (valid.Length < 2) throw new InvalidOperationException("预检未获得至少两个独立服务的一致出口 IP。");
    }

    internal static string? ValidateIpv6ExitAddresses(IEnumerable<string?> addresses)
    {
        var valid = addresses.Select(value => IPAddress.TryParse(value?.Trim(), out var parsed) ? parsed : null)
            .Where(IsGlobalUnicastIpv6).Select(value => value!).ToArray();
        if (valid.Length < 2) return null;
        var primary = valid[0];
        var conflicting = valid.FirstOrDefault(value => !SameIpv6Prefix64(primary, value));
        if (conflicting is not null)
            throw new InvalidOperationException($"预检 IPv6 出口不一致：{conflicting} 与 {primary} 不在同一 /64 前缀，已拒绝连接。");
        return valid.GroupBy(value => value.ToString(), StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(group => group.Count())
            .First().First().ToString();
    }

    public static bool IsGlobalUnicastIpv6(IPAddress? address) =>
        address is { AddressFamily: AddressFamily.InterNetworkV6 } &&
        (address.GetAddressBytes()[0] & 0xE0) == 0x20;

    public static bool SameIpv6Network64(string? left, string? right) =>
        IPAddress.TryParse(left?.Trim(), out var a) && IsGlobalUnicastIpv6(a) &&
        IPAddress.TryParse(right?.Trim(), out var b) && IsGlobalUnicastIpv6(b) &&
        SameIpv6Prefix64(a, b);

    private static bool SameIpv6Prefix64(IPAddress left, IPAddress right) =>
        left.GetAddressBytes().AsSpan(0, 8).SequenceEqual(right.GetAddressBytes().AsSpan(0, 8));

    private static async Task<Observation> QueryAsync(HttpClient client, string endpoint, AddressFamily family, TimeSpan timeout, CancellationToken callerToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(callerToken);
        deadline.CancelAfter(timeout);
        var token = deadline.Token;
        var host = new Uri(endpoint).Host;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, endpoint);
            var send = client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            HttpResponseMessage response;
            try { response = await send.WaitAsync(token).ConfigureAwait(false); }
            catch { _ = DisposeLateResponseAsync(send); throw; }
            using (response)
            {
                if (!response.IsSuccessStatusCode) return new(host, null, $"HTTP {(int)response.StatusCode}");
                if (response.Content.Headers.ContentLength > 128) return new(host, null, "响应不是 IP 地址");
                await using var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
                var buffer = new byte[129];
                var count = 0;
                while (count < buffer.Length)
                {
                    var read = await stream.ReadAsync(buffer.AsMemory(count), token).AsTask().WaitAsync(token).ConfigureAwait(false);
                    if (read == 0) break;
                    count += read;
                }
                if (count > 128) return new(host, null, "响应不是 IP 地址");
                var text = Encoding.UTF8.GetString(buffer, 0, count).Trim();
                var matchesFamily = IPAddress.TryParse(text, out var address) &&
                    (family == AddressFamily.InterNetwork
                        ? address.AddressFamily == AddressFamily.InterNetwork
                        : IsGlobalUnicastIpv6(address));
                return matchesFamily
                    ? new(host, address!.ToString(), null)
                    : new(host, null, family == AddressFamily.InterNetwork ? "响应不是 IPv4 地址" : "响应不是公网 IPv6 地址");
            }
        }
        catch (OperationCanceledException) when (!callerToken.IsCancellationRequested)
        { return new(host, null, "请求超时"); }
        catch (HttpRequestException ex)
        {
            var cause = ex.GetBaseException();
            return new(host, null, cause is SocketException socket ? "连接失败/" + socket.SocketErrorCode
                : cause is System.Security.Authentication.AuthenticationException ? "TLS 校验或握手失败" : "HTTPS 连接失败");
        }
        catch (IOException) { return new(host, null, "响应传输中断"); }
    }

    private static async Task DisposeLateResponseAsync(Task<HttpResponseMessage> pending)
    {
        try { using var response = await pending.ConfigureAwait(false); }
        catch { /* Observe a handler that completes after the bounded wait was cancelled. */ }
    }

    private static int FindLoopbackPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try { return ((IPEndPoint)listener.LocalEndpoint).Port; }
        finally { listener.Stop(); }
    }

    private static Process StartCore(string corePath, string folder, string command, string path, CoreDiagnostics diagnostics)
    {
        var info = new ProcessStartInfo(corePath)
        {
            WorkingDirectory = folder, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardError = true, RedirectStandardOutput = true
        };
        foreach (var argument in new[] { command, "-c", path }) info.ArgumentList.Add(argument);
        var process = new Process { StartInfo = info };
        process.ErrorDataReceived += (_, args) => { if (args.Data is { } line) diagnostics.Add(line); };
        process.OutputDataReceived += (_, _) => { };
        try
        {
            if (!process.Start()) throw new InvalidOperationException("无法启动预检核心。");
            process.BeginErrorReadLine();
            process.BeginOutputReadLine();
            return process;
        }
        catch
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch { }
            process.Dispose();
            throw;
        }
    }

    private static async Task WaitReadyAsync(Process core, int port, CancellationToken callerToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(callerToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(4));
        try
        {
            while (true)
            {
                deadline.Token.ThrowIfCancellationRequested();
                if (core.HasExited) throw new InvalidOperationException($"预检核心启动失败（退出码 {core.ExitCode}）。");
                using var client = new TcpClient();
                using var attempt = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
                attempt.CancelAfter(TimeSpan.FromMilliseconds(250));
                try { await client.ConnectAsync(IPAddress.Loopback, port, attempt.Token).ConfigureAwait(false); return; }
                catch (SocketException) { }
                catch (OperationCanceledException) when (!deadline.IsCancellationRequested) { }
                await Task.Delay(50, deadline.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (!callerToken.IsCancellationRequested)
        { throw new TimeoutException("等待独立预检代理就绪超时。"); }
    }

    private static async Task StopOwnedProcessAsync(Process process)
    {
        try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        catch (InvalidOperationException) { return; }
        using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        try { await process.WaitForExitAsync(cleanup.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) { throw new IOException("预检核心未能及时退出，已停止建立正式隧道。"); }
    }

    private static async Task DeletePrivateDirectoryAsync(string folder)
    {
        for (var attempt = 0; ; attempt++)
        {
            try { if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true); return; }
            catch (Exception ex) when ((ex is IOException or UnauthorizedAccessException) && attempt < 2)
            { await Task.Delay(50).ConfigureAwait(false); }
        }
    }

    private sealed record Observation(string Host, string? Address, string? Failure);

    // Store only fixed reason labels. Core diagnostics can contain configuration credentials;
    // neither raw stderr nor response bodies are copied into an exception or application log.
    private sealed class CoreDiagnostics
    {
        private string? _reason;
        public string Suffix => Volatile.Read(ref _reason) is { } reason ? "（核心：" + reason + "）" : "";
        public void Add(string line)
        {
            if (Volatile.Read(ref _reason) is not null) return;
            var reason = line.Contains("context deadline exceeded", StringComparison.OrdinalIgnoreCase) ? "协议连接超时"
                : line.Contains("connection refused", StringComparison.OrdinalIgnoreCase) ? "节点拒绝连接"
                : line.Contains("i/o timeout", StringComparison.OrdinalIgnoreCase) ? "节点连接超时"
                : line.Contains("no route to internet", StringComparison.OrdinalIgnoreCase) ? "本机没有可用网络路径"
                : line.Contains("certificate", StringComparison.OrdinalIgnoreCase) ? "证书校验失败"
                : line.Contains("authentication", StringComparison.OrdinalIgnoreCase) && line.Contains("inbound/mixed", StringComparison.OrdinalIgnoreCase)
                    ? "本地预检代理认证失败"
                : line.Contains("authentication", StringComparison.OrdinalIgnoreCase) ? "认证协商失败"
                : line.Contains("address already in use", StringComparison.OrdinalIgnoreCase) ? "预检端口被占用" : null;
            if (reason is not null) Interlocked.CompareExchange(ref _reason, reason, null);
        }
    }
}
