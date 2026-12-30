using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using VpsVpnApp.Core;

internal static class OutboundPreflightChecks
{
    // In-memory handlers and one loopback SOCKS fixture only: no core, TUN, registry or Internet.
    internal static void RunOffline() => Task.Run(RunAsync).GetAwaiter().GetResult();

    private static async Task RunAsync()
    {
        await VerifyLocalSocksAuthenticationAsync();
        var vless = new NodeProfile("preflight-test", "203.0.113.44", 443,
            Guid.NewGuid().ToString(), "example.com", new string('a', 43), "00");
        var hysteria = new NodeProfile("preflight-hy2", vless.Server, 8444, "", vless.Server, "", "", false,
            NodeProfile.Hysteria2Protocol, "test-password-only", Convert.ToBase64String(new byte[32]));
        foreach (var node in new[] { vless, vless with { Port = 8443, Multiplex = true }, hysteria })
        {
            var original = ConfigFactory.Build(node, ConnectionMode.Tun, new string('x', 32));
            original["dns"]!["servers"]!.AsArray().Add(new JsonObject { ["type"] = "local", ["tag"] = "untrusted-local" });
            original["dns"]!["final"] = "untrusted-local";
            var before = original.ToJsonString();
            var config = OutboundPreflight.BuildConfiguration(original, node, 23456,
                Path.Combine(Path.GetTempPath(), "unused-preflight-cache.db"), "loopback-test-password");
            Assert(original.ToJsonString() == before, "Preflight mutated the live configuration");
            Assert(config["experimental"] is null, "Preflight retained the production cache or control API");
            var inbounds = config["inbounds"]!.AsArray();
            Assert(inbounds.Count == 1 && (string?)inbounds[0]!["type"] == "mixed" &&
                (string?)inbounds[0]!["listen"] == "127.0.0.1" && (int?)inbounds[0]!["listen_port"] == 23456,
                "Preflight is not an isolated loopback-only proxy");
            Assert((string?)inbounds[0]!["users"]![0]!["password"] == "loopback-test-password",
                "Preflight proxy does not authenticate its private client");
            var outbounds = config["outbounds"]!.AsArray();
            Assert(outbounds.Count == 1 && (string?)outbounds[0]!["type"] == node.Protocol &&
                (string?)outbounds[0]!["tag"] == NetworkTuning.ExitTag && (string?)outbounds[0]!["server"] == node.Server,
                "Preflight changed the candidate protocol or left a direct outbound");
            Assert(!NetworkTuning.HasMuxPools(config) && config["route"]!["rules"]!.AsArray().Count == 0 &&
                config["route"]!["rule_set"] is null &&
                (string?)config["route"]!["final"] == NetworkTuning.ExitTag,
                "Preflight retained control pools or inherited bypass rules");
            Assert(config["dns"]!["servers"]!.AsArray().All(server => (string?)server?["type"] != "fakeip"),
                "Preflight retained TUN FakeIP");
            Assert(config["dns"]!["servers"]!.AsArray().Count == 1 &&
                (string?)config["dns"]!["servers"]![0]!["detour"] == NetworkTuning.ExitTag &&
                (string?)config["dns"]!["final"] == "remote-dns" && config["dns"]!["rules"] is null,
                "Preflight DNS can escape through an inherited local resolver or rule");
        }

        const string expected = "203.0.113.44";
        OutboundPreflight.ValidateExitAddresses([expected, expected, null, "not-an-address"], expected);
        Throws(() => OutboundPreflight.ValidateExitAddresses([expected, null, null, null], expected), "A single service passed verification");
        Throws(() => OutboundPreflight.ValidateExitAddresses([expected, expected, "203.0.113.45", null], expected),
            "An unexpected valid exit IP was outvoted and ignored");
        Throws(() => OutboundPreflight.ValidateExitAddresses(["::1", "invalid", null], expected), "Invalid responses passed verification");

        var started = 0;
        var allStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using (var handler = new FakeHandler(async (request, token) =>
        {
            if (Interlocked.Increment(ref started) == 4) allStarted.TrySetResult();
            await allStarted.Task.WaitAsync(token);
            return Response(request.RequestUri!.Host is "api.ipify.org" or "ipv4.icanhazip.com" ? expected : "invalid");
        }))
        using (var client = new HttpClient(handler))
            await OutboundPreflight.VerifyExitAsync(client, expected);
        Assert(started == 4, "Exit services were not queried concurrently");

        const string expectedV6 = "2606:4700::6810:b8f1";
        Assert(OutboundPreflight.ValidateIpv6ExitAddresses([expectedV6, expectedV6, null]) == expectedV6,
            "Consistent global IPv6 exit addresses did not pass validation");
        Assert(OutboundPreflight.ValidateIpv6ExitAddresses([expectedV6, "2606:4700::6810:b8f2", null]) is not null,
            "Addresses in the same /64 prefix should be accepted");
        Assert(OutboundPreflight.ValidateIpv6ExitAddresses([expectedV6, null, null]) is null,
            "A single IPv6 service unexpectedly enabled dual-stack");
        Assert(OutboundPreflight.ValidateIpv6ExitAddresses(["::1", "fe80::1", "fc00::1"]) is null,
            "Non-global IPv6 addresses unexpectedly enabled dual-stack");
        Throws(() => OutboundPreflight.ValidateIpv6ExitAddresses([expectedV6, "2001:4860:4860::8888", null]),
            "Conflicting /64 IPv6 exit addresses were not rejected");
        Assert(OutboundPreflight.SameIpv6Network64(expectedV6, "2606:4700::1234") &&
            !OutboundPreflight.SameIpv6Network64(expectedV6, "2001:4860:4860::8888"),
            "IPv6 /64 comparison failed");
        using (var v6Handler = new FakeHandler((request, _) => Task.FromResult(Response(
            request.RequestUri!.Host is "api6.ipify.org" or "ipv6.icanhazip.com" ? expectedV6 : "unreachable"))))
        using (var v6Client = new HttpClient(v6Handler))
            Assert(await OutboundPreflight.ProbeIpv6ExitAsync(v6Client) == expectedV6, "Parallel IPv6 exit probe failed");

        using (var handler = new FakeHandler((_, _) => Task.FromResult(Response("203.0.113.45"))))
        using (var client = new HttpClient(handler))
            await ThrowsAsync(() => OutboundPreflight.VerifyExitAsync(client, expected), "Different exit IP passed asynchronous verification");

        using (var cancelled = new CancellationTokenSource())
        using (var handler = new FakeHandler((_, _) => throw new InvalidOperationException("Cancelled call sent a request")))
        using (var client = new HttpClient(handler))
        {
            cancelled.Cancel();
            await CancelsAsync(() => OutboundPreflight.VerifyExitAsync(client, expected, cancelled.Token));
            await CancelsAsync(() => OutboundPreflight.VerifyAsync("does-not-exist.exe", new JsonObject(), vless, cancelled.Token));
        }

        using (var cancelled = new CancellationTokenSource())
        using (var handler = new FakeHandler(async (_, token) =>
        {
            cancelled.Cancel();
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            throw new InvalidOperationException("Unreachable");
        }))
        using (var client = new HttpClient(handler))
            await CancelsAsync(() => OutboundPreflight.VerifyExitAsync(client, expected, cancelled.Token));

        using (var handler = new FakeHandler(async (_, token) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            throw new InvalidOperationException("Unreachable");
        }))
        using (var client = new HttpClient(handler))
            await ThrowsAsync(() => OutboundPreflight.VerifyExitAsync(client, expected, requestTimeout: TimeSpan.FromMilliseconds(50)),
                "Per-request timeouts did not fail verification");

        var lateResponses = new List<HttpResponseMessage>();
        using (var handler = new FakeHandler(async (_, _) =>
        {
            await Task.Delay(120);
            var response = Response(expected);
            lock (lateResponses) lateResponses.Add(response);
            return response;
        }))
        using (var client = new HttpClient(handler))
        {
            await ThrowsAsync(() => OutboundPreflight.VerifyExitAsync(client, expected, requestTimeout: TimeSpan.FromMilliseconds(20)),
                "A handler ignoring cancellation bypassed the request deadline");
            await Task.Delay(180);
            Assert(lateResponses.Count == 4, "Late fake responses were not produced");
            foreach (var response in lateResponses)
            {
                try { await response.Content.ReadAsStringAsync(); throw new InvalidOperationException("Late response was not disposed"); }
                catch (ObjectDisposedException) { }
            }
        }
        Console.WriteLine("PASS outbound preflight: isolated config, strict exit agreement, parallel bounded checks and cancellation");
    }

    private static async Task VerifyLocalSocksAuthenticationAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var token = deadline.Token;
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            const string password = "local-socks-test-password";
            var server = ServeAsync();
            using var client = OutboundPreflight.CreateHttpClient(port, password);
            using var response = await client.GetAsync("http://preflight.invalid/ip", token);
            Assert(await response.Content.ReadAsStringAsync(token) == "203.0.113.44", "SOCKS test response was not proxied");
            await server;

            async Task ServeAsync()
            {
                using var socket = await listener.AcceptTcpClientAsync(token);
                await using var stream = socket.GetStream();
                var greeting = await ReadExactlyAsync(stream, 2, token);
                Assert(greeting[0] == 5, "Proxy client did not negotiate SOCKS5");
                var methods = await ReadExactlyAsync(stream, greeting[1], token);
                Assert(methods.Contains((byte)2), "SOCKS client did not offer username/password authentication");
                await stream.WriteAsync(new byte[] { 5, 2 }, token);
                var authentication = await ReadExactlyAsync(stream, 2, token);
                Assert(authentication[0] == 1, "SOCKS authentication is not RFC1929");
                var username = Encoding.UTF8.GetString(await ReadExactlyAsync(stream, authentication[1], token));
                var passwordLength = (await ReadExactlyAsync(stream, 1, token))[0];
                var receivedPassword = Encoding.UTF8.GetString(await ReadExactlyAsync(stream, passwordLength, token));
                Assert(username == "preflight" && receivedPassword == password, "Private proxy credentials were not sent");
                await stream.WriteAsync(new byte[] { 1, 0 }, token);
                var connect = await ReadExactlyAsync(stream, 4, token);
                Assert(connect[0] == 5 && connect[1] == 1 && connect[3] == 3,
                    "SOCKS client resolved the hostname locally or did not request CONNECT");
                var hostLength = (await ReadExactlyAsync(stream, 1, token))[0];
                var host = Encoding.ASCII.GetString(await ReadExactlyAsync(stream, hostLength, token));
                var destinationPort = await ReadExactlyAsync(stream, 2, token);
                Assert(host == "preflight.invalid" && destinationPort[0] == 0 && destinationPort[1] == 80,
                    "SOCKS proxy did not receive the original destination hostname and port");
                await stream.WriteAsync(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 }, token);
                var header = new List<byte>();
                while (header.Count < 4096)
                {
                    header.Add((await ReadExactlyAsync(stream, 1, token))[0]);
                    if (header.Count >= 4 && header.TakeLast(4).SequenceEqual(new byte[] { 13, 10, 13, 10 })) break;
                }
                Assert(Encoding.ASCII.GetString(header.ToArray()).Contains("Host: preflight.invalid", StringComparison.OrdinalIgnoreCase),
                    "HTTP request was not carried over the authenticated proxy connection");
                var payload = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 12\r\nConnection: close\r\n\r\n203.0.113.44");
                await stream.WriteAsync(payload, token);
            }
        }
        finally { listener.Stop(); }
    }

    private static async Task<byte[]> ReadExactlyAsync(Stream stream, int count, CancellationToken token)
    {
        var buffer = new byte[count];
        await stream.ReadExactlyAsync(buffer, token);
        return buffer;
    }

    private static HttpResponseMessage Response(string text) => new(HttpStatusCode.OK) { Content = new StringContent(text, Encoding.UTF8) };

    private static void Throws(Action action, string message)
    {
        try { action(); }
        catch (InvalidOperationException) { return; }
        throw new InvalidOperationException(message);
    }

    private static async Task ThrowsAsync(Func<Task> action, string message)
    {
        try { await action(); }
        catch (InvalidOperationException) { return; }
        throw new InvalidOperationException(message);
    }

    private static async Task CancelsAsync(Func<Task> action)
    {
        try { await action(); }
        catch (OperationCanceledException) { return; }
        throw new InvalidOperationException("Caller cancellation was swallowed");
    }

    private static void Assert(bool condition, string message)
    { if (!condition) throw new InvalidOperationException(message); }

    private sealed class FakeHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => send(request, cancellationToken);
    }
}
