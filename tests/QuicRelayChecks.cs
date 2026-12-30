using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using VpsVpnApp.Core;

internal static class QuicRelayChecks
{
    internal static async Task RunAsync()
    {
        await DisabledByDefaultAsync().ConfigureAwait(false);
        await RoundRobinAsync(2).ConfigureAwait(false);
        await RoundRobinAsync(4).ConfigureAwait(false);
        await RoundRobinAsync(8).ConfigureAwait(false);
        await LeastLoadedAsync().ConfigureAwait(false);
        await BackendFailoverAsync().ConfigureAwait(false);
        await NoRetryAfterRelayAsync().ConfigureAwait(false);
        await HalfCloseAsync().ConfigureAwait(false);
        await DisposeActiveAsync().ConfigureAwait(false);
        await VerificationCancellationAsync().ConfigureAwait(false);
        await VerificationFailureAsync().ConfigureAwait(false);
        await IdleRatherThanLifetimeAsync().ConfigureAwait(false);
        await ConnectionLimitAsync().ConfigureAwait(false);
        Console.WriteLine("QUIC relay offline checks passed (disabled, 2/4/8 round-robin, dial-only failover, half-close, disposal, verification, cancellation, idle and cap).");
    }

    private static async Task DisabledByDefaultAsync()
    {
        var plan = QuicPoolPlan.Create(2);
        using var backend = new LocalBackend(plan.MemberPorts[0], Marker(0));
        using var pool = new QuicSessionPool(plan);
        pool.Start();
        using var client = await ConnectAsync(plan.FrontendPort).ConfigureAwait(false);
        Assert(await IsClosedAsync(client).ConfigureAwait(false), "Unverified members accepted traffic.");
        Assert(pool.ReadyMemberCount == 0 && backend.Accepted == 0, "The default pool was not disabled.");
        await WaitAsync(() => pool.ActiveConnectionCount == 0).ConfigureAwait(false);
    }

    private static async Task RoundRobinAsync(int count)
    {
        var plan = QuicPoolPlan.Create(count);
        var backends = plan.MemberPorts.Select((port, index) => new LocalBackend(port, Marker(index))).ToArray();
        try
        {
            using var pool = new QuicSessionPool(plan);
            pool.SetVerifiedMembersForTesting(Enumerable.Range(0, count).ToArray());
            pool.Start();
            pool.Start(); // Starting twice must not create a second accept loop.
            Assert(pool.ReadyMemberCount == count, "Ready count does not match the enabled pool.");
            for (var index = 0; index < count * 3; index++)
            {
                using var client = await ConnectAsync(plan.FrontendPort).ConfigureAwait(false);
                var marker = new byte[1];
                using var deadline = Deadline();
                await client.GetStream().ReadExactlyAsync(marker, deadline.Token).ConfigureAwait(false);
                // Round robin is only guaranteed at equal load. Drain the previous
                // asynchronous relay before opening the next client.
                client.Dispose();
                await WaitAsync(() => pool.ActiveConnectionCount == 0).ConfigureAwait(false);
                Assert(marker[0] == (byte)('A' + index % count), $"{count}-member round robin skipped or repeated a member.");
            }
            await WaitAsync(() => pool.ActiveConnectionCount == 0).ConfigureAwait(false);
            Assert(backends.All(backend => backend.Accepted == 3), "A round-robin member received the wrong connection count.");
        }
        finally { foreach (var backend in backends) backend.Dispose(); }
    }

    private static async Task LeastLoadedAsync()
    {
        var plan = QuicPoolPlan.Create(2);
        using var first = new LocalBackend(plan.MemberPorts[0], Marker(0));
        using var second = new LocalBackend(plan.MemberPorts[1], Marker(1));
        using var pool = new QuicSessionPool(plan);
        pool.SetVerifiedMembersForTesting(0, 1);
        pool.Start();
        using var deadline = Deadline();
        var marker = new byte[1];
        using var held = await ConnectAsync(plan.FrontendPort);
        await held.GetStream().ReadExactlyAsync(marker, deadline.Token);
        Assert(marker[0] == (byte)'A', "First reservation failed.");
        for (int i = 0; i < 3; i++)
        {
            using (var client = await ConnectAsync(plan.FrontendPort))
            {
                await client.GetStream().ReadExactlyAsync(marker, deadline.Token);
                Assert(marker[0] == (byte)'B', "Busy member selected over idle member.");
            }
            await WaitAsync(() => pool.ActiveConnectionCount == 1);
        }
    }

    private static async Task BackendFailoverAsync()
    {
        var plan = QuicPoolPlan.Create(2);
        // Member zero deliberately has no listener. No request bytes can have
        // reached it before its refused TCP dial falls through to member one.
        using var backend = new LocalBackend(plan.MemberPorts[1], Marker(1));
        using var pool = new QuicSessionPool(plan);
        pool.SetVerifiedMembersForTesting(0, 1);
        pool.Start();
        using var client = await ConnectAsync(plan.FrontendPort).ConfigureAwait(false);
        using var deadline = Deadline();
        var marker = new byte[1];
        await client.GetStream().ReadExactlyAsync(marker, deadline.Token).ConfigureAwait(false);
        Assert(marker[0] == (byte)'B', "A pre-payload backend dial did not fail over.");
    }

    private static async Task HalfCloseAsync()
    {
        var plan = QuicPoolPlan.Create(2);
        var payload = Encoding.UTF8.GetBytes("request-before-client-half-close");
        var reply = Encoding.UTF8.GetBytes("complete-response-after-request-eof");
        using var backend = new LocalBackend(plan.MemberPorts[0], async (client, token) =>
        {
            var stream = client.GetStream();
            using var received = new MemoryStream();
            await stream.CopyToAsync(received, token).ConfigureAwait(false);
            Assert(received.ToArray().SequenceEqual(payload), "The request was truncated before half-close.");
            // Both chunks must survive a client EOF; an implementation that
            // cancels both pumps as soon as one returns loses this response.
            await stream.WriteAsync(reply.AsMemory(0, 7), token).ConfigureAwait(false);
            await Task.Delay(30, token).ConfigureAwait(false);
            await stream.WriteAsync(reply.AsMemory(7), token).ConfigureAwait(false);
            client.Client.Shutdown(SocketShutdown.Send);
        });
        using var pool = new QuicSessionPool(plan);
        pool.SetVerifiedMembersForTesting(0);
        pool.Start();
        using var client = await ConnectAsync(plan.FrontendPort).ConfigureAwait(false);
        using var deadline = Deadline();
        var clientStream = client.GetStream();
        await clientStream.WriteAsync(payload, deadline.Token).ConfigureAwait(false);
        client.Client.Shutdown(SocketShutdown.Send);
        using var response = new MemoryStream();
        await clientStream.CopyToAsync(response, deadline.Token).ConfigureAwait(false);
        Assert(response.ToArray().SequenceEqual(reply), "Half-close discarded the backend response.");
        await WaitAsync(() => pool.ActiveConnectionCount == 0).ConfigureAwait(false);
    }

    private static async Task NoRetryAfterRelayAsync()
    {
        var plan = QuicPoolPlan.Create(2);
        using var first = new LocalBackend(plan.MemberPorts[0], async (client, token) =>
        {
            var bytes = new byte[1];
            var stream = client.GetStream();
            await stream.ReadExactlyAsync(bytes, token).ConfigureAwait(false);
            await stream.WriteAsync(new byte[] { 91 }, token).ConfigureAwait(false);
        });
        using var second = new LocalBackend(plan.MemberPorts[1], Marker(1));
        using var pool = new QuicSessionPool(plan);
        pool.SetVerifiedMembersForTesting(0, 1);
        pool.Start();
        using var client = await ConnectAsync(plan.FrontendPort).ConfigureAwait(false);
        using var deadline = Deadline();
        var stream = client.GetStream();
        await stream.WriteAsync(new byte[] { 55 }, deadline.Token).ConfigureAwait(false);
        var reply = new byte[1];
        await stream.ReadExactlyAsync(reply, deadline.Token).ConfigureAwait(false);
        Assert(reply[0] == 91 && await IsClosedAsync(client).ConfigureAwait(false), "The selected backend did not finish its response.");
        Assert(first.Accepted == 1 && second.Accepted == 0, "A connection was retried after relay bytes were sent.");
    }

    private static async Task DisposeActiveAsync()
    {
        var plan = QuicPoolPlan.Create(2);
        using var backend = new LocalBackend(plan.MemberPorts[0], EchoAsync);
        var pool = new QuicSessionPool(plan);
        try
        {
            var failures = 0;
            pool.Failed += _ => Interlocked.Increment(ref failures);
            pool.SetVerifiedMembersForTesting(0);
            pool.Start();
            using var client = await ConnectAsync(plan.FrontendPort).ConfigureAwait(false);
            using var deadline = Deadline();
            await client.GetStream().WriteAsync(new byte[] { 42 }, deadline.Token).ConfigureAwait(false);
            var buffer = new byte[1];
            await client.GetStream().ReadExactlyAsync(buffer, deadline.Token).ConfigureAwait(false);
            Assert(pool.ActiveConnectionCount == 1, "The active relay was not tracked.");
            pool.Dispose();
            pool.Dispose();
            Assert(await IsClosedAsync(client).ConfigureAwait(false), "Dispose left an active frontend socket open.");
            await WaitAsync(() => pool.ActiveConnectionCount == 0 && backend.Active == 0).ConfigureAwait(false);
            Assert(pool.ReadyMemberCount == 0 && failures == 0, "Normal disposal raised a failure or retained ready members.");
        }
        finally { pool.Dispose(); }
    }

    private static async Task VerificationCancellationAsync()
    {
        var plan = QuicPoolPlan.Create(2);
        // These servers read SOCKS greetings then remain silent. They never
        // interpret a hostname or make an outbound connection of any kind.
        using var first = new LocalBackend(plan.MemberPorts[0], SinkAsync);
        using var second = new LocalBackend(plan.MemberPorts[1], SinkAsync);
        using var pool = new QuicSessionPool(plan);
        using (var cancelled = new CancellationTokenSource())
        {
            cancelled.Cancel();
            await ExpectCancelledAsync(() => pool.VerifyMembersAsync("203.0.113.10", cancelled.Token)).ConfigureAwait(false);
            Assert(first.Accepted + second.Accepted == 0, "A pre-cancelled verification opened a socket.");
        }
        using (var cancelled = new CancellationTokenSource())
        {
            var verify = pool.VerifyMembersAsync("203.0.113.10", cancelled.Token);
            await WaitAsync(() => first.Accepted > 0 && second.Accepted > 0).ConfigureAwait(false);
            cancelled.Cancel();
            await ExpectCancelledAsync(() => verify).ConfigureAwait(false);
        }
        Assert(pool.ReadyMemberCount == 0, "Cancelled verification enabled an unverified member.");
    }

    private static async Task IdleRatherThanLifetimeAsync()
    {
        var plan = QuicPoolPlan.Create(2);
        using var backend = new LocalBackend(plan.MemberPorts[0], EchoAsync);
        using var pool = new QuicSessionPool(plan, TimeSpan.FromMilliseconds(350));
        pool.SetVerifiedMembersForTesting(0);
        pool.Start();
        using var client = await ConnectAsync(plan.FrontendPort).ConfigureAwait(false);
        using var deadline = Deadline();
        var one = new byte[1];
        for (var index = 0; index < 12; index++)
        {
            await client.GetStream().WriteAsync(new byte[] { (byte)index }, deadline.Token).ConfigureAwait(false);
            await client.GetStream().ReadExactlyAsync(one, deadline.Token).ConfigureAwait(false);
            Assert(one[0] == index, "Idle timer truncated an active connection.");
            await Task.Delay(60, deadline.Token).ConfigureAwait(false);
        }
        Assert(pool.ActiveConnectionCount == 1, "The idle timeout was used as a total lifetime limit.");
        Assert(await IsClosedAsync(client).ConfigureAwait(false), "A fully idle relay did not close.");
        await WaitAsync(() => pool.ActiveConnectionCount == 0).ConfigureAwait(false);
    }

    private static async Task VerificationFailureAsync()
    {
        var plan = QuicPoolPlan.Create(2);
        using var pool = new QuicSessionPool(plan);
        pool.SetVerifiedMembersForTesting(0, 1);
        try
        {
            // Both loopback ports are closed. Nothing can reach an external
            // service, and previously-ready flags must be revoked on failure.
            await pool.VerifyMembersAsync("203.0.113.10", CancellationToken.None)
                .WaitAsync(TimeSpan.FromSeconds(4)).ConfigureAwait(false);
            throw new InvalidOperationException("A failed primary unexpectedly passed verification.");
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("主会话", StringComparison.Ordinal)) { }
        Assert(pool.ReadyMemberCount == 0, "A failed verification retained previously-ready members.");
    }

    private static async Task ConnectionLimitAsync()
    {
        Assert(QuicSessionPool.DefaultMaximumConnections >= 2048,
            "Production QUIC pool connection cap is too low for normal desktop concurrency.");
        var plan = QuicPoolPlan.Create(2);
        using var backend = new LocalBackend(plan.MemberPorts[0], SinkAsync);
        using var pool = new QuicSessionPool(plan, TimeSpan.FromMinutes(5), maximumConnections: 256);
        pool.SetVerifiedMembersForTesting(0);
        pool.Start();
        var clients = new List<TcpClient>();
        try
        {
            for (var index = 0; index < 256; index++) clients.Add(await ConnectAsync(plan.FrontendPort).ConfigureAwait(false));
            await WaitAsync(() => pool.ActiveConnectionCount == 256 && backend.Accepted == 256).ConfigureAwait(false);
            using var overflow = await ConnectAsync(plan.FrontendPort).ConfigureAwait(false);
            Assert(await IsClosedAsync(overflow).ConfigureAwait(false), "The 257th connection was not rejected.");
            Assert(pool.ActiveConnectionCount == 256 && backend.Accepted == 256, "The connection cap was exceeded.");
        }
        finally
        {
            foreach (var client in clients) client.Dispose();
            pool.Dispose();
        }
        await WaitAsync(() => pool.ActiveConnectionCount == 0).ConfigureAwait(false);
    }

    private static Func<TcpClient, CancellationToken, Task> Marker(int index) => async (client, token) =>
    {
        await client.GetStream().WriteAsync(new byte[] { (byte)('A' + index) }, token).ConfigureAwait(false);
        await SinkAsync(client, token).ConfigureAwait(false);
    };

    private static async Task EchoAsync(TcpClient client, CancellationToken token)
    {
        var buffer = new byte[4096];
        while (true)
        {
            var read = await client.GetStream().ReadAsync(buffer, token).ConfigureAwait(false);
            if (read == 0) return;
            await client.GetStream().WriteAsync(buffer.AsMemory(0, read), token).ConfigureAwait(false);
        }
    }

    private static async Task SinkAsync(TcpClient client, CancellationToken token)
    {
        var buffer = new byte[1024];
        while (await client.GetStream().ReadAsync(buffer, token).ConfigureAwait(false) != 0) { }
    }

    private static async Task<TcpClient> ConnectAsync(int port)
    {
        var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
        try
        {
            using var deadline = Deadline();
            await client.ConnectAsync(IPAddress.Loopback, port, deadline.Token).ConfigureAwait(false);
            return client;
        }
        catch { client.Dispose(); throw; }
    }

    private static async Task<bool> IsClosedAsync(TcpClient client)
    {
        using var deadline = Deadline();
        try { return await client.GetStream().ReadAsync(new byte[1], deadline.Token).ConfigureAwait(false) == 0; }
        catch (IOException) { return true; }
        catch (SocketException) { return true; }
    }

    private static async Task ExpectCancelledAsync(Func<Task> action)
    {
        try { await action().WaitAsync(TimeSpan.FromSeconds(4)).ConfigureAwait(false); }
        catch (OperationCanceledException) { return; }
        throw new InvalidOperationException("Verification did not propagate caller cancellation.");
    }

    private static async Task WaitAsync(Func<bool> condition)
    {
        using var deadline = Deadline();
        while (!condition()) await Task.Delay(10, deadline.Token).ConfigureAwait(false);
    }

    private static CancellationTokenSource Deadline() => new(TimeSpan.FromSeconds(5));
    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class LocalBackend : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _stop = new();
        private readonly ConcurrentDictionary<int, TcpClient> _clients = new();
        private readonly Func<TcpClient, CancellationToken, Task> _serve;
        private int _accepted;
        private int _next;
        public int Accepted => Volatile.Read(ref _accepted);
        public int Active => _clients.Count;

        public LocalBackend(int port, Func<TcpClient, CancellationToken, Task> serve)
        {
            _serve = serve;
            _listener = new TcpListener(IPAddress.Loopback, port);
            _listener.Start(512);
            _ = AcceptAsync();
        }

        private async Task AcceptAsync()
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    var client = await _listener.AcceptTcpClientAsync(_stop.Token).ConfigureAwait(false);
                    client.NoDelay = true;
                    var id = Interlocked.Increment(ref _next);
                    _clients[id] = client;
                    Interlocked.Increment(ref _accepted);
                    if (_stop.IsCancellationRequested) client.Dispose();
                    _ = ServeAsync(id, client);
                }
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException or ObjectDisposedException) { }
        }

        private async Task ServeAsync(int id, TcpClient client)
        {
            try { await _serve(client, _stop.Token).ConfigureAwait(false); }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException) { }
            finally { _clients.TryRemove(id, out _); client.Dispose(); }
        }

        public void Dispose()
        {
            _stop.Cancel();
            _listener.Stop();
            foreach (var client in _clients.Values) client.Dispose();
        }
    }
}
