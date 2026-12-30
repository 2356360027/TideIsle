using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace VpsVpnApp.Core;

// This is an opaque, loopback-only TCP dispatcher. The selected sing-box member
// authenticates SOCKS; this class never resolves a target or opens an Internet socket.
// UDP and DNS do not enter this listener and remain on the native primary outbound.
public sealed class QuicSessionPool : IDisposable
{
    public const int DefaultMaximumConnections = 2048;
    private const int BufferBytes = 32 * 1024;
    private static readonly TimeSpan BackendTimeout = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan VerificationTimeout = TimeSpan.FromSeconds(18);
    private readonly int[] _ports;
    private readonly string _password;
    private readonly TcpListener _listener;
    private readonly TimeSpan _idleTimeout;
    private readonly int _maximumConnections;
    private readonly CancellationTokenSource _stop = new();
    private readonly CancellationToken _stopToken;
    private readonly SemaphoreSlim _verificationGate = new(1, 1);
    private readonly object _sync = new();
    private readonly ConcurrentDictionary<long, RelayConnection> _connections = new();
    private bool[] _enabled;
    private uint _nextMember;
    private readonly int[] _loads;
    private readonly long[] _retryAfter;
    private long _nextConnection;
    private int _active;
    private int _started;
    private int _disposed;
    private int _failed;

    public QuicSessionPool(QuicPoolPlan plan) : this(plan, TimeSpan.FromMinutes(5), DefaultMaximumConnections) { }

    internal QuicSessionPool(QuicPoolPlan plan, TimeSpan idleTimeout, int maximumConnections = DefaultMaximumConnections)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (plan.MemberPorts is null || plan.MemberPorts.Length is not (2 or 4 or 8) ||
            plan.SessionCount != plan.MemberPorts.Length || plan.FrontendPort is < 1 or > 65535 ||
            plan.MemberPorts.Any(port => port is < 1 or > 65535 || port == plan.FrontendPort) ||
            plan.MemberPorts.Distinct().Count() != plan.MemberPorts.Length ||
            string.IsNullOrWhiteSpace(plan.Password))
            throw new ArgumentException("本地会话池配置无效。", nameof(plan));
        if (idleTimeout <= TimeSpan.Zero || idleTimeout > TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(idleTimeout));
        if (maximumConnections < 1 || maximumConnections > 8192)
            throw new ArgumentOutOfRangeException(nameof(maximumConnections));
        _ports = (int[])plan.MemberPorts.Clone();
        _password = plan.Password;
        _enabled = new bool[_ports.Length];
        _loads = new int[_ports.Length];
        _retryAfter = new long[_ports.Length];
        _idleTimeout = idleTimeout;
        _maximumConnections = maximumConnections;
        _listener = new TcpListener(IPAddress.Loopback, plan.FrontendPort);
        _stopToken = _stop.Token;
    }

    public event Action<string>? Failed;

    public int ReadyMemberCount
    {
        get { lock (_sync) return _enabled.Count(value => value); }
    }

    public int ActiveConnectionCount => Volatile.Read(ref _active);

    public void Start()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (_started != 0) return;
            _listener.Start(512);
            _started = 1;
            _ = AcceptAsync();
        }
    }

    // Publish only a whole, current verification result. In particular, a healthy
    // secondary can never hide a failed primary used by DNS and native UDP.
    public async Task<int> VerifyMembersAsync(string expectedIp, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        using var caller = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stopToken);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(caller.Token);
        deadline.CancelAfter(VerificationTimeout);
        var entered = false;
        try
        {
            await _verificationGate.WaitAsync(deadline.Token).ConfigureAwait(false);
            entered = true;
            lock (_sync) Array.Clear(_enabled);
            var checks = _ports.Select(port => VerifyMemberAsync(port, expectedIp, deadline.Token)).ToArray();
            var verified = await Task.WhenAll(checks).ConfigureAwait(false);
            caller.Token.ThrowIfCancellationRequested();
            deadline.Token.ThrowIfCancellationRequested();
            if (!verified[0])
                throw new InvalidOperationException("主会话未通过出口校验，已拒绝启用连接池。");
            lock (_sync)
            {
                caller.Token.ThrowIfCancellationRequested();
                _enabled = verified;
                _nextMember = 0;
                return verified.Count(value => value);
            }
        }
        catch (OperationCanceledException) when (!caller.IsCancellationRequested && deadline.IsCancellationRequested)
        {
            throw new InvalidOperationException("会话池出口校验超时，已拒绝启用连接池。");
        }
        finally { if (entered) _verificationGate.Release(); }
    }

    private async Task<bool> VerifyMemberAsync(int port, string expectedIp, CancellationToken token)
    {
        try
        {
            using var client = OutboundPreflight.CreateHttpClient(port, _password);
            await OutboundPreflight.VerifyExitAsync(client, expectedIp, token).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or SocketException or
            OperationCanceledException or InvalidOperationException or ArgumentException)
        {
            // Cancellation of the caller is rethrown by VerifyMembersAsync after
            // all bounded checks finish; an individual failed member stays disabled.
            return false;
        }
    }

    // Synthetic loopback tests do not call public exit services. Production never
    // invokes this hook; normal construction always starts with no enabled members.
    internal void SetVerifiedMembersForTesting(params int[] members)
    {
        ArgumentNullException.ThrowIfNull(members);
        if (members.Any(index => index < 0 || index >= _ports.Length))
            throw new ArgumentOutOfRangeException(nameof(members));
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            _enabled = Enumerable.Range(0, _ports.Length).Select(members.Contains).ToArray();
            _nextMember = 0;
        }
    }

    // Reserve under the same lock as selection so simultaneous dials count as load.
    private int Reserve(int tried)
    {
        lock (_sync)
        {
            var best = -1;
            var now = Environment.TickCount64;
            for (int i = 0; i < _ports.Length; i++)
            {
                int k = (int)((_nextMember + i) % _ports.Length);
                if (!_enabled[k] || (tried & (1 << k)) != 0) continue;
                // A failed listener stays available as the last resort.
                if (best < 0 || (_retryAfter[k] > now, _loads[k])
                    .CompareTo((_retryAfter[best] > now, _loads[best])) < 0) best = k;
            }
            if (best >= 0)
            {
                _nextMember = (uint)(best + 1);
                _loads[best]++;
            }
            return best;
        }
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (!_stopToken.IsCancellationRequested)
            {
                var client = await _listener.AcceptTcpClientAsync(_stopToken).ConfigureAwait(false);
                if (_stopToken.IsCancellationRequested)
                {
                    client.Dispose();
                    break;
                }
                if (Interlocked.Increment(ref _active) > _maximumConnections)
                {
                    Interlocked.Decrement(ref _active);
                    client.Dispose();
                    continue;
                }
                client.NoDelay = true;
                var id = Interlocked.Increment(ref _nextConnection);
                var connection = new RelayConnection(client);
                _connections[id] = connection;
                // Dispose might race between Accept and registering this socket.
                if (_stopToken.IsCancellationRequested) connection.Dispose();
                _ = RelayAsync(id, connection);
            }
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or
            ObjectDisposedException or InvalidOperationException)
        {
            if (!_stopToken.IsCancellationRequested) ReportFailure();
        }
    }

    private void ReportFailure()
    {
        if (_stopToken.IsCancellationRequested) return;
        if (Interlocked.Exchange(ref _failed, 1) != 0) return;
        Dispose();
        try { Failed?.Invoke("本地会话池监听已停止，请重新连接。"); }
        catch { /* A subscriber cannot leave the accept task faulted. */ }
    }

    private async Task RelayAsync(long id, RelayConnection connection)
    {
        int member = -1, tried = 0;
        try
        {
            TcpClient? backend = null;
            while ((member = Reserve(tried)) >= 0)
            {
                tried |= 1 << member;
                _stopToken.ThrowIfCancellationRequested();
                var candidate = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
                if (!connection.SetBackend(candidate)) return;
                using var dial = CancellationTokenSource.CreateLinkedTokenSource(_stopToken);
                dial.CancelAfter(BackendTimeout);
                try
                {
                    await candidate.ConnectAsync(IPAddress.Loopback, _ports[member], dial.Token).ConfigureAwait(false);
                    lock (_sync) _retryAfter[member] = 0;
                    backend = candidate;
                    break;
                }
                catch (Exception ex) when (ex is SocketException or OperationCanceledException or ObjectDisposedException)
                {
                    lock (_sync)
                    {
                        _loads[member]--;
                        _retryAfter[member] = Environment.TickCount64 + 5000;
                    }
                    member = -1;
                    connection.ClearBackend(candidate);
                    candidate.Dispose();
                    _stopToken.ThrowIfCancellationRequested();
                    // Only a TCP dial was attempted: not one application byte has
                    // been read or sent. After either pump starts there is no retry.
                }
            }
            if (backend is null) return;
            using var relay = CancellationTokenSource.CreateLinkedTokenSource(_stopToken);
            // Obtain both streams before either pump can half-close its peer.
            // TcpClient.GetStream checks Connected, which can become false after
            // Socket.Shutdown(Send) even though receiving remains valid.
            var clientStream = connection.Client.GetStream();
            var backendStream = backend.GetStream();
            connection.Touch();
            var idle = WatchIdleAsync(connection, relay);
            try
            {
                await Task.WhenAll(
                    PumpAsync(clientStream, backendStream, backend.Client, connection, relay),
                    PumpAsync(backendStream, clientStream, connection.Client.Client, connection, relay)).ConfigureAwait(false);
            }
            finally
            {
                relay.Cancel();
                try { await idle.ConfigureAwait(false); }
                catch (OperationCanceledException) { }
            }
        }
        catch (Exception ex) when (ex is SocketException or IOException or OperationCanceledException or ObjectDisposedException)
        {
            // A local/member close fails this connection; it never falls back direct.
        }
        finally
        {
            if (member >= 0) lock (_sync) _loads[member]--;
            connection.Dispose();
            _connections.TryRemove(id, out _);
            Interlocked.Decrement(ref _active);
        }
    }

    private async Task WatchIdleAsync(RelayConnection connection, CancellationTokenSource relay)
    {
        while (!relay.IsCancellationRequested)
        {
            var remaining = _idleTimeout - Stopwatch.GetElapsedTime(connection.LastActivity);
            if (remaining <= TimeSpan.Zero)
            {
                relay.Cancel();
                return;
            }
            await Task.Delay(remaining, relay.Token).ConfigureAwait(false);
        }
    }

    private static async Task PumpAsync(NetworkStream input, NetworkStream output, Socket destination,
        RelayConnection connection, CancellationTokenSource relay)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(BufferBytes);
        try
        {
            while (true)
            {
                var read = await input.ReadAsync(buffer.AsMemory(0, BufferBytes), relay.Token).ConfigureAwait(false);
                if (read == 0)
                {
                    // EOF in one direction is not the end of the other direction:
                    // HTTP uploads and SOCKS clients can half-close then read a reply.
                    try { destination.Shutdown(SocketShutdown.Send); }
                    catch (SocketException) { }
                    catch (ObjectDisposedException) { }
                    return;
                }
                connection.Touch();
                await output.WriteAsync(buffer.AsMemory(0, read), relay.Token).ConfigureAwait(false);
                connection.Touch();
            }
        }
        catch
        {
            relay.Cancel();
            throw;
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        lock (_sync) Array.Clear(_enabled);
        _stop.Cancel();
        _listener.Stop();
        foreach (var connection in _connections.Values) connection.Dispose();
        // Do not synchronously wait for pumps or the accept task: Dispose can run
        // inside their failure event and on the UI thread. Every socket is closed.
    }

    private sealed class RelayConnection(TcpClient client) : IDisposable
    {
        private readonly object _gate = new();
        private TcpClient? _backend;
        private bool _closed;
        private long _lastActivity = Stopwatch.GetTimestamp();
        public TcpClient Client { get; } = client;
        public long LastActivity => Interlocked.Read(ref _lastActivity);
        public void Touch() => Interlocked.Exchange(ref _lastActivity, Stopwatch.GetTimestamp());

        public bool SetBackend(TcpClient backend)
        {
            lock (_gate)
            {
                if (_closed) { backend.Dispose(); return false; }
                _backend = backend;
                return true;
            }
        }

        public void ClearBackend(TcpClient backend)
        {
            lock (_gate) if (ReferenceEquals(_backend, backend)) _backend = null;
        }

        public void Dispose()
        {
            lock (_gate)
            {
                if (_closed) return;
                _closed = true;
                Client.Dispose();
                _backend?.Dispose();
            }
        }
    }
}
