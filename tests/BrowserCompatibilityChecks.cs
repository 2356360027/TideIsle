using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using VpsVpnApp.Core;

internal static class BrowserCompatibilityChecks
{
    // All responses are in memory. Never contact a site, start a core or touch browser state.
    // The layout suite has installed a WinForms SynchronizationContext but is not running
    // its message loop. Keep async fake-handler continuations off that blocked UI thread.
    internal static void RunOffline() => Task.Run(RunAsync).GetAwaiter().GetResult();

    private static async Task RunAsync()
    {
        foreach (var status in new[] { HttpStatusCode.OK, HttpStatusCode.NonAuthoritativeInformation })
        foreach (var type in new[] { "text/xml", "application/xml", "application/problem+xml" })
        {
            var result = await CheckAsync(status, type, "\uFEFF \r\nOK \t");
            Assert(result.All(x => x.Status == BrowserCompatibilityStatus.InvalidXml && x.Reason == "xml-ok"),
                "Precise XML/OK response was not detected");
        }
        foreach (var body in new[] { "<!doctype html><html><body>Hello</body></html>", " \uFEFF<html lang=\"en\">Hello", "<HTML>" })
            Assert((await CheckAsync(HttpStatusCode.OK, "text/html", body)).All(x => x.Status == BrowserCompatibilityStatus.Healthy),
                "HTML response rejected");
        Assert((await CheckAsync(HttpStatusCode.OK, "application/xhtml+xml", "<html xmlns=\"urn:test\">"))
            .All(x => x.Status == BrowserCompatibilityStatus.Healthy), "XHTML response rejected");
        foreach (var type in new[] { "text/plain", "text/html" })
            Assert((await CheckAsync(HttpStatusCode.OK, type, "OK"))
                .All(x => x.Status == BrowserCompatibilityStatus.Unavailable), "Non-XML OK falsely diagnosed");
        foreach (var body in new[] { "", "OK-more", "<ok/>", "ok", "OK\0", new string(' ', 510) + "OK and more" })
            Assert((await CheckAsync(HttpStatusCode.OK, "text/xml", body))
                .All(x => x.Status == BrowserCompatibilityStatus.Unavailable), "Different XML response falsely diagnosed");
        Assert((await CheckAsync(HttpStatusCode.Forbidden, "text/html", "<html>Denied"))
            .All(x => x.Status == BrowserCompatibilityStatus.Unavailable && x.Reason == "http-status"),
            "HTTP error was treated as healthy");
        Assert((await CheckAsync(HttpStatusCode.OK, "text/html", "<html-not-a-tag>"))
            .All(x => x.Status == BrowserCompatibilityStatus.Unavailable), "Invalid tag prefix treated as HTML");

        var streams = new List<TrackedStream>();
        using (var handler = new FakeHandler((_, _) =>
        {
            var stream = new TrackedStream(Encoding.UTF8.GetBytes("<html>" + new string('x', 1024 * 1024)));
            streams.Add(stream);
            return Task.FromResult(Response(HttpStatusCode.OK, "text/html", stream));
        }))
        using (var client = new HttpClient(handler))
        {
            var results = await BrowserCompatibility.CheckAsync(client);
            Assert(results.Count == 2 && streams.Count == 2, "Fixed site count changed");
            Assert(streams.All(x => x.BytesRead == BrowserCompatibility.MaxPrefixBytes && x.Disposed),
                "A check read past its cap or failed to dispose its response stream");
            Assert(results.All(x => x.Status == BrowserCompatibilityStatus.Healthy), "Large HTML prefix rejected");
        }

        var entered = 0;
        var bothStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using (var handler = new FakeHandler(async (_, token) =>
        {
            if (Interlocked.Increment(ref entered) == 2) bothStarted.TrySetResult();
            await bothStarted.Task.WaitAsync(token);
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            throw new InvalidOperationException("Unreachable");
        }))
        using (var client = new HttpClient(handler))
        {
            var results = await BrowserCompatibility.CheckAsync(client, CancellationToken.None, TimeSpan.FromMilliseconds(100));
            Assert(entered == 2 && bothStarted.Task.IsCompleted, "Checks were not started concurrently");
            Assert(results.All(x => x.Status == BrowserCompatibilityStatus.Unavailable && x.Reason == "timeout"),
                "Timeout was not bounded or was misclassified");
        }

        using (var cancelled = new CancellationTokenSource())
        using (var handler = new FakeHandler(async (_, token) =>
        {
            cancelled.Cancel();
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            throw new InvalidOperationException("Unreachable");
        }))
        using (var client = new HttpClient(handler))
        {
            try { await BrowserCompatibility.CheckAsync(client, cancelled.Token); throw new InvalidOperationException("Cancellation swallowed"); }
            catch (OperationCanceledException) when (cancelled.IsCancellationRequested) { }
        }

        var blockedStreams = new List<BlockingStream>();
        using (var handler = new FakeHandler((_, _) =>
        {
            var stream = new BlockingStream();
            blockedStreams.Add(stream);
            return Task.FromResult(Response(HttpStatusCode.OK, "text/html", stream));
        }))
        using (var client = new HttpClient(handler))
        {
            var results = await BrowserCompatibility.CheckAsync(client, CancellationToken.None, TimeSpan.FromMilliseconds(50));
            Assert(results.All(x => x.Reason == "timeout") && blockedStreams.All(x => x.Disposed),
                "Timeout while reading a body was unbounded or leaked its response");
        }

        var late = new List<TaskCompletionSource<HttpResponseMessage>>();
        var lateStreams = new List<TrackedStream>();
        using (var handler = new FakeHandler((_, _) =>
        {
            var completion = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
            late.Add(completion);
            return completion.Task;
        }))
        using (var client = new HttpClient(handler))
        {
            var results = await BrowserCompatibility.CheckAsync(client, CancellationToken.None, TimeSpan.FromMilliseconds(50));
            Assert(results.All(x => x.Reason == "timeout"), "Handler ignoring cancellation exceeded deadline");
            foreach (var completion in late)
            {
                var stream = new TrackedStream("OK"u8.ToArray());
                lateStreams.Add(stream);
                completion.SetResult(Response(HttpStatusCode.OK, "text/xml", stream));
            }
            var limit = DateTime.UtcNow + TimeSpan.FromSeconds(1);
            while (lateStreams.Any(x => !x.Disposed) && DateTime.UtcNow < limit) await Task.Delay(5);
            Assert(lateStreams.Count == 2 && lateStreams.All(x => x.Disposed), "Late response leaked after timeout");
        }

        using (var handler = new FakeHandler((_, _) => throw new HttpRequestException("Do not expose this message or URL")))
        using (var client = new HttpClient(handler))
            Assert((await BrowserCompatibility.CheckAsync(client)).All(x => x.Reason == "network"), "Network failure misclassified");

        // ntp.msn.com answers 404 to anything that is not a browser. The probe must go out as
        // Edge alone, even on the application's client, whose default names this app.
        var agents = new List<string>();
        using (var handler = new FakeHandler((request, _) =>
        {
            lock (agents) agents.Add(request.Headers.UserAgent.ToString());
            var browser = request.Headers.UserAgent.ToString() == BrowserCompatibility.BrowserUserAgent;
            return Task.FromResult(Response(browser ? HttpStatusCode.OK : HttpStatusCode.NotFound, "text/html",
                new MemoryStream(Encoding.UTF8.GetBytes(browser ? "<!doctype html><html>" : ""))));
        }))
        using (var client = new HttpClient(handler))
        {
            client.DefaultRequestHeaders.UserAgent.ParseAdd("PrivateLink/1.0");
            var results = await BrowserCompatibility.CheckAsync(client);
            Assert(agents.Count == 2 && agents.All(agent => agent == BrowserCompatibility.BrowserUserAgent &&
                agent.Contains(" Edg/", StringComparison.Ordinal) && !agent.Contains("PrivateLink", StringComparison.Ordinal)),
                "Site probes were not sent with the browser's User-Agent alone");
            Assert(results.All(x => x.Status == BrowserCompatibilityStatus.Healthy), "A page served to browsers was reported as unconfirmed");
        }
        Console.WriteLine("PASS browser compatibility: XML/OK, HTML, browser identity, bounded reads/timeouts, cancellation, parallelism and response disposal");
    }

    private static async Task<IReadOnlyList<BrowserCompatibilityResult>> CheckAsync(HttpStatusCode status, string mediaType, string text)
    {
        var streams = new List<TrackedStream>();
        var requests = new List<string>();
        using var handler = new FakeHandler((request, _) =>
        {
            requests.Add(request.RequestUri!.AbsoluteUri);
            var stream = new TrackedStream(Encoding.UTF8.GetBytes(text));
            streams.Add(stream);
            return Task.FromResult(Response(status, mediaType, stream));
        });
        using var client = new HttpClient(handler);
        var results = await BrowserCompatibility.CheckAsync(client);
        Assert(requests.SequenceEqual(new[] { "https://www.bing.com/", "https://ntp.msn.com/edge/ntp" }), "Check contacted an unexpected endpoint");
        Assert(streams.All(x => x.Disposed && x.BytesRead <= BrowserCompatibility.MaxPrefixBytes), "Response not disposed or body unbounded");
        Assert(results.All(x => x.StatusCode == (int)status && x.MediaType == mediaType), "Safe metadata lost");
        return results;
    }

    private static HttpResponseMessage Response(HttpStatusCode status, string mediaType, Stream stream)
    {
        var response = new HttpResponseMessage(status) { Content = new StreamContent(stream) };
        response.Content.Headers.ContentType = new MediaTypeHeaderValue(mediaType);
        return response;
    }

    private sealed class FakeHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) => send(request, token);
    }

    private sealed class TrackedStream(byte[] bytes) : MemoryStream(bytes, writable: false)
    {
        public int BytesRead { get; private set; }
        public bool Disposed { get; private set; }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            token.ThrowIfCancellationRequested();
            var read = Read(buffer.Span);
            BytesRead += read;
            return ValueTask.FromResult(read);
        }
        protected override void Dispose(bool disposing) { Disposed = true; base.Dispose(disposing); }
    }

    private sealed class BlockingStream : MemoryStream
    {
        public bool Disposed { get; private set; }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return 0;
        }
        protected override void Dispose(bool disposing) { Disposed = true; base.Dispose(disposing); }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
