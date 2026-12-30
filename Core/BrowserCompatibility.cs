using System.Net.Http;
using System.Text;

namespace VpsVpnApp.Core;

public enum BrowserCompatibilityStatus { Healthy, InvalidXml, Unavailable }

// Deliberately excludes response bodies, cookies, redirects and error messages from servers.
// A website failure is independent of tunnel/exit-IP health; callers must not disconnect
// the VPN or silently route traffic directly because one of these checks fails.
public sealed record BrowserCompatibilityResult(string Site, BrowserCompatibilityStatus Status,
    int? StatusCode, string? MediaType, string Reason);

public static class BrowserCompatibility
{
    public const int MaxPrefixBytes = 512;
    public static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(8);
    // The question is what Edge would be served, so the request is made as Edge. With this
    // app's own "PrivateLink/1.0", ntp.msn.com answered 404 while Edge got the page through the
    // same node in the same second (2026-11-17), and every connection ended on
    // "网站可用性尚未确认". The version is the major-only form Edge itself sends.
    public const string BrowserUserAgent =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Edg/155.0.0.0";
    private static readonly (string Site, string Url)[] Sites =
    [
        ("Bing", "https://www.bing.com/"),
        ("MSN 新标签页", "https://ntp.msn.com/edge/ntp")
    ];

    public static Task<IReadOnlyList<BrowserCompatibilityResult>> CheckAsync(HttpClient client,
        CancellationToken cancellationToken = default) => CheckAsync(client, cancellationToken, RequestTimeout);

    // A short budget lets offline tests exercise real timeouts without waiting eight seconds.
    internal static async Task<IReadOnlyList<BrowserCompatibilityResult>> CheckAsync(HttpClient client,
        CancellationToken cancellationToken, TimeSpan timeout)
    {
        ArgumentNullException.ThrowIfNull(client);
        if (timeout <= TimeSpan.Zero || timeout > RequestTimeout) throw new ArgumentOutOfRangeException(nameof(timeout));
        cancellationToken.ThrowIfCancellationRequested();
        return await Task.WhenAll(Sites.Select(site => CheckSiteAsync(client, site, timeout, cancellationToken)))
            .ConfigureAwait(false);
    }

    private static async Task<BrowserCompatibilityResult> CheckSiteAsync(HttpClient client,
        (string Site, string Url) site, TimeSpan timeout, CancellationToken callerToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(callerToken);
        deadline.CancelAfter(timeout);
        var token = deadline.Token;
        int? statusCode = null;
        string? mediaType = null;
        BrowserCompatibilityResult Result(BrowserCompatibilityStatus status, string reason) =>
            new(site.Site, status, statusCode, mediaType, reason);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, site.Url);
            request.Headers.Accept.ParseAdd("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
            // Set on the request, so the client's default User-Agent is not sent as well.
            request.Headers.UserAgent.ParseAdd(BrowserUserAgent);
            var pendingResponse = client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            HttpResponseMessage response;
            try { response = await pendingResponse.WaitAsync(token).ConfigureAwait(false); }
            catch
            {
                // A custom handler might ignore cancellation. Still dispose any late response,
                // without waiting past the caller's deadline or leaving an unobserved failure.
                _ = pendingResponse.ContinueWith(task =>
                {
                    if (task.Status == TaskStatus.RanToCompletion) task.Result.Dispose();
                    else _ = task.Exception;
                }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                throw;
            }
            using (response)
            {
                statusCode = (int)response.StatusCode;
                mediaType = response.Content.Headers.ContentType?.MediaType;
                using var stream = await response.Content.ReadAsStreamAsync(token).WaitAsync(token).ConfigureAwait(false);
                var prefix = new byte[MaxPrefixBytes];
                var length = 0;
                var complete = false;
                while (length < prefix.Length)
                {
                    var read = await stream.ReadAsync(prefix.AsMemory(length), token).AsTask().WaitAsync(token)
                        .ConfigureAwait(false);
                    if (read == 0) { complete = true; break; }
                    length += read;
                }
                // We inspect a prefix, not the full webpage. Reaching the cap does not
                // establish EOF, so a truncated "OK ..." cannot match the precise failure.
                var text = Encoding.UTF8.GetString(prefix, 0, length).Trim().TrimStart('\uFEFF').TrimStart();
                if (complete && IsXml(mediaType) && text == "OK")
                    return Result(BrowserCompatibilityStatus.InvalidXml, "xml-ok");
                if (response.IsSuccessStatusCode && IsHtml(mediaType) && HasHtmlPrefix(text))
                    return Result(BrowserCompatibilityStatus.Healthy, "html-prefix");
                return Result(BrowserCompatibilityStatus.Unavailable,
                    response.IsSuccessStatusCode ? "unexpected-content" : "http-status");
            }
        }
        catch (OperationCanceledException) when (!callerToken.IsCancellationRequested)
        { return Result(BrowserCompatibilityStatus.Unavailable, "timeout"); }
        catch (HttpRequestException)
        { return Result(BrowserCompatibilityStatus.Unavailable, "network"); }
        catch (IOException)
        { return Result(BrowserCompatibilityStatus.Unavailable, "network"); }
    }

    private static bool IsXml(string? mediaType) => mediaType is not null &&
        (mediaType.Equals("text/xml", StringComparison.OrdinalIgnoreCase) ||
         mediaType.Equals("application/xml", StringComparison.OrdinalIgnoreCase) ||
         mediaType.EndsWith("+xml", StringComparison.OrdinalIgnoreCase));

    private static bool IsHtml(string? mediaType) =>
        string.Equals(mediaType, "text/html", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(mediaType, "application/xhtml+xml", StringComparison.OrdinalIgnoreCase);

    private static bool HasHtmlPrefix(string text)
    {
        // Conservative: a nonempty 2xx text/html error such as bare "OK" is not success.
        foreach (var start in new[] { "<!doctype html", "<html", "<head", "<body" })
            if (text.StartsWith(start, StringComparison.OrdinalIgnoreCase) && text.Length > start.Length &&
                (char.IsWhiteSpace(text[start.Length]) || text[start.Length] is '>' or '/')) return true;
        return false;
    }
}
