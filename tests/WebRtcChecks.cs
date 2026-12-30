using Microsoft.Win32;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.WebSockets;
using System.Text.Json;
using VpsVpnApp.Core;

internal static class WebRtcChecks
{
    private const string Probe = """
        (async () => {
          const result = { candidates: [], completed: false, error: null };
          const peer = new RTCPeerConnection({ iceServers: [
            { urls: 'stun:stun.l.google.com:19302' },
            { urls: 'stun:stun.cloudflare.com:3478' }
          ] });
          return await new Promise(async resolve => {
            let finished = false;
            const finish = () => {
              if (finished) return;
              finished = true;
              clearTimeout(timer);
              peer.close();
              resolve(JSON.stringify(result));
            };
            const timer = setTimeout(finish, 16000);
            peer.onicecandidate = event => {
              if (event.candidate) {
                const candidate = event.candidate;
                result.candidates.push({ type: candidate.type, protocol: candidate.protocol,
                  address: candidate.address });
              } else { result.completed = true; finish(); }
            };
            try {
              peer.createDataChannel('webrtc-regression');
              await peer.setLocalDescription(await peer.createOffer());
            } catch (error) { result.error = String(error); finish(); }
          });
        })()
        """;

    internal static async Task RunLiveAsync()
    {
        Assert(HasInstalledProtection(),
            "Apply the Edge WebRTC policy before --webrtc-test; this read-only test does not change registry policy.");
        var edge = FindEdge();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        var baseline = await ProbeAsync(edge, protect: false, deadline.Token);
        PrintCounts("account policy without launch switch", baseline);
        Assert(baseline.Completed && baseline.Candidates.All(candidate => candidate.Protocol != "udp" ||
            (candidate.Type != "host" && candidate.Type != "srflx")),
            "The installed Edge account policy did not stop direct UDP candidates without a launch switch.");
        var protectedResult = await ProbeAsync(edge, protect: true, deadline.Token);
        PrintCounts("production isolated launch", protectedResult);
        Assert(protectedResult.Candidates.All(candidate => candidate.Protocol != "udp" ||
            (candidate.Type != "host" && candidate.Type != "srflx")),
            "WebRTC exposed a direct UDP host or server-reflexive candidate while protection was enabled.");
        Assert(protectedResult.Completed, "Protected ICE gathering did not complete within the test deadline.");
        if (!baseline.Candidates.Any(candidate => candidate.Protocol == "udp" &&
            (candidate.Type == "host" || candidate.Type == "srflx")))
            Console.WriteLine("NOTE the installed account policy also protects the comparison profile; no unprotected baseline is claimed.");
        Console.WriteLine("PASS real Edge WebRTC: protection produces no direct UDP host/server-reflexive candidates; isolated test profiles removed.");
    }

    private static async Task<ProbeResult> ProbeAsync(string edge, bool protect, CancellationToken cancellationToken)
    {
        var temporaryRoot = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "PrivateLink-WebRtcChecks"));
        var profile = Path.GetFullPath(Path.Combine(temporaryRoot, Guid.NewGuid().ToString("N")));
        Assert(profile.StartsWith(temporaryRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase),
            "The isolated browser profile is outside the test temporary directory.");
        Directory.CreateDirectory(profile);
        var startInfo = protect ? BrowserWebRtcProtection.CreateEdgeStartInfo(edge, profile)
            : new ProcessStartInfo(edge) { UseShellExecute = false };
        startInfo.CreateNoWindow = true;
        startInfo.RedirectStandardOutput = true;
        startInfo.RedirectStandardError = true;
        foreach (var argument in new[] { "--headless=new", "--no-first-run", "--no-default-browser-check",
            "--disable-background-networking", "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0",
            }) startInfo.ArgumentList.Add(argument);
        if (!protect) startInfo.ArgumentList.Add("--user-data-dir=" + profile);
        startInfo.ArgumentList.Add("about:blank");
        using var browser = Process.Start(startInfo) ?? throw new InvalidOperationException("Could not start isolated Edge.");
        var output = browser.StandardOutput.ReadToEndAsync(cancellationToken);
        var error = browser.StandardError.ReadToEndAsync(cancellationToken);
        try
        {
            var portFile = Path.Combine(profile, "DevToolsActivePort");
            using var startup = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            startup.CancelAfter(TimeSpan.FromSeconds(20));
            while (!File.Exists(portFile))
            {
                Assert(!browser.HasExited, "The isolated Edge process exited before DevTools became ready.");
                await Task.Delay(100, startup.Token);
            }
            var lines = await File.ReadAllLinesAsync(portFile, startup.Token);
            Assert(lines.Length >= 1 && int.TryParse(lines[0], out var parsedPort) && parsedPort > 0,
                "Isolated Edge wrote an invalid DevTools port.");
            var port = int.Parse(lines[0]);
            using var http = new HttpClient(new HttpClientHandler { UseProxy = false });
            using var targets = JsonDocument.Parse(await http.GetStringAsync($"http://127.0.0.1:{port}/json/list", startup.Token));
            var target = targets.RootElement.EnumerateArray().First(element => element.GetProperty("type").GetString() == "page");
            var websocketUri = new Uri(target.GetProperty("webSocketDebuggerUrl").GetString()!);
            Assert(IPAddress.TryParse(websocketUri.Host, out var address) && IPAddress.IsLoopback(address),
                "The browser test DevTools endpoint is not loopback.");
            using var socket = new ClientWebSocket();
            socket.Options.Proxy = null;
            await socket.ConnectAsync(websocketUri, startup.Token);
            var command = JsonSerializer.SerializeToUtf8Bytes(new
            {
                id = 1,
                method = "Runtime.evaluate",
                @params = new { expression = Probe, awaitPromise = true, returnByValue = true }
            });
            await socket.SendAsync(command, WebSocketMessageType.Text, true, cancellationToken);
            using var gathering = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            gathering.CancelAfter(TimeSpan.FromSeconds(25));
            while (true)
            {
                using var response = JsonDocument.Parse(await ReceiveAsync(socket, gathering.Token));
                var root = response.RootElement;
                if (!root.TryGetProperty("id", out var id) || id.GetInt32() != 1) continue;
                Assert(!root.TryGetProperty("error", out _), "DevTools rejected the WebRTC probe.");
                var result = root.GetProperty("result");
                Assert(!result.TryGetProperty("exceptionDetails", out _), "The WebRTC probe threw an exception.");
                var json = result.GetProperty("result").GetProperty("value").GetString()!;
                var probe = JsonSerializer.Deserialize<ProbeResult>(json,
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
                Assert(probe.Error is null, "The WebRTC probe failed: " + probe.Error);
                return probe;
            }
        }
        finally
        {
            // Kill only the process tree launched above with this unique temporary profile.
            if (!browser.HasExited) browser.Kill(entireProcessTree: true);
            using var shutdown = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await browser.WaitForExitAsync(shutdown.Token);
            try { await Task.WhenAll(output, error); } catch (OperationCanceledException) { }
            for (var attempt = 0; ; attempt++)
            {
                try { Directory.Delete(profile, recursive: true); break; }
                catch (IOException) when (attempt < 10) { await Task.Delay(100); }
                catch (UnauthorizedAccessException) when (attempt < 10) { await Task.Delay(100); }
            }
        }
    }

    private static async Task<byte[]> ReceiveAsync(ClientWebSocket socket, CancellationToken cancellationToken)
    {
        using var message = new MemoryStream();
        var buffer = new byte[8192];
        WebSocketReceiveResult received;
        do
        {
            received = await socket.ReceiveAsync(buffer, cancellationToken);
            Assert(received.MessageType != WebSocketMessageType.Close, "DevTools closed before the WebRTC result.");
            message.Write(buffer, 0, received.Count);
            Assert(message.Length < 1024 * 1024, "The WebRTC test response is unexpectedly large.");
        } while (!received.EndOfMessage);
        return message.ToArray();
    }

    private static string FindEdge()
    {
        foreach (var root in new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) })
        {
            var path = Path.Combine(root, "Microsoft", "Edge", "Application", "msedge.exe");
            if (File.Exists(path)) return path;
        }
        throw new FileNotFoundException("Install Microsoft Edge to run the explicit --webrtc-test.");
    }

    private static bool HasInstalledProtection()
    {
        var machineProtected = false;
        foreach (var view in Environment.Is64BitOperatingSystem
            ? new[] { RegistryView.Registry64, RegistryView.Registry32 } : new[] { RegistryView.Default })
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var key = machine.OpenSubKey(BrowserWebRtcProtection.PolicyRegistryPath);
            if (key?.GetValue(BrowserWebRtcProtection.PolicyName) is not object value) continue;
            Assert(BrowserWebRtcProtection.IsProtectivePolicy(value,
                key.GetValueKind(BrowserWebRtcProtection.PolicyName)), "The installed machine policy conflicts with protection.");
            machineProtected = true;
        }
        if (machineProtected) return true;
        using var userKey = Registry.CurrentUser.OpenSubKey(BrowserWebRtcProtection.PolicyRegistryPath);
        return userKey?.GetValue(BrowserWebRtcProtection.PolicyName) is object userValue &&
            BrowserWebRtcProtection.IsProtectivePolicy(userValue, userKey.GetValueKind(BrowserWebRtcProtection.PolicyName));
    }

    private static void PrintCounts(string label, ProbeResult result) => Console.WriteLine($"WebRTC {label}: " +
        $"host/UDP={result.Candidates.Count(candidate => candidate.Type == "host" && candidate.Protocol == "udp")}, " +
        $"srflx/UDP={result.Candidates.Count(candidate => candidate.Type == "srflx" && candidate.Protocol == "udp")}, " +
        $"other={result.Candidates.Count(candidate => candidate.Protocol != "udp" || (candidate.Type != "host" && candidate.Type != "srflx"))}, " +
        $"gatheringComplete={result.Completed}");

    private sealed record ProbeResult(Candidate[] Candidates, bool Completed, string? Error);
    private sealed record Candidate(string Type, string Protocol, string Address);
    private static void Assert(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); }
}
