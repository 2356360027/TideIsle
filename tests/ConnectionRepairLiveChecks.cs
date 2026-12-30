using System.Diagnostics;
using System.Reflection;
using System.Text.Json;
using VpsVpnApp;
using VpsVpnApp.Core;

internal static class ConnectionRepairLiveChecks
{
    // Explicit integration test of the real GUI workflow. Only the selected installation is
    // used; the form skips tray, browser policies, profile writes and startup recovery.
    internal static int Run(string installation, int profileIndex, bool tun, bool cancel, int sessions = 4,
        bool disconnectLoad = false)
    {
        installation = Path.GetFullPath(installation);
        var baseProperty = typeof(FriendPackage).GetProperty(nameof(FriendPackage.BaseDirectory))!;
        var previousBase = FriendPackage.BaseDirectory;
        var exitCode = 1;
        try
        {
            baseProperty.SetValue(null, installation);
            if (Process.GetProcessesByName("PrivateLink").Length != 0 ||
                Process.GetProcessesByName("sing-box").Length != 0)
                throw new InvalidOperationException("Leave existing clients and cores untouched; stop them before this explicit test.");
            var profiles = ProfileStore.LoadAll();
            if (profileIndex < 0 || profileIndex >= profiles.Count) throw new ArgumentOutOfRangeException(nameof(profileIndex));
            var selected = profiles[profileIndex];
            var calibration = NodePerformancePolicy.LoadFor(Path.Combine(AppPaths.Data, "node-performance.json"), selected);
            var effectiveSessions = calibration?.Sessions ?? sessions;
            using var view = new MainForm(initializeRuntime: false) { ShowInTaskbar = false, Opacity = 0 };
            Set(view, "_profile", selected);
            Field<ComboBox>(view, "_mode").SelectedIndex = tun ? 0 : 1;
            if (sessions is not (1 or 2 or 4 or 8)) throw new ArgumentOutOfRangeException(nameof(sessions));
            Set(view, "_requestedQuicSessions", sessions);
            Set(view, "_wantConnected", true);
            view.Shown += async (_, _) =>
            {
                var started = Stopwatch.StartNew();
                try
                {
                    var connecting = (Task<bool>)Method("ConnectAsync").Invoke(view, [0])!;
                    if (cancel)
                    {
                        if (selected.UsesQuic && effectiveSessions > 1)
                        {
                            var poolWait = Stopwatch.StartNew();
                            while (Field<QuicSessionPool?>(view, "_quicPool") is null && !connecting.IsCompleted &&
                                poolWait.Elapsed < TimeSpan.FromSeconds(35)) await Task.Delay(20);
                            if (Field<QuicSessionPool?>(view, "_quicPool") is null)
                                throw new InvalidOperationException("The parallel connection did not reach the pool cancellation stage.");
                        }
                        else await Task.Delay(300);
                        var stopping = (Task)Method("DisconnectAsync").Invoke(view, null)!;
                        await Task.WhenAll(connecting, stopping).WaitAsync(TimeSpan.FromSeconds(8));
                        if (connecting.Result || Field<object?>(view, "_core") is not null ||
                            Field<string?>(view, "_verifiedExitIp") is not null)
                            throw new InvalidOperationException("A cancelled connection retained a core or verified state.");
                        Console.WriteLine(JsonSerializer.Serialize(new { stage = "gui-cancel", success = true,
                            server = selected.Server, elapsedMs = started.ElapsedMilliseconds }));
                    }
                    else
                    {
                        var connected = await connecting.WaitAsync(TimeSpan.FromMinutes(2));
                        var session = Field<NodeProfile?>(view, "_sessionProfile");
                        var ip = Field<string?>(view, "_verifiedExitIp");
                        if (!connected || session is null || ip != selected.Server || session.Server != selected.Server)
                            throw new InvalidOperationException("The real GUI connection workflow did not verify the selected exit.");
                        if (calibration is not null && session.Protocol == selected.Protocol && session.Port == selected.Port)
                        {
                            using var runtime = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppPaths.Data,
                                tun ? "runtime-tun.json" : "runtime-proxy.json")));
                            var primary = runtime.RootElement.GetProperty("outbounds").EnumerateArray()
                                .Single(value => value.GetProperty("tag").GetString() == NetworkTuning.ExitTag);
                            if (primary.GetProperty("up_mbps").GetInt32() != calibration.UpMbps ||
                                primary.GetProperty("down_mbps").GetInt32() != calibration.DownMbps ||
                                Field<QuicPoolPlan?>(view, "_quicPoolPlan") is not null)
                                throw new InvalidOperationException("The automatic node calibration was not applied by the GUI.");
                        }
                        Console.WriteLine(JsonSerializer.Serialize(new { stage = "gui-connect", success = true,
                            server = selected.Server, selectedProtocol = selected.Protocol, sessionProtocol = session.Protocol,
                            sessionPort = session.Port, mode = tun ? "tun" : "proxy", elapsedMs = started.ElapsedMilliseconds,
                            automaticCalibration = calibration is not null,
                            requestedSessions = sessions, effectiveSessions,
                            readyMembers = Field<QuicSessionPool?>(view, "_quicPool")?.ReadyMemberCount ?? 1 }));
                    }
                    exitCode = 0;
                }
                catch (Exception ex)
                {
                    // Raw exceptions may contain node configuration. The application log has
                    // bounded connection diagnostics; this harness prints only the error type.
                    Console.WriteLine(JsonSerializer.Serialize(new { stage = "gui-test", success = false,
                        server = selected.Server, errorType = ex.GetType().Name, elapsedMs = started.ElapsedMilliseconds }));
                }
                finally
                {
                    using var loadStop = new CancellationTokenSource();
                    HttpClient? loadClient = null;
                    Task[] load = [];
                    var responses = 0;
                    var phase = "load-start";
                    try
                    {
                        var logOffset = File.Exists(AppPaths.Log) ? new FileInfo(AppPaths.Log).Length : 0;
                        if (disconnectLoad && !cancel && exitCode == 0)
                        {
                            loadClient = new HttpClient(new HttpClientHandler
                            {
                                UseProxy = true, Proxy = new System.Net.WebProxy("http://" + AppPaths.ProxyAddress),
                                UseCookies = false, AllowAutoRedirect = false
                            }) { Timeout = Timeout.InfiniteTimeSpan };
                            var client = loadClient;
                            load = Enumerable.Range(0, 4).Select(async streamIndex =>
                            {
                                while (!loadStop.IsCancellationRequested)
                                {
                                    try
                                    {
                                        using var requestStop = CancellationTokenSource.CreateLinkedTokenSource(loadStop.Token);
                                        requestStop.CancelAfter(TimeSpan.FromSeconds(3));
                                        var sending = client.GetAsync("https://www.gstatic.com/generate_204",
                                            HttpCompletionOption.ResponseHeadersRead, requestStop.Token);
                                        HttpResponseMessage response;
                                        try { response = await sending.WaitAsync(requestStop.Token); }
                                        catch { _ = DisposeLateResponseAsync(sending); throw; }
                                        using (response)
                                        if (response.IsSuccessStatusCode) Interlocked.Increment(ref responses);
                                    }
                                    catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException) { }
                                    try { await Task.Delay(60, loadStop.Token); }
                                    catch (OperationCanceledException) { }
                                }
                            }).ToArray();
                            await Task.Delay(1800);
                        }
                        phase = "disconnect";
                        var plan = Field<QuicPoolPlan?>(view, "_quicPoolPlan");
                        await (Task)Method("DisconnectAsync").Invoke(view, null)!;
                        phase = "load-stop";
                        loadStop.Cancel();
                        loadClient?.CancelPendingRequests();
                        loadClient?.Dispose();
                        await Task.WhenAll(load).WaitAsync(TimeSpan.FromSeconds(4));
                        phase = "resource-check";
                        if (Field<QuicSessionPool?>(view, "_quicPool") is not null ||
                            Field<QuicPoolPlan?>(view, "_quicPoolPlan") is not null || Field<Process?>(view, "_core") is not null)
                            throw new InvalidOperationException("Disconnect retained an owned runtime resource.");
                        if (plan is not null)
                        {
                            phase = "listener-check";
                            // A closed loopback connect can take multiple SYN retries on
                            // Windows. Inspect LISTEN state instead of timing that refusal.
                            if (System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties()
                                .GetActiveTcpListeners().Any(endpoint => endpoint.Port == plan.FrontendPort &&
                                    (System.Net.IPAddress.IsLoopback(endpoint.Address) ||
                                     endpoint.Address.Equals(System.Net.IPAddress.Any))))
                                throw new InvalidOperationException("Disconnect retained the pool listener.");
                        }
                        if (disconnectLoad && !cancel && exitCode == 0)
                        {
                            phase = "load-log-check";
                            if (responses == 0) throw new InvalidOperationException("No live load passed before disconnect.");
                            await Task.Delay(250);
                            using var log = new FileStream(AppPaths.Log, FileMode.Open, FileAccess.Read,
                                FileShare.ReadWrite | FileShare.Delete);
                            log.Position = Math.Min(logOffset, log.Length);
                            using var reader = new StreamReader(log);
                            var text = await reader.ReadToEndAsync();
                            if (text.Contains("privatelink-quic-parallel]: dial tcp 127.0.0.1:", StringComparison.Ordinal))
                                throw new InvalidOperationException("The live disconnect logged a refused local pool connection.");
                        }
                        Console.WriteLine(JsonSerializer.Serialize(new { stage = "gui-disconnect", success = true,
                            poolClosed = true, coreClosed = true, disconnectLoad, completedLoadResponses = responses }));
                    }
                    catch (Exception ex)
                    {
                        exitCode = 1;
                        Console.WriteLine(JsonSerializer.Serialize(new { stage = "gui-disconnect", success = false,
                            phase, errorType = ex.GetType().Name, completedLoadResponses = responses }));
                    }
                    finally
                    {
                        loadStop.Cancel();
                        loadClient?.Dispose();
                        view.Close();
                    }
                }
            };
            Application.Run(view);
        }
        finally { baseProperty.SetValue(null, previousBase); }
        return exitCode;
    }

    private static async Task DisposeLateResponseAsync(Task<HttpResponseMessage> sending)
    {
        try { (await sending.ConfigureAwait(false)).Dispose(); }
        catch { /* A cancelled probe may finish after its bounded observation. */ }
    }

    private static MethodInfo Method(string name) => typeof(MainForm).GetMethod(name, BindingFlags.NonPublic | BindingFlags.Instance)!;
    private static T Field<T>(MainForm form, string name) => (T)typeof(MainForm).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(form)!;
    private static void Set(MainForm form, string name, object? value) =>
        typeof(MainForm).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(form, value);
}
