using System.Diagnostics;
using System.Reflection;
using VpsVpnApp;
using VpsVpnApp.Core;

internal static class QuicPoolUiChecks
{
    internal static void RunOffline()
    {
        var previousBase = FriendPackage.BaseDirectory;
        var baseProperty = typeof(FriendPackage).GetProperty(nameof(FriendPackage.BaseDirectory))!;
        var folder = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "PrivateLink-quic-ui-" + Guid.NewGuid().ToString("N")));
        var data = Path.Combine(folder, "data");
        var preferencePath = Path.Combine(data, "quic-pool-options.json");
        Directory.CreateDirectory(folder);
        try
        {
            // Redirect before constructing a view. All values below are synthetic; neither
            // the installed catalog nor runtime template is read.
            baseProperty.SetValue(null, folder);
            Assert(Path.GetFullPath(AppPaths.Base) == folder && Path.GetFullPath(AppPaths.Data) == data,
                "QUIC UI tests are not isolated from the installation");
            VerifyAutomaticPolicyOnly();
            using (var fresh = new MainForm(initializeRuntime: false)) VerifyNodeControls(fresh);
            Assert(!Directory.Exists(data), "Constructing an offline view created a data directory");
            VerifyOfflineView(preferencePath);
            VerifyDisposal();
            Assert(!File.Exists(Path.Combine(data, "profiles.dpapi")), "QUIC UI tests created a profile catalog");
            Assert(Directory.GetFiles(data).All(path => Path.GetFileName(path) == "quic-pool-options.json"),
                "QUIC UI tests created an unrelated persisted file");
            Console.WriteLine("PASS automatic transport UI: node controls only, no session tiers or preference I/O, cancellation and pool disposal");
        }
        finally
        {
            try { baseProperty.SetValue(null, previousBase); }
            finally
            {
                // Delete only files created by this test, inside its fresh temporary folder.
                foreach (var path in new[] { preferencePath, preferencePath + ".tmp" })
                    if (File.Exists(path)) File.Delete(path);
                if (Directory.Exists(data)) Directory.Delete(data, recursive: false);
                Directory.Delete(folder, recursive: false);
            }
        }
    }

    private static void VerifyAutomaticPolicyOnly()
    {
        Assert(typeof(QuicPoolPreference).GetMethod("Load") is null && typeof(QuicPoolPreference).GetMethod("Save") is null,
            "Manual session preference persistence is still exposed");
        Assert(typeof(MainForm).GetField("_quicSessions", BindingFlags.Instance | BindingFlags.NonPublic) is null &&
            typeof(MainForm).GetField("_quicPoolHint", BindingFlags.Instance | BindingFlags.NonPublic) is null,
            "A hidden session-tier control remains in the form");
        Assert(typeof(MainForm).GetProperty("QuicPoolPreferencePath", BindingFlags.NonPublic | BindingFlags.Static) is null &&
            typeof(MainForm).GetMethod("SaveQuicPoolPreference", BindingFlags.NonPublic | BindingFlags.Instance) is null,
            "The form retained manual preference I/O");
    }

    private static void VerifyOfflineView(string preferencePath)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(preferencePath)!);
        // A historical manual setting must never override the automatic policy.
        foreach (var persisted in new[] { "{\"SessionCount\":1}", "{\"SessionCount\":8}", "malformed" })
        {
            File.WriteAllText(preferencePath, persisted);
            var timestamp = File.GetLastWriteTimeUtc(preferencePath);
            using (var view = new MainForm(initializeRuntime: false))
            {
                VerifyNodeControls(view);
                Assert(Field<int>(view, "_requestedQuicSessions") == QuicPoolPreference.DefaultSessionCount &&
                    (int)Invoke(view, "SelectedQuicSessionCount")! == QuicPoolPreference.DefaultSessionCount,
                    "A historical manual preference overrode the automatic default");
                foreach (var protocol in new[] { "vless", "hysteria2", "tuic" })
                {
                    SetField(view, "_profile", Profile(protocol));
                    Invoke(view, "UpdateConnectionControls", false);
                    VerifyNodeControls(view);
                    Assert(Field<Button>(view, "_connect").Enabled && Field<ComboBox>(view, "_mode").Enabled &&
                        Field<ComboBox>(view, "_profiles").Enabled, "Idle node connection controls changed");
                    foreach (var mode in new[] { 0, 1 })
                    {
                        Field<ComboBox>(view, "_mode").SelectedIndex = mode;
                        VerifyNodeControls(view);
                        Assert((int)Invoke(view, "SelectedQuicSessionCount")! == QuicPoolPreference.DefaultSessionCount,
                            "Changing mode unexpectedly changed the internal automatic policy");
                    }
                    Invoke(view, "UpdateConnectionControls", true);
                    Assert(!Field<ComboBox>(view, "_profiles").Enabled && !Field<ComboBox>(view, "_mode").Enabled,
                        "Busy connection setup can change the node or mode");
                    SetField(view, "_reconnecting", true);
                    Invoke(view, "UpdateConnectionControls", false);
                    Assert(!Field<ComboBox>(view, "_profiles").Enabled && !Field<ComboBox>(view, "_mode").Enabled,
                        "Pending reconnection can change the node or mode");
                    SetField(view, "_reconnecting", false);
                    using var borrowed = Process.GetCurrentProcess();
                    SetField(view, "_core", borrowed);
                    try
                    {
                        Invoke(view, "UpdateConnectionControls", false);
                        Assert(!Field<ComboBox>(view, "_profiles").Enabled && !Field<ComboBox>(view, "_mode").Enabled,
                            "A connected session can change the node or mode");
                    }
                    finally { SetField(view, "_core", null); }
                }
                // Test-only override is a field, with no control, file or production input.
                foreach (var count in new[] { 1, 2, 4, 8 })
                {
                    SetField(view, "_requestedQuicSessions", count);
                    Assert((int)Invoke(view, "SelectedQuicSessionCount")! == count, "The regression harness override was lost");
                }
                VerifyNodeControls(view);
            }
            Assert(File.ReadAllText(preferencePath) == persisted && File.GetLastWriteTimeUtc(preferencePath) == timestamp,
                "An offline view read-normalized or wrote a preference file");
        }
    }

    private static void VerifyNodeControls(MainForm view)
    {
        var controls = Descendants(view).ToArray();
        var combos = controls.OfType<ComboBox>().ToArray();
        Assert(combos.Length == 2 && combos.Contains(Field<ComboBox>(view, "_mode")) &&
            combos.Contains(Field<ComboBox>(view, "_profiles")), "The form has an extra transport tier selector");
        Assert(!controls.Any(control => control.Name.Contains("Quic", StringComparison.OrdinalIgnoreCase) ||
            control.Text.Contains("会话数") || control.Text.Contains("档位") || control.Text.Contains("单连接不叠加") ||
            control.Text.Contains("新 TCP 连接并行")), "A session-tier control, title or explanation remains visible");
    }

    private static IEnumerable<Control> Descendants(Control root) => root.Controls.Cast<Control>()
        .SelectMany(control => new[] { control }.Concat(Descendants(control)));

    private static void VerifyDisposal()
    {
        using var connecting = new CancellationTokenSource();
        using var reconnecting = new CancellationTokenSource();
        using var checking = new CancellationTokenSource();
        var plan = new QuicPoolPlan(23000, [23001, 23002], new string('S', 64));
        var pool = new QuicSessionPool(plan);
        var view = new MainForm(initializeRuntime: false);
        using var borrowed = Process.GetCurrentProcess();
        SetField(view, "_core", borrowed);
        SetField(view, "_ownsCore", false);
        SetField(view, "_wantConnected", true);
        SetField(view, "_connectionWait", connecting);
        SetField(view, "_reconnectWait", reconnecting);
        SetField(view, "_browserCheckWait", checking);
        SetField(view, "_quicPoolPlan", plan);
        SetField(view, "_quicPool", pool);
        try
        {
            // Neither Start nor VerifyMembersAsync is called: this test opens no sockets.
            view.Dispose();
            Assert(connecting.IsCancellationRequested && reconnecting.IsCancellationRequested && checking.IsCancellationRequested,
                "Disposal did not cancel pending connection work");
            Assert(Field<object?>(view, "_quicPool") is null && Field<object?>(view, "_quicPoolPlan") is null,
                "Disposal retained the old pool or plan");
            Assert(!Field<bool>(view, "_wantConnected") && !borrowed.HasExited,
                "Disposal retained connection intent or affected a borrowed process");
            try { pool.Start(); throw new InvalidOperationException("The disposed view left a usable pool"); }
            catch (ObjectDisposedException) { }
        }
        finally { view.Dispose(); pool.Dispose(); }
    }

    private static NodeProfile Profile(string protocol) => new("synthetic-ui", "203.0.113.42", 443,
        Guid.Empty.ToString(), "example.com", "", "", Protocol: protocol, Password: "synthetic-only");

    private static T Field<T>(MainForm view, string name) =>
        (T)typeof(MainForm).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(view)!;

    private static void SetField(MainForm view, string name, object? value) =>
        typeof(MainForm).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(view, value);

    private static object? Invoke(MainForm view, string name, params object?[] args)
    {
        var property = typeof(MainForm).GetProperty(name, BindingFlags.Instance | BindingFlags.NonPublic);
        return property is not null ? property.GetValue(view)
            : typeof(MainForm).GetMethod(name, BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(view, args);
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
