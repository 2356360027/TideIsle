using System.Diagnostics;
using System.Net.Http;
using System.Net;
using Microsoft.Win32;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Security.Principal;
using System.Net.Sockets;
using System.Net.NetworkInformation;
using VpsVpnApp.Core;

namespace VpsVpnApp;

internal static class Program
{
    internal static bool OtherClientRunning()
    {
        var clients = Process.GetProcessesByName("PrivateLink").Concat(Process.GetProcessesByName("TideIsle")).ToArray();
        try { return clients.Any(p => p.Id != Environment.ProcessId); }
        finally { foreach (var client in clients) client.Dispose(); }
    }

    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length == 1 && args[0] == "--offline-self-check")
        {
            try
            {
                var dir = Directory.CreateTempSubdirectory("PrivateLink-Verify-");
                try
                {
                    if (SetupRuntime.Ensure(dir.FullName) != 2 || SetupRuntime.Ensure(dir.FullName) != 0) return 2;
                    if (!SetupRuntime.Script("bootstrap").Contains("--preflight") || !SetupRuntime.Script("hy2").Contains("privatelink-hy2")) return 3;
                    using var ssh = new Renci.SshNet.SshClient("127.0.0.1", "offline", "unused");
                    return ssh.IsConnected ? 4 : 0;
                }
                finally
                {
                    foreach (var item in SetupRuntime.Components) File.Delete(Path.Combine(dir.FullName, "runtime", item.File));
                    Directory.Delete(Path.Combine(dir.FullName, "runtime"));
                    dir.Delete();
                }
            }
            catch { return 5; }
        }
        if (args.Length > 0 && args[0] == "--import-node")
            return NodeImporterCli.Run(args[1..]);
        ApplicationConfiguration.Initialize();
        var selfTest = FriendPackage.IsEnabled && args.Contains("--package-self-test");
        try
        {
            if (FriendPackage.IsEnabled && !selfTest && FriendPackage.RelaunchElevatedIfRequired()) return 0;
            using var package = FriendPackage.Prepare(selfTest);
            if (selfTest)
            {
                using var view = new MainForm(initializeRuntime: false);
                view.VerifyPackagedStartup();
                Console.WriteLine("PASS self-contained package, extraction, fresh node import, connection button and both core configurations");
                Console.WriteLine("Package test directory: " + AppPaths.Base);
                return 0;
            }
            // A TUN elevation hand-off only restores the selected row. Arguments never start a connection.
            var restoreRow = -1;
            if (args.Length == 3 && args[0] == "--return-to-tun" &&
                int.TryParse(args[1], out var parentId) && int.TryParse(args[2], out var row))
            {
                try
                {
                    using var parent = Process.GetProcessById(parentId);
                    if ((parent.ProcessName is "PrivateLink" or "TideIsle") && parent.Id != Environment.ProcessId)
                        parent.WaitForExit(8000);
                }
                catch (ArgumentException) { }
                catch (System.ComponentModel.Win32Exception) { }
                restoreRow = row;
            }
            using var instance = FriendPackage.IsEnabled ? null : SingleInstance.Acquire(SingleInstance.KeyFor(AppPaths.Base));
            if (!FriendPackage.IsEnabled && instance is null) return 0;
            if (OtherClientRunning())
            {
                MessageBox.Show("检测到其他汐屿或 PrivateLink 客户端。请先从托盘退出旧版，再启动新版。当前网络设置未更改。", "汐屿 TideIsle");
                return 0;
            }
            var form = new MainForm();
            if (restoreRow >= 0) form.RestoreSelection(restoreRow);
            instance?.OnShowRequested(form.ShowFromAnotherLaunch);
            Application.Run(form);
            return 0;
        }
        catch (Exception ex)
        {
            if (selfTest) Console.Error.WriteLine("Package self-test failed: " + ex.GetType().Name);
            else MessageBox.Show("启动失败：" + ex.Message, "汐屿 TideIsle", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}

internal sealed partial class MainForm : Form
{
    private const string InternetSettingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int LogViewLines = 500;
    private readonly string _runtime;
    private readonly Label _state = new();
    private readonly Label _ip = new();
    private readonly Label _lastChecked = new();
    private readonly TextBox _log = new();
    private readonly Button _connect = new();
    private readonly Button _disconnect = new();
    private readonly Button _copyIp = new();
    private readonly Button _openLog = new();
    private readonly CheckBox _smartRouting = new();
    private static string RoutingFile => Path.Combine(AppPaths.Data,"route-mode.txt");
    private string RoutingSummary => _smartRouting.Checked ? "国内直连 · 海外走 VPN" : "公网走 VPN · 局域网直连";
    private readonly ComboBox _mode = new();
    private readonly ComboBox _profiles = new();
    private readonly Button _importProfile = new();
    private readonly Button _exportProfile = new();
    private readonly Label _modeHint = new();
    private readonly Label _latency = new();
    private bool _edgeConsent;
    private readonly CheckBox _launchEdgeAfterConnect = new();
    private readonly Button _check = new();
    private readonly Button _edge = new();
    private string? _verifiedExitIp;
    private string? _verifiedIpv6Exit;
    private string? _expectedIpv6Exit;
    private IReadOnlyList<BrowserCompatibilityResult>? _browserCompatibility;
    private CancellationTokenSource? _browserCheckWait;
    private readonly System.Windows.Forms.Timer _healthTimer = new() { Interval = 30000 };
    private Process? _core;
    private bool _ownsCore;
    private bool _closing;
    private bool _proxyChanged;
    private int _previousProxyEnabled;
    private string? _previousProxyServer;
    private string? _previousProxyOverride;
    private NodeProfile? _profile;
    private NodeProfile? _sessionProfile;
    private NotifyIcon? _tray;
    private bool _allowClose;
    // 系统代理模式通过 mixed 入站检查；TUN 模式必须使用系统默认路径检查，
    // 这样才能验证全局路由确实已由 TUN 接管，而不是仅验证本地代理可用。
    private readonly HttpClient _proxyHttp = CreateHttpClient(useProxy: true);
    private readonly HttpClient _directHttp = CreateHttpClient(useProxy: false);
    private readonly SemaphoreSlim _operationGate = new(1, 1);
    private bool _wantConnected;
    private bool _establishing;
    private readonly CoreRestartPolicy _restarts = new();
    // Between the core's unexpected exit and the end of RecoverCoreAsync: 断开 stays available
    // and cancels the wait before the next attempt.
    private bool _reconnecting;
    private CancellationTokenSource? _reconnectWait;
    private CancellationTokenSource? _connectionWait;
    private CancellationTokenSource? _healthWait;
    private readonly Recovery _recovery = new();
    private int _failedChecks => _recovery.Failures;
    private int _nextIpEndpoint;
    private int _nextIpv6Endpoint;
    private int _logViewLines;
    private MuxControl? _muxControl;
    private MuxPoolSwitcher? _poolSwitcher;
    private QuicPoolPlan? _quicPoolPlan;
    private QuicSessionPool? _quicPool;
    // Automatic production policy. Regression harnesses may override before connecting;
    // there is no UI or persisted preference for transport implementation details.
    internal int _requestedQuicSessions = QuicPoolPreference.DefaultSessionCount;
    private CoreLogCondenser? _coreLog;
    // About 5 minutes of 30-second checks per "链路统计" line; a null entry is a check that
    // measured no tunnel first byte, or got no ping reply from the VPS.
    private const int SummaryChecks = 10;
    private readonly List<long?> _tunnelSamples = new();
    private readonly List<long?> _nodeSamples = new();
    private static readonly string[] IpCheckEndpoints = [
        "https://api.ipify.org",
        "https://v4.ident.me",
        "https://ipv4.icanhazip.com",
        "https://checkip.amazonaws.com"
    ];
    private static readonly string[] Ipv6CheckEndpoints = [
        "https://api6.ipify.org",
        "https://ipv6.icanhazip.com",
        "https://v6.ident.me"
    ];
    private string ExpectedIp => _sessionProfile?.Server ?? _profile?.Server ?? string.Empty;

    public MainForm() : this(initializeRuntime: true) { }

    // Layout tests construct the real view without touching profiles, the tray or networking.
    internal MainForm(bool initializeRuntime)
    {
        _runtime = Path.Combine(AppPaths.Base, "runtime");
        InitializeLayout();
        _mode.SelectedIndexChanged += (_, _) =>
        {
            if (_mode.Enabled) UpdateModeHint();
            if (!_establishing && !_reconnecting && !IsCoreRunning() && _profile != null)
            {
                _retryHint = null;
                _state.Text = "●  未连接";
                _state.ForeColor = Color.FromArgb(232,245,248);
                _lastChecked.Text = "准备就绪";
                UpdateConnectionControls();
            }
        };
        if (!initializeRuntime) return;

        _connect.Click += async (_, _) => await ConnectFromUserAsync();
        _disconnect.Click += async (_, _) => await DisconnectAsync();
        _check.Click += async (_, _) => await CheckConnectionAsync(checkBrowser: true);
        _copyIp.Click += (_, _) => CopyIp();
        _openLog.Click += (_, _) => ShowJournal();
        WireGuidance();
        _exportProfile.Click += (_, _) => ManageNode();
        _edge.Click += (_, _) => LaunchEdge();
        _profiles.SelectedIndexChanged += (_, _) => ProfileChanged();

        LoadProfiles();
        UpdateConnectionControls();
        FormClosing += (_, e) =>
        {
            // Only the window's close button hides to the tray. Cancelling a Windows shutdown or a
            // Task Manager "End task" would leave the system proxy pointing at a dead core. Without
            // a tray icon the button exits, since a hidden window could not be reopened.
            if (!_allowClose && e.CloseReason == CloseReason.UserClosing && _tray is not null &&
                KeepInTray(_establishing,_reconnecting,IsCoreRunning())) { e.Cancel = true; HideToTray(); return; }
            _wantConnected = false;
            _closing = true;
            _healthWait?.Cancel();
            _connectionWait?.Cancel();
            _healthTimer.Stop();
            _browserCheckWait?.Cancel();
            StopCore();
            RestoreSystemProxy();
            _tray?.Dispose();
        };
        Resize += (_, _) => { if (WindowState == FormWindowState.Minimized) HideToTray(); };
        _healthTimer.Tick += async (_, _) => await CheckAsync();
        InitializeTray();
        Log($"欢迎使用（构建 {AppInfo.Build}）。连接前会检查运行文件和配置；连接后每 30 秒自动复核出口 IP。");
        RecoverSystemProxy();
        _healthTimer.Start();
        _ = CheckAsync();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _closing = true;
            _wantConnected = false;
            _healthWait?.Cancel();
            _connectionWait?.Cancel();
            _reconnectWait?.Cancel();
            _browserCheckWait?.Cancel();
            _healthTimer.Stop();
            // Offline views can contain a borrowed Process in state tests; never end it.
            if (_ownsCore) { StopCore(); RestoreSystemProxy(); }
            else { _sampling?.Cancel(); StopQuicPool(); }
        }
        base.Dispose(disposing);
    }

    private void LoadProfiles()
    {
        var profiles = ProfileStore.LoadAll().ToList();
        if (profiles.Count == 0 && !File.Exists(Path.Combine(AppPaths.Data, "profiles.dpapi")))
        {
            try
            {
                var source = Path.Combine(AppPaths.Base, "runtime", "client-tun.json");
                if (File.Exists(source))
                {
                    var imported = NodeProfile.ImportSingBox(File.ReadAllText(source));
                    ProfileStore.Upsert(imported);
                    profiles.Add(imported);
                }
            }
            catch (Exception ex) { LogBootstrap("节点档案初始化失败：" + ex.Message); }
        }
        _catalogBlocked = profiles.Count == 0 && File.Exists(Path.Combine(AppPaths.Data, "profiles.dpapi"));
        _profile = null;
        _profiles.Items.Clear();
        foreach (var profile in profiles) _profiles.Items.Add(profile);
        if (_profiles.Items.Count > 0) _profiles.SelectedIndex = 0;
        _profile = _profiles.SelectedItem as NodeProfile;
    }

    private static void LogBootstrap(string message)
    {
        try { LogFile.Append(AppPaths.Log, Journal.Line(message)); } catch { }
    }

    private void ProfileChanged()
    {
        if (_profiles.SelectedItem is NodeProfile profile)
        {
            _profile = profile;
            _retryHint = null;
            _state.Text = "●  未连接";
            _state.ForeColor = Color.FromArgb(232,245,248);
            _lastChecked.Text = "准备就绪";
            _sessionProfile = null;
            SetExitIp(null);
            Log($"已选择 {profile.ProtocolDisplayName} 节点。");
        }
        UpdateConnectionControls();
    }

    private void ImportProfile(bool paste)
    {
        try
        {
            string content;
            if (paste)
            {
                content = Clipboard.GetText().Trim();
                if (!IsShareLink(content) && !content.StartsWith("{"))
                {
                    MessageBox.Show(this, "没有找到节点链接。请先复制完整的节点链接，或点击“选择文件”。", "请先复制链接");
                    return;
                }
            }
            else
            {
                using var dialog = new OpenFileDialog { Filter = "节点配置 (*.json;*.txt)|*.json;*.txt|所有文件 (*.*)|*.*", Title = "导入 sing-box、VLESS、Hysteria2 或 TUIC 节点" };
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                if (new FileInfo(dialog.FileName).Length > 4194304) throw new InvalidDataException();
                content = File.ReadAllText(dialog.FileName).Trim();
            }
            if (content.Length > 4194304) throw new InvalidDataException();
            var nodes = NodeImporterCli.ParseProfiles(content);
            if (nodes.Count is < 1 or > 16) throw new InvalidDataException();
            foreach (var node in nodes) node.Validate();
            ShowSetup(nodes.DistinctBy(n => n.ToShareUri().Split('#')[0]).ToArray());
        }
        catch (System.Runtime.InteropServices.ExternalException)
        {
            MessageBox.Show(this,"剪贴板正被占用，请重新复制链接后再试，或直接选择配置文件。","无法粘贴");
        }
        catch (Exception ex)
        {
            var hint = ex is IOException or UnauthorizedAccessException ? "无法读写文件。请检查文件位置和目录权限。"
                : "请检查链接是否完整，或选择有效的 sing-box 配置。旧节点不会被删除。";
            MessageBox.Show(this, hint, "未能添加节点", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private static bool IsShareLink(string value) =>
        value.StartsWith("vless://", StringComparison.OrdinalIgnoreCase) ||
        value.StartsWith("hysteria2://", StringComparison.OrdinalIgnoreCase) ||
        value.StartsWith("tuic://", StringComparison.OrdinalIgnoreCase);

    private void ExportProfile()
    {
        if (_profile is null) { MessageBox.Show(this, "当前没有可导出的节点档案。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
        if (MessageBox.Show(this, "分享链接包含登录凭据。拿到链接的人可以使用你的服务器，剪贴板历史也可能保留它。确定复制吗？",
            "分享节点", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        try { Clipboard.SetText(_profile.ToShareUri()); }
        catch { MessageBox.Show(this, "复制失败，请稍后再试。"); return; }
        MessageBox.Show(this, "已复制节点链接。请只发给信任的人。", "已复制");
        Log($"已复制当前节点的 {_profile.ProtocolDisplayName} 分享链接。");
    }

    private void InitializeTray()
    {
        try
        {
            var icon = AppIcon.Load(Path.Combine(AppPaths.Base, "PrivateLink.ico"));
            Icon = icon;
            _tray = new NotifyIcon { Text = "汐屿 TideIsle", Visible = true, Icon = icon };
            var menu = new ContextMenuStrip();
            menu.Items.Add("显示窗口", null, (_, _) => ShowFromTray());
            _trayStart = menu.Items.Add("连接 VPN", null, async (_, _) => await ConnectFromUserAsync());
            _trayStop = menu.Items.Add("断开", null, async (_, _) => await DisconnectAsync());
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("退出", null, (_, _) => RequestExit());
            UpdateConnectionControls();
            _tray.ContextMenuStrip = menu;
            _tray.DoubleClick += (_, _) => ShowFromTray();
        }
        catch (Exception ex) { Log("系统托盘初始化失败：" + ex.Message); }
    }

    internal static bool KeepInTray(bool establishing,bool reconnecting,bool running) => establishing || reconnecting || running;

    private void HideToTray()
    {
        // Hidden without a tray icon, the window could be neither reopened nor exited.
        if (_tray is null) return;
        Hide();
        _tray.ShowBalloonTip(1800, "汐屿 TideIsle", "窗口已隐藏。双击托盘图标返回，右键可断开或退出。", ToolTipIcon.Info);
    }

    private void ShowFromTray() { Show(); WindowState = FormWindowState.Normal; Activate(); }

    // SingleInstance: the app was launched again while this copy runs.
    internal void ShowFromAnotherLaunch()
    {
        try { if (IsHandleCreated && !IsDisposed) BeginInvoke(ShowFromTray); }
        catch (InvalidOperationException) { /* closing */ }
    }

    private void Log(string text)
    {
        // sing-box emits terminal colour codes; a WinForms text box cannot render them.
        var line = Journal.Line(CoreLogCondenser.StripAnsi(text));
        // Written by the calling thread (core output, pool switcher), not queued behind the window.
        try { LogFile.Append(AppPaths.Log, line); } catch { _logWriteFailed = true; }
        if (!InvokeRequired) { ShowLogLine(line); return; }
        try { BeginInvoke(() => ShowLogLine(line)); }
        catch (InvalidOperationException) { /* window closed; the file has the line */ }
    }

    private void ShowLogLine(string line)
    {
        _log.AppendText(line);
        if (_logWriteFailed) _openLog.Text = "写入失败 · 日志管理";
        // A flood of core errors must not make the window sluggish; the file keeps the full history.
        if (++_logViewLines > LogViewLines * 2)
        {
            _log.Lines = _log.Lines[^(LogViewLines + 1)..];
            _logViewLines = LogViewLines;
            _log.SelectionStart = _log.TextLength;
            _log.ScrollToCaret();
        }
    }

    internal void RestoreSelection(int index)
    {
        if (index >= _profiles.Items.Count || index < 0) return;
        _profiles.SelectedIndex = index;
        _guide.Text = "已重新打开。确认节点后点击“一键连接”。";
        _connect.Focus();
    }

    private async Task ConnectFromUserAsync()
    {
        if (_setupOpen || !_connect.Enabled || _establishing || _reconnecting || _closing) return;
        if (!IsProxyMode() && !IsAdministrator())
        {
            if (MessageBox.Show(this,
                "整台电脑模式需要管理员权限。是否重新打开应用？请使用同一个 Windows 账户，重新打开后点击“一键连接”。\n\n不想提升权限时，可以选择仅支持系统代理的应用。",
                "启用整台电脑模式", MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK) return;
            try
            {
                var exe = Environment.ProcessPath;
                if (exe == null || Path.GetFileNameWithoutExtension(exe).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
                    throw new IOException();
                using var child = Process.Start(new ProcessStartInfo(exe,
                    $"--return-to-tun {Environment.ProcessId} {_profiles.SelectedIndex}") { UseShellExecute = true, Verb = "runas" });
                if (child == null) throw new IOException();
                _allowClose = true;
                Close();
            }
            catch { _guide.Text = "未获得管理员权限。可以重试，或选择仅支持系统代理的应用。"; }
            return;
        }
        _retryHint = null;
        _wantConnected = true;
        _restarts.Reset();
        await ConnectAsync();
    }

    // True once connected. A failed reconnect attempt (reconnectAttempt > 0, from
    // RecoverCoreAsync) keeps the tunnel wanted and the system proxy in place, so proxy-mode apps
    // fail rather than go direct between attempts; RecoverCoreAsync decides when to give up.
    private async Task<bool> ConnectAsync(int reconnectAttempt = 0)
    {
        await _operationGate.WaitAsync();
        using var pending = new CancellationTokenSource();
        _connectionWait = pending;
        var cancellationToken = pending.Token;
        try
        {
            _establishing = true;
            if (_closing || !_wantConnected) return false;
            if (IsCoreRunning()) return true;
            if (Program.OtherClientRunning()) throw new InvalidOperationException("请先退出另一份 PrivateLink 或汐屿。");
            UpdateConnectionControls(busy: true);
            SetExitIp(null);
            _lastChecked.Text = reconnectAttempt > 0
                ? $"第 {reconnectAttempt}/{CoreRestartPolicy.Delays.Length} 次自动重连"
                : "正在建立隧道并检查出口";
            _state.Text = "●  正在连接…";
            _state.ForeColor = Color.FromArgb(255, 204, 112);
            if (!IsProxyMode() && !IsAdministrator())
                throw new InvalidOperationException("TUN 全局模式需要以管理员身份运行，请右键程序选择“以管理员身份运行”。");
            if (_profile is null) throw new InvalidOperationException("请先导入或选择一个节点档案。");
            // Fail in a second with the reason, not after 30 s on a DNS error; see TunConflict.
            if (!IsProxyMode() && TunConflict.FindActive() is { } otherTunnel)
                throw new InvalidOperationException(TunConflict.Describe(otherTunnel));
            _lastChecked.Text = "正在验证本机环境";
            await Task.Run(() => SetupRuntime.Ensure(AppPaths.Base), cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            var exe = Path.Combine(_runtime, "sing-box.exe"); var wintun = Path.Combine(_runtime, "wintun.dll");
            if (!File.Exists(exe) || !File.Exists(wintun)) throw new FileNotFoundException("runtime 文件不完整，请保留整个程序文件夹。");
            await StopOtherCoreProcessesAsync();
            Exception? last = null;
            var candidates = await TransportCandidatesAsync(_profile, cancellationToken);
            for (var index = 0; index < candidates.Count; index++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var node = candidates[index];
                _sessionProfile = node;
                try
                {
                    var cfg = PrepareRuntimeConfigCore(enableIpv6: false);
                    if (!File.Exists(cfg)) throw new FileNotFoundException("runtime 文件不完整，请保留整个程序文件夹。");
                    ValidateRuntimeConfig(cfg);
                    _lastChecked.Text = $"正在预检 {DescribeTransport(node)} · 尚未接管网络";
                    Log($"正在验证节点 {node.Server}:{node.Port}（{DescribeTransport(node)}），预检通过后再接管网络。");
                    var preflight = await OutboundPreflight.VerifyAsync(exe, JsonNode.Parse(File.ReadAllText(cfg))!.AsObject(), node, cancellationToken);
                    cancellationToken.ThrowIfCancellationRequested();
                    var dualStack = preflight.Ipv6Exit is not null;
                    var blockIpv6Leak = !IsProxyMode() && !dualStack && HasLocalGlobalIpv6();
                    _expectedIpv6Exit = preflight.Ipv6Exit;
                    if (dualStack || blockIpv6Leak)
                    {
                        cfg = PrepareRuntimeConfigCore(enableIpv6: dualStack, blockIpv6Leak: blockIpv6Leak);
                        ValidateRuntimeConfig(cfg);
                    }
                    if (!IsCoreRunning())
                    {
                        var result = await RunCoreAsync(cancellationToken, "check", "-c", cfg); if (result.code != 0) throw new InvalidOperationException("配置检查失败：" + result.text);
                        StartQuicPool();
                        _core = Process.Start(new ProcessStartInfo(exe, $"run -c \"{cfg}\"") { WorkingDirectory = _runtime, UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true });
                        if (_core is null) throw new InvalidOperationException("无法启动 VPN 核心。");
                        var coreLog = _coreLog = new CoreLogCondenser(Log, nodeEndpoint: $"{node.Server}:{node.Port}");
                        var core = _core;
                        core.ErrorDataReceived += (_, e) =>
                        {
                            if (e.Data is { } line && ReferenceEquals(coreLog, _coreLog)) coreLog.Add(line);
                        };
                        core.BeginErrorReadLine();
                        core.Exited += (_, _) =>
                        {
                            if (_closing || IsDisposed) return;
                            try
                            {
                                // A core stopped on purpose or already replaced is not recovered.
                                BeginInvoke(() => { if (ReferenceEquals(core, _core) && _ownsCore) _ = RecoverCoreAsync(); });
                            }
                            catch (InvalidOperationException) { /* window closed */ }
                        };
                        core.EnableRaisingEvents = true;
                        _ownsCore = true;
                        await CoreReadiness.WaitAsync(IsCoreRunning, IsProxyMode() ? ConnectionMode.Proxy : ConnectionMode.Tun,
                            cancellationToken: cancellationToken, expectIpv6: dualStack || blockIpv6Leak);
                        if (!IsCoreRunning()) throw new InvalidOperationException("VPN 核心启动后立即退出，请检查运行记录。");
                    }
                    cancellationToken.ThrowIfCancellationRequested();
                    if (_quicPool is { } quicPool && _quicPoolPlan is { } quicPlan)
                    {
                        _lastChecked.Text = "正在逐一验证 QUIC 会话出口";
                        var ready = await quicPool.VerifyMembersAsync(ExpectedIp, cancellationToken);
                        cancellationToken.ThrowIfCancellationRequested();
                        if (!ReferenceEquals(quicPool, _quicPool) || !ReferenceEquals(quicPlan, _quicPoolPlan))
                            throw new InvalidOperationException("QUIC 会话已被替换，请重新连接。");
                        if (ready < 1) throw new InvalidOperationException("QUIC 主会话未通过出口校验。");
                        Log(ready < quicPlan.SessionCount
                            ? "部分连接通道不可用，已自动调整节点连接方案。"
                            : "节点连接已自动优化并通过出口校验。");
                    }
                    if (IsProxyMode()) ApplySystemProxy();
                    else DisableSystemProxyForTun();
                    // Flush stale pre-VPN OS DNS entries (e.g. China Bing 202.89.233.x or GFW-poisoned
                    // IPs) so apps immediately obtain fresh FakeIP / encrypted DNS answers via the tunnel.
                    FlushWindowsDnsCache();
                    var ipv4Task = GetExitIpAsync(true, cancellationToken, 1);
                    var ipv6Task = dualStack ? GetIpv6ExitAsync(true, cancellationToken, 2) : Task.FromResult("");
                    await Task.WhenAll(ipv4Task, ipv6Task);
                    var ip = await ipv4Task;
                    if (ip != ExpectedIp) throw new InvalidOperationException($"出口 IP 校验失败：{ip}（期望 {ExpectedIp}）");
                    if (dualStack)
                    {
                        var ipv6 = await ipv6Task;
                        if (!OutboundPreflight.SameIpv6Network64(ipv6, preflight.Ipv6Exit))
                            throw new InvalidOperationException($"IPv6 出口校验失败：{ipv6}（期望与 {preflight.Ipv6Exit} 属同一 /64 前缀）");
                        _verifiedIpv6Exit = ipv6;
                    }
                    var initial = await MeasureLatencyAsync(true, cancellationToken);
                    _latency.Text = "链路延迟  ·  " + initial.Text;
                    RecordLinkSample(initial.TunnelMs, initial.NodeMs);
                    cancellationToken.ThrowIfCancellationRequested();
                    if (!IsCoreRunning()) throw new InvalidOperationException("VPN 核心在连接检查期间退出。");
                    _state.Text = "●  已连接";
                    _state.ForeColor = Color.FromArgb(152,240,212);
                    SetExitIp(ip);
                    _lastChecked.Text = "最近检查  ·  " + DateTime.Now.ToString("HH:mm:ss");
                    var transport = node.IsTuic ? $"{node.Port}/TUIC（QUIC/UDP，BBR）" : node.IsHysteria2
                        ? node.HasPortHopping ? $"Hysteria2（UDP 端口跳跃 {node.HopPorts}）" : $"{node.Port}/Hysteria2"
                        : node.Multiplex
                            ? $"{node.Port}/{NetworkTuning.MultiplexProtocol} 连接复用（变慢时自动换用新的一组连接）"
                            : $"{node.Port}/Vision";
                    if (reconnectAttempt > 0) Log($"第 {reconnectAttempt} 次自动重连成功。");
                    var exitSummary = _verifiedIpv6Exit is null ? ip : $"{ip} / {_verifiedIpv6Exit}";
                    var stackLabel = dualStack ? "IPv4/IPv6 双栈" : blockIpv6Leak ? "仅 IPv4 · 已拦截 IPv6 旁路" : "仅 IPv4";
                    Log($"已连接。出口 IP：{exitSummary}，模式：{(_mode.SelectedIndex == 0 ? "TUN 全局" : "系统代理")}（{stackLabel}），传输：{transport}，{RoutingSummary}。");
                    _tunnelSamples.Clear();
                    _nodeSamples.Clear();
                    StartPoolSwitcher();
                    _ = StartTrafficAsync();
                    await CheckBrowserCompatibilityAsync();
                    cancellationToken.ThrowIfCancellationRequested();
                    if (!IsCoreRunning()) throw new InvalidOperationException("VPN 核心在网站检查期间退出。");
                    last = null;
                    if (_launchEdgeAfterConnect.Checked && reconnectAttempt == 0) LaunchEdge();
                    break;
                }
                catch (Exception ex)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    last = await WithCoreExitReasonAsync(ex);
                    StopCore();
                    if (index + 1 < candidates.Count)
                    {
                        Log($"{DescribeTransport(node)} 入口未通过校验，回退 {DescribeTransport(candidates[index + 1])}：" + last.Message);
                        continue;
                    }
                    throw last;
                }
            }
            if (last is not null) throw last;
            return true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _sessionProfile = null;
            _wantConnected = false;
            StopCore();
            RestoreSystemProxy();
            if (_closing || IsDisposed) return false;
            SetExitIp(null);
            _state.Text = "●  未连接";
            _state.ForeColor = Color.FromArgb(232,245,248);
            _lastChecked.Text = "连接已取消";
            Log("连接已取消，网络设置已恢复。");
            return false;
        }
        catch (Exception ex)
        {
            _sessionProfile = null;
            StopCore();
            if (_closing || IsDisposed)
            {
                _wantConnected = false;
                RestoreSystemProxy();
                return false;
            }
            if (reconnectAttempt > 0)
            {
                Log($"第 {reconnectAttempt} 次自动重连失败：{ex.Message}");
                _state.Text = "●  正在重连…";
                SetExitIp(null);
                return false;
            }
            _wantConnected = false;
            Log("连接失败：" + ex.Message);
            RestoreSystemProxy();
            _state.Text = "●  连接失败";
            _state.ForeColor = Color.FromArgb(255, 125, 138);
            SetExitIp(null);
            _retryHint = FailureHelp(ex);
            _lastChecked.Text = "请查看上方提示";
            return false;
        }
        finally
        {
            if (ReferenceEquals(_connectionWait, pending)) _connectionWait = null;
            _establishing = false;
            if (!_closing && !IsDisposed) UpdateConnectionControls();
            _operationGate.Release();
        }
    }

    // A core that exited during setup says why on stderr. The process used to be released before
    // that was read, and on 2026-09-18 "启动后立即退出" was all the log had.
    private async Task<Exception> WithCoreExitReasonAsync(Exception ex) =>
        await CoreExitReasonAsync() is { } reason ? new InvalidOperationException($"{ex.Message}（{reason}）", ex) : ex;

    // Null while the core runs; otherwise waits briefly for its last output to be read.
    private async Task<string?> CoreExitReasonAsync()
    {
        if (_core is not { HasExited: true } core) return null;
        var said = _coreLog;
        int exitCode;
        try
        {
            using (var drained = new CancellationTokenSource(TimeSpan.FromSeconds(2)))
            {
                try { await core.WaitForExitAsync(drained.Token); }
                catch (OperationCanceledException) { }
            }
            exitCode = core.ExitCode;
        }
        // 断开 released the process during the wait.
        catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException) { return null; }
        // Process.Kill ends a process with exit code -1.
        var code = exitCode == -1 ? "核心被其他程序结束" : $"核心退出码 {exitCode}";
        return said?.ExitReason is { } fatal ? $"{code}：{fatal}" : code;
    }

    private async Task<IReadOnlyList<NodeProfile>> TransportCandidatesAsync(NodeProfile profile, CancellationToken cancellationToken)
    {
        var muxReachable = profile.IsVless && !profile.Multiplex &&
            await NetworkTuning.PortReachableAsync(profile.Server, NetworkTuning.MultiplexPort,
                TimeSpan.FromMilliseconds(800), cancellationToken);
        if (muxReachable)
        {
            Log($"检测到 {NetworkTuning.MultiplexPort} 可连接，将先预检 {NetworkTuning.MultiplexProtocol}；失败时尝试同节点的其他已存协议。");
        }
        return TransportCandidatePolicy.Build(profile, ProfileStore.LoadAll(), muxReachable);
    }
    private static string DescribeTransport(NodeProfile node) =>
        node.IsTuic ? $"{node.Port}/TUIC（QUIC/UDP，BBR）"
        : node.IsHysteria2 ? node.HasPortHopping ? "Hysteria2 端口跳跃" : "Hysteria2 固定端口"
        : node.Multiplex ? $"{node.Port}/{NetworkTuning.MultiplexProtocol}" : $"{node.Port}/Vision";
    private async Task DisconnectAsync()
    {
        _wantConnected = false;
        _healthWait?.Cancel();
        _connectionWait?.Cancel();
        _reconnectWait?.Cancel();
        _browserCheckWait?.Cancel();
        await _operationGate.WaitAsync();
        try
        {
            if (_closing) return;
            _wantConnected = false;
            _restarts.Reset();
            _sessionProfile = null;
            UpdateConnectionControls(busy: true);
            StopCore(); RestoreSystemProxy(); FlushWindowsDnsCache(); _state.Text = "●  未连接"; _state.ForeColor = Color.FromArgb(232,245,248); SetExitIp(null); _lastChecked.Text = "尚未检查网络"; Log("VPN 已断开，系统路由和代理设置已恢复。");
        }
        finally { UpdateConnectionControls(); _operationGate.Release(); }
    }
    private Task CheckAsync() => CheckConnectionAsync(checkBrowser: false);

    private async Task CheckConnectionAsync(bool checkBrowser)
    {
        // 连接、手动检查和定时检查不能并发。并发检查会在连接失败后拿到过期结果，
        // 误报“出口异常”并覆盖真正的失败原因。
        if (!await _operationGate.WaitAsync(0)) return;
        try
        {
            if (_closing || !IsCoreRunning())
            {
                _recovery.Reset();
                // Keep an actionable failure message until the next user operation.
                if (!_closing) SetExitIp(null);
                return;
            }
            _check.Enabled = false;
            _check.Text = "检查中…";
            using var health = new CancellationTokenSource(TimeSpan.FromSeconds(22));
            _healthWait = health;
            try
            {
                var ip = await GetExitIpAsync(false, health.Token, 1); _lastChecked.Text = "最近检查  ·  " + DateTime.Now.ToString("HH:mm:ss");
                if (ip != ExpectedIp)
                {
                    Log($"检测到出口 IP 异常：{ip}，已执行故障断开以避免流量泄漏。"); StopCore(); RestoreSystemProxy(); SetExitIp(null); _state.Text = "●  出口异常"; _state.ForeColor = Color.FromArgb(255, 125, 138); _lastChecked.Text = "已安全断开，请查看活动记录"; return;
                }
                if (_expectedIpv6Exit is { } expectedIpv6)
                {
                    var ipv6 = await GetIpv6ExitAsync(false, health.Token, 1);
                    if (!OutboundPreflight.SameIpv6Network64(ipv6, expectedIpv6))
                    {
                        Log($"检测到 IPv6 出口异常：{ipv6}，已执行故障断开以避免流量泄漏。"); StopCore(); RestoreSystemProxy(); SetExitIp(null); _state.Text = "●  出口异常"; _state.ForeColor = Color.FromArgb(255, 125, 138); _lastChecked.Text = "已安全断开，请查看活动记录"; return;
                    }
                    _verifiedIpv6Exit = ipv6;
                }
                SetExitIp(ip);
                _healthTimer.Interval = 30000;
                if (_failedChecks > 0)
                {
                    Log($"出口检测已恢复：此前连续失败 {_failedChecks} 次，约 {(Environment.TickCount64 - _recovery.FirstTick)/1000d:F0} 秒。");
                    _recovery.Reset();
                }
                UpdateConnectedState();
                (string Text,long? TunnelMs,long? NodeMs) latency;
                try { latency = await MeasureLatencyAsync(false, health.Token); }
                catch (Exception) { latency=("暂未测得",null,null); }
                if (_closing || !IsCoreRunning() || !_wantConnected) return;
                _latency.Text = "链路延迟  ·  " + latency.Text;
                RecordLinkSample(latency.TunnelMs, latency.NodeMs);
                if (checkBrowser) await CheckBrowserCompatibilityAsync();
            }
            catch (Exception ex)
            {
                if (_closing || !_wantConnected || !IsCoreRunning()) return;
                var firstMiss = _recovery.Miss(Environment.TickCount64);
                _healthTimer.Interval = _recovery.DelayMs;
                MarkUnverified();
                // 检测服务/DNS 临时不可用时保留隧道，不能把“查询失败”当成“出口异常”。
                // 只记录首次失败与恢复，隧道卡顿的起止时间才能留在日志里。
                if (firstMiss) { Log("出口检测失败，隧道保持运行：" + ex.Message); }
                _state.Text = "●  检测失败"; _state.ForeColor = Color.FromArgb(255, 204, 112); _lastChecked.Text = "核心仍在运行 · " + DateTime.Now.ToString("HH:mm:ss");
                RecordLinkSample(null, null);
            }
        }
        finally { _healthWait = null; _check.Text = "立即检查"; UpdateConnectionControls(); _operationGate.Release(); }
    }

    // An exit-IP success does not establish that a website returned its page. In particular,
    // Bing/MSN can send XML MIME + a two-byte OK body through a perfectly healthy tunnel.
    // Inspect only on connect/manual checks, not every 30 s. Never disconnect or go direct.
    private async Task CheckBrowserCompatibilityAsync()
    {
        using var pending = new CancellationTokenSource();
        _browserCheckWait = pending;
        try
        {
            // The separate exit-IP check validates TUN routing. These optional site probes
            // always use mixed explicitly: if the core dies they fail, never fall back direct.
            using var client = CreateHttpClient(useProxy: true, browserCheck: true);
            var results = await BrowserCompatibility.CheckAsync(client, pending.Token);
            if (_closing || IsDisposed || !IsCoreRunning()) return;
            ApplyBrowserCompatibility(results);
        }
        catch (OperationCanceledException) when (pending.IsCancellationRequested) { }
        catch (Exception ex)
        {
            // Website diagnostics are optional. They must never tear down a verified tunnel,
            // including when an unexpected local handler/content error occurs.
            if (!_closing && !IsDisposed && IsCoreRunning())
                Log($"网站检查未完成（{ex.GetType().Name}），隧道保持运行；请稍后点击“立即检查”。");
        }
        finally { if (ReferenceEquals(_browserCheckWait, pending)) _browserCheckWait = null; }
    }

    private void ApplyBrowserCompatibility(IReadOnlyList<BrowserCompatibilityResult> results)
    {
        _browserCompatibility = results;
        foreach (var result in results)
        {
            var message = result.Status switch
            {
                BrowserCompatibilityStatus.Healthy => "已返回 HTML 页面",
                BrowserCompatibilityStatus.InvalidXml => "返回无效 XML（正文仅 OK），会触发 Edge 首页解析错误；请换其他节点后重试",
                _ => "暂未确认网页可用（超时、网络或非预期响应），不据此判断 VPN 失效"
            };
            Log($"网站检查 · {result.Site}：{message}（HTTP {result.StatusCode?.ToString() ?? "未取得"}，类型 {result.MediaType ?? "未取得"}）。");
        }
        UpdateConnectedState();
    }

    private void UpdateConnectedState()
    {
        var invalid = _browserCompatibility?.Any(x => x.Status == BrowserCompatibilityStatus.InvalidXml) == true;
        _state.Text = invalid ? "●  已连接（受限）" : "●  已连接";
        _state.ForeColor = invalid ? Color.FromArgb(255, 204, 112) : Color.FromArgb(152,240,212);
        if (invalid) _lastChecked.Text = "出口正常 · Bing/MSN 网页异常，请更换节点";
        else if (_browserCompatibility?.Any(x => x.Status == BrowserCompatibilityStatus.Unavailable) == true)
            _lastChecked.Text = "出口正常 · 网站可用性尚未确认";
        else _lastChecked.Text = "最近检查  ·  " + DateTime.Now.ToString("HH:mm:ss");
    }
    private void LaunchEdge()
    {
        var edge = Environment.ExpandEnvironmentVariables(@"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"); if (!File.Exists(edge)) edge = Environment.ExpandEnvironmentVariables(@"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe");
        if (!File.Exists(edge)) { Log("未找到 Edge。"); return; }
        if (!IsCoreRunning() || _verifiedExitIp is null)
        {
            Log("请先连接隧道并通过出口检查，再启动防护 Edge。");
            return;
        }
        if (!_edgeConsent && MessageBox.Show(this,
            "防护 Edge 使用独立浏览窗口，并可能修改当前 Windows 账户下的 Edge WebRTC 策略。该策略退出应用后仍会保留。允许继续吗？",
            "开启浏览器防护",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        {
            _launchEdgeAfterConnect.Checked = false;
            return;
        }
        _edgeConsent = true;
        if (!EnsureEdgeWebRtcProtection()) return;
        try
        {
            // A normal Edge process may already be running and ignore new switches.
            // A separate, persistent profile gives this window its own protected process.
            var profile = Path.Combine(AppPaths.Data, "edge-webrtc");
            SecureFiles.EnsureDirectory(profile);
            var start = BrowserWebRtcProtection.CreateEdgeStartInfo(edge, profile);
            using var launched = Process.Start(start);
            if (launched is null) throw new InvalidOperationException("Edge 未启动。");
            Log("已启动独立的防护 Edge 窗口，限制 WebRTC 绕过代理的 UDP；此窗口使用单独的浏览器资料。普通 Edge 的旧页面请重新打开后复测。");
        }
        catch (Exception ex) { Log("防护 Edge 启动失败：" + ex.Message); }
    }

    private bool EnsureEdgeWebRtcProtection()
    {
        try
        {
            var result = BrowserWebRtcProtection.EnsureEdgePolicy(Path.Combine(AppPaths.Data, "edge-webrtc-policy-backup.json"));
            Log(result.Message);
            return true;
        }
        catch (Exception ex)
        {
            Log("Edge 的 WebRTC 策略未能设置：" + ex.Message + "。请以管理员身份应用策略后再启动防护 Edge，单独使用启动参数不足以确认防护。");
            return false;
        }
    }

    // Connecting asks every service and takes the majority. Routine health checks ask one
    // service in turn; a failure or any other address falls through to the full check before
    // the tunnel is judged, so a single flaky service can neither pass nor fail it alone.
    private async Task<string> GetExitIpAsync(bool thorough, CancellationToken cancellationToken = default, int maxAttempts = 3)
    {
        if (!thorough)
        {
            var endpoint = IpCheckEndpoints[_nextIpEndpoint++ % IpCheckEndpoints.Length];
            using var quick = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            quick.CancelAfter(TimeSpan.FromSeconds(3));
            try { if (await QueryExitIpAsync(endpoint, null, quick.Token) == ExpectedIp) return ExpectedIp; }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
        }
        var failures = new List<string>();
        for (var attempt = 0; attempt < maxAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var results = await Task.WhenAll(IpCheckEndpoints.Select(endpoint => QueryExitIpAsync(endpoint, failures, cancellationToken)));
            var valid = results.Where(value => value is not null).Select(value => value!).ToArray();
            // 多个服务返回时优先采用多数结果，避免单个检测站被劫持或返回错误内容。
            var ip = valid.GroupBy(value => value).OrderByDescending(group => group.Count()).Select(group => group.Key).FirstOrDefault();
            if (ip is not null) return ip;
            if (attempt + 1 < maxAttempts) await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken);
        }
        var detail = failures.Count == 0 ? "没有可用的检测结果" : string.Join(" | ", failures.Distinct().Take(4));
        throw new InvalidOperationException($"无法查询出口 IP，请检查网络或 DNS。({detail})", new HttpRequestException("所有出口 IP 服务均不可用。"));
    }

    private async Task<string?> QueryExitIpAsync(string endpoint, List<string>? failures, CancellationToken cancellationToken = default)
    {
        try
        {
            var client = IsProxyMode() ? _proxyHttp : _directHttp;
            var text = (await client.GetStringAsync(endpoint, cancellationToken)).Trim();
            if (IPAddress.TryParse(text, out var address) && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                return address.ToString();
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var reason = ex.GetBaseException().Message;
            if (failures is not null) lock (failures) failures.Add($"{endpoint}: {reason}");
        }
        return null;
    }

    private async Task<string> GetIpv6ExitAsync(bool thorough, CancellationToken cancellationToken = default, int maxAttempts = 2)
    {
        if (!thorough && _expectedIpv6Exit is { } expectedIpv6)
        {
            var endpoint = Ipv6CheckEndpoints[_nextIpv6Endpoint++ % Ipv6CheckEndpoints.Length];
            using var fast = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            fast.CancelAfter(TimeSpan.FromSeconds(3));
            try
            {
                var quick = await QueryIpv6ExitAsync(endpoint, null, fast.Token);
                if (OutboundPreflight.SameIpv6Network64(quick, expectedIpv6)) return quick!;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
        }
        var failures = new List<string>();
        for (var attempt = 0; attempt < maxAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var results = await Task.WhenAll(Ipv6CheckEndpoints.Select(endpoint => QueryIpv6ExitAsync(endpoint, failures, cancellationToken)));
            var valid = results.Where(value => value is not null).Select(value => value!).ToArray();
            var ip = valid.GroupBy(value => value, StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(group => group.Count())
                .Select(group => group.First())
                .FirstOrDefault();
            if (ip is not null) return ip;
            if (attempt + 1 < maxAttempts) await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken);
        }
        var detail = failures.Count == 0 ? "没有可用的 IPv6 检测结果" : string.Join(" | ", failures.Distinct().Take(3));
        throw new InvalidOperationException($"无法查询 IPv6 出口，请检查网络或 DNS。({detail})", new HttpRequestException("所有 IPv6 出口服务均不可用。"));
    }

    private async Task<string?> QueryIpv6ExitAsync(string endpoint, List<string>? failures, CancellationToken cancellationToken = default)
    {
        try
        {
            var client = IsProxyMode() ? _proxyHttp : _directHttp;
            var text = (await client.GetStringAsync(endpoint, cancellationToken)).Trim();
            if (IPAddress.TryParse(text, out var address) && OutboundPreflight.IsGlobalUnicastIpv6(address))
                return address.ToString();
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var reason = ex.GetBaseException().Message;
            if (failures is not null) lock (failures) failures.Add($"{endpoint}: {reason}");
        }
        return null;
    }

    private async Task<(string Text, long? TunnelMs, long? NodeMs)> MeasureLatencyAsync(bool allowTcpFallback = false,
        CancellationToken cancellationToken = default)
    {
        if (_profile is null) return ("未选择节点", null, null);
        var nodeTask = MeasureNodeLatencyAsync(_sessionProfile ?? _profile, allowTcpFallback, cancellationToken);
        var requestTask = MeasureTunnelRequestLatencyAsync(cancellationToken);
        await Task.WhenAll(nodeTask, requestTask);
        var (node, kind) = nodeTask.Result;
        var request = requestTask.Result;
        if (node is null && request is null) return ("不可达", null, null);
        if (node is null) return ($"隧道首包 {request} ms", request, null);
        if (request is null) return ($"节点{kind} {node} ms", null, node);
        return ($"节点{kind} {node} ms · 隧道首包 {request} ms", request, node);
    }

    // Routine checks ping the VPS (its address bypasses the TUN). They used to open a bare TCP
    // connection to the REALITY port every 30 s, about 2,900 a day that carried no data and
    // stood out on the wire. The TCP probe remains only as the connect-time fallback.
    private static async Task<(long? Ms, string Kind)> MeasureNodeLatencyAsync(NodeProfile node, bool allowTcpFallback,
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(node.Server, 2000).WaitAsync(cancellationToken);
            if (reply.Status == IPStatus.Success) return (reply.RoundtripTime, "往返");
        }
        catch (PingException) { }
        // QUIC protocols listen on UDP; a TCP probe would not test their listener.
        if (!allowTcpFallback || node.UsesQuic) return (null, "往返");
        try
        {
            using var client = new TcpClient();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(3));
            var started = Stopwatch.GetTimestamp();
            await client.ConnectAsync(node.Server, node.Port, timeout.Token);
            return ((long)Math.Round(Stopwatch.GetElapsedTime(started).TotalMilliseconds), " TCP");
        }
        catch { cancellationToken.ThrowIfCancellationRequested(); return (null, " TCP"); }
    }

    // One line per ~5 minutes, so a tunnel that slows down over hours leaves numbers in app.log.
    // The VPS ping (outside the tunnel) tells a slow path from a slow tunnel.
    private void RecordLinkSample(long? tunnelMs, long? nodeMs)
    {
        ShowSample(tunnelMs);
        _tunnelSamples.Add(tunnelMs);
        _nodeSamples.Add(nodeMs);
        if (_tunnelSamples.Count < SummaryChecks) return;
        var values = _tunnelSamples.Where(x => x is not null).Select(x => x!.Value).Order().ToArray();
        var pings = _nodeSamples.Where(x => x is not null).Select(x => x!.Value).Order().ToArray();
        var line = $"链路统计（最近 {_tunnelSamples.Count} 次检查）：" +
            (pings.Length == 0 ? "节点 ping 均无回应；" : $"节点往返中位 {pings[pings.Length / 2]} ms，最高 {pings[^1]} ms；") +
            (values.Length == 0 ? "隧道首包均未测到"
                : $"隧道首包中位 {values[values.Length / 2]} ms，最高 {values[^1]} ms，未测到 {_tunnelSamples.Count - values.Length} 次");
        if (_poolSwitcher is { ActivePool: not null } switcher)
        {
            var unmeasured = NetworkTuning.MuxMaxConnections - switcher.LastMeasured;
            line += $"；复用连接 {switcher.Pinned} 条，其中 {switcher.LastSlow} 条偏慢" +
                (switcher.LastMedianMs is { } median
                    ? $"（{(switcher.MeasuresThroughput ? "测速" : "往返")}中位 {median:F0} ms" + (unmeasured > 0 ? $"，{unmeasured} 条未测到）" : "）")
                    : "（均未测到）") +
                $"，累计换组 {switcher.Switches} 次";
            if (switcher.LastSnapshot is { } snapshot)
                line += $"，活动连接 {snapshot.Connections.Count}，核心内存 {snapshot.MemoryBytes / 1048576.0:F0} MB";
        }
        Log(line + "。");
        _tunnelSamples.Clear();
        _nodeSamples.Clear();
    }

    private void StartPoolSwitcher()
    {
        StopPoolSwitcher();
        if (_muxControl is null) return;
        _poolSwitcher = new MuxPoolSwitcher(_muxControl, text =>
        {
            try { Log(text); } catch (InvalidOperationException) { /* window already closed */ }
        });
        _poolSwitcher.Start();
    }

    private void StopPoolSwitcher()
    {
        _poolSwitcher?.Dispose();
        _poolSwitcher = null;
    }

    private void StartQuicPool()
    {
        if (_quicPoolPlan is not { } plan) return;
        var pool = new QuicSessionPool(plan);
        _quicPool = pool;
        pool.Failed += reason =>
        {
            if (_closing || IsDisposed) return;
            try
            {
                BeginInvoke(() =>
                {
                    // A disposed/replaced pool must not affect another core or a later session.
                    if (!ReferenceEquals(pool, _quicPool) || !_wantConnected || !_ownsCore ||
                        _core is not { HasExited: false } core) return;
                    Log("QUIC 会话分发器异常，正在重建当前隧道：" + reason);
                    try { core.Kill(entireProcessTree: true); }
                    catch (InvalidOperationException) { }
                    catch (System.ComponentModel.Win32Exception) { }
                });
            }
            catch (InvalidOperationException) { /* window already closed */ }
        };
        pool.Start();
    }

    private void StopQuicPool()
    {
        var pool = _quicPool;
        _quicPool = null;
        _quicPoolPlan = null;
        // Clear ownership before disposal, because cancellation may finish a pending callback.
        try { pool?.Dispose(); }
        catch (Exception) { /* Core cleanup and proxy restoration must still run. */ }
    }

    private async Task<long?> MeasureTunnelRequestLatencyAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var client = IsProxyMode() ? _proxyHttp : _directHttp;
            var started = Stopwatch.GetTimestamp();
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(TimeSpan.FromSeconds(3));
            using var response = await client.GetAsync("https://www.gstatic.com/generate_204", HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode != HttpStatusCode.NoContent) return null;
            return (long)Math.Round(Stopwatch.GetElapsedTime(started).TotalMilliseconds);
        }
        catch { cancellationToken.ThrowIfCancellationRequested(); return null; }
    }

    // The core exited on its own while connected; see CoreRestartPolicy.
    private async Task RecoverCoreAsync()
    {
        if (_closing || IsDisposed || _establishing || _reconnecting || !_wantConnected) return;
        _reconnecting = true;
        try
        {
            var reason = await CoreExitReasonAsync() ?? "原因未知";
            // 断开 was clicked, or the tunnel came back, while the exit was being read.
            if (_closing || IsDisposed || !_wantConnected || IsCoreRunning()) return;
            StopCore();
            if (!_restarts.Allow(DateTime.UtcNow))
            {
                GiveUpReconnecting($"VPN 核心 {CoreRestartPolicy.Window.TotalMinutes:F0} 分钟内已意外退出 {CoreRestartPolicy.MaxExits + 1} 次" +
                    $"（这次：{reason}），已停止自动重连并恢复系统代理设置。");
                return;
            }
            Log($"VPN 核心意外退出（{reason}），{CoreRestartPolicy.Delays[0].TotalSeconds:F0} 秒后自动重连。");
            _state.Text = "●  正在重连…";
            _state.ForeColor = Color.FromArgb(255, 204, 112);
            SetExitIp(null);
            _lastChecked.Text = "隧道核心已退出，稍后自动重连";
            UpdateConnectionControls();
            using var wait = _reconnectWait = new CancellationTokenSource();
            var connected = await CoreRestartPolicy.RetryAsync(attempt => ConnectAsync(attempt),
                () => _wantConnected && !_closing && !IsDisposed, span => WaitUnlessCancelledAsync(span, wait.Token));
            if (!connected && _wantConnected && !_closing && !IsDisposed)
                GiveUpReconnecting($"自动重连 {CoreRestartPolicy.Delays.Length} 次均未成功，已停止重连并恢复系统代理设置。");
        }
        finally
        {
            _reconnectWait = null;
            _reconnecting = false;
            if (!IsDisposed) UpdateConnectionControls();
        }
    }

    private static async Task WaitUnlessCancelledAsync(TimeSpan span, CancellationToken token)
    {
        try { await Task.Delay(span, token); }
        catch (OperationCanceledException) { }
    }

    private void GiveUpReconnecting(string message)
    {
        _wantConnected = false;
        _sessionProfile = null;
        StopCore();
        RestoreSystemProxy();
        _state.Text = "●  核心已退出";
        _state.ForeColor = Color.FromArgb(255, 125, 138);
        SetExitIp(null);
        _lastChecked.Text = "隧道核心已停止";
        Log(message);
    }

    private static HttpClient CreateHttpClient(bool useProxy, bool browserCheck = false)
    {
        var handler = new HttpClientHandler
        {
            UseProxy = useProxy,
            Proxy = useProxy ? new WebProxy("http://" + AppPaths.ProxyAddress) : null,
            MaxConnectionsPerServer = 8,
            UseCookies = !browserCheck,
            AllowAutoRedirect = !browserCheck,
            AutomaticDecompression = browserCheck
                ? DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli
                : DecompressionMethods.None
        };
        // Must outlast the Hysteria2 TLS authentication budget, rather than cancel
        // the foreground request while its shared handshake is still pending.
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("PrivateLink/1.0");
        return client;
    }

    private bool IsCoreRunning() => _core is { HasExited: false };
    private async Task StopOtherCoreProcessesAsync()
    {
        var others = Process.GetProcessesByName("sing-box").Where(p => p.Id != _core?.Id).ToArray();
        foreach (var process in others)
        {
            try
            {
                if (process.HasExited) continue;
                if (!CoreProcesses.IsOwn(CoreProcesses.ImagePath(process), AppPaths.Core))
                {
                    if (FriendPackage.IsEnabled)
                        throw new InvalidOperationException("检测到另一个 VPN 核心正在运行，请先退出其他 VPN 客户端再连接。");
                    Log($"检测到其他程序的 sing-box（PID {process.Id}），不会结束它；如果连接失败，请先退出其他 VPN 客户端。");
                    continue;
                }
                Log($"检测到本程序残留的 sing-box 进程（PID {process.Id}），正在自动关闭。");
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
                Log($"已关闭残留 sing-box 进程（PID {process.Id}）。");
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException($"无法自动关闭 sing-box 进程（PID {process.Id}）：{ex.Message}", ex);
            }
            finally
            {
                process.Dispose();
            }
        }
    }
    private void StopCore()
    {
        EndTraffic();
        _browserCheckWait?.Cancel();
        _healthWait?.Cancel();
        _recovery.Reset();
        _healthTimer.Interval = 30000;
        _tunnelSamples.Clear();
        _nodeSamples.Clear();
        ClearSamples();
        var core = _core;
        var coreLog = _coreLog;
        _ownsCore = false;
        // Stop accepting this core's stderr before termination. Buffered shutdown
        // lines must not be attributed to a disconnected or replacement session.
        _coreLog = null;
        StopPoolSwitcher();
        try
        {
            // Keep the local backend alive while the core still owns TUN/routes.
            // Closing it first creates refused connections during normal shutdown.
            if (core is { HasExited: false })
            {
                try { core.Kill(entireProcessTree: true); core.WaitForExit(3000); }
                catch { /* Still release the local resources and restore proxy state. */ }
            }
        }
        finally
        {
            StopQuicPool();
            core?.Dispose();
            _core = null;
            coreLog?.Dispose();
            if (core is not null) FlushWindowsDnsCache();
        }
    }

    private static void ValidateRuntimeConfig(string path)
    {
        using var document = JsonDocument.Parse(File.ReadAllText(path));
        var root = document.RootElement;
        QuicPoolConfig.Validate(JsonNode.Parse(root.GetRawText())!.AsObject());
        if (!root.TryGetProperty("inbounds", out var inbounds)) throw new InvalidDataException("配置缺少入站设置。");
        foreach (var inbound in inbounds.EnumerateArray()) if (inbound.TryGetProperty("listen", out var listen) && listen.GetString() is { } value && value != "127.0.0.1" && value != "::1") throw new InvalidDataException("配置尝试监听局域网地址，已阻止启动。");
        if (!root.TryGetProperty("outbounds", out _)) throw new InvalidDataException("配置缺少出站设置。");
        if (!root.TryGetProperty("dns", out var dns) || !dns.TryGetProperty("servers", out var dnsServers)) throw new InvalidDataException("配置缺少加密 DNS 设置。");
        var hasRemoteDns = false;
        foreach (var server in dnsServers.EnumerateArray())
        {
            var serverType = server.TryGetProperty("type", out var st) ? st.GetString() : null;
            if (serverType == "fakeip") continue;
            if (serverType != "https" || !server.TryGetProperty("tls", out var serverTls) ||
                !serverTls.TryGetProperty("enabled", out var tlsEnabled) || !tlsEnabled.GetBoolean() ||
                (serverTls.TryGetProperty("insecure", out var tlsInsecure) && tlsInsecure.GetBoolean()))
                throw new InvalidDataException("配置包含未加密或跳过证书校验的 DNS 服务器，已阻止启动。");
            if (server.TryGetProperty("tag", out var serverTag) && serverTag.GetString() == "remote-dns" &&
                server.TryGetProperty("detour", out var detour) && detour.GetString() == NetworkTuning.ExitTag)
                hasRemoteDns = true;
        }
        if (!hasRemoteDns || !dns.TryGetProperty("final", out var dnsFinal) || dnsFinal.GetString() != "remote-dns")
            throw new InvalidDataException("配置未将默认 DNS 锁定到加密隧道。");
        if (!root.TryGetProperty("route", out var route) || !route.TryGetProperty("final", out var final) || final.GetString() != "usa-vps") throw new InvalidDataException("配置未将默认流量锁定到 VPS 出口。");
        if (route.TryGetProperty("rule_set", out var ruleSets))
        {
            var seenTags = new HashSet<string>(StringComparer.Ordinal);
            foreach (var ruleSet in ruleSets.EnumerateArray())
            {
                if (!ruleSet.TryGetProperty("type", out var rsType) || rsType.GetString() != "local" ||
                    !ruleSet.TryGetProperty("format", out var rsFormat) || rsFormat.GetString() != "binary" ||
                    !ruleSet.TryGetProperty("tag", out var rsTag) || rsTag.GetString() is not { } tag ||
                    !seenTags.Add(tag) ||
                    !ruleSet.TryGetProperty("path", out var rsPath))
                    throw new InvalidDataException("配置包含非本地或重复的分流规则集，已阻止启动。");
                ChinaRuleSets.VerifyRuleSetFile(tag, rsPath.GetString());
            }
            if (!seenTags.Contains(ChinaRuleSets.GeositeCnTag) ||
                !seenTags.Contains(ChinaRuleSets.GeositeNonCnTag) ||
                !seenTags.Contains(ChinaRuleSets.GeoipCnTag))
                throw new InvalidDataException("国内分流规则集不完整。");
        }
        else throw new InvalidDataException("配置缺少国内分流规则集。");
        var tun = inbounds.EnumerateArray().FirstOrDefault(x => x.TryGetProperty("type", out var type) && type.GetString() == "tun");
        if (tun.ValueKind != JsonValueKind.Undefined)
        {
            if (!tun.TryGetProperty("auto_route", out var autoRoute) || !autoRoute.GetBoolean() || !tun.TryGetProperty("strict_route", out var strictRoute) || !strictRoute.GetBoolean())
                throw new InvalidDataException("TUN 未启用自动路由和严格路由。");
            var routeSet = tun.TryGetProperty("route_address", out var routeAddress)
                ? routeAddress.EnumerateArray().Select(x => x.GetString()).ToHashSet()
                : new HashSet<string?>();
            if (!routeSet.IsSupersetOf(["0.0.0.0/1", "128.0.0.0/1"]))
                throw new InvalidDataException("TUN 未配置完整的 IPv4 全局路由。");
            var hasIpv6Tun = tun.TryGetProperty("address", out var address) &&
                address.EnumerateArray().Any(a => a.GetString()?.Contains(':') == true);
            var hasFakeIpv6 = dnsServers.EnumerateArray().Any(s =>
                s.TryGetProperty("type", out var st) && st.GetString() == "fakeip" &&
                s.TryGetProperty("inet6_range", out var v6Range) && !string.IsNullOrWhiteSpace(v6Range.GetString()));
            if (hasIpv6Tun && !routeSet.Contains("2000::/3"))
                throw new InvalidDataException("TUN 启用了 IPv6 地址但未接管公网 IPv6 路由。");
            if (hasFakeIpv6 && !routeSet.Contains(NetworkTuning.FakeIpV6))
                throw new InvalidDataException("双栈 TUN 未配置完整的 IPv6 全局路由。");
            if (tun.TryGetProperty("route_exclude_address", out var excludes) && excludes.EnumerateArray().Any(x =>
                    x.GetString() is "198.18.0.0/15" or "198.18.0.0/16" or "2000::/3" || x.GetString() == NetworkTuning.FakeIpV6))
                throw new InvalidDataException("TUN 排除了自身全局或 DNS 地址范围，可能造成回流。");
            if (tun.TryGetProperty("address", out address) && address.EnumerateArray().Any(a => a.GetString()?.StartsWith("172.") == true))
                throw new InvalidDataException("TUN 地址与私网路由冲突。");
        }
        var outbounds = root.GetProperty("outbounds").EnumerateArray().ToArray();
        JsonElement Outbound(string? tag) => outbounds.FirstOrDefault(x => x.TryGetProperty("tag", out var value) && value.GetString() == tag);
        var exit = Outbound(NetworkTuning.ExitTag);
        // The exit is either the VLESS outbound itself or the selector over the multiplex pools.
        var pooled = exit.ValueKind == JsonValueKind.Object && exit.TryGetProperty("type", out var exitType) && exitType.GetString() == "selector";
        var members = !pooled ? [exit]
            : exit.TryGetProperty("outbounds", out var names) ? names.EnumerateArray().Select(x => Outbound(x.GetString())).ToArray() : Array.Empty<JsonElement>();
        if (members.Length == 0 || members.Any(outbound => outbound.ValueKind != JsonValueKind.Object ||
                (pooled && (!outbound.TryGetProperty("type", out var type) || type.GetString() != "vless")) ||
                !outbound.TryGetProperty("tls", out var tls) || !tls.TryGetProperty("enabled", out var enabled) || !enabled.GetBoolean()))
            throw new InvalidDataException("VPS 出站未启用 TLS。");
        if (root.TryGetProperty("experimental", out var experimental) && experimental.TryGetProperty("clash_api", out var api) &&
            api.TryGetProperty("external_controller", out var controller) && controller.GetString() is { } controllerAddress &&
            !controllerAddress.StartsWith("127.0.0.1:", StringComparison.Ordinal) && !controllerAddress.StartsWith("[::1]:", StringComparison.Ordinal))
            throw new InvalidDataException("配置尝试在局域网开放核心控制接口，已阻止启动。");
    }
    internal void MarkUnverified()
    {
        // Retain the expected IPv6 prefix for the next validation.
        _verifiedExitIp = _verifiedIpv6Exit = null;
        _browserCompatibility = null;
        _ip.Text = "出口 IP  ·  待复查";
        _latency.Text = "链路延迟  ·  暂未测得";
        _copyIp.Enabled = false;
    }

    private void SetExitIp(string? ip)
    {
        _verifiedExitIp = ip;
        if (ip is null)
        {
            _verifiedIpv6Exit = null;
            _expectedIpv6Exit = null;
            _latency.Text = "链路延迟  ·  未测量";
            _browserCompatibility = null;
        }
        _ip.Text = "出口 IP  ·  " + (ip is null ? "未检测" : _verifiedIpv6Exit is null ? ip : $"{ip} + IPv6");
        _copyIp.Enabled = ip is not null;
    }

    private void UpdateConnectionControls(bool busy = false)
    {
        var running = IsCoreRunning();
        var active = running || _reconnecting;
        _connect.Enabled = !busy && !active && !_establishing && _profile is not null;
        _disconnect.Enabled = !_closing && (_establishing || active);
        _mode.Enabled = !busy && !active;
        _smartRouting.Enabled = _mode.Enabled && !_wantConnected && !_reconnecting;
        _profiles.Enabled = !busy && !active;
        _importProfile.Enabled = !busy && !active;
        _exportProfile.Enabled = !busy && !active && _profile is not null;
        _check.Enabled = !busy && running;
        _copyIp.Enabled = !busy && _verifiedExitIp is not null;
        RefreshGuidance(running, busy);
    }

    private void CopyIp()
    {
        if (_verifiedExitIp is null) return;
        try { Clipboard.SetText(_verifiedExitIp); }
        catch { MessageBox.Show(this, "剪贴板正忙，请稍后再试。"); return; }
        Log("已复制出口 IP。");
    }
    private void OpenLogFolder() { Directory.CreateDirectory(AppPaths.Data); Process.Start(new ProcessStartInfo("explorer.exe", AppPaths.Data) { UseShellExecute = true }); }
    private bool IsProxyMode() => _mode.SelectedIndex == 1;
    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
    private void UpdateModeHint() => _modeHint.Text = IsProxyMode() ? "系统代理 · 部分游戏和应用可能不走代理" : "TUN · 需要管理员权限，局域网直连";
    private int SelectedQuicSessionCount => _requestedQuicSessions;
    private string PrepareRuntimeConfig() => PrepareRuntimeConfigCore(enableIpv6: false, blockIpv6Leak: false);

    private string PrepareRuntimeConfigCore(bool enableIpv6, bool blockIpv6Leak = false)
    {
        StopQuicPool();
        var node = _sessionProfile ?? _profile ?? throw new InvalidOperationException("请先导入或选择一个节点档案。");
        var mode = IsProxyMode() ? ConnectionMode.Proxy : ConnectionMode.Tun;
        var cachePath = Path.Combine(AppPaths.Data, "dns-cache.db");
        var source = Path.Combine(_runtime, "client-tun.json");
        JsonObject template;
        if (File.Exists(source))
        {
            template = JsonNode.Parse(File.ReadAllText(source))!.AsObject();
        }
        else
        {
            template = ConfigFactory.Build(node, mode,
                Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)), enableIpv6);
            NetworkTuning.StripTemplateLocalState(template);
        }
        var root = RuntimeConfigBuilder.Build(template, node, mode, cachePath, enableIpv6, blockIpv6Leak, _smartRouting.Checked);
        var policy = NodePerformancePolicy.LoadFor(
            Path.Combine(AppPaths.Data, "node-performance.json"), node);
        if (policy is not null) NodePerformancePolicy.Apply(root, node, policy);
        var sessionCount = policy?.Sessions ?? SelectedQuicSessionCount;
        // MuxPoolSwitcher's endpoints: loopback only, new ports and secret for every core.
        _muxControl = NetworkTuning.HasMuxPools(root) ? MuxControl.CreateLocal() : null;
        if (_muxControl is not null) NetworkTuning.EnableMuxPools(root, _muxControl);
        if (node?.UsesQuic == true && sessionCount > 1)
        {
            var plan = QuicPoolPlan.Create(sessionCount);
            QuicPoolConfig.Apply(root, plan);
            _quicPoolPlan = plan;
        }
        _trafficSource = TrafficSource.Attach(root, _muxControl);
        var generated = Path.Combine(AppPaths.Data, IsProxyMode() ? "runtime-proxy.json" : "runtime-tun.json");
        // Also protects the persisted DNS cache (domain names, not credentials).
        SecureFiles.Write(generated, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        return generated;
    }

    // Explicit packaging diagnostic: never connects, touches system proxy/routes,
    // creates a tray icon, or loads the owner's installed profiles.
    internal void VerifyPackagedStartup()
    {
        if (!FriendPackage.IsEnabled) throw new InvalidOperationException("Not a friend package.");
        LoadProfiles();
        UpdateConnectionControls();
        if (_profile is null || !_connect.Enabled || _mode.SelectedIndex != 0)
            throw new InvalidDataException("Bundled node is not ready for one-click TUN connection.");
        using var icon = new Icon(Path.Combine(AppPaths.Base, "PrivateLink.ico"));
        for (var mode = 0; mode < 2; mode++)
        {
            _mode.SelectedIndex = mode;
            var config = PrepareRuntimeConfig();
            ValidateRuntimeConfig(config);
            var result = Task.Run(() => RunCoreAsync("check", "-c", config)).GetAwaiter().GetResult();
            if (result.code != 0) throw new InvalidDataException("Bundled core rejected generated configuration.");
        }
        _mode.SelectedIndex = 0;
    }
    private void ApplySystemProxy()
    {
        using var key = Registry.CurrentUser.CreateSubKey(InternetSettingsKey);
        if (key is null) throw new InvalidOperationException("无法访问 Windows 代理设置。");
        RememberProxy(key);
        SaveProxyLease(1, AppPaths.ProxyAddress, ProxyLease.DefaultProxyOverride);
        key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
        key.SetValue("ProxyServer", AppPaths.ProxyAddress, RegistryValueKind.String);
        key.SetValue("ProxyOverride", ProxyLease.DefaultProxyOverride, RegistryValueKind.String);
        _proxyChanged = true;
        RefreshInternetSettings(); Log($"已启用 Windows 系统代理 {AppPaths.ProxyAddress}（本机与局域网直连旁路已配置）。");
    }
    private void DisableSystemProxyForTun()
    {
        using var key = Registry.CurrentUser.CreateSubKey(InternetSettingsKey);
        if (key is null) throw new InvalidOperationException("无法访问 Windows 代理设置。");
        RememberProxy(key);
        // 回环代理不经过 TUN；保留原值并在断开时恢复，避免应用继续绕过全局隧道。
        if (Convert.ToInt32(key.GetValue("ProxyEnable", 0)) != 0)
        {
            SaveProxyLease(0, key.GetValue("ProxyServer") as string, key.GetValue("ProxyOverride") as string);
            key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
            _proxyChanged = true;
            RefreshInternetSettings();
            Log("TUN 全局模式已暂时关闭已有系统代理，避免回环代理绕过隧道。");
        }
    }
    private void RememberProxy(RegistryKey key)
    {
        if (_proxyChanged) return;
        _previousProxyEnabled = Convert.ToInt32(key.GetValue("ProxyEnable", 0));
        _previousProxyServer = key.GetValue("ProxyServer") as string;
        _previousProxyOverride = key.GetValue("ProxyOverride") as string;
    }
    // Persist the original proxy before touching it, so a crash or a killed process can be
    // undone on the next start.
    private void SaveProxyLease(int appliedEnable, string? appliedServer, string? appliedOverride = null) =>
        ProxyLease.ForCurrentProcess(_previousProxyEnabled, _previousProxyServer, appliedEnable, appliedServer,
            _previousProxyOverride, appliedOverride).Save(AppPaths.Lease);
    private void RestoreSystemProxy()
    {
        if (!_proxyChanged) return;
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(InternetSettingsKey) ?? throw new InvalidOperationException("无法访问 Windows 代理设置。");
            WriteProxy(key, _previousProxyEnabled, _previousProxyServer, _previousProxyOverride);
            File.Delete(AppPaths.Lease);
        }
        catch (Exception ex) { Log("恢复系统代理失败：" + ex.Message); }
        _proxyChanged = false;
    }
    // A lease left by an instance that crashed or was killed means Windows may still send every
    // application to a local proxy that no longer exists.
    private void RecoverSystemProxy()
    {
        var lease = ProxyLease.Load(AppPaths.Lease);
        if (lease is null || lease.OwnerIsRunning()) return;
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(InternetSettingsKey) ?? throw new InvalidOperationException("无法访问 Windows 代理设置。");
            if (lease.MatchesApplied(Convert.ToInt32(key.GetValue("ProxyEnable", 0)),
                    key.GetValue("ProxyServer") as string, key.GetValue("ProxyOverride") as string))
            {
                WriteProxy(key, lease.PreviousEnable, lease.PreviousServer, lease.PreviousOverride);
                Log("上次未正常断开，已恢复连接前的 Windows 代理设置。");
            }
            File.Delete(AppPaths.Lease);
        }
        catch (Exception ex) { Log("恢复上次的系统代理设置失败：" + ex.Message); }
    }
    private static void WriteProxy(RegistryKey key, int enable, string? server, string? proxyOverride = null)
    {
        key.SetValue("ProxyEnable", enable, RegistryValueKind.DWord);
        if (server is null) key.DeleteValue("ProxyServer", false); else key.SetValue("ProxyServer", server, RegistryValueKind.String);
        if (proxyOverride is null) key.DeleteValue("ProxyOverride", false); else key.SetValue("ProxyOverride", proxyOverride, RegistryValueKind.String);
        RefreshInternetSettings();
    }
    private static void RefreshInternetSettings() { NativeMethods.InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0); NativeMethods.InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0); }

    private static bool HasLocalGlobalIpv6()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces().Any(nic =>
                nic.OperationalStatus == OperationalStatus.Up &&
                nic.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                !nic.Name.Equals(RuntimeConfigBuilder.TunInterfaceName, StringComparison.OrdinalIgnoreCase) &&
                nic.GetIPProperties().UnicastAddresses.Any(u => OutboundPreflight.IsGlobalUnicastIpv6(u.Address)));
        }
        catch (NetworkInformationException) { return false; }
    }

    private static void FlushWindowsDnsCache()
    {
        try { NativeMethods.DnsFlushResolverCache(); }
        catch { /* Best-effort cache flush; never fail connect or disconnect. */ }
    }
    private Task<(int code,string text)> RunCoreAsync(params string[] args) => RunCoreAsync(CancellationToken.None, args);

    private async Task<(int code,string text)> RunCoreAsync(CancellationToken cancellationToken, params string[] args)
    {
        var info = new ProcessStartInfo(Path.Combine(_runtime, "sing-box.exe"))
        {
            WorkingDirectory = _runtime, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (var argument in args) info.ArgumentList.Add(argument);
        cancellationToken.ThrowIfCancellationRequested();
        using var process = Process.Start(info) ?? throw new InvalidOperationException("无法运行 sing-box");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            await process.WaitForExitAsync(deadline.Token);
            return (process.ExitCode, ((await output) + (await error)).Trim());
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("等待核心配置检查超时。");
        }
        finally
        {
            if (!process.HasExited)
            {
                try { process.Kill(entireProcessTree: true); process.WaitForExit(3000); }
                catch (InvalidOperationException) { }
            }
        }
    }
}

internal static class NativeMethods
{
    [System.Runtime.InteropServices.DllImport("wininet.dll", SetLastError = true)]
    internal static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    [System.Runtime.InteropServices.DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache", SetLastError = true)]
    internal static extern bool DnsFlushResolverCache();
}
