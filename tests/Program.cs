using System.Diagnostics;
using System.Reflection;
using VpsVpnApp;
using VpsVpnApp.Core;

internal static class LayoutTests
{
    [STAThread]
    private static int Main(string[] args)
    {
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        try
        {
            if(args.Contains("--artwork"))
            {
                using var output=new BinaryWriter(File.Create("PrivateLink.ico"));
                int[] sizes=[16,24,32,48,64,128,256];
                output.Write((short)0);output.Write((short)1);output.Write((short)sizes.Length);
                int offset=6+16*sizes.Length;
                var blobs=new List<byte[]>();
                foreach(int n in sizes){
                    using var bitmap=new Bitmap(n,n);
                    using(var g=Graphics.FromImage(bitmap)) TideArt.Paint(g,n,n,true);
                    using var buf=new MemoryStream();
                    bitmap.Save(buf,System.Drawing.Imaging.ImageFormat.Png);
                    var bytes=buf.ToArray();blobs.Add(bytes);
                    output.Write((byte)n);output.Write((byte)n);output.Write((short)0);
                    output.Write((short)1);output.Write((short)32);output.Write(bytes.Length);output.Write(offset);
                    offset+=bytes.Length;
                    if(n==256)File.WriteAllBytes("tide.png",bytes);
                }
                foreach(var blob in blobs)output.Write(blob);
                return 0;
            }
            if (args.Contains("--quic-pool-test"))
            {
                QuicPoolChecks.RunOffline();
                QuicPoolUiChecks.RunOffline();
                NodePerformanceChecks.RunOffline();
                Task.Run(QuicRelayChecks.RunAsync).GetAwaiter().GetResult();
                var sourceIndex = Array.IndexOf(args, "--source");
                if (sourceIndex >= 0)
                {
                    if (sourceIndex + 1 >= args.Length) throw new ArgumentException("Pass --source with the installed core.");
                    Task.Run(() => QuicPoolChecks.CheckCoreAsync(args[sourceIndex + 1])).GetAwaiter().GetResult();
                    Task.Run(() => NodePerformanceChecks.CheckCoreAsync(args[sourceIndex + 1])).GetAwaiter().GetResult();
                }
                return 0;
            }
            if (args.Contains("--connection-live-test"))
            {
                var sourceIndex = Array.IndexOf(args, "--source");
                var profileIndex = Array.IndexOf(args, "--profile-index");
                if (sourceIndex < 0 || sourceIndex + 1 >= args.Length || profileIndex < 0 || profileIndex + 1 >= args.Length)
                    throw new ArgumentException("Pass an explicit --source installation and --profile-index.");
                var sessionsIndex = Array.IndexOf(args, "--quic-sessions");
                var sessions = sessionsIndex < 0 ? QuicPoolPreference.DefaultSessionCount :
                    sessionsIndex + 1 < args.Length ? int.Parse(args[sessionsIndex + 1]) : throw new ArgumentException("Missing --quic-sessions value.");
                return ConnectionRepairLiveChecks.Run(args[sourceIndex + 1], int.Parse(args[profileIndex + 1]),
                    args.Contains("--tun"), args.Contains("--cancel"), sessions, args.Contains("--disconnect-load"));
            }
            if (args.Contains("--node-relay") || args.Contains("--node-relay-stop"))
            {
                int Number(string name, int fallback)
                {
                    var index = Array.IndexOf(args, name);
                    return index >= 0 && index + 1 < args.Length ? int.Parse(args[index + 1]) : fallback;
                }
                var port = Number("--port", NodeRelay.DefaultPort);
                if (args.Contains("--node-relay-stop")) return NodeRelay.Stop(port);
                var sourceIndex = Array.IndexOf(args, "--source");
                if (sourceIndex < 0 || sourceIndex + 1 >= args.Length)
                    throw new ArgumentException("Pass --source with the installation whose saved node is the relay.");
                return NodeRelay.Run(args[sourceIndex + 1], Number("--profile-index", 0), port, Number("--minutes", 30));
            }
            if (args.Contains("--webrtc-test"))
            {
                WebRtcChecks.RunLiveAsync().GetAwaiter().GetResult();
                return 0;
            }
            if (args.Contains("--multiplex-network-test"))
            {
                var sourceIndex = Array.IndexOf(args, "--source");
                var portIndex = Array.IndexOf(args, "--server-port");
                if (sourceIndex < 0 || sourceIndex + 1 >= args.Length || portIndex < 0 || portIndex + 1 >= args.Length)
                    throw new ArgumentException("Pass --source and --server-port for the matching multiplex server.");
                Task.Run(() => NetworkChecks.RunMultiplexLiveAsync(Environment.CurrentDirectory,
                    args[sourceIndex + 1], int.Parse(args[portIndex + 1]))).GetAwaiter().GetResult();
                return 0;
            }
            if (args.Contains("--warm-test") || args.Contains("--switch-test") || args.Contains("--steady-test"))
            {
                var index = Array.IndexOf(args, "--source");
                if (index < 0 || index + 1 >= args.Length) throw new ArgumentException("Pass --source with the installed template.");
                var source = args[index + 1];
                Task.Run(() => args.Contains("--warm-test") ? PoolChecks.RunWarmAsync(source)
                    : args.Contains("--steady-test") ? PoolChecks.RunSteadyAsync(source) : PoolChecks.RunSwitchAsync(source))
                    .GetAwaiter().GetResult();
                return 0;
            }
            if (args.Contains("--latency-test"))
            {
                string Value(string name)
                {
                    var index = Array.IndexOf(args, name);
                    return index >= 0 && index + 1 < args.Length ? args[index + 1]
                        : throw new ArgumentException("Missing " + name);
                }
                Task.Run(() => LatencyChecks.RunAsync(Value("--source"), Value("--output"), Value("--label"),
                    args.Contains("--no-fast-open"), args.Contains("--server-port") ? int.Parse(Value("--server-port")) : null,
                    args.Contains("--multiplex") ? Value("--multiplex") : null,
                    args.Contains("--without-vision"))).GetAwaiter().GetResult();
                return 0;
            }
            if (args.Contains("--transport-test"))
            {
                var sourceIndex = Array.IndexOf(args, "--source");
                var outputIndex = Array.IndexOf(args, "--output");
                var roundsIndex = Array.IndexOf(args, "--rounds");
                if (sourceIndex < 0 || sourceIndex + 1 >= args.Length || outputIndex < 0 || outputIndex + 1 >= args.Length)
                    throw new ArgumentException("Pass --source with the original Vision template and a new --output report path.");
                var rounds = roundsIndex >= 0 && roundsIndex + 1 < args.Length ? int.Parse(args[roundsIndex + 1]) : 5;
                Task.Run(() => TransportChecks.RunAsync(args[sourceIndex + 1], args[outputIndex + 1], rounds)).GetAwaiter().GetResult();
                return 0;
            }
            if (args.Contains("--performance-test"))
            {
                var index = Array.IndexOf(args, "--source");
                if (index < 0 || index + 1 >= args.Length)
                    throw new ArgumentException("Pass --source with the last runtime JSON to compare (credentials stay local).");
                Task.Run(() => PerformanceChecks.RunAsync(Environment.CurrentDirectory, args[index + 1])).GetAwaiter().GetResult();
                return 0;
            }
            if (args.Contains("--china-live-test"))
            {
                var sourceIndex = Array.IndexOf(args, "--source");
                if (sourceIndex < 0 || sourceIndex + 1 >= args.Length)
                    throw new ArgumentException("Pass --source with the installation directory.");
                ChinaRoutingChecks.RunOffline();
                Task.Run(() => ChinaRoutingChecks.CheckCoreAsync(args[sourceIndex + 1])).GetAwaiter().GetResult();
                Task.Run(() => ChinaRoutingChecks.RunLiveAsync(args[sourceIndex + 1])).GetAwaiter().GetResult();
                return 0;
            }
            if (args.Contains("--tuic-test"))
            {
                TuicChecks.RunOffline();
                ChinaRoutingChecks.RunOffline();
                var sourceIndex = Array.IndexOf(args, "--source");
                if (sourceIndex >= 0)
                {
                    if (sourceIndex + 1 >= args.Length) throw new ArgumentException("Pass --source with the installation directory.");
                    Task.Run(() => TuicChecks.CheckCoreAsync(args[sourceIndex + 1])).GetAwaiter().GetResult();
                    Task.Run(() => ChinaRoutingChecks.CheckCoreAsync(args[sourceIndex + 1])).GetAwaiter().GetResult();
                }
                return 0;
            }
            if (args.Contains("--config-test"))
            {
                TuicChecks.RunOffline();
                ChinaRoutingChecks.RunOffline();
                BrowserCompatibilityChecks.RunOffline();
                NetworkChecks.RunOffline();
                TransportCandidateChecks.RunOffline();
                OutboundPreflightChecks.RunOffline();
                NodeRelay.RunOffline();
                VerifyRuntimeNetworkConfig();
                return 0;
            }
            if (args.Contains("--connection-test"))
            {
                TunConflictChecks.RunOffline();
                TransportCandidateChecks.RunOffline();
                OutboundPreflightChecks.RunOffline();
                NetworkChecks.RunOffline();
                ReliabilityChecks.RunOffline();
                VerifyConnectionControls();
                return 0;
            }
            if (args.Contains("--network-test"))
            {
                VerifyRuntimeNetworkConfig();
                Task.Run(() => NetworkChecks.RunLiveAsync(Environment.CurrentDirectory)).GetAwaiter().GetResult();
                return 0;
            }
            if(args.Contains("--soak")) { Task.Run(SoakChecks.Run).GetAwaiter().GetResult(); return 0; }
            if (args.Contains("--loopback-monitor"))
            {
                MonitorChecks.Offline();
                Task.Run(MonitorChecks.LoopbackAsync).GetAwaiter().GetResult();
                return 0;
            }
            if (args.Contains("--walk")) { FirstRunChecks.Run(); return 0; }
            if(args.Contains("--insights")){InsightChecks.Run(true);return 0;}
            if (args.Contains("--snapshot"))
            {
                using var fresh = new MainForm(false);
                fresh.Show();
                Application.DoEvents();
                using(var server=new MainForm.ServerView(null)){
                    server.Show();for(int n=0;n<36;n++)server.Example(n);Application.DoEvents();
                    VerifyBounds(server); VerifyLabels(server);
                    using var pic=new Bitmap(server.Width,server.Height);server.DrawToBitmap(pic,new Rectangle(Point.Empty,server.Size));pic.Save("server.png");
                }
                using(var ip=new MainForm.QualityView(fresh)){
                    ip.Show();ip.Display([new("ipify","203.0.113.42",148),new("Amazon","203.0.113.42",203),new("IPWho.is","203.0.113.42",321,"示例地区  ·  AS64500  Example")],"203.0.113.42");
                    Application.DoEvents();VerifyBounds(ip);VerifyLabels(ip);
                    using var pic=new Bitmap(ip.Width,ip.Height);ip.DrawToBitmap(pic,new Rectangle(Point.Empty,ip.Size));pic.Save("quality.png");
                }
                using(var doctor=new MainForm.Doctor())
                {
                    doctor.Report(["有 1 个组件尚未安装或校验不符。点击下方按钮，从应用内恢复。","检测到活动网卡，网卡状态不能证明公网可用。","已选择节点。","当前未连接，未验证公网出口。连接后可再次诊断。"],true);
                    doctor.Show();Application.DoEvents();
                    VerifyBounds(doctor);VerifyLabels(doctor);
                    using var img=new Bitmap(doctor.Width,doctor.Height);
                    doctor.DrawToBitmap(img,new Rectangle(Point.Empty,doctor.Size));
                    img.Save("doctor.png");
                }
                using var first = new Bitmap(fresh.Width, fresh.Height);
                fresh.DrawToBitmap(first, new Rectangle(Point.Empty, fresh.Size));
                first.Save("welcome.png");
                using (var import = new MainForm.SetupDialog(new[] { new NodeProfile("测试","203.0.113.42",443,"","","","") }))
                {
                    import.Show();
                    Application.DoEvents();
                    VerifyBounds(import);
                    VerifyLabels(import);
                    using var screen = new Bitmap(import.Width,import.Height);
                    import.DrawToBitmap(screen,new Rectangle(Point.Empty,import.Size));
                    screen.Save("import.png");
                }
                using (var panel = new MainForm.SetupDialog())
                {
                    panel.Show();
                    Application.DoEvents();
                    VerifyBounds(panel);
                    VerifyLabels(panel);
                    using var snap = new Bitmap(panel.Width, panel.Height);
                    panel.DrawToBitmap(snap, new Rectangle(Point.Empty,panel.Size));
                    snap.Save("setup.png");
                }
                var choices = Field<ComboBox>(fresh, "_profiles");
                choices.Items.Add(new NodeProfile("示例节点", "203.0.113.42", 443, "", "", "", ""));
                choices.SelectedIndex = 0;
                SetField(fresh, "_profile", choices.SelectedItem!);
                Invoke(fresh, "UpdateConnectionControls", false);
                Application.DoEvents();
                fresh.DrawToBitmap(first, new Rectangle(Point.Empty, fresh.Size));
                first.Save("ready.png");
                SetField(fresh,"_retryHint","出口校验未通过。请检查节点和其他代理设置，或改选其他节点。");
                Field<Label>(fresh,"_state").Text="●  连接失败";
                Field<Label>(fresh,"_state").ForeColor=Color.FromArgb(255,145,156);
                Field<Label>(fresh,"_lastChecked").Text="请查看上方提示";
                Invoke(fresh,"UpdateConnectionControls",false);
                Application.DoEvents();
                fresh.DrawToBitmap(first, new Rectangle(Point.Empty, fresh.Size));
                first.Save("retry.png");
                fresh.Hide();
            }
            if (args.Contains("--snapshot"))
            {
                var samples=new[]{"已连接，出口验证通过。","正在验证节点。","网络统计暂不可用，正在重试。","网络统计已恢复。","浏览器检查失败，请重试。","连接已断开。","已切换节点。","正在连接，请稍候。","出口检查成功。","已启动防护 Edge。","链路统计已更新。"};
                using(var journal=new MainForm.LogCenter(()=>{},samples.Select((t,i)=>Journal.Parse(t) with { At=new DateTime(2026,12,31,18,15,0).AddSeconds(i*30) }).Reverse().ToArray()))
                {
                    journal.Show();
                    Application.DoEvents();
                    using var shot=new Bitmap(journal.Width,journal.Height);
                    journal.DrawToBitmap(shot,new Rectangle(Point.Empty,journal.Size));
                    shot.Save("journal.png");
                }
                using var view = CreateView();
                view.Show();
                Application.DoEvents();
                long received=0,sent=0;
                var random=new Random(45);
                for(int i=0;i<=60;i++)
                {
                    received+=(long)(1024*1024*(1+Math.Pow(Math.Sin(i*.14),4)*5+random.NextDouble()*1.6));
                    sent+=(long)(1024*120*(1+Math.Pow(Math.Cos(i*.19),6)*4+random.NextDouble()));
                    Invoke(view,"ShowCounters",(double)i,new TrafficCounters(received,sent,17+i/3+random.Next(10)+(int)(Math.Sin(i*.4)*7)));
                }
                foreach (long ms in new long[] { 183,210,155,167,226,172,180,162,171,260,335,193,167,159,184,197,174,156,169,178 })
                    Invoke(view, "ShowSample", ms);
                Field<Label>(view, "_transportName").Text = "Hysteria2";
                Field<Label>(view, "_channelInfo").Text = "可用会话  4 / 4";
                Field<Label>(view, "_latency").Text = "链路延迟  ·  节点往返 132 ms · 隧道首包 178 ms";
                Field<TextBox>(view, "_log").Text = "[18:21:26] 离线示例 · 所有数据均为模拟值。";
                Application.DoEvents();
                using var bitmap = new Bitmap(view.Width, view.Height);
                view.DrawToBitmap(bitmap, view.ClientRectangle with { Width = view.Width, Height = view.Height });
                bitmap.Save("preview.png");
                view.Size=new Size(780,620);
                Application.DoEvents();
                using var small=new Bitmap(view.Width,view.Height);
                view.DrawToBitmap(small,new Rectangle(Point.Empty,view.Size));
                small.Save("compact.png");
                return 0;
            }
            if (!args.Contains("--test"))
            {
                using var preview = CreateView();
                preview.Text = "PrivateLink / UI Preview (offline)";
                Application.Run(preview);
                return 0;
            }

            foreach (var scale in new[] { 1F, 1.25F, 1.5F, 2F })
            foreach (var size in new[] { new Size(980, 640), new Size(1120, 720), new Size(1440, 900) })
            {
                using var view = CreateView();
                view.Show();
                // Exercise proportional layout at several DPI-equivalent scale factors.
                // Real monitor DPI is still provided by PerMonitorV2 in the app.
                var relativeScale = scale / (view.DeviceDpi / 96F);
                if (relativeScale != 1F) view.Scale(new SizeF(relativeScale, relativeScale));
                view.Size = new Size((int)(size.Width * scale), (int)(size.Height * scale));
                Application.DoEvents();
                view.PerformLayout();
                VerifyBounds(view);
                VerifyLabels(view);
                foreach (var state in new[] { "●  未连接", "●  正在连接…", "●  正在重连…", "●  已连接", "●  已连接（受限）", "●  检测失败", "●  核心已退出", "●  出口异常" })
                {
                    Field<Label>(view, "_state").Text = state;
                    Application.DoEvents();
                    VerifyBounds(view);
                    VerifyLabels(view);
                }
                Invoke(view, "ToggleRecords");
                Field<ComboBox>(view, "_mode").SelectedIndex = 1;
                Application.DoEvents();
                VerifyBounds(view);
                VerifyLabels(view);
                Assert(!Descendants(view).Any(c => c.Text.Contains("保护状态") || c.Text.Contains("SERVICE READY") || c.Text.Contains("DNS / IPv6 / WebRTC 保护")), "Removed status UI remains");
                Assert(Descendants(view).Any(c => c.Text.Contains("构建 20")), "The window does not show which build is running");
                Invoke(view, "UpdateConnectionControls", false);
                Application.DoEvents();
                VerifyBounds(view);
                VerifyLabels(view);
                SetField(view, "_profile", null);
                Invoke(view, "UpdateConnectionControls", false);
                Application.DoEvents();
                Assert(Field<Control>(view, "_welcome").Visible && !Field<Control>(view, "_connectionCard").Visible, "Missing first-run guide");
                VerifyBounds(view);
                VerifyLabels(view);
                Console.WriteLine($"PASS layout {size.Width}x{size.Height} at {scale:P0}");
            }

            foreach (var size in new[] {new Size(720,480),new Size(860,540),new Size(1024,600),new Size(1366,768)})
            {
                using var testView=CreateView();
                testView.Show(); testView.Size=size; Application.DoEvents();
                VerifyBounds(testView); VerifyLabels(testView);
                using var center=new MainForm.LogCenter(()=>{},new[]{Journal.Parse("出口检查成功")});
                center.Show();center.Size=size;Application.DoEvents();
                VerifyBounds(center); VerifyLabels(center);
                Console.WriteLine($"PASS compact view and log center {size.Width}x{size.Height}");
            }
            VerifyConnectionControls();
            FirstRunChecks.Run();
            InsightChecks.Run();
            MonitorChecks.Offline();
            foreach (var scale in new[] { 1F, 1.25F, 1.5F, 2F })
            foreach (var local in new[] { true, false })
            {
                using var panel = new MainForm.SetupDialog(environment:local);
                panel.Show();
                panel.Scale(new SizeF(scale,scale));
                panel.Width = (int)(545*scale);
                Application.DoEvents();
                VerifyBounds(panel);
                VerifyLabels(panel);
                if (!local)
                {
                    Descendants(panel).OfType<ComboBox>().Single().SelectedIndex=1;
                    Application.DoEvents();
                    VerifyBounds(panel);
                    VerifyLabels(panel);
                }
            }
            Console.WriteLine("PASS setup layout, password, key file and local repair");
            Task.Run(SetupChecks.RunAsync).GetAwaiter().GetResult();
            QuicPoolChecks.RunOffline();
            QuicPoolUiChecks.RunOffline();
            NodePerformanceChecks.RunOffline();
            Task.Run(QuicRelayChecks.RunAsync).GetAwaiter().GetResult();
            NetworkChecks.RunOffline();
            ChinaRoutingChecks.RunOffline();
            TuicChecks.RunOffline();
            TransportCandidateChecks.RunOffline();
            OutboundPreflightChecks.RunOffline();
            NodeRelay.RunOffline();
            TunConflictChecks.RunOffline();
            ReliabilityChecks.RunOffline();
            BrowserProtectionChecks.RunOffline();
            BrowserCompatibilityChecks.RunOffline();
            Console.WriteLine("PASS all layout and state tests (no network, profiles, tray or clipboard changes)");
            return 0;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine(exception);
            return 1;
        }
    }

    private static MainForm CreateView()
    {
        var view = new MainForm(initializeRuntime: false);
        Field<ComboBox>(view, "_profiles").Items.Add(new NodeProfile(
            "示例节点 · Los Angeles", "203.0.113.42", 443, "", "", "", ""));
        Field<ComboBox>(view, "_profiles").SelectedIndex = 0;
        SetField(view, "_profile", Field<ComboBox>(view, "_profiles").SelectedItem!);
        Invoke(view, "RefreshGuidance", true, false);
        Field<ComboBox>(view, "_profiles").Enabled = false;
        Field<ComboBox>(view, "_mode").Enabled = false;
        Field<Button>(view, "_disconnect").Enabled = true;
        Field<Button>(view, "_check").Enabled = true;
        Field<Button>(view, "_importProfile").Enabled = false;
        Field<Button>(view, "_exportProfile").Enabled = true;
        Field<Label>(view, "_state").Text = "●  已连接";
        Field<Label>(view, "_state").ForeColor = Color.FromArgb(152,240,212);
        Invoke(view, "SetExitIp", "203.0.113.42");
        Field<Label>(view, "_lastChecked").Text = "最近检查  ·  18:21:26";
        Field<Label>(view, "_latency").Text = "链路延迟  ·  节点 TCP 176 ms · 隧道首包 526 ms";
        Field<TextBox>(view, "_log").Text = string.Join(Environment.NewLine,
            Enumerable.Range(1, 30).Select(i => $"[2026-09-10 18:21:{i:00}] 布局测试：长日志可以水平滚动查看完整内容。" + new string('x', 180)));
        return view;
    }

    private static void VerifyRuntimeNetworkConfig()
    {
        // This explicit live-test path writes only to the test executable's data
        // directory. It does not run the UI connection workflow or touch routes.
        using var view = new MainForm(initializeRuntime: false);
        for (var mode = 0; mode < 2; mode++)
        {
            Field<ComboBox>(view, "_mode").SelectedIndex = mode;
            var expectedPath = Path.Combine(AppPaths.Data, mode == 0 ? "runtime-tun.json" : "runtime-proxy.json");
            Assert(!File.Exists(expectedPath), "Use a separate test output directory; an existing runtime config must not be overwritten");
            var path = (string)typeof(MainForm).GetMethod("PrepareRuntimeConfig", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(view, null)!;
            try
            {
                var root = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(path))!;
                Assert(root["route"]!["rules"]![0]!["action"]!.GetValue<string>() == "hijack-dns", "Runtime application DNS is not captured");
                Assert(root["route"]!["rules"]![0]!["port"]!.GetValue<int>() == 53, "Wrong DNS capture port");
                Assert(root["outbounds"]![0]!["network"] is null, "Legacy template still disables UDP");
                Assert(root["experimental"]!["cache_file"]!["store_dns"]!.GetValue<bool>(), "Legacy template has no DNS persistence");
                if (mode == 0)
                {
                    var tun = root["inbounds"]!.AsArray().Single(x => (string?)x?["type"] == "tun")!;
                    Assert((string?)tun["address"]![0] == RuntimeConfigBuilder.TunAddressV4, "GUI retained obsolete TUN address");
                    Assert((int)tun["mtu"]! == RuntimeConfigBuilder.TunMtu, "GUI retained obsolete TUN MTU");
                    Assert(tun["dns_address"] is null, "GUI retained obsolete DNS address");
                    Assert((string?)root["dns"]!["servers"]!.AsArray().First(x => (string?)x?["type"] == "fakeip")?["inet4_range"]
                        == NetworkTuning.FakeIpV4, "GUI TUN config omitted FakeIP");
                }
                else Assert(root["dns"]!["servers"]!.AsArray().All(x => (string?)x?["type"] != "fakeip"),
                    "GUI proxy config synthesized FakeIP");
                typeof(MainForm).GetMethod("ValidateRuntimeConfig", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, new object[] { path });
                Console.WriteLine($"PASS real runtime configuration generation, mode {mode}");
            }
            finally { File.Delete(path); }
        }
    }

    private static void VerifyBounds(Control parent)
    {
        foreach (Control child in parent.Controls)
        {
            if (!child.Visible) continue;
            // A scrolling viewport may intentionally contain a taller dashboard.
            if (parent is not ScrollableControl { AutoScroll: true })
                Assert(parent.ClientRectangle.Contains(child.Bounds), $"Clipped {Name(child)} {child.Bounds} in {Name(parent)} {parent.ClientRectangle}");
            VerifyBounds(child);
        }
        var children = parent.Controls.Cast<Control>().Where(c => c.Visible).ToArray();
        for (var i = 0; i < children.Length; i++)
        for (var j = i + 1; j < children.Length; j++)
            Assert(!children[i].Bounds.IntersectsWith(children[j].Bounds), $"Overlap: {Name(children[i])} / {Name(children[j])}");
    }

    private static void VerifyLabels(Control root)
    {
        foreach (var label in Descendants(root).OfType<Label>().Where(c => c.Visible))
        {
            var needed = label.GetPreferredSize(new Size(label.Width, 0));
            Assert(label.Height >= needed.Height, $"Truncated label {Name(label)} actual={label.Size} preferred={needed}");
        }
        foreach (var button in Descendants(root).OfType<Button>().Where(c => c.Visible))
        {
            var needed = button.GetPreferredSize(Size.Empty);
            Assert(button.Width >= needed.Width && button.Height >= needed.Height, $"Truncated button {Name(button)} actual={button.Size} preferred={needed}");
        }
    }

    private static void VerifyConnectionControls()
    {
        using var view = new MainForm(initializeRuntime: false);
        Assert(!Field<Button>(view, "_connect").Enabled, "Connect must be disabled without a profile");
        Assert(Field<Label>(view, "_title").Text.Contains("选择接入方式") && Field<Label>(view,"_guide").Text.Contains("已有节点无需登录"), "First run has no guidance");
        SetField(view, "_catalogBlocked", true);
        Invoke(view, "UpdateConnectionControls", false);
        Assert(!Field<Button>(view, "_legacy").Enabled && !Field<Button>(view, "_paste").Enabled && !Field<Button>(view, "_choose").Enabled, "Unreadable catalog can be overwritten");
        SetField(view, "_catalogBlocked", false);
        SetField(view, "_retryHint", "测试重试");
        Invoke(view, "UpdateConnectionControls", false);
        Assert(Field<Button>(view, "_connect").Text == "重新连接", "Retry missing");
        SetField(view, "_retryHint", null);
        Assert(!Field<Button>(view, "_check").Enabled, "Check must be disabled without a core");
        SetField(view, "_profile", new NodeProfile("test", "203.0.113.42", 443, "", "", "", ""));
        Invoke(view, "UpdateConnectionControls", false);
        Assert(Field<Button>(view, "_connect").Enabled, "Connect must be available after profile selection");
        Invoke(view, "UpdateConnectionControls", true);
        Assert(!Field<Button>(view, "_connect").Enabled && !Field<ComboBox>(view, "_profiles").Enabled, "Busy controls remain enabled");
        SetField(view, "_establishing", true);
        Invoke(view, "UpdateConnectionControls", true);
        Assert(Field<Button>(view, "_disconnect").Enabled, "A pending preflight or connection cannot be cancelled");
        SetField(view, "_establishing", false);
        using var runningProcess = Process.GetCurrentProcess();
        SetField(view, "_core", runningProcess);
        Invoke(view, "SetExitIp", "203.0.113.42");
        Invoke(view, "UpdateConnectionControls", false);
        Assert(!Field<Button>(view, "_connect").Enabled && Field<Button>(view, "_disconnect").Enabled, "Connected buttons are inconsistent");
        Assert(!Field<ComboBox>(view, "_profiles").Enabled && !Field<ComboBox>(view, "_mode").Enabled, "Active connection settings must be locked");
        Assert(Field<Button>(view, "_copyIp").Enabled && Field<string>(view, "_verifiedExitIp") == "203.0.113.42", "Verified IP should be independent of display text");
        Invoke(view, "ApplyBrowserCompatibility", (object)new BrowserCompatibilityResult[]
        {
            new("Bing", BrowserCompatibilityStatus.InvalidXml, 203, "text/xml", "xml-ok"),
            new("MSN 新标签页", BrowserCompatibilityStatus.InvalidXml, 200, "text/xml", "xml-ok")
        });
        Assert(Field<Label>(view, "_state").Text == "●  已连接（受限）" &&
            Field<string>(view, "_verifiedExitIp") == "203.0.113.42" &&
            ReferenceEquals(Field<Process>(view, "_core"), runningProcess),
            "Website warning must retain verified IP and connection");
        Invoke(view, "UpdateConnectedState");
        Assert(Field<Label>(view, "_state").Text == "●  已连接（受限）", "Routine IP success erased website warning");
        Invoke(view, "ApplyBrowserCompatibility", (object)new BrowserCompatibilityResult[]
        {
            new("Bing", BrowserCompatibilityStatus.Healthy, 200, "text/html", "html-prefix"),
            new("MSN 新标签页", BrowserCompatibilityStatus.Healthy, 200, "text/html", "html-prefix")
        });
        Assert(Field<Label>(view, "_state").Text == "●  已连接" &&
            Field<Label>(view, "_lastChecked").Text.StartsWith("最近检查"), "Recovered websites kept stale warning text");
        Invoke(view, "ApplyBrowserCompatibility", (object)new BrowserCompatibilityResult[]
        {
            new("Bing", BrowserCompatibilityStatus.Unavailable, null, null, "timeout")
        });
        Assert(Field<Label>(view, "_lastChecked").Text.Contains("尚未确认"), "Unknown website status falsely reported healthy");
        Invoke(view, "ApplyBrowserCompatibility", (object)new BrowserCompatibilityResult[]
        {
            new("Bing", BrowserCompatibilityStatus.Healthy, 200, "text/html", "html-prefix")
        });
        Assert(Field<Label>(view, "_lastChecked").Text.StartsWith("最近检查"), "Recovered websites kept stale unknown status");
        SetField(view,"_expectedIpv6Exit","2001:db8::1");
        view.MarkUnverified();
        Assert(!Field<Button>(view,"_copyIp").Enabled && Field<string?>(view,"_verifiedExitIp")==null
            && Field<string>(view,"_expectedIpv6Exit")=="2001:db8::1","Stale IP or lost IPv6 requirement");
        SetField(view, "_core", null);
        Invoke(view, "SetExitIp", new object?[] { null });
        Invoke(view, "UpdateConnectionControls", false);
        Assert(!Field<Button>(view, "_copyIp").Enabled && Field<Label>(view, "_latency").Text.Contains("未测量"), "Disconnect must clear stale metadata");
        Assert(Field<object?>(view, "_browserCompatibility") is null, "Disconnect kept stale website warning");
        // Waiting to reconnect after the core exited: 断开 cancels it, settings stay locked.
        SetField(view, "_reconnecting", true);
        Invoke(view, "UpdateConnectionControls", false);
        Assert(Field<Button>(view, "_disconnect").Enabled && !Field<Button>(view, "_connect").Enabled &&
            !Field<ComboBox>(view, "_mode").Enabled && !Field<ComboBox>(view, "_profiles").Enabled, "A pending reconnect could not be cancelled");
        SetField(view, "_reconnecting", false);
        Invoke(view, "UpdateConnectionControls", false);
        Field<Label>(view, "_state").Text = "●  连接失败";
        var check = (Task)typeof(MainForm).GetMethod("CheckAsync", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(view, null)!;
        check.GetAwaiter().GetResult();
        Assert(Field<Label>(view, "_state").Text == "●  连接失败", "Idle health check must not erase connection errors");
        using (var pending = new CancellationTokenSource())
        {
            var gate = Field<SemaphoreSlim>(view, "_operationGate");
            gate.Wait();
            SetField(view, "_wantConnected", true);
            SetField(view, "_connectionWait", pending);
            var disconnect = (Task)typeof(MainForm).GetMethod("DisconnectAsync", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(view, null)!;
            Assert(pending.IsCancellationRequested && !Field<bool>(view, "_wantConnected") && !disconnect.IsCompleted,
                "Disconnect waited for the operation lock before cancelling the connection");
            gate.Release();
            var deadline = Stopwatch.StartNew();
            while (!disconnect.IsCompleted && deadline.Elapsed < TimeSpan.FromSeconds(2))
            { Application.DoEvents(); Thread.Sleep(5); }
            Assert(disconnect.IsCompletedSuccessfully, "Cancelled connection did not release the disconnect workflow");
            SetField(view, "_connectionWait", null);
        }
        Console.WriteLine("PASS connection controls and verified IP state");
    }

    private static IEnumerable<Control> Descendants(Control root) => root.Controls.Cast<Control>()
        .SelectMany(child => new[] { child }.Concat(Descendants(child)));
    private static T Field<T>(MainForm view, string name) => (T)typeof(MainForm).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(view)!;
    private static void SetField(MainForm view, string name, object? value) => typeof(MainForm).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(view, value);
    private static void Invoke(MainForm view, string name, params object?[] args) => typeof(MainForm).GetMethod(name, BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(view, args);
    private static string Name(Control control) => $"{control.GetType().Name} '{(control.Name.Length > 0 ? control.Name : control.Text)}'";
    private static void Assert(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); }
}
