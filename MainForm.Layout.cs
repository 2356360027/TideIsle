using VpsVpnApp.Core;

namespace VpsVpnApp;

internal sealed partial class MainForm
{
    private static readonly Color PageBackground = Color.FromArgb(243,246,245);
    private static readonly Color TextPrimary = Color.FromArgb(23,49,73);
    private static readonly Color TextMuted = Color.FromArgb(74,96,112);
    private static readonly Color Accent = Color.FromArgb(142,227,208);

    private void InitializeLayout()
    {
        SuspendLayout();
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Font = new Font("Microsoft YaHei UI", 9F);
        Icon = new Icon(SetupRuntime.Resource("icon"));
        Text = "汐屿 TideIsle 1.4  ·  连接中心";
        BackColor = PageBackground;
        ClientSize = new Size(1120, 720);
        MinimumSize = new Size(720, 480);
        StartPosition = FormStartPosition.CenterScreen;
        Shown += (_,_) => FitDesktop(this);

        var shell = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1,
            Margin = Padding.Empty, Padding = Padding.Empty
        };
        shell.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 214));
        shell.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        shell.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        var sidebar = BuildSidebar();
        shell.Controls.Add(sidebar, 0, 0);

        var viewport = new Panel
        {
            Dock = DockStyle.Fill, AutoScroll = true,
            Margin = Padding.Empty, Padding = new Padding(28, 24, 28, 24)
        };
        var dashboard = Stack();
        dashboard.Name = "Dashboard";
        var header = Across();
        var heading = Stack();
        heading.Padding = new Padding(0,8,16,4);
        ConfigureLabel(_title, "", 22, Ink, FontStyle.Bold);
        ConfigureLabel(_guide, "", 10, TextMuted);
        AddRow(heading, _title, 6);
        AddRow(heading, _guide);
        header.Controls.Add(heading,1,0);
        var map = new Art("map"){ Size=new Size(192,80), Anchor=AnchorStyles.Right, Margin=new Padding(0,0,7,0) };
        header.Controls.Add(map,2,0);
        AddRow(dashboard, header, 10);
        AddRow(dashboard, Shortcuts(), 12);
        AddRow(dashboard, _welcome = BuildWelcome(), 14);
        AddRow(dashboard, _nodeCard = BuildProfileCard(), 14);
        AddRow(dashboard, _connectionCard = BuildConnectionCard(), 14);
        AddRow(dashboard, BuildTraffic(), 12);
        var footer = ActionRow();
        ConfigureButton(_details, "查看活动记录");
        ConfigureButton(_openLog, "日志管理");
        ConfigureButton(_help, "使用帮助");
        ConfigureButton(_quit, "退出程序");
        ConfigureButton(_environment, "一键诊断");
        footer.Controls.AddRange([_environment, _details, _openLog, _help]);
        footer.WrapContents = false;
        footer.Dock = DockStyle.None;
        footer.Anchor = AnchorStyles.Left;
        var commands = Across();
        commands.Controls.Add(footer,1,0);
        _quit.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        _quit.Margin = Padding.Empty;
        commands.Controls.Add(_quit,2,0);
        AddRow(dashboard, commands, 10);
        AddRow(dashboard, _records = BuildLogCard());
        _records.Visible = false;
        _details.Click += (_, _) => ToggleRecords();
        dashboard.RowStyles[^1].SizeType = SizeType.Percent;
        dashboard.RowStyles[^1].Height = 100;
        viewport.Controls.Add(dashboard);
        // Let the log use spare height. Short windows scroll the entire dashboard
        // instead of shrinking cards until their children overlap or disappear.
        viewport.ClientSizeChanged += (_, _) => dashboard.MinimumSize = new Size(
            (int)(605f * DeviceDpi / 96), Math.Max(0, viewport.ClientSize.Height - viewport.Padding.Vertical));
        shell.Controls.Add(viewport, 1, 0);
        Controls.Add(shell);
        void Adapt()
        {
            if (IsDisposed || !IsHandleCreated || WindowState==FormWindowState.Minimized) return;
            var scale=DeviceDpi/96f;
            bool compact=ClientSize.Width < 925*scale;
            sidebar.Visible=!compact;
            shell.ColumnStyles[0].Width=compact ? 0 : (int)(214*scale);
            map.Visible=ClientSize.Width>=780*scale && ClientSize.Height>=565*scale;
            var x=(int)((compact ? 14:28)*scale);
            var y=(int)((ClientSize.Height<580*scale?12:24)*scale);
            viewport.Padding=new Padding(x,y,x,y);
            dashboard.MinimumSize = new Size((int)(605*scale),Math.Max(0,viewport.ClientSize.Height-2*y));
        }
        Shown+=(_,_)=>Adapt();
        ClientSizeChanged+=(_,_)=>Adapt();
        DpiChanged+=(_,_)=>BeginInvoke(Adapt);
        UpdateModeHint();
        UpdateConnectionControls();
        ResumeLayout(true);
    }

    private readonly Label _transportName = new(), _channelInfo = new(), _summary = new(), _currentDelay = new();
    private readonly Panel _trend = new() { Dock = DockStyle.Top, Height = 72, AccessibleName = "隧道首包时间柱状图" };
    private readonly Queue<long?> _history = new();

    private void ClearSamples()
    {
        _history.Clear();
        _transportName.Text = "待连接";
        _channelInfo.Text = "暂无会话";
        _currentDelay.Text = "— ms";
        _summary.Text = "等待检测";
        _trend.Invalidate();
    }

    private void ShowSample(long? ms)
    {
        if (_sessionProfile is { } node)
        {
            _transportName.Text = node.IsHysteria2 ? "Hysteria2" : node.IsTuic ? "TUIC" : node.Multiplex ? "VLESS · Mux" : "VLESS · Vision";
            _channelInfo.Text = _quicPool is { } pool ? $"可用会话  {pool.ReadyMemberCount} / {_quicPoolPlan?.SessionCount}"
                : node.UsesQuic ? "单会话" : node.Multiplex ? "TCP 连接复用" : "TCP 直连隧道";
        }
        if (_history.Count == 20) _history.Dequeue();
        _history.Enqueue(ms);
        _currentDelay.Text = ms.HasValue ? $"{ms} ms" : "未测到";
        var valid = _history.OfType<long>().Order().ToArray();
        var n = valid.Length;
        var median = n == 0 ? "—" : ((valid[n/2] + valid[(n-1)/2]) / 2.0).ToString("0.#");
        _summary.Text = $"中位数  {median} ms\n未测到  {_history.Count - n} / {_history.Count} 次";
        _trend.Invalidate();
    }

    private void DrawTrend(object? sender, PaintEventArgs e)
    {
        float step = _trend.Width / 20f;
        var top = Math.Max(1, _history.Max() ?? 1);
        int i = 20 - _history.Count;
        using var grid = new Pen(Color.FromArgb(68,102,129));
        using var bars = new SolidBrush(Accent);
        for (int j = 1; j <= 3; j++)
            e.Graphics.DrawLine(grid, 0, j * (_trend.Height - 1) / 3, _trend.Width, j * (_trend.Height - 1) / 3);
        foreach (var ms in _history)
        {
            float h = Math.Max(4, (ms ?? 0) * (_trend.Height - 3f) / top);
            e.Graphics.FillRectangle(ms.HasValue ? bars : Brushes.Orange, i++ * step, _trend.Height - h, step * .72f, h);
        }
    }

    private Control BuildSidebar()
    {
        var sidebar = Stack();
        sidebar.AutoScroll = true;
        sidebar.Dock = DockStyle.Fill;
        sidebar.AutoSize = false;
        sidebar.BackColor = Rail;
        sidebar.Padding = new Padding(20, 30, 20, 22);
        var brand = Across();
        brand.Controls.Add(new Art("brand"){ Size=new Size(34,34), Margin=new Padding(0,0,8,0), Anchor=AnchorStyles.Left },0,0);
        var wordmark = TextLabel("汐屿",16,Color.White,FontStyle.Bold);
        wordmark.TextAlign=ContentAlignment.MiddleLeft;
        brand.Controls.Add(wordmark,1,0);
        AddRow(sidebar, brand, 8);
        AddRow(sidebar, TextLabel("               T I D E I S L E   1.4",8,Accent,FontStyle.Bold),40);
        var dim = Color.FromArgb(189,211,221);
        AddRow(_steps, TextLabel("连接步骤", 9, dim), 14);
        foreach (var label in new[]{ _stepOne, _stepTwo, _stepThree })
        {
            label.Padding = new Padding(12,12,2,12);
            label.Font = new Font("Microsoft YaHei UI",10,FontStyle.Bold);
            AddRow(_steps,label,6);
        }
        AddRow(_steps, TextLabel("默认使用推荐模式即可。\n连接前会自动验证出口。", 8.5F, dim), 8);
        AddRow(sidebar, _steps);
        AddRow(sidebar, _metrics);
        AddRow(_metrics, TextLabel("当前传输协议", 9, dim), 4);
        ConfigureLabel(_transportName, "待连接", 13, Color.White, FontStyle.Bold);
        AddRow(_metrics, _transportName, 6);
        ConfigureLabel(_channelInfo, "暂无会话", 9, Accent);
        AddRow(_metrics, _channelInfo, 30);
        AddRow(_metrics, TextLabel("隧道首包 · 最近 20 次", 9, dim), 6);
        ConfigureLabel(_currentDelay, "— ms", 16, Color.White, FontStyle.Bold);
        AddRow(_metrics, _currentDelay, 8);
        _trend.Paint += DrawTrend;
        AddRow(_metrics, _trend, 8);
        ConfigureLabel(_summary, "等待检测", 8.5F, dim);
        AddRow(_metrics, _summary);
        AddRow(sidebar, new Panel { Dock = DockStyle.Fill, Margin = Padding.Empty });
        sidebar.RowStyles[^1].SizeType = SizeType.Percent;
        sidebar.RowStyles[^1].Height = 100;
        AddRow(sidebar, new Panel { Dock = DockStyle.Top, Height = 1, BackColor = Color.FromArgb(54,85,108) }, 14);
        ConfigureLabel(_closeHint, "", 8.5F, dim);
        AddRow(sidebar, _closeHint, 10);
        AddRow(sidebar, TextLabel("汐屿 TideIsle\n构建 " + AppInfo.Build, 8, Color.FromArgb(163,191,209)));
        return sidebar;
    }

    private Control BuildConnectionCard()
    {
        var card = Card("ConnectionCard", new Padding(22, 15, 22, 14));
        card.BackColor = Color.FromArgb(35,73,99);
        var columns = new TableLayoutPanel
        {
            Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2, RowCount = 1, Margin = Padding.Empty
        };
        columns.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 54));
        columns.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 46));
        columns.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var status = Stack();
        status.Padding = new Padding(0, 0, 16, 0);
        ConfigureLabel(_activeName, "连接状态", 9, Accent, FontStyle.Bold);
        AddRow(status, _activeName, 4);
        ConfigureLabel(_state, "●  未连接", 21, Color.FromArgb(232,245,248), FontStyle.Bold);
        AddRow(status, _state, 4);
        ConfigureLabel(_ip, "出口 IP  ·  未检测", 10, Color.FromArgb(232,245,248));
        AddRow(status, _ip, 4);
        ConfigureLabel(_lastChecked, "尚未检查网络", 8.5F, Color.FromArgb(197,222,231));
        AddRow(status, _lastChecked, 6);
        _smartRouting.Name = "SmartRouting";
        void RouteLabel() => _smartRouting.Text = _smartRouting.Checked ? "智能分流 · 国内直连，海外走 VPN" : "智能分流已关 · 公网走 VPN";
        _smartRouting.AutoSize = true;
        _smartRouting.ForeColor = Color.White;
        try { _smartRouting.Checked = !File.Exists(RoutingFile) || File.ReadAllText(RoutingFile).Trim()=="smart"; }
        catch { _smartRouting.Checked=false; }
        RouteLabel();
        _smartRouting.CheckedChanged += (_,_) => {
            RouteLabel();
            try { SecureFiles.Write(RoutingFile, _smartRouting.Checked ? "smart" : "vpn"); }
            catch { MessageBox.Show(this,"未能保存偏好，本次选择仍有效。请检查程序目录的写入权限。"); }
            UpdateModeHint();
        };
        AddRow(status, _smartRouting);
        columns.Controls.Add(status, 0, 0);

        var settings = Stack();
        AddRow(settings, TextLabel("运行模式", 9, Color.FromArgb(232,245,248), FontStyle.Bold), 6);
        _mode.Name = "ConnectionMode";
        _mode.AccessibleName = "运行模式";
        _mode.DropDownStyle = ComboBoxStyle.DropDownList;
        _mode.Items.AddRange(["整台电脑（推荐）", "仅使用系统代理的应用"]);
        _mode.SelectedIndex = 0;
        _mode.Dock = DockStyle.Top;
        _mode.FlatStyle = FlatStyle.Standard;
        AddRow(settings, _mode, 6);
        ConfigureLabel(_lockedMode,"",13,Color.White,FontStyle.Bold);
        AddRow(settings,_lockedMode,6);
        ConfigureLabel(_modeHint, "", 8.5F, Color.FromArgb(197,222,231));
        AddRow(settings, _modeHint, 12);
        var actions = ActionRow();
        ConfigureButton(_connect, "一键连接", primary: true);
        _connect.MinimumSize = new Size(142,42);
        ConfigureButton(_disconnect, "断开");
        _disconnect.MinimumSize = new Size(142,42);
        _disconnect.Enabled = false;
        actions.Controls.AddRange([_connect, _disconnect]);
        AddRow(settings, actions);
        columns.Controls.Add(settings, 1, 0);
        AddRow(card, columns, 8);

        ConfigureLabel(_latency, "链路延迟  ·  未测量", 8.5F, Color.FromArgb(197,222,231));
        AddRow(card, _latency, 10);
        var tools = ActionRow();
        _launchEdgeAfterConnect.Text = "连接后打开防护 Edge（会设置 WebRTC 防护策略）";
        _launchEdgeAfterConnect.AutoSize = true;
        _launchEdgeAfterConnect.ForeColor = Color.FromArgb(232,245,248);
        _launchEdgeAfterConnect.Margin = new Padding(0, 7, 18, 7);
        ConfigureButton(_edge, "启动防护 Edge");
        ConfigureButton(_check, "立即检查");
        ConfigureButton(_copyIp,"复制出口 IP");
        tools.Controls.AddRange([_launchEdgeAfterConnect, _check, _copyIp, _edge]);
        AddRow(card, tools);
        return card;
    }

    private Control BuildProfileCard()
    {
        var card = Card("ProfileCard", new Padding(22, 16, 22, 16));
        ConfigureLabel(_nodeHeading,"选择节点",12,Ink,FontStyle.Bold);
        AddRow(card,_nodeHeading,5);
        ConfigureLabel(_profileHint, "", 9F, TextMuted);
        AddRow(card, _profileHint, 10);
        var row = new TableLayoutPanel
        {
            Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 3, RowCount = 1, Margin = Padding.Empty
        };
        row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        row.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        _profiles.Name = "NodeProfiles";
        _profiles.AccessibleName = "出口节点";
        _profiles.DropDownStyle = ComboBoxStyle.DropDownList;
        _profiles.DisplayMember = "Name";
        _profiles.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        _profiles.Margin = new Padding(0, 0, 12, 0);
        _profiles.DropDown += (_, _) =>
        {
            var longest = _profiles.Items.Cast<object>().Select(item =>
                TextRenderer.MeasureText(_profiles.GetItemText(item), _profiles.Font).Width).DefaultIfEmpty(0).Max();
            _profiles.DropDownWidth = Math.Min(Screen.FromControl(this).WorkingArea.Width,
                Math.Max(_profiles.Width, longest + SystemInformation.VerticalScrollBarWidth + 12));
        };
        ConfigureButton(_importProfile, "添加节点 ▾");
        ConfigureButton(_exportProfile, "节点管理 ▾");
        _exportProfile.Margin = Padding.Empty;
        row.Controls.Add(_profiles, 0, 0);
        row.Controls.Add(_importProfile, 1, 0);
        row.Controls.Add(_exportProfile, 2, 0);
        _nodeEditor = row;
        AddRow(card, row);
        return card;
    }

    private Control BuildLogCard()
    {
        var card = Card("LogCard", new Padding(22, 14, 22, 16));
        card.Dock = DockStyle.Fill;
        card.MinimumSize = new Size(0, 160);
        var header = new TableLayoutPanel
        {
            Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2, RowCount = 1, Margin = Padding.Empty
        };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        header.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var title = TextLabel("活动记录", 11, TextPrimary, FontStyle.Bold);
        title.TextAlign = ContentAlignment.MiddleLeft;
        header.Controls.Add(title, 0, 0);
        var actions = ActionRow();
        actions.WrapContents = false;
        _copyIp.Enabled = false;
        actions.Controls.Add(TextLabel("当前会话  ·  最近记录",9,TextMuted));
        header.Controls.Add(actions, 1, 0);
        AddRow(card, header, 10);
        _log.Name = "ActivityLog";
        _log.AccessibleName = "活动记录";
        _log.Multiline = true;
        _log.ReadOnly = true;
        _log.WordWrap = false;
        _log.ScrollBars = ScrollBars.Both;
        _log.Dock = DockStyle.Fill;
        _log.MinimumSize = new Size(0, 84);
        _log.BackColor = Color.FromArgb(248,251,250);
        _log.BorderStyle = BorderStyle.None;
        _log.Font = new Font("Consolas", 9F);
        _log.ForeColor = Color.FromArgb(57,82,109);
        AddRow(card, _log);
        card.RowStyles[^1].SizeType = SizeType.Percent;
        card.RowStyles[^1].Height = 100;
        return card;
    }

    private static TableLayoutPanel Stack() => new()
    {
        Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
        ColumnCount = 1, RowCount = 0, Margin = Padding.Empty,
        ColumnStyles = { new ColumnStyle(SizeType.Percent, 100) }
    };

    private static TableLayoutPanel Card(string name, Padding padding)
    {
        var card = Stack();
        card.Name = name;
        card.BackColor = Color.White;
        card.Padding = padding;
        return card;
    }

    private static void AddRow(TableLayoutPanel layout, Control control, int bottomGap = 0)
    {
        var row = layout.RowCount++;
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        control.Margin = new Padding(0, 0, 0, bottomGap);
        layout.Controls.Add(control, 0, row);
    }

    private static FlowLayoutPanel ActionRow() => new()
    {
        Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
        WrapContents = true, Margin = Padding.Empty
    };

    private static Label TextLabel(string text, float size, Color color, FontStyle style = FontStyle.Regular)
    {
        var label = new Label();
        ConfigureLabel(label, text, size, color, style);
        return label;
    }

    private static void ConfigureLabel(Label label, string text, float size, Color color, FontStyle style = FontStyle.Regular)
    {
        label.Text = text;
        label.AutoSize = true;
        label.Dock = DockStyle.Fill;
        label.Font = new Font("Microsoft YaHei UI", size, style);
        label.ForeColor = color;
        label.Margin = Padding.Empty;
        label.UseMnemonic = false;
    }

    private static void ConfigureButton(Button button, string text, bool primary = false)
    {
        button.Text = text;
        button.AutoSize = true;
        button.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        button.MinimumSize = new Size(80, 38);
        button.Padding = new Padding(12, 5, 12, 5);
        button.Margin = new Padding(0, 0, 8, 0);
        button.BackColor = primary ? Accent : Color.White;
        button.ForeColor = primary ? Color.FromArgb(15,47,59) : TextPrimary;
        button.FlatStyle = FlatStyle.Flat;
        button.FlatAppearance.BorderSize = primary ? 0 : 1;
        button.FlatAppearance.BorderColor = Color.FromArgb(211,223,225);
        button.FlatAppearance.MouseOverBackColor = primary ? Color.FromArgb(113,218,198) : Color.FromArgb(223,242,238);
        button.Font = new Font("Microsoft YaHei UI", 9F, primary ? FontStyle.Bold : FontStyle.Regular);
        button.Cursor = Cursors.Hand;
    }
}
