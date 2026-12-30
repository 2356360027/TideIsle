using VpsVpnApp.Core;

namespace VpsVpnApp;

internal sealed partial class MainForm
{
    private readonly TableLayoutPanel _metrics = Stack(), _steps = Stack();
    private readonly Label _stepOne = TextLabel("01   添加节点", 11, Color.White, FontStyle.Bold),
        _stepTwo = TextLabel("02   选择模式", 11, Color.White, FontStyle.Bold),
        _stepThree = TextLabel("03   一键连接", 11, Color.White, FontStyle.Bold);
    private readonly Label _nodeHeading = new(), _lockedMode = new();
    private Control _nodeEditor = null!;
    private readonly Label _title = new(), _guide = new(), _welcomeHint = new();
    private readonly Button _details = new(), _help = new(), _quit = new();
    private readonly Button _legacy = new(), _paste = new(), _choose = new();
    private Control _welcome = null!, _nodeCard = null!, _connectionCard = null!, _records = null!;
    private bool _catalogBlocked, _expanded;
    private string? _retryHint;
    private ToolStripItem? _trayStart, _trayStop;
    private Control BuildWelcome()
    {
        var card = Stack();
        card.Name = "FirstRun";
        ConfigureButton(_paste,"粘贴链接",true);
        Emphasize(_paste);
        ConfigureButton(_choose,"选择文件");
        ConfigureButton(_legacy,"导入旧节点");
        ConfigureButton(_serverSetup,"配置服务器");
        AddRow(card, Choice("link","已有节点 · 直接导入","已有服务时选这里。支持 VLESS、Hysteria2、TUIC 和 sing-box。",_paste,_choose),12);
        AddRow(card, Choice("transfer","换了版本 · 迁移旧节点","在同一 Windows 账户下复制加密节点，原有配置会保留。",_legacy),12);
        AddRow(card, Choice("server","只有 VPS · 配置服务器","用服务器登录信息检查环境，确认后再安装或取回节点。",_serverSetup),16);
        ConfigureLabel(_welcomeHint,"没有节点或 VPS？可以先点「服务器看板 → 体验示例」，无需填写密码。",9,TextMuted);
        AddRow(card,_welcomeHint,4);
        return card;
    }

    private void WireGuidance()
    {
        _serverSetup.Click += (_, _) => ShowSetup();
        _environment.Click += (_, _) => Diagnose();
        _legacy.Click += (_, _) => ImportLegacy();
        _paste.Click += (_, _) => ImportProfile(true);
        _choose.Click += (_, _) => ImportProfile(false);
        _importProfile.Click += (_, _) =>
        {
            var menu = new ContextMenuStrip();
            menu.Items.Add("配置服务器…", null, (_, _) => ShowSetup());
            menu.Items.Add("粘贴链接", null, (_, _) => ImportProfile(true));
            menu.Items.Add("选择文件…", null, (_, _) => ImportProfile(false));
            menu.Closed += (_, _) => BeginInvoke(() => menu.Dispose());
            menu.Show(_importProfile, 0, _importProfile.Height);
        };
        _help.Click += (_, _) => MessageBox.Show(this,
            "1. 添加节点\n用过旧版，请先从托盘退出旧版，再点“导入旧节点”。有 VPS 可点“配置服务器”，也可以粘贴节点链接或选择配置文件。\n\n" +
            "2. 连接\n选好节点，保留“整台电脑”，点击“一键连接”。看到“已连接”后即可使用。局域网始终直连。智能分流开启时，国内网站也直连。断开后可切换。\n\n" +
            "3. 使用中\n连接期间关闭窗口会收进托盘，未连接时关闭即退出。双击托盘图标返回。需要切换节点或模式时，请先断开。\n\n" +
            "4. 遇到问题\n点击“一键诊断”查看建议，组件异常时先断开再点“一键修复”。需要帮助时请在日志管理中导出筛选摘要。", "汐屿 TideIsle 使用帮助");
        _quit.Click += (_, _) => RequestExit();
    }

    private void RequestExit()
    {
        if (_setupOpen) return;
        if ((_establishing || _reconnecting || IsCoreRunning()) &&
            MessageBox.Show(this, "退出将停止 VPN，之后的网络流量将不再经过此隧道。确定退出吗？",
                "断开并退出", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        _allowClose = true;
        Close();
    }

    private void ToggleRecords()
    {
        _expanded = !_expanded;
        _records.Visible = _expanded;
        _details.Text = _expanded ? "收起活动记录" : "查看活动记录";
        if (_expanded && _records.Parent?.Parent is ScrollableControl viewport)
            viewport.ScrollControlIntoView(_records);
    }

    internal static string[] FindCatalogs(string folder)
    {
        var here = Path.GetFullPath(folder);
        var parent = Path.GetFullPath(Path.Combine(here,".."));
        var roots = new[]{parent, Path.GetFullPath(Path.Combine(parent,".."))};
        return roots.SelectMany(root => new[]{"TideIsle-1.2.0","TideIsle-1.1.0","TideIsle-1.0.0","TideIsle-2.5","PrivateLink-Next-2.4","PrivateLink-Next-2.3","PrivateLink-Next-2.2","PrivateLink-Next","PrivateLink-Source-Share"}
            .Select(name => Path.Combine(root,name,"app","data","profiles.dpapi")))
            .Append(Path.Combine(parent,"TideIsle-1.2","data","profiles.dpapi"))
            .Append(Path.Combine(parent,"TideIsle-1.1","data","profiles.dpapi"))
            .Append(Path.Combine(parent,"TideIsle-1","data","profiles.dpapi"))
            .Append(Path.Combine(parent,"TideIsle","data","profiles.dpapi"))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(path => !path.Equals(Path.Combine(here,"data","profiles.dpapi"), StringComparison.OrdinalIgnoreCase) && File.Exists(path))
            .ToArray();
    }

    private string? PickCatalog()
    {
        var found = FindCatalogs(AppPaths.Base);
        if (found.Length > 0)
        {
            using var window = new Form { Text="选择要导入的版本", StartPosition=FormStartPosition.CenterParent,
                Font=Font, BackColor=PageBackground, ClientSize=new Size(550,380), AutoScroll=true, MinimizeBox=false, MaximizeBox=false };
            var stack = Stack();
            stack.Padding=new Padding(24);
            window.Controls.Add(stack);
            AddRow(stack,TextLabel("从哪个版本复制节点？",15,Ink,FontStyle.Bold),8);
            AddRow(stack,TextLabel("只复制所选版本的加密节点，不合并或覆盖文件。",10,TextMuted),16);
            string? chosen = null;
            foreach (var path in found)
            {
                var button = new Button();
                var baseDir = new FileInfo(path).Directory?.Parent;
                var sourceFolder = baseDir?.Name=="TideIsle-1.2" ? "TideIsle-1.2.0" : baseDir?.Name=="TideIsle-1.1" ? "TideIsle-1.1.0" : baseDir?.Name=="TideIsle-1" ? "TideIsle-1.0.0" : baseDir?.Name=="TideIsle" ? "TideIsle-2.5" : baseDir?.Parent?.Name;
                ConfigureButton(button,sourceFolder switch
                {
                    "TideIsle-1.2.0" => "汐屿 TideIsle 1.2",
                    "TideIsle-1.1.0" => "汐屿 TideIsle 1.1",
                    "TideIsle-1.0.0" => "汐屿 TideIsle 1.0",
                    "TideIsle-2.5" => "汐屿 TideIsle 2.5",
                    "PrivateLink-Next-2.4" => "PrivateLink Next 2.4", "PrivateLink-Next-2.3" => "PrivateLink Next 2.3", "PrivateLink-Next-2.2" => "PrivateLink Next 2.2",
                    "PrivateLink-Next" => "PrivateLink Next 2.1",
                    _ => "PrivateLink 原版"
                });
                button.Dock = DockStyle.Top;
                button.Click += (_,_) => { chosen=path; window.DialogResult=DialogResult.OK; };
                AddRow(stack,button,8);
            }
            var other = new Button();
            ConfigureButton(other,"手动选择文件…");
            other.Click += (_,_) => window.DialogResult=DialogResult.Retry;
            AddRow(stack,other);
            if (window.ShowDialog(this) != DialogResult.Retry) return chosen;
        }
        using var picker = new OpenFileDialog { Title="请选择旧版 data 文件夹里的 profiles.dpapi", Filter="加密节点|profiles.dpapi" };
        return picker.ShowDialog(this)==DialogResult.OK ? picker.FileName : null;
    }

    private void ImportLegacy()
    {
        if (Program.OtherClientRunning())
        {
            MessageBox.Show(this, "请先从系统托盘退出旧版，再导入节点。");
            return;
        }
        var source = PickCatalog();
        if (source == null) return;
        if (MessageBox.Show(this, $"从以下位置复制加密节点？\n\n{source}\n\n旧版文件保持原样。导入后请确认节点再连接。",
            "确认导入来源", MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return;
        try
        {
            ProfileStore.ImportLegacy(source);
            LoadProfiles();
            _guide.Text = $"已导入 {_profiles.Items.Count} 个节点。确认所选节点后，点击“一键连接”。";
            _connect.Focus();
        }
        catch
        {
            MessageBox.Show(this, "未能导入。请确认文件来自同一 Windows 账户且新版没有已保存的节点。也可以使用节点链接。", "导入未完成");
        }
    }

    private void RefreshGuidance(bool running, bool busy)
    {
        var empty = _profile is null;
        var pending = _establishing || _reconnecting;
        _metrics.Visible = running && !pending;
        _steps.Visible = !running || pending;
        Step(_stepOne,empty);
        Step(_stepTwo,!empty && !pending);
        Step(_stepThree,pending);
        _closeHint.Text = running || pending ? "双击托盘图标返回" : "未连接时关闭即退出";
        _nodeEditor.Visible = _mode.Visible = !running && !pending;
        _lockedMode.Visible = running || pending;
        _lockedMode.Text = IsProxyMode() ? "系统代理" : "整台电脑";
        _modeHint.Text = running || pending ? RoutingSummary :
            IsProxyMode() ? "部分游戏和应用不会使用系统代理" : "使用此模式需要管理员权限";
        var name = _profile?.Name ?? "";
        _nodeHeading.Text = running || pending ? "所选节点    " + (name.Length > 42 ? name[..42] + "…" : name) : "选择节点";
        _copyIp.Visible = running && !pending;
        _monitor.Enabled=_mobile.Enabled=_review.Enabled=!pending && !busy;
        _mobile.Visible=_review.Visible=!empty;
        _environment.Visible = !pending;
        _profileHint.Text = running || pending ? "更换节点或模式前，请先断开。" :
            _profile == null ? "请选择节点" : $"已选择 {_profile.ProtocolDisplayName}   ·   " +
            (_profiles.SelectedIndex == 0 ? "默认节点" : "可在节点管理中设为默认");
        if (_tray != null) _tray.Text = "汐屿 TideIsle 1.4  ·  " + (pending ? "连接中" : running ? _failedChecks > 0 ? "等待复查" : "已连接" : "未连接");
        _welcome.Visible = empty;
        _connectionCard.Visible = !empty;
        _nodeCard.Visible = !empty && (!running || pending);
        _traffic.Visible = !empty && running && !pending;
        _activeName.Text = running && !pending ? "当前节点  /  " + (name.Length > 24 ? name[..24]+"…" : name) : "连接状态";
        _environment.Enabled = !pending && !busy;
        _serverSetup.Enabled = _legacy.Enabled = _paste.Enabled = _choose.Enabled = !_catalogBlocked && !busy;
        _title.Text = empty ? "第一步，选择接入方式" : running && !pending ? "实时网络" : "我的连接";
        _guide.Text = _catalogBlocked ? "已有节点文件无法读取。请用原 Windows 账户打开，或先备份并检查新版的节点文件。"
            : empty ? "下面三种方式任选一种。已有节点无需登录服务器。"
            : pending ? _reconnecting ? "连接中断，正在尝试恢复。点击“取消连接”可停止重试。" : "请等待验证完成，需要停止时点击“取消连接”。"
            : running ? _state.Text.Contains("受限") ? "部分网站检查异常。请先尝试访问目标网站，再点“立即检查”。"
                : _failedChecks > 0 ? "暂时无法确认出口，正在自动复查。也可以点击“立即检查”。"
                : "显示本机核心处理的流量，含直连和内部转发，不代表服务器计费流量。"
            : _state.Text.Contains("出口异常") ? "出口与预期不符，已断开。请检查节点和其他代理设置后再连接。"
            : _state.Text.Contains("核心已退出") ? "自动重连已停止。请先确认网络可用，再点击“重新连接”。"
            : _retryHint ?? "第二步，确认节点和模式，再点「一键连接」。整机模式需管理员权限。";
        _guide.ForeColor = _catalogBlocked || _retryHint != null || _failedChecks > 0 || _state.Text.Contains("出口异常")
            ? Color.FromArgb(153,63,31) : TextMuted;
        _connect.Text = _retryHint is null && !_state.Text.Contains("核心已退出") ? "一键连接" : "重新连接";
        _welcomeHint.Text = _catalogBlocked ? "为防止覆盖，已暂停导入。请确认登录账户后重新打开应用。" :
            "没有节点或 VPS？可以先点「服务器看板 → 体验示例」，无需填写密码。";
        _disconnect.Text = pending ? "取消连接" : "断开连接";
        _connect.Visible = !pending && !running;
        _disconnect.Visible = pending || running;
        _check.Visible = running && !pending;
        _edge.Visible = running && !pending;
        _edge.Enabled = running && !pending && _failedChecks==0;
        _launchEdgeAfterConnect.Visible = !running && !pending;
        _ip.Visible = running && !pending;
        _serverSetup.TabIndex = 2;
        _quit.ForeColor = running || pending ? Color.FromArgb(150,60,55) : TextMuted;
        if (_trayStop != null) _trayStop.Text = pending ? "取消连接" : "断开";
        _latency.Visible = running && !pending;
        _exportProfile.TabIndex = 10;
        _disconnect.TabIndex = 0;
        _quit.Text = running || pending ? "断开并退出" : "退出程序";
        if (_trayStart != null) _trayStart.Enabled = _connect.Enabled;
        if (_trayStop != null) _trayStop.Enabled = _disconnect.Enabled;
    }

    private static string FailureHelp(Exception error) => error switch
    {
        FileNotFoundException => "请点击“一键诊断”，检查并修复内置组件。",
        _ when error.Message.Contains("管理员") => "请以管理员身份重新打开，或改选系统代理模式。",
        _ when error.Message.Contains("另一个全局代理") => "请关闭其他代理的 TUN 模式，再点击“重新连接”。",
        _ when error.Message.Contains("另一份 PrivateLink 或汐屿") => "请先从系统托盘退出旧版，再重新连接。",
        _ when error.Message.Contains("出口") => "出口校验未通过。请检查节点和其他代理设置，或改选其他节点。",
        _ => "请确认本机可以上网，再重新连接或换一个节点。详情见活动记录。"
    };
}
