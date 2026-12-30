using VpsVpnApp.Core;
using Renci.SshNet.Common;

namespace VpsVpnApp;

internal sealed partial class MainForm
{
    private readonly Button _serverSetup = new(), _environment = new();

    private void ManageNode()
    {
        if (_profile is not { } selected) return;
        var menu = new ContextMenuStrip();
        var editable = !IsCoreRunning() && !_establishing && !_reconnecting;
        menu.Items.Add("设为默认节点", null, (_, _) => EditNode(selected, "default")).Enabled = editable;
        menu.Items.Add("重命名…", null, (_, _) => EditNode(selected, "rename")).Enabled = editable;
        menu.Items.Add("分享节点…", null, (_, _) => ExportProfile());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("从本机移除…", null, (_, _) => EditNode(selected, "remove")).Enabled = editable;
        menu.Closed += (_, _) => BeginInvoke(() => menu.Dispose());
        menu.Show(_exportProfile, 0, _exportProfile.Height);
    }

    private void EditNode(NodeProfile selected, string action)
    {
        if (_setupOpen || IsCoreRunning() || _establishing || _reconnecting) return;
        _setupOpen = true;
        try
        {
            var list = ProfileStore.LoadAll().ToList();
            var index = list.IndexOf(selected);
            if (index < 0 || !_profiles.Items.Cast<NodeProfile>().SequenceEqual(list))
            {
                MessageBox.Show(this, "本机节点列表有变化，请重新打开应用后操作。");
                return;
            }
            if (action == "rename")
            {
                string name = Microsoft.VisualBasic.Interaction.InputBox("给节点起一个方便识别的名字（最多 40 个字符）", "重命名节点", selected.Name).Trim();
                if (name.Length == 0) return;
                if (name.Length > 40 || name.Any(char.IsControl) || name.Contains("://"))
                {
                    MessageBox.Show(this, "请使用不超过 40 个字符的普通名称。");
                    return;
                }
                list[index] = selected with { Name = name };
            }
            else if (action == "default")
            {
                list.RemoveAt(index);
                list.Insert(0, selected);
            }
            else if (action == "remove")
            {
                if (MessageBox.Show(this, "确定从本机移除所选节点吗？不会删除服务器上的服务。请确保你仍有导入来源。",
                    "移除节点", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                list.RemoveAt(index);
            }
            else return;
            if (list.Count == 0) File.Delete(Path.Combine(AppPaths.Data, "profiles.dpapi"));
            else ProfileStore.SaveAll(list);
            LoadProfiles();
            if (action == "rename") _profiles.SelectedIndex = index;
            UpdateConnectionControls();
            if (action == "default") _guide.Text = "已设为默认节点。下次打开应用时会优先选中它。";
        }
        catch { MessageBox.Show(this, "未能更新节点，请检查本机文件权限。"); }
        finally { _setupOpen = false; }
    }
    private bool _setupOpen;
    private void ShowSetup(IReadOnlyList<NodeProfile>? import = null, bool environment = false)
    {
        if (_setupOpen || _establishing || _reconnecting || IsCoreRunning() || _closing) return;
        _setupOpen = true;
        try
        {
            using var wizard = new SetupDialog(import, environment);
            wizard.ShowDialog(this);
            if (wizard.Saved)
            {
                LoadProfiles();
                UpdateConnectionControls();
                _guide.Text = "已选中验证通过的节点。保留推荐模式，点击“一键连接”即可使用。";
                _connect.Focus();
                if (wizard.ConnectNow) BeginInvoke(async () => await ConnectFromUserAsync());
            }
        }
        finally { _setupOpen = false; }
    }

    internal sealed class SetupDialog : Form
    {
        private readonly TextBox _user=new(){Text="root",Dock=DockStyle.Top,MaxLength=64,AccessibleName="SSH 登录名"};
        private readonly CheckBox _docker=new(){Text="Docker 容器部署 · 验证成功后自动连接（仅限空白服务器）",AutoSize=true};
        private readonly TextBox _host = new() { PlaceholderText = "例如 203.0.113.42", MaxLength = 80 };
        private readonly TextBox _port = new() { Text = "22", MaxLength = 12 };
        private readonly ComboBox _method = new() { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly TextBox _password = new() { UseSystemPasswordChar = true, MaxLength = 1024 };
        private readonly Button _key = new(), _go = new(), _cancel = new();
        private readonly Label _serverNote = new();
        private readonly Label _resultTitle = new();
        private Control _card = null!;
        private readonly Label _status = new(), _credential = new(), _phase = new();
        private readonly ProgressBar _progress = new() { Dock = DockStyle.Top, Height = 5, Visible = false };
        private readonly TableLayoutPanel _inputs = Stack();
        private readonly bool _local;
        private readonly IReadOnlyList<NodeProfile>? _import;
        private string? _keyPath;
        private CancellationTokenSource? _job;
        private bool _writing, _done;
        internal bool Saved { get; private set; }
        internal bool ConnectNow { get; private set; }

        internal SetupDialog(IReadOnlyList<NodeProfile>? import = null, bool environment = false)
        {
            _local = environment;
            _import = import;
            var server = import == null && !environment;
            Icon = new Icon(SetupRuntime.Resource("icon"));
            Text = "汐屿 TideIsle   /   设置助手";
            AutoScaleDimensions = new SizeF(96,96);
            AutoScaleMode = AutoScaleMode.Dpi;
            Font = new Font("Microsoft YaHei UI", 10);
            BackColor = PageBackground;
            ClientSize = new Size(646, server ? 760 : 410);
            MinimumSize = new Size(490, 340);
            StartPosition = FormStartPosition.CenterParent;
            Shown += (_,_) => FitDesktop(this);
            MinimizeBox = false;
            ShowInTaskbar = false;
            var viewport = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(24) };
            Controls.Add(viewport);
            var stack = Stack();
            viewport.Controls.Add(stack);
            if(import != null) ClientSize = new Size(646, 500);
            var band = Card("SetupTitle",new Padding(18,16,18,16));
            band.BackColor = Rail;
            AddRow(band,TextLabel(server ? "配置我的服务器" : environment ? "本机环境" : "验证并添加节点",16,Color.White,FontStyle.Bold),6);
            ConfigureLabel(_phase, server ? "第 1 步  ·  登录并核对服务器身份" :
                environment ? "无需另外安装 .NET、SSH 客户端或下载驱动包。" : "通过临时连接检查出口，当前网络保持不变。", 9, Accent);
            AddRow(band, _phase);
            AddRow(stack,band,12);
            var card = Card("SetupFields", new Padding(20,18,20,18));
            _card = card;
            AddRow(stack, card, 14);
            ConfigureLabel(_resultTitle,"",15,Teal,FontStyle.Bold);
            _resultTitle.Visible = false;
            AddRow(stack,_resultTitle,10);
            if (server)
            {
                AddRow(card, _inputs);
                AddRow(_inputs, TextLabel("Ubuntu / Debian · 使用 root 或具备免密 sudo 权限的 SSH 账户。", 9, TextMuted), 14);
                var row = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2, RowCount = 2, Margin = Padding.Empty };
                row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 70));
                row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 30));
                row.Controls.Add(TextLabel("服务器公网 IPv4", 10, TextPrimary, FontStyle.Bold), 0, 0);
                row.Controls.Add(TextLabel("SSH 端口", 10, TextPrimary, FontStyle.Bold), 1, 0);
                _host.AccessibleName = "公网 IPv4";
                _port.AccessibleName = "SSH 端口";
                _host.Dock = _port.Dock = DockStyle.Top;
                _host.Margin = new Padding(0,6,14,0);
                _port.Margin = new Padding(0,6,0,0);
                row.Controls.Add(_host, 0, 1);
                row.Controls.Add(_port, 1, 1);
                AddRow(_inputs, row, 14);
                AddRow(_inputs,TextLabel("SSH 登录名",10,TextPrimary,FontStyle.Bold),6);
                AddRow(_inputs,_user,10);
                AddRow(_inputs,_docker,12);
                _docker.CheckedChanged+=(_,_)=>_serverNote.Text=_docker.Checked?"Hysteria2 · 云防火墙需允许 UDP 24443。将先核对 SSH 指纹并确认安装。":"使用系统服务部署。请准备 SSH 主机指纹。";
                AddRow(_inputs, TextLabel("登录方式", 10, TextPrimary, FontStyle.Bold), 6);
                _method.Items.AddRange(["SSH 密码", "SSH 私钥文件"]);
                _method.Dock = _password.Dock = DockStyle.Top;
                _method.AccessibleName = "登录方式";
                AddRow(_inputs, _method, 12);
                ConfigureButton(_key, "选择私钥文件…");
                _key.Anchor = AnchorStyles.Left;
                _key.Click += (_, _) =>
                {
                    using var picker = new OpenFileDialog { Title = "选择 SSH 私钥", Filter = "私钥文件|*.*" };
                    if (picker.ShowDialog(this) != DialogResult.OK) return;
                    _keyPath = null;
                    _key.Text = "选择私钥文件…";
                    if (picker.FileName.EndsWith(".pub", StringComparison.OrdinalIgnoreCase)) { InvalidField(_key,"这是公钥文件，请选择与它配对的私钥。"); return; }
                    _keyPath = picker.FileName;
                    _key.Text = "已选择私钥 · 重新选择";
                };
                AddRow(_inputs, _key, 10);
                ConfigureLabel(_credential, "", 10, TextPrimary, FontStyle.Bold);
                AddRow(_inputs, _credential, 6);
                AddRow(_inputs, _password, 8);
                _method.SelectedIndexChanged += (_, _) =>
                {
                    _password.Clear();
                    _key.Visible = _method.SelectedIndex == 1;
                    _password.AccessibleName = _credential.Text = _method.SelectedIndex == 1 ? "私钥口令（未加密请留空）" : "SSH 密码";
                };
                _method.SelectedIndex = 0;
                ConfigureLabel(_serverNote, "登录信息仅用于本次检查。请准备云厂商提供的 SSH 主机指纹。", 9, TextMuted);
                AddRow(_inputs, _serverNote);
            }
            else
            {
                AddRow(card, TextLabel(environment ? "内置运行组件" : $"共 {import!.Count} 个待验证节点", 12, TextPrimary, FontStyle.Bold), 12);
                AddRow(card, TextLabel(environment ? "Windows 10 / 11 · x64     /     .NET 8\nsing-box 1.14.0     /     Wintun 0.14.1\n国内外分流规则与服务器部署脚本" :
                    string.Join("、", import!.Select(n => n.ProtocolDisplayName).Distinct()) + "\n验证通过的节点会加密保存。失败的节点会跳过。", 10, TextMuted));
                if (import != null)
                {
                    var list = new ListBox { Dock = DockStyle.Top, Height = Math.Min(100,import.Count * 24 + 9),
                        AccessibleName = "待验证的协议和目标地址", IntegralHeight = false, BorderStyle = BorderStyle.None,
                        ForeColor=Teal,BackColor=Color.White, SelectionMode=SelectionMode.None };
                    foreach(var item in import)
                        list.Items.Add($"{item.ProtocolDisplayName}     {item.Server}  ·  端口 {item.Port}");
                    AddRow(card,list,6);
                }
            }
            AddRow(stack, _progress, 12);
            ConfigureLabel(_status, server ? "下一步会核对主机指纹。确认部署方案之前不会安装服务。" :
                environment ? "将核对两个网络组件的 SHA-256，缺失或损坏时从内置资源恢复，并检查本地分流规则。" : "请仅导入来自可信来源的配置。", 10, TextPrimary);
            AddRow(stack, _status, 14);
            _status.AccessibleName = "当前进度";
            var actions = ActionRow();
            ConfigureButton(_go, server ? "检查服务器" : environment ? "检查并修复" : "验证并保存", true);
            Emphasize(_go);
            ConfigureButton(_cancel, "返回");
            actions.Controls.AddRange([_go, _cancel]);
            AddRow(stack, actions);
            _go.Click += async (_, _) =>
            {
                if (_done) { ConnectNow = Saved; Close(); }
                else await Run();
            };
            _cancel.Click += (_, _) => Close();
            CancelButton = _cancel;
            FormClosing += (_, e) =>
            {
                if (_job == null) return;
                e.Cancel = true;
                if (!_writing) { _job.Cancel(); _status.Text = "正在停止检查，已完成的服务端操作会保留。"; }
            };
        }

        private void OnUi(Action action)
        {
            if (InvokeRequired) Invoke(action);
            else action();
        }

        private bool Confirm(string message)
        {
            bool answer = false;
            OnUi(() =>
            {
                if (_job is not { IsCancellationRequested: false }) return;
                if (!message.Contains("SHA256:")) _phase.Text = "第 2 步  ·  确认服务器操作";
                answer = MessageBox.Show(this, message, "请核对后确认", MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
                if (!answer) _job.Cancel();
            });
            return answer;
        }

        private void Status(string text) => OnUi(() => _status.Text = text);
        private void InvalidField(Control field, string reason)
        {
            _status.ForeColor = Color.FromArgb(155,53,33);
            _status.Text = reason;
            field.Focus();
            if (field is TextBox input) input.SelectAll();
        }
        private void Writing(bool value) => OnUi(() => { _writing = value; _cancel.Enabled = !value; });

        private async Task Run()
        {
            if (_job != null) return;
            var ip = _host.Text.Trim();
            var login=_user.Text.Trim();
            bool docker=_docker.Checked;
            if(!_local&&_import==null&&!System.Text.RegularExpressions.Regex.IsMatch(login,"^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$")){
                InvalidField(_user,"请填写有效的 SSH 登录名。");return;
            }
            int port = 22;
            var key = _method.SelectedIndex == 1 ? _keyPath : null;
            if (!_local && _import == null)
            {
                if (!ServerSetup.ValidAddress(ip))
                {
                    InvalidField(_host, ip.Contains(':') ? "请将端口填到右侧。地址栏只填公网 IPv4，不要加网址前缀。" : "请填云厂商提供的公网 IPv4。不能使用域名、内网地址或 IPv6。");
                    return;
                }
                if (!int.TryParse(_port.Text.Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var entered) || entered is < 1 or > 65535)
                { InvalidField(_port,"SSH 端口须为 1 到 65535 之间的整数。"); return; }
                port = entered;
                if (_method.SelectedIndex == 1 && key == null) { InvalidField(_key, "请选择 SSH 私钥文件，不能使用 .pub 公钥文件。"); return; }
                if (key == null && _password.Text.Length == 0) { InvalidField(_password,"请填写服务器的 SSH 密码。使用私钥登录时，请切换登录方式。"); return; }
            }
            using var pending = new CancellationTokenSource();
            _job = pending;
            var token = pending.Token;
            _status.ForeColor = TextPrimary;
            _inputs.Enabled = _go.Enabled = false;
            _cancel.Text = "取消检查";
            _progress.Visible = true;
            if (!_local && _import == null) _phase.Text = "第 1 步  ·  登录并核对服务器身份";
            _progress.Style = ProgressBarStyle.Marquee;
            _go.Text = "处理中…";
            string note = "";
            var secret = _password.Text;
            _password.Clear();
            try
            {
                Status("正在校验本机运行环境…");
                var count = await Task.Run(() => SetupRuntime.Ensure(AppPaths.Base), token);
                token.ThrowIfCancellationRequested();
                if (_local)
                {
                    await Task.Run(() => ChinaRuleSets.EnsureExtracted(), token);
                    token.ThrowIfCancellationRequested();
                    Status(count == 0 ? "两个网络组件和分流规则均已通过校验。" : $"已恢复 {count} 个组件，分流规则校验通过。");
                }
                else
                {
                    var nodes = _import;
                    if (nodes == null)
                    {
                        var remote = await Task.Run(() => ServerSetup.Connect(ip, port, secret, key, Confirm, Status, Writing, token,login,docker), token);
                        secret = "";
                        nodes = remote.Nodes;
                        note = remote.Note;
                    }
                    token.ThrowIfCancellationRequested();
                    if (_import == null) _phase.Text = "第 3 步  ·  验证出口并保存节点";
                    nodes = nodes.DistinctBy(n => n.ToShareUri().Split('#')[0]).ToArray();
                    var saved = await Task.Run(() => SetupRuntime.VerifyAndSave(nodes, Status, token), token);
                    Saved = true;
                    Status(note + $"已验证并保存 {saved} / {nodes.Count} 个节点。" + (saved < nodes.Count ? "其余节点未通过，检查云防火墙后可重试。" : "现在可以连接，也可以稍后在主页连接。"));
                }
                _card.Visible = false;
                _resultTitle.Text = Saved ? "节点已就绪" : "本机环境已就绪";
                _resultTitle.Visible = true;
                _phase.Text = Saved ? "设置完成    /    已加密保存" : "环境检查完成";
                _phase.ForeColor = Accent;
                _done = true;
                _cancel.Visible = Saved;
                if(Saved&&docker){ConnectNow=true;BeginInvoke(new Action(Close));}
            }
            catch (Exception ex)
            {
                if (!_local && _import == null)
                {
                    _serverNote.Text = "登录信息已清空。重新检查时请再次输入密码或私钥口令。";
                    _phase.Text = "检查未完成  ·  请根据下方提示操作";
                }
                _status.ForeColor = Color.FromArgb(151, 59, 30);
                Status(note + (pending.IsCancellationRequested || ex is OperationCanceledException ? "已取消。已完成的服务端操作会保留，可重新检查。" : ex switch
                {
                    SetupIssue issue => docker?issue.Message+" 请核对 UDP 24443 和免密 sudo。":issue.Message,
                    SshAuthenticationException => "登录失败。请检查 SSH 密码或私钥，以及云厂商允许的登录方式。",
                    SshException or System.Net.Sockets.SocketException => "SSH 连接失败。请核对地址、端口、主机指纹和云防火墙。若部署中断，请重新检查服务器状态。",
                    IOException or UnauthorizedAccessException => "无法访问文件。请检查私钥路径，并确保程序所在文件夹可写。",
                    _ => "操作未完成。请检查登录信息和网络后重试。已有节点将保留。"
                }));
            }
            finally
            {
                secret = "";
                _job = null;
                _inputs.Enabled = _go.Enabled = true;
                _progress.Style = ProgressBarStyle.Blocks;
                _progress.Value = _done ? 100 : 0;
                _progress.Visible = _done;
                _cancel.Text = Saved ? "稍后连接" : "返回";
                _go.Text = _done ? (Saved ? "立即连接" : "完成") : "重新检查";
                if (Saved) _cancel.Focus(); else _go.Focus();
                if (_status.Parent?.Parent is ScrollableControl viewport) viewport.ScrollControlIntoView(_go);
            }
        }
    }
}
