using System.Text;
using VpsVpnApp.Core;

namespace VpsVpnApp;

internal sealed partial class MainForm
{
    private volatile bool _logWriteFailed;
    private LogCenter? _journal;

    private void ShowJournal()
    {
        if (_journal is { IsDisposed:false }) { _journal.WindowState=FormWindowState.Normal; _journal.Activate(); return; }
        _journal=new LogCenter(()=>
        {
            _log.Clear(); _logViewLines=0; _logWriteFailed=false;
            _openLog.Text="日志管理";
        });
        _journal.Show(this);
    }

    internal sealed class LogCenter : Form
    {
        private readonly TextBox _search=new() { PlaceholderText="搜索事件内容", Width=218, AccessibleName="搜索事件内容" };
        private readonly ComboBox _level=new(),_group=new();
        private readonly CheckBox _follow=new() { Text="自动刷新",Checked=true,AutoSize=true,Margin=new Padding(8,5,0,0) };
        private readonly Label _summary=new();
        private readonly ListView _list=new() { View=View.Details,FullRowSelect=true,HideSelection=false,
            BorderStyle=BorderStyle.None,MultiSelect=false,VirtualMode=true,Dock=DockStyle.Fill,AccessibleName="按时间倒序排列的日志" };
        private readonly TextBox _message=new() { ReadOnly=true,BorderStyle=BorderStyle.None,Multiline=true,
            Dock=DockStyle.Top,Height=52,BackColor=PageBackground,ForeColor=Ink,ScrollBars=ScrollBars.Vertical,AccessibleName="选中事件详情" };
        private readonly Button _save=new(),_clear=new(),_reload=new();
        private readonly System.Windows.Forms.Timer _timer=new() { Interval=2000 };
        private JournalEntry[] _all=[],_visible=[];
        private int _revision=-1;
        private bool _loading;
        private readonly Action _onClear;
        private readonly bool _preview;

        internal LogCenter(Action onClear,JournalEntry[]? preview=null)
        {
            _onClear=onClear;
            _preview=preview!=null;
            Icon = new Icon(SetupRuntime.Resource("icon"));
            Text="汐屿 TideIsle 2.5   /   日志管理";
            AutoScaleMode=AutoScaleMode.Dpi;
            AutoScaleDimensions=new SizeF(96,96);
            Font=new Font("Microsoft YaHei UI",9.5f);
            BackColor=PageBackground;
            StartPosition=FormStartPosition.CenterParent;
            MinimumSize=new Size(700,480); ClientSize=new Size(940,605);
            var grid=Stack();
            grid.Dock=DockStyle.Fill; grid.AutoSize=false;
            grid.Padding=new Padding(22,20,22,16);
            Controls.Add(grid);
            var header=Card("JournalHeader",new Padding(17,12,17,14));
            header.BackColor=Rail;
            AddRow(header,TextLabel("日志管理",16,Color.White,FontStyle.Bold),5);
            ConfigureLabel(_summary,"正在读取…",9,Accent);
            AddRow(header,_summary);
            AddRow(grid,header,14);
            var tools=ActionRow();
            tools.Controls.Add(TextLabel("搜索",9,TextMuted));
            foreach(var box in new[]{_level,_group})
            {
                box.DropDownStyle=ComboBoxStyle.DropDownList;
                box.Width=115;
                box.AccessibleName=box==_level?"严重程度":"事件分类";
                box.Items.AddRange(box==_level ? new object[]{"全部级别","错误","警告","信息"} : new object[]{"全部分类","连接","网络","浏览器","系统"});
                box.SelectedIndex=0;
                box.SelectedIndexChanged+=(_,_)=>Filter();
            }
            _search.TextChanged+=(_,_)=>Filter();
            tools.Controls.AddRange([_search,_level,_group,_follow]);
            AddRow(grid,tools,10);
            _list.Columns.Add("时间",174);
            _list.Columns.Add("级别",66);
            _list.Columns.Add("分类",80);
            _list.Columns.Add("事件",480);
            _list.RetrieveVirtualItem+=(_,e)=>
            {
                if (e.ItemIndex>=_visible.Length) { e.Item=new ListViewItem(""); return; }
                var entry=_visible[e.ItemIndex];
                e.Item=new ListViewItem(new[]{entry.At.ToString("yyyy-MM-dd HH:mm:ss"),entry.Level,entry.Group,entry.Message})
                {
                    ForeColor=entry.Level=="错误" ? Color.FromArgb(168,47,63) : entry.Level=="警告" ? Color.FromArgb(153,81,13) : Ink,
                    BackColor=e.ItemIndex%2==0?Color.White:Color.FromArgb(246,249,253)
                };
            };
            _list.Resize+=(_,_)=>SizeColumns();
            _list.SelectedIndexChanged+=(_,_)=>{
                if (_list.SelectedIndices.Count>0 && _list.SelectedIndices[0]<_visible.Length)
                {
                    _follow.Checked=false;
                    _message.Text=_visible[_list.SelectedIndices[0]].Message;
                }
            };
            AddRow(grid,_list,10);
            grid.RowStyles[^1].SizeType=SizeType.Percent;
            grid.RowStyles[^1].Height=100;
            AddRow(grid,_message,6);
            var actions=ActionRow();
            ConfigureButton(_reload,"刷新");
            ConfigureButton(_save,"导出筛选摘要",true);
            Emphasize(_save);
            ConfigureButton(_clear,"清空日志…");
            _clear.ForeColor=Color.FromArgb(163,49,65);
            var folder=new Button();
            ConfigureButton(folder,"日志目录");
            folder.Enabled=!_preview;
            folder.Click+=(_,_)=>{
                try
                {
                    Directory.CreateDirectory(AppPaths.Data);
                    System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe")
                    {UseShellExecute=true,Arguments="/select,\""+AppPaths.Log+"\""});
                }
                catch { _message.Text="无法打开日志目录。"; }
            };
            actions.Controls.AddRange([_save,_reload,folder,_clear]);
            AddRow(grid,actions,7);
            AddRow(grid,TextLabel("保留当前和上一份日志，每份约 1 MiB。导出仅含时间、级别、分类和事件类型，不含诊断原文。",8.5f,TextMuted));
            _save.Click+=(_,_)=>Export();
            _clear.Click+=async (_,_)=>await ClearAsync();
            _reload.Click+=async (_,_)=>await LoadAsync();
            _timer.Tick+=async (_,_)=>{if(Visible && _follow.Checked && _revision!=LogFile.Revision) await LoadAsync();};
            Shown+=async (_,_)=>{
                FitDesktop(this); SizeColumns();
                if (preview!=null) { _all=preview; Filter(); return; }
                await LoadAsync(); if(!IsDisposed) _timer.Start();
            };
            FormClosed+=(_,_)=>_timer.Dispose();
        }

        private void SizeColumns()
        {
            int px(int n)=>(int)(n*DeviceDpi/96f);
            _list.Columns[0].Width=px(170);
            _list.Columns[1].Width=px(65);
            _list.Columns[2].Width=px(78);
            _list.Columns[3].Width=Math.Max(px(210),_list.ClientSize.Width-px(317)-SystemInformation.VerticalScrollBarWidth);
        }

        private async Task LoadAsync()
        {
            if (_loading || _preview) return;
            _loading=true;
            var revision=LogFile.Revision;
            try
            {
                var entries=await Task.Run(()=>LogFile.Read(AppPaths.Log));
                if(IsDisposed) return;
                _all=entries; _revision=revision;
                Filter();
            }
            catch { if (!IsDisposed) _summary.Text="无法读取本机日志，请检查文件夹权限后刷新。"; }
            finally { _loading=false; }
        }

        private void Filter()
        {
            _visible=Journal.Filter(_all,_search.Text,_level.SelectedIndex>0?_level.Text:"",_group.SelectedIndex>0?_group.Text:"");
            _list.SelectedIndices.Clear();
            _list.VirtualListSize=_visible.Length;
            _list.Invalidate();
            _summary.Text=$"最近 {_all.Length} 条    /    匹配 {_visible.Length} 条     ·     错误 {_visible.Count(x=>x.Level=="错误")}     ·     警告 {_visible.Count(x=>x.Level=="警告")}";
            _message.Text=_visible.Length>0?"选择事件查看详情，阅读期间自动刷新会暂停。":_all.Length>0?"没有匹配结果，请更换搜索词或筛选条件。":"还没有日志。";
            _save.Enabled=_visible.Length>0 && !_preview;
            _clear.Enabled=_all.Length>0 && !_preview;
        }

        private void Export()
        {
            var snapshot=_visible;
            using var picker=new SaveFileDialog { Filter="文本摘要|*.txt",DefaultExt="txt",FileName=$"TideIsle-summary-{DateTime.Now:yyyyMMdd-HHmmss}.txt" };
            if(picker.ShowDialog(this)!=DialogResult.OK)return;
            try
            {
                if(!string.Equals(Path.GetExtension(picker.FileName),".txt",StringComparison.OrdinalIgnoreCase))
                { _message.Text="请使用 .txt 扩展名。";return; }
                File.WriteAllLines(picker.FileName,snapshot.Select(e=>e.Summary),new UTF8Encoding(true));
                _message.Text=$"已导出 {snapshot.Length} 条摘要。";
            }
            catch { _message.Text="导出失败。请检查文件权限或换一个位置。"; }
        }

        private async Task ClearAsync()
        {
            if(_loading || _preview)return;
            if(MessageBox.Show(this,"清空本版当前和上一份日志？此操作无法撤销，不影响节点和连接。","清空日志",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
            if(_loading)return;
            try
            {
                LogFile.Clear(AppPaths.Log); _onClear(); _all=[];Filter();await LoadAsync();
            }
            catch { _message.Text="未能完整清空日志，请检查写入权限。"; }
        }
    }
}

