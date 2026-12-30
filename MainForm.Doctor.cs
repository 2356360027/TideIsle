using System.Net.NetworkInformation;
using VpsVpnApp.Core;

namespace VpsVpnApp;

internal sealed partial class MainForm
{
    private void Diagnose()
    {
        if (_setupOpen || _closing || _reconnecting || _establishing) return;
        if (_operationGate.CurrentCount==0)
        {
            MessageBox.Show(this,"正在检查连接，完成后再点一次诊断。","请稍等");
            return;
        }
        _setupOpen=true;
        try
        {
            using var dialog=new Doctor();
            dialog.Shown+=async (_,_)=>await Run(false);
            dialog.Fix.Click+=async (_,_)=>await Run(true);
            dialog.ShowDialog(this);

            async Task Run(bool repair)
            {
                dialog.Busy(true);
                try
                {
                    if (repair && (IsCoreRunning() || _establishing || _reconnecting || Program.OtherClientRunning()))
                        throw new SetupIssue("连接或另一个客户端正在运行。请完全退出其他版本，断开本版后再修复。");
                    var wasRunning=IsCoreRunning();
                    if(wasRunning && !repair) await CheckAsync();
                    if(dialog.IsDisposed || _closing) return;
                    var root=AppPaths.Base;
                    var result=await Task.Run(()=>{
                        int count=repair ? LocalDoctor.Restore(root) : 0;
                        bool? network=null;
                        try { network=NetworkInterface.GetIsNetworkAvailable(); } catch(NetworkInformationException) {}
                        return (count,missing:LocalDoctor.Missing(root),network);
                    });
                    if(dialog.IsDisposed || _closing) return;
                    var running=IsCoreRunning();
                    var report=new List<string>();
                    if(result.count>0) report.Add($"已恢复 {result.count} 个组件，复检通过。");
                    report.Add(result.missing==0 ? "组件完整，两个文件的校验均通过。" :
                        $"有 {result.missing} 个组件尚未安装或校验不符。"+(running?"请先断开再修复。":"点击下方按钮，从应用内恢复。"));
                    report.Add(result.network switch {true=>"检测到活动网卡，网卡状态不能证明公网可用。",false=>"没有可用网卡。请先连接 Wi-Fi 或网线，再重新检查。",_=>"无法读取网卡状态，请检查 Windows 网络设置。"});
                    report.Add(_catalogBlocked?"无法读取节点。请使用原 Windows 账户，保留原文件。":
                        _profile==null?"还没有节点。返回首页导入旧节点、粘贴链接或配置服务器。":"已选择节点。");
                    if (!IsProxyMode() && !IsAdministrator()) report.Add("整机模式需要管理员权限。连接时确认提权，或选择系统代理。");
                    report.Add(running ? _verifiedExitIp!=null && _failedChecks==0 ? "出口验证通过。若个别应用不可用，请检查它是否支持当前模式。":
                        "出口暂未确认。先检查本地网络，应用会自动复查。持续失败请更换节点。":
                        wasRunning || _state.Text.Contains("出口异常") ? "连接已停止。请查看日志管理并核对节点，再重新连接。":
                        "当前未连接，未验证公网出口。连接后可再次诊断。");
                    dialog.Report(report,result.missing>0 && !running);
                    Log(repair ? "一键修复完成，组件复检通过。" : result.missing>0 ? $"诊断完成，{result.missing} 个组件需要修复。" : "诊断完成，组件校验通过。");
                }
                catch(Exception ex)
                {
                    if(dialog.IsDisposed || _closing) return;
                    dialog.Report([ex is SetupIssue ? ex.Message : "检查未完成。请确认程序目录可写、文件未被占用，再重新诊断。"],false);
                    Log("本机诊断或修复未完成。");
                }
                finally { if(!dialog.IsDisposed) dialog.Busy(false); }
            }
        }
        finally { _setupOpen=false; }
    }

    internal sealed class Doctor : Form
    {
        internal readonly Button Fix=new();
        private readonly Button _close=new();
        private readonly TableLayoutPanel _items=Stack();
        private readonly Label _status=TextLabel("正在检查本机环境和连接…",11,Teal,FontStyle.Bold);
        private bool _busy;
        internal Doctor()
        {
            Icon = new Icon(SetupRuntime.Resource("icon"));
            Text="汐屿 TideIsle 2.5   /   一键诊断";
            Font=new Font("Microsoft YaHei UI",9);
            AutoScaleMode=AutoScaleMode.Dpi;
            StartPosition=FormStartPosition.CenterParent;
            ClientSize=new Size(580,485);
            MinimumSize=new Size(400,340);
            BackColor=PageBackground;
            Padding=new Padding(20);
            var scroll=new Panel{Dock=DockStyle.Fill,AutoScroll=true};
            var body=Stack();
            AddRow(body,TextLabel("网络诊断与修复",17,Ink,FontStyle.Bold),8);
            AddRow(body,_status,16);
            _items.BackColor=Color.White;
            _items.Padding=new Padding(16,16,16,2);
            AddRow(body,_items,14);
            AddRow(body,TextLabel("修复只恢复本版网络组件，保留节点、系统设置和服务器配置。",9,TextMuted),10);
            scroll.Controls.Add(body);
            var actions=ActionRow();
            actions.Dock=DockStyle.Bottom;
            ConfigureButton(Fix,"一键修复",true);
            ConfigureButton(_close,"返回首页");
            _close.Click+=(_,_)=>Close();
            actions.Controls.AddRange([Fix,_close]);
            Controls.Add(scroll);
            Controls.Add(actions);
            Shown+=(_,_)=>FitDesktop(this);
            FormClosing+=(_,e)=>{ if(_busy && e.CloseReason==CloseReason.UserClosing) e.Cancel=true; };
            Fix.Visible=false;
        }
        internal void Busy(bool busy)
        {
            _busy=busy;
            Fix.Enabled=_close.Enabled=!busy;
            if(busy) _status.Text=Fix.Visible?"正在恢复组件并重新校验…":"正在检查，请稍等…";
        }
        internal void Report(IEnumerable<string> rows,bool repair)
        {
            while(_items.Controls.Count>0) _items.Controls[0].Dispose();
            _items.RowStyles.Clear();
            _items.RowCount=0;
            int n=0;
            foreach(var row in rows) AddRow(_items,TextLabel($"{++n:00}    {row}",10,TextPrimary),14);
            _status.Text=repair?"有可修复的本机组件":"检查结果与建议";
            Fix.Visible=repair;
        }
    }
}


