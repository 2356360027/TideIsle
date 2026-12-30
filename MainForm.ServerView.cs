using System.Diagnostics;
using Renci.SshNet.Common;
using VpsVpnApp.Core;
namespace VpsVpnApp;

internal sealed partial class MainForm
{
    internal sealed class ServerView : Sheet
    {
        private readonly TableLayoutPanel _login=Card("Login",new Padding(16)),_panel=Card("Resources",new Padding(16));
        private readonly TextBox _host=new(),_port=new(){Text="22"},_user=new(){Text="root"},_pass=new(){UseSystemPasswordChar=true,MaxLength=1024};
        private readonly Button _key=ActionButton("使用私钥…"),_start=ActionButton("连接只读看板",true),_demo=ActionButton("体验示例"),_back=ActionButton("返回");
        private readonly Label _name=TextLabel("",12,Ink,FontStyle.Bold),_net=TextLabel("",10,TextPrimary);
        private readonly Label[] _labels=new Label[3];
        private readonly Meter[] _bars=new Meter[3];
        private readonly Panel _chart=new(){Height=78,Dock=DockStyle.Top,BackColor=PageBackground};
        private readonly Queue<(double Rx,double Tx)> _trend=new();
        private HostSample? _prev;
        private string? _path;
        private CancellationTokenSource? _job;
        private double _last;
        private bool _example;
        internal ServerView(string? server):base("服务器看板","仅通过 SSH 读取 Linux 指标   /   不安装探针，不改服务，关闭即断开监控")
        {
            _host.Text=server??"";
            var row=new TableLayoutPanel{ColumnCount=3,RowCount=2,AutoSize=true,Dock=DockStyle.Top};
            foreach(var percent in new[]{50,18,32})row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,percent));
            int i=0;
            foreach(var (field,text) in new[]{(_host,"服务器公网 IPv4"),(_port,"SSH 端口"),(_user,"用户名")})
            {
                field.AccessibleName=text;field.Dock=DockStyle.Top;
                row.Controls.Add(TextLabel(text,9,TextPrimary),i,0);row.Controls.Add(field,i++,1);
            }
            AddRow(_login,row,12);
            var label=TextLabel("登录密码",9,TextPrimary);
            AddRow(_login,label,5);_pass.Dock=DockStyle.Top;AddRow(_login,_pass,8);AddRow(_login,_key,12);
            _key.Anchor=AnchorStyles.Left;
            _key.Click+=(_,_)=>{
                if(_path==null){
                    using var picker=new OpenFileDialog{Title="选择 SSH 私钥文件"};
                    if(picker.ShowDialog(this)!=DialogResult.OK)return;
                    if(picker.FileName.EndsWith(".pub",StringComparison.OrdinalIgnoreCase)){Hint.Text="请选择私钥，不要选择公钥。";return;}
                    _path=picker.FileName;
                }else _path=null;
                _pass.Clear();_key.Text=_path==null?"使用私钥…":"切换到密码";label.Text=_path==null?"登录密码":"私钥口令（未加密时留空）";
            };
            AddRow(_login,TextLabel("只登录自己管理的服务器，优先使用有权读取系统指标的普通账户。\n凭据仅供本次会话。请通过云厂商控制台独立核对主机指纹。",9,TextMuted));
            AddRow(Body,_login,12);AddRow(Body,_panel,12);
            AddRow(_panel,_name,12);
            for(i=0;i<3;i++){AddRow(_panel,_labels[i]=TextLabel("",10,TextPrimary),4);AddRow(_panel,_bars[i]=new Meter(),12);}
            AddRow(_panel,_net,6);AddRow(_panel,_chart,6);
            AddRow(_panel,TextLabel("默认网卡最近 36 次采样   ·   青色接收 / 蓝色发送   ·   含服务器其他业务",9,TextMuted));
            _chart.Paint+=(_,e)=>{
                var history=_trend.ToArray();if(history.Length<2)return;
                float top=(float)Math.Max(1,history.Max(p=>Math.Max(p.Rx,p.Tx)));
                foreach(bool rx in new[]{true,false}){
                    using var pen=new Pen(rx?Teal:Color.FromArgb(65,100,180),2);
                    e.Graphics.DrawLines(pen,history.Select((p,j)=>new PointF(4+j*(_chart.Width-8)/35f,_chart.Height-5-(float)(rx?p.Rx:p.Tx)*(_chart.Height-10)/top)).ToArray());
                }
            };
            _panel.Visible=false;
            var buttons=ActionRow();buttons.Controls.AddRange([_start,_demo,_back]);AddRow(Body,buttons,12);AddRow(Body,Hint);
            Hint.Text="没有服务器登录权限？可先体验示例，示例不会连接任何主机。";
            _start.Click+=async(_,_)=>{if(_job!=null){_job.Cancel();return;}await Start(false);};
            _demo.Click+=async(_,_)=>await Start(true);
            _back.Click+=(_,_)=>Close();
            FormClosing+=(_,_)=>{_job?.Cancel();_pass.Clear();};
        }
        private sealed class Meter:Control
        {
            internal double Percent;
            public Meter(){Dock=DockStyle.Top;Height=9;DoubleBuffered=true;}
            protected override void OnPaint(PaintEventArgs e)
            {
                e.Graphics.Clear(PageBackground);
                using var brush=new SolidBrush(Percent>=90?Color.FromArgb(192,78,48):Teal);
                e.Graphics.FillRectangle(brush,0,0,(float)Percent*Width/100,Height);
            }
        }
        internal void Display(HostSample now,double at,bool demo)
        {
            _panel.Visible=true;_login.Visible=false;_demo.Visible=false;_start.Text="停止监控";
            var up=TimeSpan.FromSeconds(Math.Min(now.Seconds,3153600000L));
            _name.Text=(demo?"示例数据   /   ":"")+"sing-box  "+(now.Active switch{true=>"运行中",false=>"未运行",_=>"状态未知"})+$"    ·    开机 {up.Days} 天 {up.Hours} 小时";
            var values=new double?[]{now.Cpu(_prev),now.RamUsed,now.DiskUsed};
            for(int i=0;i<3;i++){
                var s=i switch{0=>"CPU",1=>$"内存    {(now.Ram-now.Available)/1048576d:F1} / {now.Ram/1048576d:F1} GiB",_=>$"根分区    可用 {now.Free/1048576d:F1} GiB"};
                _labels[i].Text=s+"      "+(values[i] is double v?$"{v:F1}%":"等待下一次采样");
                _bars[i].Percent=values[i]??0;_bars[i].Invalidate();
            }
            _net.Text="网卡速率    等待下一次采样";
            if(_prev is {} prev && at>_last && at-_last<20 && now.Rx>=prev.Rx&&now.Tx>=prev.Tx&&now.Seconds>=prev.Seconds){
                var rx=(now.Rx-prev.Rx)/(at-_last);var tx=(now.Tx-prev.Tx)/(at-_last);
                _trend.Enqueue((rx,tx));if(_trend.Count>36)_trend.Dequeue();
                _net.Text=$"↓ 接收   {TrafficWindow.Size(rx)}/s       ↑ 发送   {TrafficWindow.Size(tx)}/s";
            }else _trend.Clear();
            _prev=now;_last=at;_chart.Invalidate();
            Hint.Text=(demo?"演示模式 · 未连接服务器":$"已刷新 {DateTime.Now:HH:mm:ss} · 约每 5 秒更新")+"   /   "+
                (now.Active==false?"服务未运行，请在云控制台核对。":now.DiskUsed>=90?"根分区空间紧张，请先检查日志和备份。":now.RamUsed>=90?"内存偏高，请留意持续时间。":"仅展示主机资源，不代表实际出口可用。");
        }
        internal void Example(int i)
        {
            var rx=Enumerable.Range(0,i+1).Sum(j=>(long)(5000000+2700000*Math.Sin(j*.6)+1400000*Math.Cos(j*1.5)));
            Display(new(70000+500*i,30000+360*i,2097152,900000,41943040,26600000,rx,rx/4+400000*i,370000+5*i,true),5*i,true);
        }
        private async Task Start(bool demo)
        {
            if(_job!=null)return;
            string ip=_host.Text.Trim(),login=_user.Text.Trim(),secret=demo?"":_pass.Text;
            if(!int.TryParse(_port.Text,out int port))port=0;
            if(!demo&&(!ServerSetup.ValidAddress(ip)||port is <1 or >65535||login.Length==0||(_path==null&&secret.Length==0))){Hint.Text="请填写公网 IPv4、SSH 端口、用户名和密码，或改用私钥。";return;}
            _pass.Clear();_prev=null;_example=demo;
            using var cancel=_job=new CancellationTokenSource();
            var token=cancel.Token;
            _login.Enabled=false;_demo.Visible=false;_start.Text="取消";Hint.Text="正在连接，等待指纹核对…";
            var clock=Stopwatch.StartNew();
            try
            {
                if(_example){
                    int i=0;for(;i<30;i++)Example(i);
                    while(true){await Task.Delay(1600,token);token.ThrowIfCancellationRequested();Example(i++);if(i>2000)i=0;}
                }
                bool Trust(string fp)=>!token.IsCancellationRequested&&(bool)Invoke(new Func<bool>(()=>!token.IsCancellationRequested&&
                    MessageBox.Show(this,$"请核对云控制台中的 SSH 主机指纹。\n{ip}  ·  {port}\nSHA256:{fp}\n\n指纹完全一致才继续，只读登录吗？","核对服务器身份",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)==DialogResult.Yes));
                void Update(HostSample s){if(!token.IsCancellationRequested)BeginInvoke(()=>{if(!token.IsCancellationRequested&&!IsDisposed)Display(s,clock.Elapsed.TotalSeconds,false);});}
                await Task.Run(()=>HostReader.Watch(ip,port,login,secret,_path,Trust,Update,token),token);
            }
            catch(Exception ex){
                if(!IsDisposed)Hint.Text=token.IsCancellationRequested?"已停止监控，连接凭据未保存。":ex is SshAuthenticationException?"登录失败，请检查用户名和登录方式。":ex is InvalidDataException?"无法读取全部 Linux 指标，请检查主机环境和账户权限。":"连接未建立或已中断。请检查网络、SSH 端口和主机指纹。";
            }
            finally{
                secret="";_job=null;
                if(!IsDisposed){_login.Enabled=_login.Visible=_demo.Visible=true;_panel.Visible=false;_start.Text="连接只读看板";}
            }
        }
    }
}
