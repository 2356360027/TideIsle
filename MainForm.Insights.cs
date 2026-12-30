using System.Diagnostics;
using VpsVpnApp.Core;

namespace VpsVpnApp;

internal sealed partial class MainForm
{
    private readonly Button _monitor=new(), _review=new(), _mobile=new();
    private Control Shortcuts()
    {
        var actions=ActionRow();
        ConfigureButton(_monitor,"服务器看板");
        ConfigureButton(_review,"IP 质量检测");
        ConfigureButton(_mobile,"连接安卓手机");
        _monitor.Click+=(_,_)=>{using var view=new ServerView(_sessionProfile?.Server??_profile?.Server);view.ShowDialog(this);};
        _review.Click+=(_,_)=>{using var view=new QualityView(this);view.ShowDialog(this);};
        _mobile.Click+=(_,_)=>ShareMobile();
        actions.Controls.AddRange([_monitor,_review,_mobile]);
        return actions;
    }

    private void ShareMobile()
    {
        var node=_sessionProfile??_profile;
        if(node==null){MessageBox.Show(this,"请先在首页添加节点。完成后选中自己的节点，再点击「连接安卓手机」。","还差一步");return;}
        if(MessageBox.Show(this,$"把当前 {node.ProtocolDisplayName} 节点复制到自己的 Android 手机？\n\n手机将共享此节点的使用权限，不能单独撤销。文件不含 SSH 管理权限。请把文件和导入码分开传递。","导出加密节点",MessageBoxButtons.OKCancel,MessageBoxIcon.Information,MessageBoxDefaultButton.Button2)!=DialogResult.OK)return;
        using var picker=new SaveFileDialog{FileName="TideIsle.tide",Filter="汐屿加密节点|*.tide",DefaultExt="tide"};
        if(picker.ShowDialog(this)!=DialogResult.OK)return;
        try
        {
            var pack=MobileTransfer.Create(node);
            File.WriteAllBytes(picker.FileName,pack.File);
            var code=string.Join("  ",pack.Code.Chunk(4).Select(x=>new string(x)));
            MessageBox.Show(this,"① 将 .tide 文件传到自己的安卓手机。\n② 在汐屿 Android 版选择文件，输入下方导入码。\n③ 点击连接，同意 Android 的 VPN 授权。\n\n"+code+"\n\n关闭后无法再查看此码，遗失请重新导出。导入后请删除传输文件。","手机导入码 · 仅本次显示");
        }
        catch(SetupIssue ex){MessageBox.Show(this,ex.Message);}
        catch{MessageBox.Show(this,"无法导出。请确认节点有效，并选择可写位置。");}
    }

    internal abstract class Sheet : Form
    {
        protected readonly TableLayoutPanel Body=Stack();
        protected readonly Label Hint=TextLabel("",10,TextMuted);
        protected Sheet(string title,string subtitle)
        {
            Text="汐屿   /   "+title;
            Icon=new Icon(SetupRuntime.Resource("icon"));
            AutoScaleDimensions=new SizeF(96,96);
            AutoScaleMode=AutoScaleMode.Dpi;
            Font=new Font("Microsoft YaHei UI",9);
            BackColor=PageBackground;
            ClientSize=new Size(676,596);
            MinimumSize=new Size(460,360);
            StartPosition=FormStartPosition.CenterParent;
            var scroll=new Panel{Dock=DockStyle.Fill,AutoScroll=true,Padding=new Padding(20)};
            scroll.Controls.Add(Body);Controls.Add(scroll);
            var band=Card("Header",new Padding(18,14,18,14));
            band.BackColor=Rail;
            AddRow(band,TextLabel(title,16,Color.White,FontStyle.Bold),4);
            AddRow(band,TextLabel(subtitle,9,Accent));
            AddRow(Body,band,12);
            Shown+=(_,_)=>FitDesktop(this);
        }
        protected static Button ActionButton(string title,bool primary=false)
        {
            var b=new Button(); ConfigureButton(b,title);
            if(primary)Emphasize(b);return b;
        }
    }
    internal sealed class QualityView : Sheet
    {
        private readonly MainForm _owner;
        private readonly Button _run=ActionButton("开始检测",true);
        private readonly CheckBox _geo=new(){Text="同时查询地区、ASN 和运营商（IPWho.is）",AutoSize=true};
        private readonly Label _verdict=TextLabel("等待检测",13,Ink,FontStyle.Bold);
        private readonly Label _values=TextLabel("检测只在本次窗口中显示，不写入日志。",10,TextMuted);
        private CancellationTokenSource? _request;
        internal QualityView(MainForm owner):base("IP 质量检测","核对出口与响应时间   /   此检测不判断黑名单、住宅属性或 IP 信誉")
        {
            _owner=owner;
            var info=Card("Network",new Padding(18));
            AddRow(info,_verdict,12);AddRow(info,_values);
            AddRow(Body,info,14);
            AddRow(Body,TextLabel("点击检测后，汐屿通过本机代理请求 ipify 和 Amazon。检测方会看到本次出口 IP。归属信息由可选第三方提供，可能不准确。",10,TextMuted),10);
            AddRow(Body,_geo,12);
            var actions=ActionRow();var back=ActionButton("返回");
            actions.Controls.AddRange([_run,back]);AddRow(Body,actions,12);AddRow(Body,Hint);
            _run.Click+=async(_,_)=>await Check();back.Click+=(_,_)=>Close();
            FormClosing+=(_,_)=>_request?.Cancel();
            if(!owner.IsCoreRunning()||owner._verifiedExitIp==null)
            {
                _run.Enabled=false; Hint.Text="请先返回主页连接节点，等出口验证通过再检测。未连接时不会查询本机公网地址。";
            }
        }
        internal void Display(ExitSample[] data,string expected)
        {
            bool mismatch=data.Any(x=>x.Address!=null&&x.Address!=expected);
            _verdict.Text=ExitReview.Verdict(data,expected);
            _verdict.ForeColor=mismatch?Color.Firebrick:Teal;
            int i=0;_values.Text=string.Join("\n\n",data.Select(v=>$"{++i:00}    {v.Provider}     "+(v.Address==null?"未取得结果":$"{v.Address}    ·    {v.Millis} ms"+(v.Network==null?"":"\n        "+v.Network))));
            Hint.Text="本次结果  ·  "+DateTime.Now.ToString("HH:mm:ss")+"    /    HTTPS 请求耗时包含握手与服务响应。\n"+(mismatch?"请返回主页点击「立即检查」，核对节点与分流设置。":"多个来源相符也不代表出口独享或不会触发网站验证。");
        }
        private async Task Check()
        {
            if(_request!=null)return;
            var core=_owner._core;var expected=_owner._verifiedExitIp;
            if(core==null||expected==null||!_owner.IsCoreRunning()){Hint.Text="连接已变化，请重新连接再试。";return;}
            using var cancel=_request=new CancellationTokenSource();
            using var http=CreateHttpClient(true,true);
            http.Timeout=TimeSpan.FromSeconds(8);http.MaxResponseContentBufferSize=16384;
            _run.Enabled=_geo.Enabled=false;_verdict.Text="正在交叉核对…";_values.Text="请稍等，关闭本窗口可取消。";Hint.Text="";
            try
            {
                var values=await ExitReview.Run(http,_geo.Checked,cancel.Token);
                if(cancel.IsCancellationRequested||IsDisposed)return;
                if(core!=_owner._core||expected!=_owner._verifiedExitIp||!_owner.IsCoreRunning()){_verdict.Text="连接已变化";_values.Text="本次结果已作废，请重新检测。";return;}
                Display(values,expected);
            }
            catch{if(!IsDisposed&&!cancel.IsCancellationRequested){_verdict.Text="检测未完成";_values.Text="请检查连接后重试。";}}
            finally{_request=null;if(!IsDisposed){_run.Enabled=_geo.Enabled=true;_run.Text="重新检测";}}
        }
    }
}
