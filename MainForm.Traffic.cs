using System.Diagnostics;
using System.Drawing.Drawing2D;
using VpsVpnApp.Core;

namespace VpsVpnApp;

internal sealed partial class MainForm
{
    private TrafficSource? _trafficSource;
    private CancellationTokenSource? _sampling;
    private TrafficWindow _window = new();
    private readonly Label _session = new(), _activeName = new();
    private readonly TableLayoutPanel _traffic = Stack();
    private readonly Spark[] _plots =
    [
        new("↓   下载速度",Color.FromArgb(177,76,42),p=>p.Down),
        new("↑   上传速度",Color.FromArgb(154,75,99),p=>p.Up),
        new("活动连接",Color.FromArgb(115,107,39),p=>p.Active)
    ];

    private Control BuildTraffic()
    {
        var row = new TableLayoutPanel { Dock=DockStyle.Top, AutoSize=true, Margin=Padding.Empty, ColumnCount=3, RowCount=1 };
        for (int i=0;i<3;i++)
        {
            row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100f/3));
            _plots[i].Margin=new Padding(i==0?0:4,0,i==2?0:4,0);
            row.Controls.Add(_plots[i],i,0);
        }
        AddRow(_traffic,row,8);
        ConfigureLabel(_session,"正在读取本机核心统计…",9,TextMuted);
        AddRow(_traffic,_session);
        return _traffic;
    }

    private void ShowCounters(double seconds,TrafficCounters? counts)
    {
        _window.Push(seconds,counts);
        var time=TimeSpan.FromSeconds(seconds);
        _session.Text=$"本次连接  {(int)time.TotalHours:00}:{time.Minutes:00}:{time.Seconds:00}    /    " +
            (counts is { } c ? $"核心累计  ↓ {TrafficWindow.Size(c.Received)}    ↑ {TrafficWindow.Size(c.Sent)}    ·    最近 60 秒走势" :
            "统计暂不可用，正在重试，不影响连接");
        foreach (var chart in _plots) chart.UpdateGraph(_window);
    }

    private void EndTraffic()
    {
        var sampling = _sampling;
        _sampling = null;
        sampling?.Cancel();
        _window = new();
        foreach(var plot in _plots) plot.UpdateGraph(_window);
        _session.Text = "正在读取本机核心统计…";
    }

    private async Task StartTrafficAsync()
    {
        EndTraffic();
        if (_trafficSource == null) return;
        using var pending = new CancellationTokenSource();
        _sampling = pending;
        try
        {
            using var client = _trafficSource.Open();
            var clock = Stopwatch.StartNew();
            int failures=0;
            while (!pending.IsCancellationRequested)
            {
                var start=clock.Elapsed;
                TrafficCounters? value=null;
                try { value=await TrafficSource.ReadAsync(client,pending.Token); }
                catch(Exception ex) when(ex is HttpRequestException or IOException or OperationCanceledException
                    or InvalidDataException or System.Text.Json.JsonException or InvalidOperationException) { }
                if (!ReferenceEquals(pending,_sampling) || _closing || IsDisposed) return;
                if (value == null)
                {
                    if (++failures==3) Log("流量统计暂不可用，正在重试，隧道继续运行。");
                }
                else
                {
                    if (failures>=3) Log("流量统计已恢复。");
                    failures=0;
                }
                ShowCounters(clock.Elapsed.TotalSeconds,value);
                var period = !Visible || WindowState==FormWindowState.Minimized ? 3000 : failures>=3 ? 5000 : 1000;
                await Task.Delay(Math.Max(100,period-(int)(clock.Elapsed-start).TotalMilliseconds),pending.Token);
            }
        }
        catch(OperationCanceledException) when(pending.IsCancellationRequested) { }
        catch(Exception)
        {
            if (!_closing && !IsDisposed && ReferenceEquals(pending,_sampling))
                Log("流量统计已暂停，网络连接不受影响。");
        }
        finally { if (ReferenceEquals(pending,_sampling)) _sampling=null; }
    }

    private sealed class Spark : Control
    {
        private readonly string _title;
        private readonly Color _color;
        private readonly Func<TrafficPoint,double?> _read;
        private TrafficPoint[] _points=[];
        private string _value="—";
        internal Spark(string title,Color color,Func<TrafficPoint,double?> read)
        {
            DoubleBuffered=true;
            ResizeRedraw=true;
            _title=title; _color=color; _read=read;
            BackColor=Color.White;
            AccessibleRole=AccessibleRole.Graphic;
            Height=142; Width=120; Dock=DockStyle.Top;
            AccessibleName=title;
        }
        internal void UpdateGraph(TrafficWindow source)
        {
            _points=source.Samples.ToArray();
            var v=_points.Length==0 ? null : _read(_points[^1]);
            _value= v==null ? "—" : _title=="活动连接" ? $"{v:0} 条" : TrafficWindow.Size(v.Value)+"/s";
            AccessibleDescription=_value;
            Invalidate();
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g=e.Graphics;
            g.SmoothingMode=SmoothingMode.AntiAlias;
            float s=DeviceDpi/96f;
            int pad=(int)(14*s);
            using var title=new Font("Microsoft YaHei UI",9,FontStyle.Bold);
            using var value=new Font("Segoe UI",Width < 205*s?13:16,FontStyle.Bold);
            TextRenderer.DrawText(g,_title,title,new Point(pad,(int)(9*s)),_color);
            TextRenderer.DrawText(g,_value,value,new Point(pad,(int)(29*s)),Ink);
            float bottom=Height-14*s,top=65*s;
            if(bottom<=top || Width<3*pad)return;
            using var grid=new Pen(Color.FromArgb(238,226,213),s);
            for(int y=0;y<=2;y++)
            {
                float line=top+(bottom-top)*y/2;
                g.DrawLine(grid,pad,line,Width-pad,line);
            }
            if (_points.Length==0) return;
            double peak=Math.Max(1,_points.Max(_read)??0);
            double last=_points[^1].At;
            using var pen=new Pen(_color,2*s){LineJoin=LineJoin.Round,EndCap=LineCap.Round};
            using var fill=new LinearGradientBrush(new PointF(0,top),new PointF(0,bottom),Color.FromArgb(68,_color),Color.FromArgb(6,_color));
            using var marker=new SolidBrush(_color);
            List<PointF> linePoints=new();
            void Flush()
            {
                if(linePoints.Count>1)
                {
                    var area=linePoints.ToList();
                    area.Add(new(linePoints[^1].X,bottom));
                    area.Add(new(linePoints[0].X,bottom));
                    g.FillPolygon(fill,area.ToArray());
                    g.DrawLines(pen,linePoints.ToArray());
                }
                if(linePoints.Count>0)
                {
                    var p=linePoints[^1];
                    g.FillEllipse(marker,p.X-3*s,p.Y-3*s,6*s,6*s);
                }
                linePoints.Clear();
            }
            double previous=0;
            foreach(var p in _points)
            {
                var n=_read(p);
                if(n==null || p.At-previous>4)Flush();
                if(n!=null)linePoints.Add(new(Width-pad-(float)((last-p.At)/60*(Width-2*pad)),
                    bottom-(float)(n.Value/peak)*(bottom-top)));
                previous=p.At;
            }
            Flush();
        }
    }
}
