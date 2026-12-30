using System.Drawing.Drawing2D;

namespace VpsVpnApp;

internal sealed partial class MainForm
{
    private static void FitDesktop(Form window)
    {
        // Keep the action area reachable on small laptops with large display scaling.
        var area = Screen.FromControl(window).WorkingArea;
        window.MinimumSize = new Size(Math.Min(window.MinimumSize.Width, area.Width),
            Math.Min(window.MinimumSize.Height, area.Height));
        var w = Math.Min(window.Width, area.Width);
        var h = Math.Min(window.Height, area.Height);
        window.SetBounds(Math.Clamp(window.Left,area.Left,area.Right-w),Math.Clamp(window.Top,area.Top,area.Bottom-h),w,h);
    }

    private static readonly Color Ink = Color.FromArgb(66,44,36);
    private static readonly Color Teal = Color.FromArgb(158,72,42);
    private static readonly Color Rail = Color.FromArgb(68,47,43);
    private readonly Label _closeHint = new(), _profileHint = new();

    private sealed class Art(string kind) : Control
    {
        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            if (kind == "map")
            {
                g.ScaleTransform(Width / 224f, Height / 92f);
                using var grid = new Pen(Color.FromArgb(231,212,193), 1);
                for (int x=10; x<222; x+=12)
                    for (int y=8; y<88; y+=12) g.DrawEllipse(grid,x,y,1,1);
                using var faint = new Pen(Color.FromArgb(228,198,173), 1.3f);
                for (int i=0; i<5; i++)
                    g.DrawBezier(faint, 1, 78+i*4, 80, 22+i*5, 105, 120+i*4, 226, 25+i*5);
                using var route = new Pen(Teal,2.4f);
                g.DrawBezier(route,22,64,72,-6,88,78,142,32);
                g.DrawBezier(route,142,32,165,12,179,13,204,19);
                foreach (var point in new Point[] {new(22,64),new(142,32),new(204,19)})
                {
                    int x=point.X,y=point.Y;
                    using var halo = new SolidBrush(Color.FromArgb(255,215,173));
                    g.FillEllipse(halo,x-10,y-10,20,20);
                    g.FillEllipse(Brushes.White,x-6,y-6,12,12);
                    g.DrawEllipse(route,x-5,y-5,10,10);
                }
                return;
            }
            g.ScaleTransform(Width/48f,Height/48f);
            var color = kind == "server" ? Color.FromArgb(151,78,65) : kind=="transfer" ? Color.FromArgb(131,92,61) : Teal;
            using var brush = new SolidBrush(kind=="brand" ? Accent : Color.FromArgb(23,color));
            g.FillEllipse(brush,0,0,47,47);
            using var pen = new Pen(kind=="brand" ? Rail : color,2.2f) { StartCap=LineCap.Round, EndCap=LineCap.Round, LineJoin=LineJoin.Round };
            if (kind=="server")
            {
                foreach(int y in new[]{13,26})
                {
                    g.DrawRectangle(pen,12,y,23,9);
                    g.DrawLine(pen,17,y+4,18,y+4);
                }
            }
            else if (kind=="transfer")
            {
                g.DrawLines(pen,new Point[]{new(13,18),new(35,18),new(30,13)});
                g.DrawLines(pen,new Point[]{new(35,29),new(13,29),new(18,34)});
            }
            else
            {
                g.TranslateTransform(24,24);
                g.RotateTransform(-40);
                g.DrawArc(pen,-15,-6,12,12,70,220);
                g.DrawLine(pen,-9,-6,-2,-6);
                g.DrawLine(pen,-9,6,-2,6);
                g.DrawArc(pen,3,-6,12,12,-110,220);
                g.DrawLine(pen,2,-6,9,-6);
                g.DrawLine(pen,2,6,9,6);
                g.DrawLine(pen,-6,0,6,0);
            }
        }
    }

    private static TableLayoutPanel Across()
    {
        var row = new TableLayoutPanel { Dock=DockStyle.Top,AutoSize=true,AutoSizeMode=AutoSizeMode.GrowAndShrink,
            ColumnCount=3,RowCount=1,Margin=Padding.Empty };
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        row.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        return row;
    }

    private static Control Choice(string kind, string title, string subtitle, params Button[] actions)
    {
        var row = Across();
        row.BackColor = Color.White;
        row.Name = "Choice-" + kind;
        row.Padding = new Padding(20,23,14,23);
        row.Controls.Add(new Art(kind){ Size = new Size(46,46), Anchor=AnchorStyles.Left, Margin=new Padding(0,0,17,0) },0,0);
        var text = Stack();
        text.Padding = new Padding(0,0,12,0);
        AddRow(text, TextLabel(title,12,Ink,FontStyle.Bold),5);
        AddRow(text, TextLabel(subtitle,9,TextMuted));
        row.Controls.Add(text,1,0);
        var buttons = ActionRow();
        buttons.Dock = DockStyle.None;
        buttons.Anchor = AnchorStyles.Right;
        buttons.WrapContents = false;
        buttons.Controls.AddRange(actions);
        row.Controls.Add(buttons,2,0);
        return row;
    }

    private static void Emphasize(Button button)
    {
        button.BackColor = Teal;
        button.ForeColor = Color.White;
        button.FlatAppearance.BorderSize = 0;
        button.FlatAppearance.MouseOverBackColor = Color.FromArgb(132,58,35);
        button.FlatAppearance.MouseDownBackColor = Color.FromArgb(113,48,28);
    }

    private static void Step(Label label,bool active)
    {
        label.ForeColor = active ? Accent : Color.FromArgb(228,206,186);
        label.BackColor = active ? Color.FromArgb(102,68,54) : Rail;
    }
}
