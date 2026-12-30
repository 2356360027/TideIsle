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

    private static readonly Color Ink = Color.FromArgb(22,51,78);
    private static readonly Color Teal = Color.FromArgb(16,101,108);
    private static readonly Color Rail = Color.FromArgb(22,44,68);
    private readonly Label _closeHint = new(), _profileHint = new();

    private sealed class Art(string kind) : Control
    {
        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            if (kind is "map" or "brand")
            {
                TideArt.Paint(g,Width,Height,kind=="brand");
                return;
            }
            g.ScaleTransform(Width/48f,Height/48f);
            var color = kind == "server" ? Color.FromArgb(49,89,153) : kind=="transfer" ? Color.FromArgb(179,78,56) : Teal;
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
        button.FlatAppearance.MouseOverBackColor = Color.FromArgb(13,82,93);
        button.FlatAppearance.MouseDownBackColor = Color.FromArgb(10,68,78);
    }

    private static void Step(Label label,bool active)
    {
        label.ForeColor = active ? Accent : Color.FromArgb(203,219,228);
        label.BackColor = active ? Color.FromArgb(35,77,96) : Rail;
    }
}
