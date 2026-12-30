using System.Drawing.Drawing2D;

namespace VpsVpnApp;

internal static class TideArt
{
    internal static void Paint(Graphics g,int width,int height,bool icon)
    {
        var saved=g.Save();
        g.SmoothingMode=SmoothingMode.AntiAlias;
        using var red=new SolidBrush(Color.FromArgb(238,110,81));
        using var sea=new SolidBrush(Color.FromArgb(29,133,141));
        using var deep=new SolidBrush(Color.FromArgb(24,59,91));
        using var light=new SolidBrush(Color.FromArgb(151,210,207));
        using var paper=new SolidBrush(Color.FromArgb(251,249,238));
        if(icon)
        {
            g.ScaleTransform(width/64f,height/64f);
            using var path=new GraphicsPath();
            path.AddEllipse(1,1,62,62);
            g.SetClip(path,CombineMode.Intersect);
            g.FillEllipse(paper,0,0,64,64);
            g.FillEllipse(red,32,10,20,20);
            g.FillPolygon(deep,new Point[]{new(-2,40),new(21,19),new(40,36),new(65,31),new(65,65),new(0,65)});
            using var wave=new Pen(light,6);
            g.DrawBezier(wave,-2,40,22,25,33,59,67,35);
            using var foam=new Pen(paper,3);
            g.DrawBezier(foam,-2,49,24,37,35,66,67,45);
        }
        else
        {
            g.ScaleTransform(width/240f,height/100f);
            g.FillEllipse(red,149,7,46,46);
            g.FillPolygon(light,new Point[]{new(35,62),new(86,47),new(110,49),new(144,29),new(164,43),new(179,46),new(191,54),new(238,62)});
            g.FillPolygon(sea,new Point[]{new(12,65),new(42,55),new(55,54),new(86,34),new(96,40),new(106,39),new(149,61),new(217,63)});
            g.FillPolygon(deep,new Point[]{new(107,64),new(139,55),new(155,57),new(195,37),new(211,49),new(224,51),new(240,63)});
            using var wing=new Pen(deep,1.7f);
            foreach(var (x,y) in new[]{(46,27),(68,15),(105,22)})
                g.DrawBeziers(wing,new Point[]{new(x,y),new(x+4,y),new(x+6,y+1),new(x+8,y+4),new(x+10,y),new(x+11,y),new(x+16,y-1)});
            using var tide=new Pen(sea,2.6f){StartCap=LineCap.Round,EndCap=LineCap.Round};
            for(int i=0;i<5;i++){
                int y=68+i*6;
                tide.Color=i%2==0?sea.Color:light.Color;
                g.DrawBezier(tide,4+i*14,y,90,y-10,138,y+10,235-i*14,y-2);
            }
            using var glint=new Pen(red,2.8f);
            g.DrawLine(glint,153,70,187,70);
            g.DrawLine(glint,160,76,178,76);
            g.DrawLine(glint,164,82,172,82);
        }
        g.Restore(saved);
    }
}
