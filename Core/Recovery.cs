namespace VpsVpnApp.Core;

internal sealed class Recovery
{
    internal int Failures { get; private set; }
    internal int DelayMs => Failures switch { 1=>8000, 2=>15000, _=>30000 };
    internal long FirstTick { get; private set; }
    internal bool Miss(long now)
    {
        if (Failures == 0) FirstTick=now;
        if (Failures < int.MaxValue) Failures++;
        return Failures==1;
    }
    internal void Reset() { Failures=0; FirstTick=0; }
}

internal static class LocalDoctor
{
    internal static int Missing(string root)
    {
        var dir=Path.Combine(root,"runtime");
        if(Directory.Exists(dir) && (File.GetAttributes(dir)&FileAttributes.ReparsePoint)!=0)
            throw new SetupIssue("组件目录是重定向目录。请将发行包解压到新的普通文件夹。");
        return SetupRuntime.Components.Count(item=>!SetupRuntime.Matches(Path.Combine(dir,item.File),item.Hash));
    }

    internal static int Restore(string root)
    {
        var count=SetupRuntime.Ensure(root);
        if(Missing(root)!=0) throw new SetupIssue("修复后校验未通过，请重新解压完整发行包。");
        return count;
    }
}
