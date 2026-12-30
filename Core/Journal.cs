using System.Globalization;
using System.Text.RegularExpressions;

namespace VpsVpnApp.Core;

internal record JournalEntry(DateTime At, string Level, string Group, string Message)
{
    // Only fixed descriptions and time fields are exported. Raw diagnostic text stays local.
    internal string Summary => $"[{At:yyyy-MM-dd HH:mm:ss}] [{Level}] [{Group}] {Journal.Description(Message)}";
}

internal static class Journal
{
    private static readonly Regex Sensitive = new(
        @"(?i)(?:[a-z][\w+.-]*://\S+|[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}|(?:authorization|bearer|password|passwd|token|secret|uuid|private[_ -]?key|密码|私钥|口令|分享链接)\s*[""']?\s*[:=： ]\s*.*|[A-Za-z0-9_+/=-]{36,}|\b(?:\d{1,3}\.){3}\d{1,3}\b|(?<!\w)(?:[\da-f]{0,4}:){2,7}[\da-f]{0,4}(?!\w)|[a-z]:\\[^\r\n]*)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(80));
    internal static string Clean(string text)
    {
        if (text.Length>8192) return "过长的诊断内容已省略";
        try { return Sensitive.Replace(text.Replace('\r',' ').Replace('\n',' ').Trim(),"[已隐藏]"); }
        catch (RegexMatchTimeoutException) { return "诊断内容已省略"; }
    }

    internal static string Description(string line)
    {
        if(line.Contains("诊断") || line.Contains("一键修复")) return "本机诊断与修复";
        if(line.Contains("重连")) return "重新连接";
        if(line.Contains("出口")) return "出口检查";
        if(line.Contains("已断开")) return "断开连接";
        if(line.Contains("已连接")) return "建立连接";
        if(line.Contains("流量统计")) return "流量统计";
        if(line.Contains("DNS")) return "域名解析";
        if(line.Contains("节点")) return "节点操作";
        if(line.Contains("启动")) return "启动检查";
        return "应用事件";
    }
    internal static JournalEntry Parse(string line)
    {
        DateTime at=DateTime.Now;
        if(line.Length>=21 && line[0]=='[' && line[20]==']' &&
           DateTime.TryParseExact(line.AsSpan(1,19),"yyyy-MM-dd HH:mm:ss",CultureInfo.InvariantCulture,DateTimeStyles.None,out var parsed))
        { at=parsed; line=line[21..].TrimStart(); }
        bool Has(params string[] words) => words.Any(w=>line.Contains(w,StringComparison.OrdinalIgnoreCase));
        var level=Has("已恢复","恢复正常","成功") && !Has("仍然","未成功","连接失败") ? "信息"
            : Has("失败","异常","错误","无法","error","fatal","拒绝","已退出") ? "错误"
            : Has("重试","暂不可用","超时","重连","回退","受限","warning","warn","不可达","暂停","未通过","未完成","需要修复") ? "警告" : "信息";
        var group=Has("Edge","浏览器","网站","WebRTC") ? "浏览器" :
            Has("DNS","延迟","统计","测速","出口","检测","检查","丢包") ? "网络" :
            Has("节点","连接","代理","隧道","核心","协议","QUIC","TUN") ? "连接" : "系统";
        return new(at,level,group,Clean(line));
    }

    internal static string Line(string message) => $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {Clean(message)}\r\n";
    internal static JournalEntry[] Filter(IEnumerable<JournalEntry> data,string query,string level,string group) =>
        data.Where(entry=>(level=="" || entry.Level==level) && (group=="" || entry.Group==group) &&
            entry.Message.Contains(query.Trim(),StringComparison.OrdinalIgnoreCase)).ToArray();
}
