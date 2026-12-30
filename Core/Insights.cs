using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Renci.SshNet;

namespace VpsVpnApp.Core;

internal record HostSample(long Total,long Idle,long Ram,long Available,long Disk,long Free,long Rx,long Tx,long Seconds,bool? Active)
{
    internal static HostSample Parse(string text)
    {
        var a=text.Split((char[]?)null,StringSplitOptions.RemoveEmptyEntries);
        if(a.Length!=10)throw new InvalidDataException();
        var v=a.Take(9).Select(t=>long.Parse(t,NumberStyles.None,CultureInfo.InvariantCulture)).ToArray();
        if(v[0]==0||v[1]>v[0]||v[2]==0||v[3]>v[2]||v[4]==0||v[5]>v[4])throw new InvalidDataException();
        return new(v[0],v[1],v[2],v[3],v[4],v[5],v[6],v[7],v[8],a[9] switch{"active"=>true,"inactive" or "failed"=>false,_=>null});
    }
    internal double? Cpu(HostSample? p)=>p!=null && Total>p.Total && Idle>=p.Idle && Idle-p.Idle<=Total-p.Total
        ?100d*(1-(double)(Idle-p.Idle)/(Total-p.Total)):null;
    internal double RamUsed=>100d*(Ram-Available)/Ram;
    internal double DiskUsed=>100d*(Disk-Free)/Disk;
}

internal static class HostReader
{
    // No downloaded scripts, configuration reads or remote changes. Only the default interface is counted.
    internal const string Query="""
        set -e
        export LC_ALL=C
        awk '/^cpu /{for(i=2;i<=9;i++)s+=$i;printf "%.0f %.0f ",s,$5+$6;exit}' /proc/stat
        awk '/^MemTotal:/{t=$2}/^MemAvailable:/{a=$2}END{if(!t||a=="")exit 1;printf "%.0f %.0f ",t,a}' /proc/meminfo
        df -Pk / | awk 'NR==2{print $2,$4}'
        dev=$(awk '$2=="00000000"{print $1;exit}' /proc/net/route)
        case "$dev" in ''|*[!a-zA-Z0-9_.-]*) exit 1;; esac
        cat "/sys/class/net/$dev/statistics/rx_bytes" "/sys/class/net/$dev/statistics/tx_bytes"
        cut -d. -f1 /proc/uptime
        svc=$(systemctl is-active sing-box.service 2>/dev/null || :)
        if test -d /etc/tideisle-docker; then
            case "$(docker inspect -f '{{.State.Running}}' tideisle-hy2 2>/dev/null || :)" in
              true) svc=active;; false) svc=inactive;; *) svc=unknown;; esac
        fi
        echo "${svc:-unknown}"
        """;
    internal static async Task Watch(string ip,int port,string user,string secret,string? path,Func<string,bool> trust,Action<HostSample> show,CancellationToken ct)
    {
        if(!ServerSetup.ValidAddress(ip)||port is <1 or >65535||string.IsNullOrWhiteSpace(user))throw new SetupIssue("请核对 SSH 地址、用户名和端口。");
        using var key=path==null?null:new PrivateKeyFile(path,string.IsNullOrEmpty(secret)?null:secret);
        using var client=key==null?new SshClient(ip,port,user,secret):new SshClient(ip,port,user,key);
        client.ConnectionInfo.Timeout=TimeSpan.FromSeconds(20);
        string? pinned=null;
        client.HostKeyReceived+=(_,e)=>{
            e.CanTrust=false;
            if(ct.IsCancellationRequested)return;
            if(pinned==null && trust(e.FingerPrintSHA256))pinned=e.FingerPrintSHA256;
            e.CanTrust=!ct.IsCancellationRequested && pinned==e.FingerPrintSHA256;
        };
        await client.ConnectAsync(ct).ConfigureAwait(false);
        secret="";
        while(true)
        {
            ct.ThrowIfCancellationRequested();
            using var cmd=client.CreateCommand(Query.Replace("\r",""));
            cmd.CommandTimeout=TimeSpan.FromSeconds(10);
            await cmd.ExecuteAsync(ct).ConfigureAwait(false);
            if(cmd.ExitStatus!=0||cmd.Result.Length>512)throw new InvalidDataException();
            show(HostSample.Parse(cmd.Result));
            await Task.Delay(5000,ct).ConfigureAwait(false);
        }
    }
}

internal record ExitSample(string Provider,string? Address,long Millis,string? Network=null);
internal static class ExitReview
{
    internal static string Verdict(IEnumerable<ExitSample> samples,string expected)
    {
        var valid=samples.Where(s=>s.Address!=null).ToArray();
        if(valid.Any(s=>s.Address!=expected))return "出口不符，请暂停敏感操作并复查节点";
        return valid.Select(s=>s.Provider).Distinct().Count()>=2?"多个来源与节点一致":valid.Length==0?"未收到有效响应，请检查网络":"仅一个来源返回，暂不能交叉确认";
    }
    internal static ExitSample Read(string provider,string raw,long ms,bool geo)
    {
        if(raw.Length>16384)throw new InvalidDataException();
        string? address=raw.Trim(),network=null;
        if(geo)
        {
            using var data=JsonDocument.Parse(raw,new JsonDocumentOptions{MaxDepth=10});
            var root=data.RootElement;
            if(!root.GetProperty("success").GetBoolean())throw new InvalidDataException();
            address=root.GetProperty("ip").GetString();
            static string Safe(JsonElement obj,string name)=>obj.TryGetProperty(name,out var prop)?
                new string(prop.ToString().Where(c=>char.IsLetterOrDigit(c)||" .()-".Contains(c)).Take(64).ToArray()):"";
            if(root.TryGetProperty("connection",out var conn)&&conn.ValueKind==JsonValueKind.Object)
                network=$"{Safe(root,"country")}  {Safe(root,"region")}  ·  AS{Safe(conn,"asn")}  {Safe(conn,"isp")}";
        }
        if(!IPAddress.TryParse(address,out var ip)||ip.AddressFamily!=AddressFamily.InterNetwork||ip.ToString()!=address)
            throw new InvalidDataException();
        return new(provider,address,ms,network);
    }
    internal static async Task<ExitSample[]> Run(HttpClient http,bool geo,CancellationToken ct)
    {
        async Task<ExitSample> Probe(string provider,string url,bool details=false)
        {
            var clock=Stopwatch.StartNew();
            try
            {
                using var res=await http.GetAsync(url,ct);
                res.EnsureSuccessStatusCode();
                return Read(provider,await res.Content.ReadAsStringAsync(ct),clock.ElapsedMilliseconds,details);
            }
            catch(Exception) when(!ct.IsCancellationRequested){return new(provider,null,clock.ElapsedMilliseconds);}
        }
        var jobs=new List<Task<ExitSample>>{Probe("ipify","https://api.ipify.org"),Probe("Amazon","https://checkip.amazonaws.com/")};
        if(geo)jobs.Add(Probe("IPWho.is","https://ipwho.is/?fields=success,ip,country,region,connection&lang=zh-CN",true));
        return await Task.WhenAll(jobs);
    }
}
