using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using VpsVpnApp.Core;

internal static class MonitorChecks
{
    static void Expect(bool ok,string what)
    {
        if (!ok) throw new InvalidOperationException("Monitor: "+what);
    }

    internal static void Offline()
    {
        var w=new TrafficWindow();
        w.Push(0,new(200,10,2));
        Expect(w.Samples.Last().Down==null,"first reading was shown as speed");
        w.Push(2,new(2200,1010,7));
        Expect(w.Samples.Last() is {Down:1000,Up:500,Active:7},"rate normalization");
        w.Push(3,new(0,0,0));
        Expect(w.Samples.Last().Down==null,"reset");
        w.Push(4,null);
        w.Push(5,new(100,30,2));
        Expect(w.Samples.Last().Up==null,"gap");
        for(int i=6;i<180;i++)w.Push(i,new(i*200,i*100,3));
        Expect(w.Samples.Count==61,"bounded chart");
        var dir=Directory.CreateTempSubdirectory("PL-Journal-");
        var path=Path.Combine(dir.FullName,"app.log");
        try
        {
            LogFile.Append(path,Journal.Line("正在连接节点"),1);
            LogFile.Append(path,Journal.Line("出口检查失败 203.0.113.10 token=mock-value"),1);
            var logs=LogFile.Read(path);
            Expect(logs.Length==2 && logs[0].Level=="错误" && logs[0].Group=="网络","log metadata");
            Expect(!logs[0].Message.Contains("203.") && !logs[0].Message.Contains("mock-value"),"redaction");
            Expect(Journal.Filter(logs,"出口","错误","网络").Length==1,"filter");
            Expect(!Journal.Parse("网络异常  local.example").Summary.Contains("local.example"),"export");
            LogFile.Clear(path);
            Expect(!File.Exists(path) && !File.Exists(path+".1"),"clear both rotations");
        }
        finally
        {
            File.Delete(path);File.Delete(path+".1");dir.Delete();
        }
        Console.WriteLine("PASS counters, gaps, rolling window, log search, masking, export summary, rotation and clear");
    }

    internal static async Task LoopbackAsync()
    {
        // No system proxy changes, TUN, DNS or real node. Only a local TCP redirect.
        using var sink = new TcpListener(IPAddress.Loopback,0);
        sink.Start();
        int sourcePort;
        using(var reserve=new TcpListener(IPAddress.Loopback,0))
        {
            reserve.Start();
            sourcePort=((IPEndPoint)reserve.LocalEndpoint).Port;
        }
        var config=new JsonObject
        {
            ["log"]=new JsonObject{["disabled"]=true},
            ["inbounds"]=new JsonArray(new JsonObject{
                ["type"]="direct",["listen"]="127.0.0.1",["listen_port"]=sourcePort,
                ["network"]="tcp",["override_address"]="127.0.0.1",["override_port"]=((IPEndPoint)sink.LocalEndpoint).Port
            }),
            ["outbounds"]=new JsonArray(new JsonObject{["type"]="direct"})
        };
        var endpoint=TrafficSource.Attach(config,null);
        using var api=endpoint.Open();
        var core=Path.GetFullPath("runtime/sing-box.exe");
        Expect(SetupRuntime.Matches(core,SetupRuntime.Components[0].Hash),"unverified test binary");
        var dir=Directory.CreateTempSubdirectory("PL-Loopback-");
        var path=Path.Combine(dir.FullName,"test.json");
        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct=limit.Token;
        using var process=new Process {StartInfo=new ProcessStartInfo(core,"run -c test.json")
            {WorkingDirectory=dir.FullName,UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,RedirectStandardOutput=true}};
        bool started=false;
        try
        {
            SecureFiles.Write(path,config.ToJsonString());
            started=process.Start();
            Expect(started,"launch");
            process.BeginErrorReadLine();
            process.BeginOutputReadLine();
            TrafficCounters first;
            while(true)
            {
                Expect(!process.HasExited,"core exited");
                try { first=await TrafficSource.ReadAsync(api,ct);break; }
                catch (Exception ex) when(ex is HttpRequestException or TaskCanceledException) { await Task.Delay(100,ct); }
            }
            Console.WriteLine("PASS local statistics available");
            using var denied=new HttpClient(new SocketsHttpHandler{UseProxy=false}) {BaseAddress=api.BaseAddress};
            using var unauth=await denied.GetAsync("connections",ct);
            Expect(unauth.StatusCode==HttpStatusCode.Unauthorized,"API should require authentication");
            using var sender=new TcpClient();
            await sender.ConnectAsync(IPAddress.Loopback,sourcePort,ct);
            var up=new byte[16384];var down=new byte[65536];
            await sender.GetStream().WriteAsync(up,ct);
            using var receiver=await sink.AcceptTcpClientAsync(ct);
            await receiver.GetStream().ReadExactlyAsync(up,ct);
            await receiver.GetStream().WriteAsync(down,ct);
            await sender.GetStream().ReadExactlyAsync(down,ct);
            var last=await TrafficSource.ReadAsync(api,ct);
            Expect(last.Active>=1 && last.Sent-first.Sent==up.Length && last.Received-first.Received==down.Length,"real direction or totals mismatch");
            Console.WriteLine("PASS isolated 1.14.0 core: authentication, 16 KiB up, 64 KiB down, active count");
        }
        finally
        {
            if(started && !process.HasExited){process.Kill();await process.WaitForExitAsync();}
            File.Delete(path);
            dir.Delete();
        }
    }
}
