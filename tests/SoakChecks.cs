using System.Net;
using System.Net.Sockets;
using System.Text;
using VpsVpnApp.Core;

internal static class SoakChecks
{
    private static void Require(bool ok) { if(!ok) throw new Exception("Recovery invariant failed"); }

    internal static async Task Run()
    {
        var state=new Recovery();
        var chart=new TrafficWindow();
        var rng=new Random(24);
        int outages=0,peak=0;
        long sent=0;
        for(int t=0;t<604800;t++)
        {
            if(t%86400==0) sent=0;
            sent+=rng.Next(1000000);
            bool down=t%3600 is >=600 and <720;
            chart.Push(t,down ? null:new TrafficCounters(sent*10,sent,t%900));
            peak=Math.Max(peak,chart.Samples.Count);
            if(t%3600==720 || t%86400==0) Require(chart.Samples.Last().Down==null);
            if(t%30!=0)continue;
            if(down)
            {
                if(state.Miss(t*1000L))outages++;
                Require(state.DelayMs==(state.Failures==1?8000:state.Failures==2?15000:30000));
            }
            else state.Reset();
        }
        Require(peak==61 && outages==168 && state.Failures==0);
        for(int i=0;i<10000;i++)state.Miss(i*30000L);
        Require(state.DelayMs==30000 && state.Failures==10000);
        state.Reset();
        Require(state.Miss(42) && state.DelayMs==8000);
        Console.WriteLine($"PASS virtual 7d: 604800 samples, {outages} outages, peak {peak} points, 10000 missed probes");
        var temp=Directory.CreateTempSubdirectory("PL-doctor-");
        try
        {
            var root=temp.FullName;
            Require(LocalDoctor.Missing(root)==2 && LocalDoctor.Restore(root)==2);
            File.WriteAllText(Path.Combine(root,"runtime","wintun.dll"),"broken");
            Require(LocalDoctor.Missing(root)==1 && LocalDoctor.Restore(root)==1 && LocalDoctor.Restore(root)==0);
        }
        finally { temp.Delete(true); }
        Console.WriteLine("PASS isolated repair: missing, damaged, verified, repeat");
        using var server=new TcpListener(IPAddress.Loopback,0);
        server.Start();
        using var api=new TrafficSource(((IPEndPoint)server.LocalEndpoint).Port,"simulation").Open();
        using var budget=new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct=budget.Token;
        int good=0,bad=0;
        foreach(int delay in new[]{5,75,250,-1,20,350,5,-1,35,100})
        {
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
            if(delay==350)timeout.CancelAfter(150);
            var read=TrafficSource.ReadAsync(api,timeout.Token);
            using(var connection=await server.AcceptTcpClientAsync(ct))
            {
                var stream=connection.GetStream();
                using var reader=new StreamReader(stream);
                while(!string.IsNullOrEmpty(await reader.ReadLineAsync(ct))) {}
                if(delay<0) await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 80\r\n\r\n{"),ct);
                if(delay>=0)await Task.Delay(delay,ct);
                if(delay>=0 && delay!=350)
                {
                    string body="{\"downloadTotal\":40,\"uploadTotal\":20,\"connections\":[]}";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {body.Length}\r\n\r\n{body}"),ct);
                }
            }
            try { Require((await read).Received==40);good++; }
            catch(Exception ex) when(ex is OperationCanceledException or HttpRequestException or IOException) {Require(delay<0 || delay==350);bad++;Console.WriteLine($"delay {delay} ms: {ex.GetType().Name}");}
        }
        Require(good==7 && bad==3);
        Console.WriteLine("PASS loopback: variable latency, two dropped responses, timeout and recovery");
    }
}
