using VpsVpnApp;
using VpsVpnApp.Core;
using System.Text;
using System.Security.Cryptography;
using System.Text.Json.Nodes;

internal static class InsightChecks
{
    static void Must(bool v){if(!v)throw new Exception("Insight check failed");}
    internal static void Run(bool transfer=false)
    {
        foreach(string scenario in new[]{"fresh","existing","deny","conflict","failed"}){
            int writes=0,reads=0;
            var plan=new ServerSetup((cmd,ct)=>{
                if(cmd.EndsWith(" check"))return Task.FromResult((scenario!="conflict",scenario=="existing"?"existing":"fresh"));
                if(cmd.EndsWith(" deploy")){writes++;return Task.FromResult((scenario!="failed",""));}
                if(cmd.EndsWith(" read")){reads++;return Task.FromResult((true,Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant()+"\n"+Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))));}
                throw new Exception("Unexpected command");
            });
            try{
                var saved=plan.Docker("203.0.113.42",_=>scenario!="deny",_=>{},_=>{},default).GetAwaiter().GetResult();
                Must(saved.Nodes.Single().IsHysteria2&&saved.Nodes[0].Port==24443&&reads==1);
                Must(scenario is "fresh" or "existing");
            }catch(OperationCanceledException)when(scenario=="deny"){}
            catch(SetupIssue)when(scenario is "failed" or "conflict"){}
            Must(writes==(scenario is "fresh" or "failed"?1:0));
            Must(reads==(scenario is "fresh" or "existing"?1:0));
        }
        Console.WriteLine("PASS Docker fresh/existing/deny/conflict/failure");
        var a=HostSample.Parse("100 80 200 50 1000 550 1200 400 98 active");
        var b=HostSample.Parse("200 150 200 50 1000 550 3000 560 103 failed");
        Must(Math.Abs(b.Cpu(a)!.Value-30)<0.01 && a.RamUsed==75 && a.DiskUsed==45 && a.Active==true && b.Active==false && a.Cpu(b)==null);
        foreach(var v in new[]{"","bad","10 20 1 2 3 4 5 6 7 unknown"}){
            try{HostSample.Parse(v);throw new Exception("Missing parse rejection");}catch(InvalidDataException){}
        }
        string ip="203.0.113.42";
        var sample=ExitReview.Read("A",ip,120,false);
        var detail=ExitReview.Read("B","{\"ip\":\"203.0.113.42\",\"success\":true,\"connection\":{\"asn\":64500,\"isp\":\"Example\"}}",145,true);
        Must(detail.Network!.Contains("64500")&&ExitReview.Verdict([sample,detail],ip).Contains("一致"));
        Must(ExitReview.Verdict([sample,sample],ip).Contains("仅一个")&&ExitReview.Verdict([],ip).Contains("未收到"));
        Must(ExitReview.Verdict([sample,detail with{Address="192.0.2.9"}],ip).Contains("不符"));
        var node=new NodeProfile("never-export-this",ip,443,Guid.NewGuid().ToString(),"example.com",new string('A',43),"ab");
        foreach(var mode in new[]{ConnectionMode.Tun,ConnectionMode.Proxy}){
            var cfg=ConfigFactory.Build(node,mode,new string('Z',32));
            foreach(bool smart in new[]{true,false,true,false}){
                cfg=RuntimeConfigBuilder.Build(cfg,node,mode,"bin/route-test.db",false,false,smart);
                string json=cfg.ToJsonString();
                Must(json.Contains("ip_is_private")&&json.Contains("hijack-dns"));
                foreach(string token in new[]{"geosite-cn","geosite-noncn","geoip-cn","cn-dns","223.5.5.5"})
                    Must(json.Contains(token)==smart);
                if(transfer){
                    using var proc=System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("runtime/sing-box.exe","check -c stdin"){
                        UseShellExecute=false,RedirectStandardInput=true,RedirectStandardError=true,CreateNoWindow=true
                    })!;
                    proc.StandardInput.Write(json);proc.StandardInput.Close();
                    Must(proc.WaitForExit(5000)&&proc.ExitCode==0);
                }
            }
        }
        Console.WriteLine("PASS TUN and proxy split toggles");
        var pack=MobileTransfer.Create(node);
        var code=pack.Code;var data=pack.File;
        var key=Rfc2898DeriveBytes.Pbkdf2(code,data.AsSpan(5,16),210000,HashAlgorithmName.SHA256,32);
        using var aes=new AesGcm(key,16);
        var plain=new byte[data.Length-49];
        void Open()=>aes.Decrypt(data.AsSpan(21,12),data.AsSpan(33,plain.Length),data.AsSpan(data.Length-16),plain,"TIDE1"u8);
        Open();
        Must(!Encoding.UTF8.GetString(plain).Contains(node.Name)&&JsonNode.Parse(plain)!["server"]!.ToString()==ip);
        if(transfer){File.WriteAllBytes("bin/mock.tide",data);File.WriteAllText("bin/mock.code",code);}
        data[34]^=1;try{Open();throw new Exception("Missing integrity check");}catch(CryptographicException){}
        Console.WriteLine("PASS host resources, counter reset, malformed data, IP consensus, missing/duplicate/conflicting sources and encrypted transfer");
    }
}
