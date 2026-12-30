using VpsVpnApp.Core;
using System.Text.Json;

internal static class SetupChecks
{
    private static void Check(bool ok)
    {
        if (!ok) throw new InvalidOperationException("Setup safety assertion failed.");
    }

    internal static async Task RunAsync()
    {
        var temp = Directory.CreateTempSubdirectory("PrivateLink-Setup-");
        try
        {
            Check(SetupRuntime.Ensure(temp.FullName) == 2);
            Check(SetupRuntime.Ensure(temp.FullName) == 0);
            var driver = Path.Combine(temp.FullName,"runtime","wintun.dll");
            File.WriteAllBytes(driver,[0]);
            Check(SetupRuntime.Ensure(temp.FullName) == 1);
        }
        finally
        {
            foreach (var item in SetupRuntime.Components) File.Delete(Path.Combine(temp.FullName,"runtime",item.File));
            Directory.Delete(Path.Combine(temp.FullName,"runtime"));
            temp.Delete();
        }
        const string ip = "203.0.113.42";
        Check(ServerSetup.ValidAddress(ip));
        foreach (var bad in new[] { "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.0.1", "::1", ip+";echo", "1.2.3", "169.254.169.254" })
            Check(!ServerSetup.ValidAddress(bad));

        var v = new NodeProfile("synthetic", ip, 9443, Guid.NewGuid().ToString(), "example.com", new string('A',43), "ab");
        var h = new NodeProfile("synthetic", ip, 443, "", ip, "", "", Protocol:"hysteria2",
            Password:new string('X',16), CertificatePin:Convert.ToBase64String(new byte[32]), HopPorts:"20000-20999");
        var flags = "fresh\nalternate\nsmall\nudp\nhop";
        int writes = 0, reads = 0;
        bool allow = true, failUdp = false, mutation = false;
        var remote = new ServerSetup((command, ct) =>
        {
            if (command == ServerSetup.Discover) return Task.FromResult((true,flags));
            if (command.StartsWith("p="))
            {
                reads++;
                Check(command.Contains("0:600") && command.Contains("! -L"));
                if (command.Contains("hy2-init")) return Task.FromResult((true,JsonSerializer.Serialize(new { share_link = h.ToShareUri() })));
                return Task.FromResult((true,JsonSerializer.Serialize(new { vision_share_link = v.ToShareUri() })));
            }
            if (command.Contains("privatelink --preflight"))
            {
                Check(!mutation && command.EndsWith("--vision-port 9443 --mux-port 8443 --memory-max 256M"));
                return Task.FromResult((true,""));
            }
            Check(mutation && allow);
            writes++;
            bool hy = command.Contains("privatelink add --server");
            Check(hy || command.Contains("privatelink --deploy"));
            if (hy) Check(command.EndsWith("--hop 20000-20999 --tag init"));
            return Task.FromResult((!hy || !failUdp,""));
        });
        Task<(List<NodeProfile> Nodes, string Note)> Run() => remote.Prepare(ip, _ => allow, _ => {}, b => mutation=b, CancellationToken.None);
        var result = await Run();
        Check(result.Nodes.Count == 2 && result.Nodes[0].IsHysteria2 && writes == 2 && reads == 2 && !mutation);
        allow = false;
        try { await Run(); Check(false); } catch (OperationCanceledException) { }
        Check(writes == 2);
        allow = true;
        failUdp = true;
        Check((await Run()).Nodes.Single().IsVless && writes == 4);
        flags = "installed\nudp";
        Check((await Run()).Nodes.Count == 2 && writes == 4);
        flags = "conflict";
        try { await Run(); Check(false); } catch (SetupIssue) { }
        Check(writes == 4);
        try { await SetupRuntime.VerifyAndSave([v], _=>{}, CancellationToken.None,
            (_,_)=> Task.FromException(new IOException())); Check(false); } catch (SetupIssue) { }
        var previous = FriendPackage.BaseDirectory;
        var basePath = typeof(FriendPackage).GetProperty(nameof(FriendPackage.BaseDirectory))!;
        var storage = Directory.CreateTempSubdirectory("PrivateLink-Offline-");
        try
        {
            basePath.SetValue(null, storage.FullName);
            Check(AppPaths.Base == storage.FullName);
            var passed = await SetupRuntime.VerifyAndSave([h,v], _ => {}, CancellationToken.None,
                (n,_) => n.HasPortHopping ? Task.FromException(new IOException()) : Task.CompletedTask);
            Check(passed == 2 && ProfileStore.LoadAll().First() is { IsHysteria2: true, HasPortHopping: false });
            await SetupRuntime.VerifyAndSave([v with { Name = "new" }], _=>{},CancellationToken.None,(_,_)=>Task.CompletedTask);
            Check(ProfileStore.LoadAll().Count == 2 && ProfileStore.LoadAll().First().Name == v.Name);
        }
        finally
        {
            basePath.SetValue(null,previous);
            var data = Path.Combine(storage.FullName,"data");
            File.Delete(Path.Combine(data, "profiles.dpapi"));
            if (Directory.Exists(data)) Directory.Delete(data);
            storage.Delete();
        }
        Console.WriteLine("PASS offline setup: repair, host validation, port conflict, low RAM, cancellation, fallback, read-only recovery and failed verification");
    }
}
