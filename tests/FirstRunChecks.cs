using System.Diagnostics;
using System.Reflection;
using VpsVpnApp;
using VpsVpnApp.Core;

internal static class FirstRunChecks
{
    const BindingFlags Flags = BindingFlags.Instance | BindingFlags.NonPublic;
    static T Get<T>(object form, string name) => (T)form.GetType().GetField(name,Flags)!.GetValue(form)!;
    static void Put(object form,string name,object? value) => form.GetType().GetField(name,Flags)!.SetValue(form,value);
    static void Call(object form,string name,params object?[] args) => form.GetType().GetMethod(name,Flags)!.Invoke(form,args);
    static void Check(bool value,string label)
    {
        if (!value) throw new InvalidOperationException("First run: " + label);
    }

    internal static void Run()
    {
        // Invalid fields only. No test can pass a credential to the SSH transport.
        using (var setup = new MainForm.SetupDialog())
        {
            setup.Show();
            var go = Get<Button>(setup,"_go");
            var host = Get<TextBox>(setup,"_host");
            var port = Get<TextBox>(setup,"_port");
            var status = Get<Label>(setup,"_status");
            go.PerformClick();
            Check(status.Text.Contains("公网 IPv4"),"empty host");
            host.Text = "203.0.113.45:22";
            go.PerformClick();
            Check(status.Text.Contains("右侧"),"port pasted with address");
            host.Text = "203.0.113.45";
            port.Text = "70000";
            go.PerformClick();
            Check(status.Text.Contains("65535"),"invalid port");
            port.Text = "22";
            go.PerformClick();
            Check(status.Text.Contains("SSH 密码"),"missing credential");
            var login=Get<TextBox>(setup,"_user");
            login.Text="";go.PerformClick();Check(status.Text.Contains("登录名"),"missing SSH login");
            login.Text="testuser";
            Get<ComboBox>(setup,"_method").SelectedIndex = 1;
            go.PerformClick();
            Check(status.Text.Contains("私钥"),"missing key");
            Get<Button>(setup,"_cancel").PerformClick();
            Check(!setup.Visible,"back from wizard");
        }

        var redirect = typeof(FriendPackage).GetProperty(nameof(FriendPackage.BaseDirectory))!;
        var old = FriendPackage.BaseDirectory;
        var root = Directory.CreateTempSubdirectory("PL-Walk-");
        var folders = new[]{"TideIsle-1.2.0","TideIsle-1.1.0","TideIsle-1.0.0","TideIsle-2.5","PrivateLink-Next-2.4","PrivateLink-Next-2.3","PrivateLink-Next-2.2","PrivateLink-Next","PrivateLink-Source-Share","TryNext"}.Select(x=>Path.Combine(root.FullName,x,"app")).ToArray();
        var node = new NodeProfile("模拟线路", "203.0.113.42",443,Guid.NewGuid().ToString(),"example.com",new string('A',43),"ab");
        try
        {
            foreach(var folder in folders)
            {
                Directory.CreateDirectory(folder);
                redirect.SetValue(null,folder);
                Check(AppPaths.Base == folder,"sandbox");
                if (folder != folders[^1]) ProfileStore.SaveAll([node]);
            }
            var sources = MainForm.FindCatalogs(folders[^1]);
            Check(sources.Length == 9 && sources[0].StartsWith(folders[0]),"source discovery");
            var before = File.ReadAllBytes(sources[0]);
            using var form = new MainForm(false);
            form.Show();
            Application.DoEvents();
            Check(Get<Control>(form,"_welcome").Visible,"first launch");
            ProfileStore.ImportLegacy(sources[0]);
            Call(form,"LoadProfiles");
            Call(form,"ProfileChanged");
            Check(Get<Button>(form,"_connect").Enabled && !Get<Control>(form,"_welcome").Visible,"selected after migration");
            var mode = Get<ComboBox>(form,"_mode");
            Put(form,"_retryHint","failure");
            Get<Label>(form,"_state").Text="●  连接失败";
            Call(form,"UpdateConnectionControls",false);
            Check(Get<Button>(form,"_connect").Text == "重新连接","retry");
            mode.SelectedIndex=1;
            Check(Get<Button>(form,"_connect").Text == "一键连接" && !Get<Label>(form,"_state").Text.Contains("失败"),"stale error after mode change");
            Put(form,"_establishing",true);
            Call(form,"UpdateConnectionControls",true);
            Check(Get<Button>(form,"_disconnect").Text=="取消连接" && !mode.Visible,"pending");
            Put(form,"_establishing",false);
            Call(form,"RefreshGuidance",true,false);
            Check(!Get<Control>(form,"_nodeEditor").Visible && Get<Button>(form,"_copyIp").Visible,"active controls");
            Call(form,"UpdateConnectionControls",false);
            Check(mode.Visible && !Get<Button>(form,"_copyIp").Visible,"disconnected controls");
            Get<Button>(form,"_details").PerformClick();
            Check(Get<Control>(form,"_records").Visible,"expand records");
            Get<Button>(form,"_details").PerformClick();
            Check(!Get<Control>(form,"_records").Visible,"hide records");
            Check(!MainForm.KeepInTray(false,false,false) && MainForm.KeepInTray(false,false,true) && MainForm.KeepInTray(true,false,false),"close policy");
            Check(File.ReadAllBytes(sources[0]).SequenceEqual(before),"unchanged source");
            Check(!File.Exists(AppPaths.Lease),"proxy lease");
        }
        finally
        {
            redirect.SetValue(null,old);
            foreach (var folder in folders)
            {
                var data = Path.Combine(folder,"data");
                if (Directory.Exists(data))
                {
                    foreach (var name in new[]{"profiles.dpapi","app.log"}) File.Delete(Path.Combine(data,name));
                    Directory.Delete(data);
                }
                if (Directory.Exists(folder)) Directory.Delete(folder);
                Directory.Delete(Path.GetDirectoryName(folder)!);
            }
            root.Delete();
        }
        Console.WriteLine("PASS beginner walkthrough: invalid fields, cancel, nine legacy sources, import, retry, mode switch, simulated states, log visibility and close");
    }
}
