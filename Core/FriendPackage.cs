using System.Reflection;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;

namespace VpsVpnApp.Core;

/// <summary>Only active in an explicitly built friend package; ordinary builds keep their existing paths.</summary>
internal sealed class FriendPackage : IDisposable
{
    private const string ResourcePrefix = "PrivateLink.Bundle.";
    private static readonly Assembly Assembly = typeof(FriendPackage).Assembly;
    public static bool IsEnabled => Assembly.GetManifestResourceInfo(ResourcePrefix + "client-tun.json") is not null;
    public static string? BaseDirectory { get; private set; }
    private readonly Mutex _mutex;

    private FriendPackage(Mutex mutex) => _mutex = mutex;

    // Diagnostics stay unprivileged. Normal launches ask for UAC before touching
    // the TUN or proxy, just like the owner's existing requireAdministrator build.
    public static bool RelaunchElevatedIfRequired()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return false;
        var path = Environment.ProcessPath ?? throw new IOException("无法定位程序，请重新下载完整 exe。");
        using var launched = Process.Start(new ProcessStartInfo(path) { UseShellExecute = true, Verb = "runas" });
        return true;
    }

    public static FriendPackage? Prepare(bool selfTest = false)
    {
        if (!IsEnabled) return null;
        var packageId = Assembly.ManifestModule.ModuleVersionId.ToString("N");
        var parent = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PrivateLink-Friend");
        EnsurePrivateDirectory(parent);
        var folder = Path.Combine(parent, selfTest ? "self-test-" + Guid.NewGuid().ToString("N") : packageId);
        var user = WindowsIdentity.GetCurrent().User!.Value;
        var mutex = new Mutex(false, @"Local\PrivateLink-Friend-" + user + "-" + Path.GetFileName(folder));
        var acquired = false;
        try
        {
            try { acquired = mutex.WaitOne(0); }
            catch (AbandonedMutexException) { acquired = true; }
            if (!acquired) throw new InvalidOperationException("程序已经运行，请从系统托盘打开现有窗口。");
            EnsurePrivateDirectory(folder);
            EnsurePrivateDirectory(Path.Combine(folder, "runtime"));
            EnsurePrivateDirectory(Path.Combine(folder, "data"));
            Extract("PrivateLink.ico", Path.Combine(folder, "PrivateLink.ico"));
            foreach (var name in new[] { "sing-box.exe", "wintun.dll", "client-tun.json" })
                Extract(name, Path.Combine(folder, "runtime", name));
            BaseDirectory = folder;
            return new FriendPackage(mutex);
        }
        catch
        {
            if (acquired) mutex.ReleaseMutex();
            mutex.Dispose();
            throw;
        }
    }

    private static void EnsurePrivateDirectory(string path)
    {
        RejectReparsePoint(path);
        SecureFiles.EnsureDirectory(path);
    }

    private static void RejectReparsePoint(string path)
    {
        if ((File.Exists(path) || Directory.Exists(path)) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("程序数据路径不能是链接，请使用正常的本地用户目录。");
    }

    private static void Extract(string name, string target)
    {
        using var resource = Assembly.GetManifestResourceStream(ResourcePrefix + name)
            ?? throw new FileNotFoundException("安装包组件不完整：" + name);
        var expected = SHA256.HashData(resource);
        RejectReparsePoint(target);
        if (File.Exists(target))
        {
            using var existing = File.OpenRead(target);
            if (CryptographicOperations.FixedTimeEquals(expected, SHA256.HashData(existing))) return;
        }
        resource.Position = 0;
        var temporary = target + ".new-" + Guid.NewGuid().ToString("N");
        try
        {
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                resource.CopyTo(output);
            using (var written = File.OpenRead(temporary))
                if (!CryptographicOperations.FixedTimeEquals(expected, SHA256.HashData(written)))
                    throw new IOException("组件释放校验失败：" + name);
            File.Move(temporary, target, true);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    public void Dispose()
    {
        _mutex.ReleaseMutex();
        _mutex.Dispose();
    }
}
