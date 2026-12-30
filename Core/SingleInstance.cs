using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace VpsVpnApp.Core;

// One running copy per installation. On 2026-09-18 a second copy was started while the first sat
// hidden (its tray icon had failed to load), and each stopped the other's core as a "leftover"
// six times in three minutes. A second launch now only asks the running copy to show its window.
// The friend package keeps its own per-package lock (FriendPackage.Prepare).
public sealed class SingleInstance : IDisposable
{
    private const int AnyProcess = -1;
    private readonly Mutex _mutex;
    private readonly EventWaitHandle _show;
    private RegisteredWaitHandle? _listener;

    private SingleInstance(Mutex mutex, EventWaitHandle show)
    {
        _mutex = mutex;
        _show = show;
    }

    // Per Windows user and installation folder, so a test build elsewhere is not mistaken for it.
    public static string KeyFor(string baseDirectory)
    {
        var folder = Path.GetFullPath(baseDirectory).TrimEnd(Path.DirectorySeparatorChar).ToUpperInvariant();
        using var identity = WindowsIdentity.GetCurrent();
        return $@"Local\PrivateLink-{identity.User!.Value}-{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(folder)))[..16]}";
    }

    // Null when another copy holds the key; that copy has then been asked to show its window.
    // Must be disposed on the thread that acquired it.
    public static SingleInstance? Acquire(string key)
    {
        var show = new EventWaitHandle(false, EventResetMode.AutoReset, key + "-show");
        var mutex = new Mutex(false, key);
        bool owned;
        try { owned = mutex.WaitOne(0); }
        catch (AbandonedMutexException) { owned = true; } // the previous copy crashed
        if (owned) return new SingleInstance(mutex, show);
        // The user launched this copy, so it may hand the foreground to the running one.
        AllowSetForegroundWindow(AnyProcess);
        show.Set();
        show.Dispose();
        mutex.Dispose();
        return null;
    }

    public void OnShowRequested(Action show) =>
        _listener ??= ThreadPool.RegisterWaitForSingleObject(_show, (_, _) => show(), null, Timeout.Infinite, executeOnlyOnce: false);

    public void Dispose()
    {
        _listener?.Unregister(null);
        _mutex.ReleaseMutex();
        _mutex.Dispose();
        _show.Dispose();
    }

    [DllImport("user32.dll")]
    private static extern bool AllowSetForegroundWindow(int processId);
}

public static class AppIcon
{
    // The icon file beside the exe carries every tray size. An update once left it out
    // (2026-09-18), and without a tray icon the window hid where it could not be reopened; the
    // icon built into the exe stands in.
    public static Icon Load(string iconPath)
    {
        try { return new Icon(iconPath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { }
        try
        {
            if (Environment.ProcessPath is { } exe && Icon.ExtractAssociatedIcon(exe) is { } embedded) return embedded;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException) { }
        return (Icon)SystemIcons.Application.Clone();
    }
}
