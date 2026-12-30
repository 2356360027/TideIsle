using System.ComponentModel;
using System.Diagnostics;

namespace VpsVpnApp.Core;

public static class CoreProcesses
{
    // Leftover cores from this installation are stopped before connecting; a sing-box started
    // by any other program is never ours to end, and an unreadable path is treated as foreign.
    public static bool IsOwn(string? imagePath, string ownCorePath) =>
        imagePath is not null &&
        string.Equals(Path.GetFullPath(imagePath), Path.GetFullPath(ownCorePath), StringComparison.OrdinalIgnoreCase);

    public static string? ImagePath(Process process)
    {
        try { return process.MainModule?.FileName; }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException) { return null; }
    }
}
