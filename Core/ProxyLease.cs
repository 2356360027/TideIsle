using System.ComponentModel;
using System.Diagnostics;
using System.Text.Json;

namespace VpsVpnApp.Core;

// Written before the app changes the Windows proxy and deleted once it restores it. A lease
// left behind means the app died first (crash, killed process, power loss) and Windows may
// still send every application to a local proxy that no longer exists.
public sealed record ProxyLease(int PreviousEnable, string? PreviousServer, int AppliedEnable, string? AppliedServer,
    int OwnerProcessId, DateTime OwnerStartUtc, string? PreviousOverride = null, string? AppliedOverride = null)
{
    public const string DefaultProxyOverride =
        "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

    public static ProxyLease ForCurrentProcess(int previousEnable, string? previousServer, int appliedEnable, string? appliedServer,
        string? previousOverride = null, string? appliedOverride = null)
    {
        using var self = Process.GetCurrentProcess();
        return new(previousEnable, previousServer, appliedEnable, appliedServer, self.Id, self.StartTime.ToUniversalTime(),
            previousOverride, appliedOverride);
    }

    public static ProxyLease? Load(string path)
    {
        try { return File.Exists(path) ? JsonSerializer.Deserialize<ProxyLease>(File.ReadAllText(path)) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { return null; }
    }

    public void Save(string path) => SecureFiles.Write(path, JsonSerializer.Serialize(this));

    // Restore only what this app set; a proxy the user changed after the crash is left alone.
    public bool MatchesApplied(int enable, string? server) =>
        enable == AppliedEnable && string.Equals(server, AppliedServer, StringComparison.OrdinalIgnoreCase);

    public bool MatchesApplied(int enable, string? server, string? proxyOverride) =>
        MatchesApplied(enable, server) &&
        (AppliedOverride is null || string.Equals(proxyOverride, AppliedOverride, StringComparison.OrdinalIgnoreCase));

    // A second launch must not undo the proxy of an instance that is still connected. The start
    // time guards against Windows reusing the process id.
    public bool OwnerIsRunning()
    {
        try
        {
            using var owner = Process.GetProcessById(OwnerProcessId);
            return Math.Abs((owner.StartTime.ToUniversalTime() - OwnerStartUtc).TotalSeconds) < 1;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException) { return false; }
        catch (Win32Exception) { return true; }
    }
}
