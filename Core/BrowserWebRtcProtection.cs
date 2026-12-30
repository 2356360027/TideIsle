using Microsoft.Win32;
using System.Diagnostics;
using System.Text.Json;

namespace VpsVpnApp.Core;

public enum EdgeWebRtcPolicyState { Applied, AlreadyProtected, MachineProtected }

public sealed record EdgeWebRtcPolicyResult(EdgeWebRtcPolicyState State, string Message);

public static class BrowserWebRtcProtection
{
    // Edge 135+: mandatory, per-origin policy. The older WebRtcIPHandling policy
    // name is not an Edge policy. Policy applicability depends on the profile;
    // personal Microsoft-account profiles may not accept it.
    public const string PolicyName = "WebRtcIPHandlingUrl";
    public const string PolicyJson = "[{\"handling\":\"disable_non_proxied_udp\",\"url\":\"*\"}]";
    public const string PolicyRegistryPath = @"SOFTWARE\Policies\Microsoft\Edge";
    private static readonly object PolicyGate = new();

    // Never pass the protection switch to the ordinary profile: an existing
    // browser process can accept the window request without adopting new flags.
    public static ProcessStartInfo CreateEdgeStartInfo(string executable, string profileDirectory)
    {
        var start = new ProcessStartInfo(executable) { UseShellExecute = false };
        foreach (var argument in new[] { "--user-data-dir=" + Path.GetFullPath(profileDirectory),
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--no-first-run", "--new-window" })
            start.ArgumentList.Add(argument);
        return start;
    }

    // Pure validation for offline checks. A permissive origin-specific entry
    // must not override an otherwise protective wildcard entry.
    public static bool IsProtectivePolicy(object? value, RegistryValueKind kind)
    {
        if (kind != RegistryValueKind.String || value is not string json) return false;
        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Array) return false;
            var wildcard = false;
            foreach (var entry in document.RootElement.EnumerateArray())
            {
                if (entry.ValueKind != JsonValueKind.Object ||
                    entry.EnumerateObject().Count(p => p.Name == "handling") != 1 ||
                    entry.EnumerateObject().Count(p => p.Name == "url") != 1 ||
                    !entry.TryGetProperty("handling", out var handling) ||
                    handling.ValueKind != JsonValueKind.String || handling.GetString() != "disable_non_proxied_udp" ||
                    !entry.TryGetProperty("url", out var url) || url.ValueKind != JsonValueKind.String ||
                    string.IsNullOrWhiteSpace(url.GetString())) return false;
                wildcard |= url.GetString() == "*";
            }
            return wildcard;
        }
        catch (JsonException) { return false; }
    }

    public static EdgeWebRtcPolicyResult EnsureEdgePolicy(string backupPath)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Edge 策略仅支持 Windows。");
        ArgumentException.ThrowIfNullOrWhiteSpace(backupPath);
        lock (PolicyGate)
        {
            var machineProtected = false;
            foreach (var view in Environment.Is64BitOperatingSystem
                         ? new[] { RegistryView.Registry64, RegistryView.Registry32 }
                         : new[] { RegistryView.Default })
            {
                using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
                using var key = machine.OpenSubKey(PolicyRegistryPath);
                var policy = ReadPolicy(key);
                if (!policy.Exists) continue;
                if (!IsProtectivePolicy(policy.Value, policy.Kind!.Value))
                    throw new InvalidOperationException("系统级 Edge WebRTC 策略与防泄漏设置冲突，请先由系统管理员调整该策略。");
                machineProtected = true;
            }
            if (machineProtected)
                return new(EdgeWebRtcPolicyState.MachineProtected, "系统级 Edge 防 WebRTC 策略已设置；请在专用防护窗口验证，个人微软账户配置可能不接受策略。");

            PolicySnapshot previous;
            using (var key = Registry.CurrentUser.OpenSubKey(PolicyRegistryPath)) previous = ReadPolicy(key);
            if (previous.Exists && IsProtectivePolicy(previous.Value, previous.Kind!.Value))
                return new(EdgeWebRtcPolicyState.AlreadyProtected, "Edge 防 WebRTC 策略已设置；请在专用防护窗口验证，个人微软账户配置可能不接受策略。");

            PreserveOriginalPolicy(Path.GetFullPath(backupPath), previous);
            using (var key = Registry.CurrentUser.CreateSubKey(PolicyRegistryPath)
                             ?? throw new InvalidOperationException("无法访问当前用户的 Edge 策略设置。"))
            {
                key.SetValue(PolicyName, PolicyJson, RegistryValueKind.String);
                key.Flush();
                var applied = ReadPolicy(key);
                if (!applied.Exists || applied.Kind != RegistryValueKind.String ||
                    !string.Equals(applied.Value as string, PolicyJson, StringComparison.Ordinal))
                    throw new InvalidOperationException("Edge WebRTC 策略写入后校验失败，尚不能确认防护设置成功。");
            }
            return new(EdgeWebRtcPolicyState.Applied, "已保存 Edge 防 WebRTC 策略；请在专用防护窗口验证，个人微软账户配置可能不接受策略。");
        }
    }

    // Explicit restoration only; disconnecting the VPN must not remove browser
    // protection. Keep the backup if someone changed the value after our write.
    public static bool RestoreEdgePolicy(string backupPath)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Edge 策略仅支持 Windows。");
        ArgumentException.ThrowIfNullOrWhiteSpace(backupPath);
        lock (PolicyGate)
        {
            var path = Path.GetFullPath(backupPath);
            if (!File.Exists(path)) return false;
            var json = File.ReadAllText(path);
            ValidateBackup(json);
            var original = ReadBackupPolicy(json);
            using var key = Registry.CurrentUser.OpenSubKey(PolicyRegistryPath, writable: true);
            var current = ReadPolicy(key);
            if (key is null || !IsExactAppliedPolicy(current.Value, current.Kind ?? RegistryValueKind.Unknown)) return false;
            if (original.Exists) key.SetValue(PolicyName, original.Value!, original.Kind!.Value);
            else key.DeleteValue(PolicyName, throwOnMissingValue: false);
            key.Flush();
            if (!SamePolicy(ReadPolicy(key), original))
                throw new IOException("Edge 原策略恢复后校验失败，已保留备份。");
            File.Delete(path);
            return true;
        }
    }

    // The exact value check is also pure: a semantically equivalent value may
    // have been intentionally written by the user and must not be overwritten.
    public static bool IsExactAppliedPolicy(object? value, RegistryValueKind kind) =>
        kind == RegistryValueKind.String && string.Equals(value as string, PolicyJson, StringComparison.Ordinal);

    private sealed record PolicySnapshot(bool Exists, RegistryValueKind? Kind, object? Value);

    private static PolicySnapshot ReadPolicy(RegistryKey? key)
    {
        if (key is null || !key.GetValueNames().Contains(PolicyName, StringComparer.OrdinalIgnoreCase))
            return new(false, null, null);
        var kind = key.GetValueKind(PolicyName);
        var value = key.GetValue(PolicyName, null, RegistryValueOptions.DoNotExpandEnvironmentNames)
                    ?? throw new IOException("读取 Edge WebRTC 策略时该策略发生了变化，请重试。");
        return new(true, kind, value);
    }

    private static PolicySnapshot ReadBackupPolicy(string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if (!root.GetProperty("Existed").GetBoolean()) return new(false, null, null);
        var kind = Enum.Parse<RegistryValueKind>(root.GetProperty("ValueKind").GetString()!);
        var value = root.GetProperty("Value");
        object original = kind switch
        {
            RegistryValueKind.String or RegistryValueKind.ExpandString => value.GetString()!,
            RegistryValueKind.DWord => value.GetInt32(),
            RegistryValueKind.QWord => value.GetInt64(),
            RegistryValueKind.MultiString => value.EnumerateArray().Select(entry => entry.GetString()!).ToArray(),
            RegistryValueKind.Binary or RegistryValueKind.None => value.GetBytesFromBase64(),
            _ => throw new InvalidDataException("无法恢复备份中的 Edge 策略类型。")
        };
        return new(true, kind, original);
    }

    private static bool SamePolicy(PolicySnapshot left, PolicySnapshot right) =>
        left.Exists == right.Exists && left.Kind == right.Kind && ((left.Value, right.Value) switch
        {
            (byte[] a, byte[] b) => a.SequenceEqual(b),
            (string[] a, string[] b) => a.SequenceEqual(b, StringComparer.Ordinal),
            _ => Equals(left.Value, right.Value)
        });

    private static void PreserveOriginalPolicy(string path, PolicySnapshot previous)
    {
        if (!File.Exists(path))
        {
            var json = JsonSerializer.Serialize(new
            {
                Version = 1, RegistryHive = "HKEY_CURRENT_USER", RegistryPath = PolicyRegistryPath,
                PolicyName, Existed = previous.Exists, ValueKind = previous.Kind?.ToString(),
                Value = previous.Value, SavedUtc = DateTime.UtcNow
            });
            ValidateBackup(json);
            // SecureFiles.Write supplies the restricted ACL and complete write.
            // The final move never replaces a backup created by another caller.
            var staging = path + "." + Guid.NewGuid().ToString("N") + ".pending";
            try
            {
                SecureFiles.Write(staging, json);
                if (!string.Equals(File.ReadAllText(staging), json, StringComparison.Ordinal))
                    throw new IOException("Edge 原策略备份写入后校验失败，未修改策略。");
                try { File.Move(staging, path, overwrite: false); }
                catch (IOException) when (File.Exists(path)) { /* Keep the first original value. */ }
            }
            finally { if (File.Exists(staging)) File.Delete(staging); }
        }
        // An existing backup is permanent. Refuse a corrupt or unrelated file
        // rather than replacing it and losing the user's original setting.
        ValidateBackup(File.ReadAllText(path));
    }

    private static void ValidateBackup(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || root.GetProperty("Version").GetInt32() != 1 ||
                root.GetProperty("RegistryHive").GetString() != "HKEY_CURRENT_USER" ||
                !string.Equals(root.GetProperty("RegistryPath").GetString(), PolicyRegistryPath, StringComparison.OrdinalIgnoreCase) ||
                root.GetProperty("PolicyName").GetString() != PolicyName)
                throw new InvalidDataException();
            var existed = root.GetProperty("Existed").GetBoolean();
            var kind = root.GetProperty("ValueKind");
            var value = root.GetProperty("Value");
            if (!existed)
            {
                if (kind.ValueKind != JsonValueKind.Null || value.ValueKind != JsonValueKind.Null)
                    throw new InvalidDataException();
                return;
            }
            if (kind.ValueKind != JsonValueKind.String ||
                !Enum.TryParse<RegistryValueKind>(kind.GetString(), out var registryKind)) throw new InvalidDataException();
            var valid = registryKind switch
            {
                RegistryValueKind.String or RegistryValueKind.ExpandString => value.ValueKind == JsonValueKind.String,
                RegistryValueKind.DWord => value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out _),
                RegistryValueKind.QWord => value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out _),
                RegistryValueKind.MultiString => value.ValueKind == JsonValueKind.Array &&
                    value.EnumerateArray().All(entry => entry.ValueKind == JsonValueKind.String),
                RegistryValueKind.Binary or RegistryValueKind.None => value.ValueKind == JsonValueKind.String &&
                    value.TryGetBytesFromBase64(out _),
                _ => false
            };
            if (!valid) throw new InvalidDataException();
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or KeyNotFoundException or FormatException or InvalidDataException)
        {
            throw new InvalidDataException("Edge 原策略备份无效；为保留原设置，未修改 WebRTC 策略。", ex);
        }
    }
}
