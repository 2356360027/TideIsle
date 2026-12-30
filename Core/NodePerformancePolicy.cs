using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VpsVpnApp.Core;

// A measured setting belongs to one protocol endpoint, not every imported node.
// The identity deliberately excludes passwords, certificate pins and display names.
public sealed record NodePerformancePolicy(string NodeKey, int Sessions, int UpMbps, int DownMbps,
    DateTimeOffset MeasuredUtc)
{
    private const int MaximumFileBytes = 4096;
    private static readonly TimeSpan Lifetime = TimeSpan.FromDays(7);
    private static readonly TimeSpan FutureTolerance = TimeSpan.FromMinutes(5);
    private static readonly HashSet<string> Fields =
        [nameof(NodeKey), nameof(Sessions), nameof(UpMbps), nameof(DownMbps), nameof(MeasuredUtc)];

    public static string KeyFor(NodeProfile node)
    {
        ArgumentNullException.ThrowIfNull(node);
        if (node.Port is < 1 or > 65535 || (!node.IsHysteria2 && !node.IsTuic && !node.IsVless)) throw Invalid();
        var identity = string.Join("\n", NormalizeServer(node.Server), node.Port.ToString(CultureInfo.InvariantCulture),
            node.Protocol.ToLowerInvariant());
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity)));
    }

    // Structural validation is independent of the clock, so stale entries can be
    // read as ordinary invalid cache data. LoadFor and Apply enforce freshness.
    public void Validate()
    {
        if (NodeKey is null || NodeKey.Length != 64 || NodeKey.Any(character => !char.IsAsciiHexDigit(character)) ||
            Sessions != 1 || UpMbps is < 1 or > 144 || DownMbps is < 1 or > 144 ||
            MeasuredUtc == default || MeasuredUtc.Offset != TimeSpan.Zero) throw Invalid();
    }

    public static NodePerformancePolicy? LoadFor(string path, NodeProfile node)
    {
        try
        {
            if (node is null || !node.IsHysteria2) return null;
            var expectedKey = KeyFor(node);
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.Read | FileShare.Delete, MaximumFileBytes, FileOptions.SequentialScan);
            if (file.Length is <= 0 or > MaximumFileBytes) return null;
            // Also bound a file that grows after the initial length check.
            var buffer = new byte[MaximumFileBytes + 1];
            var length = 0;
            while (length < buffer.Length)
            {
                var read = file.Read(buffer, length, buffer.Length - length);
                if (read == 0) break;
                length += read;
            }
            if (length is <= 0 or > MaximumFileBytes) return null;
            using var document = JsonDocument.Parse(buffer.AsMemory(0, length));
            if (document.RootElement.ValueKind != JsonValueKind.Object) return null;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in document.RootElement.EnumerateObject())
                if (!Fields.Contains(property.Name) || !seen.Add(property.Name)) return null;
            if (seen.Count != Fields.Count) return null;
            var policy = document.RootElement.Deserialize<NodePerformancePolicy>();
            if (policy is null) return null;
            policy.Validate();
            return policy.Matches(expectedKey) && policy.IsFresh(DateTimeOffset.UtcNow) ? policy : null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException or
            InvalidDataException or ArgumentException or NotSupportedException or System.Security.SecurityException)
        {
            // An optional local optimization must never prevent a normal fallback.
            return null;
        }
    }

    public static void Save(string path, NodePerformancePolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        policy.Validate();
        var text = JsonSerializer.Serialize(policy);
        if (Encoding.UTF8.GetByteCount(text) > MaximumFileBytes) throw Invalid();
        SecureFiles.Write(Path.GetFullPath(path), text);
    }

    // No profile or file access here. Check every identity boundary before changing
    // either rate so a bad or stale policy cannot partially modify the config.
    public static void Apply(JsonObject root, NodeProfile node, NodePerformancePolicy policy)
    {
        ArgumentNullException.ThrowIfNull(root);
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(policy);
        policy.Validate();
        if (!node.IsHysteria2 || !policy.Matches(KeyFor(node)) || !policy.IsFresh(DateTimeOffset.UtcNow)) throw Invalid();
        if (root["outbounds"] is not JsonArray outbounds ||
            (string?)root["route"]?["final"] != NetworkTuning.ExitTag ||
            outbounds.Any(value => (string?)value?["tag"] == QuicPoolConfig.PoolTag ||
                Enumerable.Range(1, 7).Any(index => (string?)value?["tag"] == QuicPoolConfig.MemberTag(index)))) throw Invalid();
        var candidates = outbounds.Where(value => (string?)value?["tag"] == NetworkTuning.ExitTag).ToArray();
        if (candidates.Length != 1 || candidates[0] is not JsonObject primary ||
            (string?)primary["type"] != NodeProfile.Hysteria2Protocol ||
            primary["server"] is not JsonValue serverValue || !serverValue.TryGetValue<string>(out var actualServer) ||
            NormalizeServer(actualServer) != NormalizeServer(node.Server) ||
            primary["server_port"] is not JsonValue portValue || !portValue.TryGetValue<int>(out var actualPort) ||
            actualPort != node.Port || primary["detour"] is not null) throw Invalid();
        primary["up_mbps"] = policy.UpMbps;
        primary["down_mbps"] = policy.DownMbps;
    }

    private bool Matches(string expectedKey) => string.Equals(NodeKey, expectedKey, StringComparison.OrdinalIgnoreCase);
    private bool IsFresh(DateTimeOffset now) => MeasuredUtc >= now - Lifetime && MeasuredUtc <= now + FutureTolerance;
    private static string NormalizeServer(string? server)
    {
        if (string.IsNullOrWhiteSpace(server) || server != server.Trim()) throw Invalid();
        if (IPAddress.TryParse(server, out var address)) return address.ToString().ToLowerInvariant();
        if (Uri.CheckHostName(server) != UriHostNameType.Dns) throw Invalid();
        // Canonical DNS spelling without resolving it or reading any credential.
        try { return new IdnMapping().GetAscii(server.TrimEnd('.')).ToLowerInvariant(); }
        catch (ArgumentException) { throw Invalid(); }
    }
    private static InvalidDataException Invalid() => new("节点校准策略无效或已过期，已拒绝应用。");

    public override string ToString() => $"节点校准：{Sessions} 会话，上行 {UpMbps} Mbps，下行 {DownMbps} Mbps";
}
