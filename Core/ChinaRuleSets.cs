using System.Reflection;
using System.Security.Cryptography;

namespace VpsVpnApp.Core;

public static class ChinaRuleSets
{
    public const string GeositeCnTag = "geosite-cn";
    public const string GeositeNonCnTag = "geosite-noncn";
    public const string GeoipCnTag = "geoip-cn";
    private const string ResourcePrefix = "PrivateLink.Rules.";
    private const string GeositeFile = "geosite-cn.srs";
    private const string GeositeNonCnFile = "geosite-noncn.srs";
    private const string GeoipFile = "geoip-cn.srs";
    private static readonly Assembly Assembly = typeof(ChinaRuleSets).Assembly;
    private static readonly byte[] GeositeHash = ComputeResourceHash(GeositeFile);
    private static readonly byte[] GeositeNonCnHash = ComputeResourceHash(GeositeNonCnFile);
    private static readonly byte[] GeoipHash = ComputeResourceHash(GeoipFile);

    public static string RulesDirectory =>
        Path.Combine(AppContext.BaseDirectory, "data", "rules");

    public static (string GeositePath, string GeositeNonCnPath, string GeoipPath) EnsureExtracted(string? directory = null)
    {
        var root = Path.GetFullPath(directory ?? RulesDirectory);
        EnsurePrivateDirectory(Path.GetDirectoryName(root)!);
        EnsurePrivateDirectory(root);
        var geosite = ExtractVerified(GeositeFile, GeositeHash, Path.Combine(root, GeositeFile));
        var geositeNonCn = ExtractVerified(GeositeNonCnFile, GeositeNonCnHash, Path.Combine(root, GeositeNonCnFile));
        var geoip = ExtractVerified(GeoipFile, GeoipHash, Path.Combine(root, GeoipFile));
        return (geosite, geositeNonCn, geoip);
    }

    public static void VerifyRuleSetFile(string tag, string? path)
    {
        var expected = tag switch
        {
            GeositeCnTag => GeositeHash,
            GeositeNonCnTag => GeositeNonCnHash,
            GeoipCnTag => GeoipHash,
            _ => throw new InvalidDataException("未知的分流规则集：" + tag)
        };
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path))
            throw new InvalidDataException("分流规则集路径无效：" + tag);
        var full = Path.GetFullPath(path);
        RejectReparsePoint(Path.GetDirectoryName(full));
        RejectReparsePoint(full);
        if (!File.Exists(full) || !MatchesHash(full, expected))
            throw new InvalidDataException("分流规则集缺失或校验未通过：" + tag);
    }

    private static string ExtractVerified(string resourceName, byte[] expectedHash, string target)
    {
        RejectReparsePoint(target);
        if (File.Exists(target) && MatchesHash(target, expectedHash)) return target;
        using var resource = OpenResource(resourceName);
        var temporary = target + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                resource.CopyTo(output);
            if (!MatchesHash(temporary, expectedHash))
                throw new IOException("分流规则集释放校验失败：" + resourceName);
            try
            {
                File.Move(temporary, target, overwrite: true);
            }
            catch (IOException) when (File.Exists(target) && MatchesHash(target, expectedHash))
            {
                // Another process concurrently materialized the identical verified file.
            }
            return target;
        }
        finally
        {
            if (File.Exists(temporary))
            {
                try { File.Delete(temporary); } catch (IOException) { }
            }
        }
    }

    private static bool MatchesHash(string path, byte[] expectedHash)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            if (stream.Length is <= 0 or > 4 * 1024 * 1024) return false;
            return CryptographicOperations.FixedTimeEquals(expectedHash, SHA256.HashData(stream));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static void EnsurePrivateDirectory(string path)
    {
        RejectReparsePoint(path);
        SecureFiles.EnsureDirectory(path);
    }

    private static void RejectReparsePoint(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        if ((File.Exists(path) || Directory.Exists(path)) &&
            (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("分流规则路径不能是重解析链接。");
    }

    private static Stream OpenResource(string name) =>
        Assembly.GetManifestResourceStream(ResourcePrefix + name)
            ?? throw new FileNotFoundException("程序内置分流规则集缺失：" + name);

    private static byte[] ComputeResourceHash(string name)
    {
        using var stream = OpenResource(name);
        return SHA256.HashData(stream);
    }
}
