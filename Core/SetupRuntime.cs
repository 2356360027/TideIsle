using System.Security.Cryptography;
using System.Text;

namespace VpsVpnApp.Core;

internal sealed class SetupIssue(string message) : Exception(message);

internal static class SetupRuntime
{
    internal static readonly (string File, string Hash)[] Components =
    [
        ("sing-box.exe", "AAD0EDE010EAFA7B277E520464F3A66FDE820103D737EFF739F40F3CC9451DCC"),
        ("wintun.dll", "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE")
    ];

    internal static Stream Resource(string name) => typeof(SetupRuntime).Assembly
        .GetManifestResourceStream("Setup." + name) ?? throw new SetupIssue("缺少内置组件，请重新获取完整的客户端。");

    internal static string Script(string name)
    {
        using var reader = new StreamReader(Resource(name), Encoding.UTF8);
        return reader.ReadToEnd().Replace("\r\n", "\n");
    }

    internal static bool Matches(string path, string digest)
    {
        if (!File.Exists(path)) return false;
        using var file = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(file)) == digest;
    }

    internal static int Ensure(string root)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10) || !Environment.Is64BitProcess)
            throw new SetupIssue("需要 64 位 Windows 10 或 11。");
        var directory = Directory.CreateDirectory(Path.Combine(root, "runtime"));
        if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new SetupIssue("运行目录是重定向目录，请将应用移到独立的普通文件夹。");
        int repaired = 0;
        foreach (var (name, digest) in Components)
        {
            var destination = Path.Combine(directory.FullName, name);
            if (Matches(destination, digest)) continue;
            var temp = Path.Combine(directory.FullName, Path.GetRandomFileName());
            try
            {
                using (var source = Resource(name))
                using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    source.CopyTo(output);
                if (!Matches(temp, digest)) throw new SetupIssue("内置组件校验失败，请重新获取完整的客户端。");
                File.Move(temp, destination, true);
                repaired++;
            }
            finally { File.Delete(temp); }
        }
        return repaired;
    }

    internal static async Task Verify(NodeProfile node, CancellationToken token)
    {
        var template = ConfigFactory.Build(node, ConnectionMode.Proxy,
            Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        NetworkTuning.StripTemplateLocalState(template);
        await OutboundPreflight.VerifyAsync(AppPaths.Core, template, node, token).ConfigureAwait(false);
    }

    internal static async Task<int> VerifyAndSave(IReadOnlyList<NodeProfile> nodes, Action<string> progress,
        CancellationToken token, Func<NodeProfile, CancellationToken, Task>? verify = null)
    {
        if (nodes.Count is < 1 or > 16) throw new SetupIssue("每次请选择 1 到 16 个节点。");
        var verified = new List<NodeProfile>();
        int index = 0;
        foreach (var node in nodes)
        {
            token.ThrowIfCancellationRequested();
            node.Validate();
            progress($"正在核对出口  {++index} / {nodes.Count}  ·  {node.ProtocolDisplayName}");
            foreach (var attempt in node.HasPortHopping ? new[] { node, node with { HopPorts = "" } } : new[] { node })
            {
                token.ThrowIfCancellationRequested();
                if (node.HasPortHopping && !attempt.HasPortHopping)
                    progress("跳跃端口验证失败，正在检查固定 UDP 端口…");
                try
                {
                    await (verify ?? Verify)(attempt, token).ConfigureAwait(false);
                    verified.Add(attempt);
                    break;
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
                catch (Exception) { /* Never surface diagnostics carrying credentials. */ }
            }
        }
        token.ThrowIfCancellationRequested();
        if (verified.Count == 0) throw new SetupIssue("没有节点通过出口验证。请核对服务器公网 IPv4、云防火墙和本地网络，再重试。未保存新节点。");
        var current = ProfileStore.LoadAll();
        if (current.Count == 0 && File.Exists(Path.Combine(AppPaths.Data, "profiles.dpapi")))
            throw new SetupIssue("本地节点文件无法读取，为防止覆盖，已停止保存。");
        // Re-importing the same endpoint must not duplicate a previously renamed entry.
        static string Key(NodeProfile node) => node.ToShareUri().Split('#')[0];
        var prior = current.GroupBy(Key).ToDictionary(g => g.Key, g => g.First());
        var ordered = verified.DistinctBy(Key).Select(n => prior.GetValueOrDefault(Key(n), n)).ToArray();
        var result = ordered.Concat(current).DistinctBy(Key).ToArray();
        ProfileStore.SaveAll(result);
        if (!ProfileStore.LoadAll().SequenceEqual(result)) throw new SetupIssue("无法复核本地节点文件。请检查当前 Windows 账户。");
        return verified.Count;
    }
}
