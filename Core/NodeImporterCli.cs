using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VpsVpnApp.Core;

// Headless CLI importer invoked via `dotnet PrivateLink.dll --import-node ...`.
// Lets setup scripts or an AI assistant validate and store VPS nodes into DPAPI-encrypted
// `data/profiles.dpapi` without passing secrets on command lines or touching system routes.
internal static class NodeImporterCli
{
    internal static int Run(string[] args)
    {
        string? filePath = null;
        string? customName = null;
        var readStdin = false;
        var append = false;
        var probeOnly = false;
        var skipPreflight = false;
        var deleteFile = false;

        try
        {
            for (var i = 0; i < args.Length; i++)
            {
                switch (args[i])
                {
                    case "--file":
                        filePath = RequireValue(args, ref i, "--file");
                        break;
                    case "--name":
                        customName = RequireValue(args, ref i, "--name");
                        break;
                    case "--stdin":
                        readStdin = true;
                        break;
                    case "--append":
                        append = true;
                        break;
                    case "--probe-only":
                        probeOnly = true;
                        break;
                    case "--skip-preflight":
                        skipPreflight = true;
                        break;
                    case "--delete-file":
                        deleteFile = true;
                        break;
                    case "--help":
                    case "-h":
                        PrintUsage();
                        return 0;
                    default:
                        throw new ArgumentException("未知参数：" + args[i]);
                }
            }

            if (readStdin == (filePath is not null))
                throw new ArgumentException("必须且只能指定 --file <路径> 或 --stdin 之一。");

            string rawText;
            string? fullPath = null;
            if (filePath is not null)
            {
                fullPath = Path.GetFullPath(filePath);
                if (!File.Exists(fullPath))
                    throw new FileNotFoundException("找不到节点文件：" + fullPath);
                if ((File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException("节点文件不能是符号链接或重解析点。");
                rawText = File.ReadAllText(fullPath).Trim();
            }
            else
            {
                rawText = Console.In.ReadToEnd().Trim();
            }

            if (string.IsNullOrWhiteSpace(rawText))
                throw new InvalidDataException("节点内容为空。");

            var parsed = ParseProfiles(rawText, customName);
            if (parsed.Count == 0)
                throw new InvalidDataException("未解析到任何有效节点。");

            var verifiedResults = new List<(NodeProfile Node, string? Ipv6Exit)>();
            foreach (var node in parsed)
            {
                node.Validate();
                string? ipv6Exit = null;
                if (!skipPreflight)
                {
                    if (!File.Exists(AppPaths.Core))
                        throw new FileNotFoundException("缺少 runtime/sing-box.exe，请先运行 scripts/Download-Runtime.ps1。");
                    var template = ConfigFactory.Build(node, ConnectionMode.Proxy,
                        Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
                    NetworkTuning.StripTemplateLocalState(template);
                    var preflight = OutboundPreflight.VerifyAsync(AppPaths.Core, template, node).GetAwaiter().GetResult();
                    ipv6Exit = preflight.Ipv6Exit;
                    Console.WriteLine($"PASS preflight {node.ProtocolDisplayName} {node.Server}:{node.Port}" +
                        (ipv6Exit is null ? " (IPv4)" : " (IPv4+IPv6)"));
                }
                else
                {
                    Console.WriteLine($"SKIP preflight {node.ProtocolDisplayName} {node.Server}:{node.Port}");
                }
                verifiedResults.Add((node, ipv6Exit));
            }

            if (probeOnly)
            {
                Console.WriteLine("PASS probe only; profiles.dpapi unchanged.");
                return 0;
            }

            using var instance = SingleInstance.Acquire(SingleInstance.KeyFor(AppPaths.Base));
            if (instance is null)
                throw new InvalidOperationException("目标目录的 PrivateLink 正在运行，请先从系统托盘完全退出后再导入节点。");

            var existing = ProfileStore.LoadAll().ToList();
            if (existing.Count == 0 && File.Exists(Path.Combine(AppPaths.Data, "profiles.dpapi")))
                throw new InvalidDataException("Existing catalog could not be read.");
            if (append)
            {
                foreach (var (node, _) in verifiedResults)
                {
                    var key = IdentityKey(node);
                    var index = existing.FindIndex(p => string.Equals(IdentityKey(p), key, StringComparison.Ordinal));
                    if (index >= 0) existing[index] = node;
                    else existing.Add(node);
                }
            }
            else
            {
                // Insert in order so the first parsed profile becomes index 0 (default).
                for (var i = verifiedResults.Count - 1; i >= 0; i--)
                {
                    var node = verifiedResults[i].Node;
                    var key = IdentityKey(node);
                    existing.RemoveAll(p => string.Equals(IdentityKey(p), key, StringComparison.Ordinal));
                    existing.Insert(0, node);
                }
            }

            ProfileStore.SaveAll(existing);
            var reloaded = ProfileStore.LoadAll();
            if (reloaded.Count != existing.Count)
                throw new IOException("节点目录写后校验失败。");

            foreach (var (node, _) in verifiedResults)
            {
                Console.WriteLine($"SAVED [{node.ProtocolDisplayName}]");
            }
            Console.WriteLine($"PASS encrypted catalog updated ({reloaded.Count} profile(s) total): {Path.Combine(AppPaths.Data, "profiles.dpapi")}");

            if (deleteFile && fullPath is not null && File.Exists(fullPath))
            {
                File.Delete(fullPath);
                Console.WriteLine("CLEANED plaintext metadata file deleted.");
            }
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("Import failed: " + ex.GetType().Name);
            return 1;
        }
    }

    internal static List<NodeProfile> ParseProfiles(string rawText, string? customName = null)
    {
        var results = new List<NodeProfile>();
        var trimmed = rawText.Trim();
        if (trimmed.StartsWith('{'))
        {
            var root = JsonNode.Parse(trimmed) as JsonObject
                ?? throw new InvalidDataException("JSON 根节点必须是对象。");

            // 1. Standard sing-box client configuration (`{"outbounds": [...]}`)
            if (root["outbounds"] is JsonArray)
            {
                var node = NodeProfile.ImportSingBox(trimmed);
                if (!string.IsNullOrWhiteSpace(customName)) node = node with { Name = customName.Trim() };
                results.Add(node);
                return results;
            }

            // 2. privatelink-hy2.sh / privatelink-tuic.sh metadata (`{"share_link": "..."}`)
            if (root["share_link"] is JsonValue shareVal && shareVal.TryGetValue<string>(out var shareLink) &&
                !string.IsNullOrWhiteSpace(shareLink))
            {
                var node = NodeProfile.ImportUri(shareLink);
                if (!string.IsNullOrWhiteSpace(customName)) node = node with { Name = customName.Trim() };
                else if (string.IsNullOrWhiteSpace(node.Name) || node.Name == node.Server || node.Name.StartsWith("privatelink-", StringComparison.Ordinal))
                {
                    node = node with
                    {
                        Name = node.IsHysteria2 ? "VPS · Hysteria2" + (node.HasPortHopping ? "（端口跳跃）" : "")
                             : node.IsTuic ? "VPS · TUIC（BBR）"
                             : "VPS · VLESS"
                    };
                }
                results.Add(node);
                return results;
            }

            // 3. privatelink-bootstrap.sh metadata (`vision_share_link` + optional `mux_share_link`)
            var hasVlessLinks = false;
            if (root["vision_share_link"] is JsonValue visionVal && visionVal.TryGetValue<string>(out var visionLink) &&
                !string.IsNullOrWhiteSpace(visionLink))
            {
                var node = NodeProfile.ImportUri(visionLink);
                node = node with { Name = string.IsNullOrWhiteSpace(customName) ? "VPS · VLESS Vision" : customName.Trim() + "（Vision）" };
                results.Add(node);
                hasVlessLinks = true;
            }
            if (root["mux_share_link"] is JsonValue muxVal && muxVal.TryGetValue<string>(out var muxLink) &&
                !string.IsNullOrWhiteSpace(muxLink))
            {
                var node = NodeProfile.ImportUri(muxLink);
                node = node with { Name = string.IsNullOrWhiteSpace(customName) ? "VPS · VLESS h2mux" : customName.Trim() + "（h2mux）" };
                results.Add(node);
                hasVlessLinks = true;
            }
            if (hasVlessLinks) return results;

            throw new InvalidDataException("无法识别该 JSON 文件：需要 sing-box 配置或 PrivateLink 服务端元数据 JSON。");
        }

        // Plain text containing one or more vless://, hysteria2://, or tuic:// links (one per line)
        var lines = trimmed.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var line in lines)
        {
            if (line.StartsWith('#')) continue;
            var node = NodeProfile.ImportUri(line);
            if (!string.IsNullOrWhiteSpace(customName))
            {
                node = node with
                {
                    Name = lines.Length == 1 ? customName.Trim() : $"{customName.Trim()}（{node.ProtocolDisplayName}）"
                };
            }
            results.Add(node);
        }
        return results;
    }

    private static string IdentityKey(NodeProfile node) => node.ToShareUri().Split('#')[0];

    private static string RequireValue(string[] args, ref int index, string option)
    {
        if (index + 1 >= args.Length) throw new ArgumentException($"参数 {option} 缺少值。");
        return args[++index];
    }

    private static void PrintUsage()
    {
        Console.WriteLine("Usage: dotnet PrivateLink.dll --import-node (--file <path> | --stdin) [--name <label>] [--append] [--probe-only] [--skip-preflight] [--delete-file]");
    }
}
