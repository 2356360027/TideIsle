using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace VpsVpnApp.Core;

public enum ConnectionMode { Tun, Proxy }

public sealed partial record NodeProfile(string Name, string Server, int Port, string Uuid, string ServerName, string PublicKey, string ShortId,
    bool Multiplex = false, string Protocol = "vless", string Password = "", string CertificatePin = "", bool TlsInsecure = false,
    string HopPorts = "")
{
    public const string VlessProtocol = "vless";
    public const string Hysteria2Protocol = "hysteria2";
    public const string TuicProtocol = "tuic";
    private const int MaxHopRanges = 16;

    public bool IsVless => string.Equals(Protocol, VlessProtocol, StringComparison.OrdinalIgnoreCase);
    public bool IsHysteria2 => string.Equals(Protocol, Hysteria2Protocol, StringComparison.OrdinalIgnoreCase);
    public bool IsTuic => string.Equals(Protocol, TuicProtocol, StringComparison.OrdinalIgnoreCase);
    public bool UsesQuic => IsHysteria2 || IsTuic;
    public string ProtocolDisplayName => IsVless ? "VLESS" : IsHysteria2 ? "Hysteria2" : IsTuic ? "TUIC" : "未知协议";

    // Hysteria2 only: the UDP ports the server redirects to its listener on Port, written
    // "20000-20999" or as a comma-separated list. The client moves between them every
    // NetworkTuning.HysteriaHopInterval, so a carrier that throttles or drops one long-lived UDP
    // flow costs one port rather than the tunnel. Empty means Port only. Profiles saved before
    // this field existed load as empty.
    public string HopPorts { get; init; } = HopPorts ?? "";

    public bool HasPortHopping => IsHysteria2 && !string.IsNullOrWhiteSpace(HopPorts);

    public static IReadOnlyList<(int First, int Last)> ParseHopPorts(string? value)
    {
        var ranges = new List<(int First, int Last)>();
        if (string.IsNullOrWhiteSpace(value)) return ranges;
        foreach (var part in value.Split(','))
        {
            var bounds = part.Trim().Split('-');
            if (bounds.Length > 2 || !TryPort(bounds[0], out var first) || !TryPort(bounds[^1], out var last) || first > last)
                throw new InvalidDataException("Hysteria2 端口跳跃范围格式不正确（示例：20000-20999）。");
            ranges.Add((first, last));
        }
        if (ranges.Count > MaxHopRanges) throw new InvalidDataException("Hysteria2 端口跳跃范围过多。");
        return ranges;
    }

    private static bool TryPort(string text, out int port) =>
        int.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out port) &&
        port is >= 1 and <= 65535;

    public string ToVlessUri()
    {
        if (!IsVless) throw new InvalidDataException("只有 VLESS 节点才能导出 vless:// 分享链接。");
        return $"vless://{Uuid}@{Server}:{Port}?encryption=none{(Multiplex ? "&multiplex=smux" : "&flow=xtls-rprx-vision")}&security=reality&sni={Uri.EscapeDataString(ServerName)}&pbk={Uri.EscapeDataString(PublicKey)}&sid={Uri.EscapeDataString(ShortId)}&type=tcp#{Uri.EscapeDataString(Name)}";
    }

    // ProfileStore uses this as the identity key. Hysteria2 links carry the password, so two
    // Hysteria2 nodes on the same IP:port with different passwords stay distinct profiles.
    public string ToShareUri()
    {
        if (IsHysteria2) return ToHysteria2Uri();
        if (IsTuic) return ToTuicUri();
        if (IsVless) return ToVlessUri();
        throw new InvalidDataException("只支持 VLESS、Hysteria2 或 TUIC 节点。");
    }

    private string ToTuicUri()
    {
        Validate();
        var query = new List<string> { "congestion_control=bbr", "udp_relay_mode=native", "zero_rtt_handshake=0", "alpn=h3" };
        if (!string.IsNullOrWhiteSpace(ServerName) && !ServerName.Equals(Server, StringComparison.OrdinalIgnoreCase))
            query.Add("sni=" + Uri.EscapeDataString(ServerName));
        if (!string.IsNullOrWhiteSpace(CertificatePin)) query.Add("pinSHA256=" + Uri.EscapeDataString(CertificatePin));
        return $"tuic://{Guid.Parse(Uuid):D}:{Uri.EscapeDataString(Password)}@{Server}:{Port}/?{string.Join("&", query)}#{Uri.EscapeDataString(Name ?? "")}";
    }

    private string ToHysteria2Uri()
    {
        var query = new System.Collections.Generic.List<string>();
        if (!string.IsNullOrWhiteSpace(ServerName) && !ServerName.Equals(Server, StringComparison.OrdinalIgnoreCase))
            query.Add("sni=" + Uri.EscapeDataString(ServerName));
        if (!string.IsNullOrWhiteSpace(CertificatePin)) query.Add("pinSHA256=" + Uri.EscapeDataString(CertificatePin));
        if (TlsInsecure) query.Add("insecure=1");
        // `mport` is what other sing-box and Hysteria2 clients read; System.Uri cannot hold
        // the official "host:443,20000-20999" authority.
        if (HasPortHopping) query.Add("mport=" + Uri.EscapeDataString(HopPorts));
        var suffix = query.Count == 0 ? string.Empty : "?" + string.Join("&", query);
        return $"hysteria2://{Uri.EscapeDataString(Password)}@{Server}:{Port}/{suffix}#{Uri.EscapeDataString(Name)}";
    }

    public void Validate()
    {
        if (!IsVless && !IsHysteria2 && !IsTuic)
            throw new InvalidDataException("只支持 VLESS、Hysteria2 或 TUIC 节点。");
        if (!IPAddress.TryParse(Server, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            throw new InvalidDataException("当前版本需要 VPS 的 IPv4 地址。");
        if (IPAddress.IsLoopback(ip) || ip.GetAddressBytes()[0] is 0 or 10 or 127 || ip.GetAddressBytes()[0] >= 224)
            throw new InvalidDataException("VPS 地址不能是本机或保留地址。");
        if (Port < 1 || Port > 65535) throw new InvalidDataException("节点端口不正确。");
        if (!IsHysteria2 && !string.IsNullOrWhiteSpace(HopPorts))
            throw new InvalidDataException("端口跳跃只适用于 Hysteria2 节点。");
        if (IsTuic)
        {
            if (!Guid.TryParse(Uuid, out _)) throw new InvalidDataException("TUIC 节点 UUID 不正确。");
            if (string.IsNullOrWhiteSpace(Password)) throw new InvalidDataException("TUIC 密码缺失。");
            if (Multiplex || !string.IsNullOrWhiteSpace(PublicKey) || !string.IsNullOrWhiteSpace(ShortId))
                throw new InvalidDataException("TUIC 节点不能使用 REALITY 或连接复用参数。");
            if (TlsInsecure) throw new InvalidDataException("TUIC 节点不能关闭 TLS 证书校验。");
            if (!string.IsNullOrWhiteSpace(CertificatePin))
            {
                if (!IsSha256Pin(CertificatePin)) throw new InvalidDataException("TUIC 证书公钥指纹格式不正确。");
            }
            else if (string.IsNullOrWhiteSpace(ServerName) || Uri.CheckHostName(ServerName) != UriHostNameType.Dns)
                throw new InvalidDataException("TUIC 节点需要证书公钥指纹或有效的 TLS 域名。");
            return;
        }
        if (IsHysteria2)
        {
            if (TlsInsecure) throw new InvalidDataException("Hysteria2 不能关闭证书校验。");
            ParseHopPorts(HopPorts);
            if (string.IsNullOrWhiteSpace(Password) || Password.Length < 8)
                throw new InvalidDataException("Hysteria2 密码缺失或过短。");
            if (!string.IsNullOrWhiteSpace(CertificatePin))
            {
                if (!IsSha256Pin(CertificatePin)) throw new InvalidDataException("Hysteria2 证书公钥指纹格式不正确。");
            }
            else if (!TlsInsecure && (string.IsNullOrWhiteSpace(ServerName) || Uri.CheckHostName(ServerName) != UriHostNameType.Dns))
                throw new InvalidDataException("Hysteria2 节点需要证书公钥指纹或有效的 TLS 域名。");
            return;
        }
        if (!Guid.TryParse(Uuid, out _)) throw new InvalidDataException("节点 UUID 不正确。");
        if (string.IsNullOrWhiteSpace(ServerName) || Uri.CheckHostName(ServerName) != UriHostNameType.Dns) throw new InvalidDataException("TLS 服务器名称不正确。");
        if (PublicKey is null || PublicKey.Length != 43 || PublicKey.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-' && c != '_'))
            throw new InvalidDataException("REALITY 公钥格式不正确。");
        if (ShortId is null || ShortId.Length > 16 || ShortId.Length % 2 != 0 || ShortId.Any(c => !Uri.IsHexDigit(c)))
            throw new InvalidDataException("REALITY Short ID 格式不正确。");
    }

    private static bool IsSha256Pin(string value)
    {
        try
        {
            var bytes = new byte[value.Length];
            return Convert.TryFromBase64String(value, bytes, out var written) && written == 32;
        }
        catch (FormatException) { return false; }
    }

    public static NodeProfile ImportSingBox(string json)
    {
        var root = JsonNode.Parse(json) as JsonObject ?? throw new InvalidDataException("配置必须是 JSON 对象。");
        var outbounds = root["outbounds"] as JsonArray ?? throw new InvalidDataException("配置缺少 outbounds 数组。");
        JsonObject? Find(string type) => outbounds.OfType<JsonObject>().FirstOrDefault(outbound =>
            outbound["type"] is JsonValue value && value.TryGetValue<string>(out var name) &&
            string.Equals(name, type, StringComparison.OrdinalIgnoreCase));
        // Keep the existing Hysteria2-over-VLESS preference when importing a full configuration.
        var outbound = Find(Hysteria2Protocol) ?? Find(VlessProtocol) ?? Find(TuicProtocol)
            ?? throw new InvalidDataException("没有找到 VLESS、Hysteria2 或 TUIC 节点。");
        if (string.Equals(ReadJsonString(outbound, "type"), TuicProtocol, StringComparison.OrdinalIgnoreCase))
            return ImportTuicOutbound(outbound);
        if (string.Equals(ReadJsonString(outbound, "type"), Hysteria2Protocol, StringComparison.OrdinalIgnoreCase))
        {
            var tls = outbound["tls"] as JsonObject;
            var server = ReadJsonString(outbound, "server");
            var serverName = ReadOptionalJsonString(tls, "server_name") ?? server;
            // sing-box writes ranges as "20000:20999" and lets server_ports stand in for server_port.
            var hopPorts = outbound["server_ports"] is JsonArray ranges
                ? string.Join(",", ranges.Select(range => ((string?)range ?? "").Replace(':', '-')))
                : "";
            var port = ReadOptionalJsonInt(outbound, "server_port")
                ?? (ParseHopPorts(hopPorts) is { Count: > 0 } hops ? hops[0].First : throw new InvalidDataException("配置缺少 server_port"));
            var result = new NodeProfile("自建节点（Hysteria2）", server, port,
                "", serverName, "", "", false, Hysteria2Protocol, ReadJsonString(outbound, "password"),
                ReadPin(tls?["certificate_public_key_sha256"]), ReadOptionalJsonBool(tls, "insecure") == true, hopPorts);
            result.Validate();
            return result;
        }
        var vlessTls = outbound["tls"] as JsonObject;
        var reality = vlessTls?["reality"] as JsonObject;
        var vless = new NodeProfile("自建节点（VLESS）", ReadJsonString(outbound, "server"),
            ReadOptionalJsonInt(outbound, "server_port") ?? throw new InvalidDataException("配置缺少 server_port。"),
            ReadJsonString(outbound, "uuid"), ReadJsonString(vlessTls, "server_name"), ReadJsonString(reality, "public_key"), ReadJsonString(reality, "short_id"),
            (bool?)outbound["multiplex"]?["enabled"] == true);
        vless.Validate();
        return vless;
    }

    private static NodeProfile ImportTuicOutbound(JsonObject outbound)
    {
        // The profile intentionally exposes one TUIC variant. Reject other wire semantics
        // rather than importing a link/configuration and silently generating something else.
        EnsureOnlyKeys(outbound, "TUIC 出站", "type", "tag", "server", "server_port", "uuid", "password", "tls",
            "congestion_control", "udp_relay_mode", "udp_over_stream", "zero_rtt_handshake", "network", "connect_timeout");
        RequireTuicOption(ReadOptionalJsonString(outbound, "congestion_control"), "bbr", "congestion_control");
        RequireTuicOption(ReadOptionalJsonString(outbound, "udp_relay_mode"), "native", "udp_relay_mode");
        RequireTuicOption(ReadOptionalJsonString(outbound, "connect_timeout"), NetworkTuning.ConnectTimeout, "connect_timeout");
        if (ReadOptionalJsonBool(outbound, "zero_rtt_handshake") == true || ReadOptionalJsonBool(outbound, "udp_over_stream") == true)
            throw new InvalidDataException("TUIC 不支持启用 0-RTT 或 udp_over_stream。");
        if (!string.IsNullOrWhiteSpace(ReadOptionalJsonString(outbound, "network")))
            throw new InvalidDataException("TUIC 节点必须同时支持 TCP 和 UDP，不能指定 network 限制。");
        var tls = outbound["tls"] as JsonObject ?? throw new InvalidDataException("TUIC 配置缺少 TLS 对象。");
        EnsureOnlyKeys(tls, "TUIC TLS", "enabled", "server_name", "certificate_public_key_sha256", "insecure", "alpn", "disable_sni", "handshake_timeout");
        if (ReadOptionalJsonBool(tls, "enabled") != true || ReadOptionalJsonBool(tls, "insecure") == true ||
            ReadOptionalJsonBool(tls, "disable_sni") == true)
            throw new InvalidDataException("TUIC 必须启用 TLS 和 SNI，不能关闭证书校验。");
        RequireTuicOption(ReadOptionalJsonString(tls, "handshake_timeout"), NetworkTuning.HysteriaHandshakeTimeout, "TLS handshake_timeout");
        if (tls["alpn"] is not null && (tls["alpn"] is not JsonArray { Count: 1 } alpn ||
            alpn[0] is not JsonValue alpnValue || !alpnValue.TryGetValue<string>(out var alpnText) || alpnText != "h3"))
            throw new InvalidDataException("TUIC 当前只支持 ALPN h3。");
        var server = ReadJsonString(outbound, "server");
        var node = new NodeProfile("TUIC 直连", server,
            ReadOptionalJsonInt(outbound, "server_port") ?? throw new InvalidDataException("配置缺少 server_port。"),
            ReadJsonString(outbound, "uuid"), ReadOptionalJsonString(tls, "server_name") ?? server, "", "",
            Protocol: TuicProtocol, Password: ReadJsonString(outbound, "password"),
            CertificatePin: ReadPin(tls["certificate_public_key_sha256"]));
        node.Validate();
        return node;
    }

    private static void EnsureOnlyKeys(JsonObject node, string context, params string[] allowed)
    {
        var keys = new HashSet<string>(allowed, StringComparer.Ordinal);
        foreach (var entry in node)
            if (!keys.Contains(entry.Key)) throw new InvalidDataException(context + " 含有不支持的参数：" + entry.Key);
    }

    private static string ReadJsonString(JsonObject? node, string name) =>
        ReadOptionalJsonString(node, name) ?? throw new InvalidDataException("配置缺少 " + name + "。");

    private static string? ReadOptionalJsonString(JsonObject? node, string name)
    {
        if (node?[name] is not { } value) return null;
        if (value is JsonValue scalar && scalar.TryGetValue<string>(out var text)) return text;
        throw new InvalidDataException("配置参数 " + name + " 必须是字符串。");
    }

    private static int? ReadOptionalJsonInt(JsonObject? node, string name)
    {
        if (node?[name] is not { } value) return null;
        if (value is JsonValue scalar && scalar.TryGetValue<int>(out var number)) return number;
        throw new InvalidDataException("配置参数 " + name + " 必须是整数。");
    }

    private static bool? ReadOptionalJsonBool(JsonObject? node, string name)
    {
        if (node?[name] is not { } value) return null;
        if (value is JsonValue scalar && scalar.TryGetValue<bool>(out var boolean)) return boolean;
        throw new InvalidDataException("配置参数 " + name + " 必须是布尔值。");
    }

    private static void RequireTuicOption(string? value, string supported, string name)
    {
        if (value is not null && !string.Equals(value, supported, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("TUIC 当前只支持 " + name + "=" + supported + "。");
    }

    private static string ReadPin(JsonNode? node)
    {
        if (node is JsonValue value && value.TryGetValue<string>(out var text)) return text;
        if (node is JsonArray array)
        {
            var bytes = array.Select(item => item is JsonValue number && number.TryGetValue<int>(out var value) && value is >= 0 and <= 255
                ? (byte)value : throw new InvalidDataException("证书公钥指纹必须是 Base64 或字节数组。")).ToArray();
            return Convert.ToBase64String(bytes);
        }
        return string.Empty;
    }

    public static NodeProfile ImportUri(string value)
    {
        var text = value?.Trim() ?? "";
        if (text.StartsWith("hysteria2://", StringComparison.OrdinalIgnoreCase)) return ImportHysteria2(text);
        if (text.StartsWith("vless://", StringComparison.OrdinalIgnoreCase)) return ImportVless(text);
        if (text.StartsWith("tuic://", StringComparison.OrdinalIgnoreCase)) return ImportTuic(text);
        throw new InvalidDataException("只支持 vless://、hysteria2:// 或 tuic:// 分享链接。");
    }

    public static NodeProfile ImportVless(string value)
    {
        if (!Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri) || !uri.Scheme.Equals("vless", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("只支持 vless:// 分享链接。");
        if (!Guid.TryParse(uri.UserInfo, out _)) throw new InvalidDataException("分享链接中的 UUID 不正确。");
        var query = ParseQuery(uri);
        query.TryGetValue("sni", out var sni); query.TryGetValue("host", out var host);
        query.TryGetValue("pbk", out var pbk); query.TryGetValue("public-key", out var publicKeyAlias);
        query.TryGetValue("sid", out var sid); query.TryGetValue("short-id", out var shortIdAlias);
        var serverName = string.IsNullOrWhiteSpace(sni) ? (string.IsNullOrWhiteSpace(host) ? uri.Host : host) : sni;
        var publicKey = string.IsNullOrWhiteSpace(pbk) ? publicKeyAlias ?? string.Empty : pbk;
        var shortId = string.IsNullOrWhiteSpace(sid) ? shortIdAlias ?? string.Empty : sid;
        var name = Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));
        // `multiplex=smux` is this app's original flag for the multiplex listener and stays as-is
        // so links already shared keep importing; the protocol itself is NetworkTuning.MultiplexProtocol.
        query.TryGetValue("multiplex", out var multiplex);
        if (multiplex is not null && multiplex != "smux") throw new InvalidDataException("分享链接的 multiplex 参数不正确。");
        if (multiplex is not null && query.TryGetValue("flow", out var flow) && !string.IsNullOrEmpty(flow))
            throw new InvalidDataException("连接复用不能同时启用 Vision flow。");
        var result = new NodeProfile(string.IsNullOrWhiteSpace(name) ? uri.Host : name, uri.Host, uri.Port > 0 ? uri.Port : 443,
            uri.UserInfo, serverName, publicKey, shortId, multiplex is not null);
        result.Validate();
        return result;
    }

    public static NodeProfile ImportHysteria2(string value)
    {
        // The official link lists every port in the authority ("host:443,20000-20999"), which
        // System.Uri rejects: the first port stays in the link, the whole list is the hop set.
        string? authorityPorts = null;
        var multiPort = MultiPortAuthority().Match(value.Trim());
        if (multiPort.Success)
        {
            authorityPorts = multiPort.Groups["port"].Value + multiPort.Groups["more"].Value;
            value = multiPort.Groups["head"].Value + multiPort.Groups["port"].Value + multiPort.Groups["tail"].Value;
        }
        if (!Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri) || !uri.Scheme.Equals(Hysteria2Protocol, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("只支持 hysteria2:// 分享链接。");
        if (string.IsNullOrWhiteSpace(uri.UserInfo)) throw new InvalidDataException("分享链接缺少 Hysteria2 密码。");
        var query = ParseQuery(uri);
        query.TryGetValue("sni", out var sni); query.TryGetValue("host", out var host);
        query.TryGetValue("pinSHA256", out var pin); query.TryGetValue("pin", out var pinAlias);
        query.TryGetValue("insecure", out var insecure);
        query.TryGetValue("mport", out var hopPorts);
        var serverName = string.IsNullOrWhiteSpace(sni) ? (string.IsNullOrWhiteSpace(host) ? uri.Host : host) : sni;
        var name = Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));
        var result = new NodeProfile(string.IsNullOrWhiteSpace(name) ? uri.Host : name, uri.Host, uri.Port > 0 ? uri.Port : 443,
            "", serverName, "", "", false, Hysteria2Protocol, Uri.UnescapeDataString(uri.UserInfo),
            string.IsNullOrWhiteSpace(pin) ? pinAlias ?? string.Empty : pin,
            insecure is "1" or "true",
            (string.IsNullOrWhiteSpace(hopPorts) ? authorityPorts ?? string.Empty : hopPorts).Replace(" ", ""));
        result.Validate();
        return result;
    }

    public static NodeProfile ImportTuic(string value)
    {
        if (!Uri.TryCreate(value?.Trim(), UriKind.Absolute, out var uri) || !uri.Scheme.Equals(TuicProtocol, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("只支持 tuic:// 分享链接。");
        if (uri.AbsolutePath is not ("" or "/")) throw new InvalidDataException("TUIC 分享链接不支持自定义路径。");
        var separator = uri.UserInfo.IndexOf(':');
        if (separator <= 0) throw new InvalidDataException("TUIC 分享链接必须包含 UUID 和密码。");
        var uuid = Uri.UnescapeDataString(uri.UserInfo[..separator]);
        var password = Uri.UnescapeDataString(uri.UserInfo[(separator + 1)..]);
        var query = ParseQuery(uri);
        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "sni", "pinSHA256", "pin", "congestion_control", "udp_relay_mode", "zero_rtt_handshake",
            "udp_over_stream", "insecure", "allow_insecure", "disable_sni", "alpn"
        };
        foreach (var key in query.Keys)
            if (!allowed.Contains(key)) throw new InvalidDataException("TUIC 分享链接含有不支持的参数：" + key);
        query.TryGetValue("congestion_control", out var congestionControl);
        query.TryGetValue("udp_relay_mode", out var udpRelayMode);
        query.TryGetValue("alpn", out var alpn);
        RequireTuicOption(congestionControl, "bbr", "congestion_control");
        RequireTuicOption(udpRelayMode, "native", "udp_relay_mode");
        if (alpn is not null && alpn != "h3") throw new InvalidDataException("TUIC 当前只支持 ALPN h3。");
        foreach (var key in new[] { "zero_rtt_handshake", "udp_over_stream", "insecure", "allow_insecure", "disable_sni" })
            if (query.TryGetValue(key, out var flag) && flag is not ("0" or "false" or "False" or "FALSE"))
                throw new InvalidDataException("TUIC 分享链接不能启用 " + key + "，只支持 0 或 false。");
        query.TryGetValue("sni", out var sni);
        query.TryGetValue("pinSHA256", out var pin);
        query.TryGetValue("pin", out var pinAlias);
        if (pin is not null && pinAlias is not null && pin != pinAlias)
            throw new InvalidDataException("TUIC 分享链接中的证书公钥指纹参数冲突。");
        var name = Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));
        var node = new NodeProfile(string.IsNullOrWhiteSpace(name) ? uri.Host : name, uri.Host, uri.Port > 0 ? uri.Port : 443,
            uuid, string.IsNullOrWhiteSpace(sni) ? uri.Host : sni, "", "", Protocol: TuicProtocol,
            Password: password, CertificatePin: pin ?? pinAlias ?? "");
        node.Validate();
        return node;
    }

    // The port list must end the authority, so a password such as "ab:12-34" is not mistaken for one.
    [GeneratedRegex(@"^(?<head>hysteria2://[^/?#]*:)(?<port>\d{1,5})(?<more>[,\-][0-9,\-]*)(?<tail>(?:[/?#].*)?)$",
        RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex MultiPortAuthority();

    private static Dictionary<string, string> ParseQuery(Uri uri)
    {
        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var pair = part.Split('=', 2);
            var key = Uri.UnescapeDataString(pair[0]);
            if (!query.TryAdd(key, pair.Length == 2 ? Uri.UnescapeDataString(pair[1]) : string.Empty))
                throw new InvalidDataException("分享链接含有重复参数：" + key);
        }
        return query;
    }
}

public static class AppInfo
{
    // Build time from VpsVpnApp.csproj, shown in the sidebar and the "欢迎使用" log line so
    // app.log tells which build was running.
    public static string Build { get; } = System.Reflection.CustomAttributeExtensions
        .GetCustomAttributes<System.Reflection.AssemblyMetadataAttribute>(typeof(AppInfo).Assembly)
        .FirstOrDefault(attribute => attribute.Key == "BuildTime")?.Value ?? "开发版";
}

public static class AppPaths
{
    public static string Base => FriendPackage.BaseDirectory ?? AppContext.BaseDirectory;
    public static string Data => Path.Combine(Base,"data");
    public static string Lease => Path.Combine(Data,"connection-lease.json");
    public static string Core => Path.Combine(Base,"runtime","sing-box.exe");
    public static string Log => Path.Combine(Data,"app.log");
    public const int ProxyPort = 17891;
    public const int ApiPort = 17991;
    public const string ProxyAddress = "127.0.0.1:17891";
}

public static class ConfigFactory
{
    public static JsonObject Build(NodeProfile node, ConnectionMode mode, string apiSecret) =>
        Build(node, mode, apiSecret, enableIpv6: false);

    public static JsonObject Build(NodeProfile node, ConnectionMode mode, string apiSecret, bool enableIpv6)
    {
        node.Validate();
        if (apiSecret.Length < 24) throw new ArgumentException("本地 API 密钥过短。");
        var mixed = new JsonObject { ["type"]="mixed", ["tag"]="local", ["listen"]="127.0.0.1", ["listen_port"]=AppPaths.ProxyPort };
        var inbounds = new JsonArray(mixed);
        if (mode == ConnectionMode.Tun)
        {
            inbounds.Add(RuntimeConfigBuilder.CreateTun(node.Server, enableIpv6));
        }
        var config = new JsonObject {
            ["log"]=new JsonObject { ["level"]="warn", ["timestamp"]=true },
            ["dns"]=new JsonObject {
                ["servers"]=new JsonArray(new JsonObject {
                    ["type"]="https", ["tag"]="remote-dns", ["server"]="1.1.1.1", ["server_port"]=443,
                    ["path"]="/dns-query", ["detour"]="usa-vps",
                    ["tls"]=new JsonObject { ["enabled"]=true, ["server_name"]="cloudflare-dns.com" }
                }), ["final"]="remote-dns", ["strategy"]=enableIpv6 ? "prefer_ipv4" : "ipv4_only", ["timeout"]="3s",
                ["cache_capacity"]=8192, ["optimistic"]=new JsonObject { ["enabled"]=true, ["timeout"]="5m" }
            },
            ["inbounds"]=inbounds,
            ["outbounds"]=new JsonArray(CreateOutbound(node), new JsonObject { ["type"]="direct", ["tag"]="lan" }),
            ["route"]=new JsonObject {
                ["auto_detect_interface"]=true, ["default_domain_resolver"]="remote-dns",
                ["rules"]=new JsonArray(
                    new JsonObject { ["port"]=53, ["action"]="hijack-dns" },
                    new JsonObject { ["ip_cidr"] = new JsonArray("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"), ["action"]="route", ["outbound"]="lan" }),
                ["final"]="usa-vps"
            },
            ["experimental"]=new JsonObject { ["clash_api"]=new JsonObject {
                ["external_controller"]="127.0.0.1:"+AppPaths.ApiPort, ["secret"]=apiSecret
            }}
        };
        if (node.IsVless) NetworkTuning.SetTransport(config["outbounds"]![0]!.AsObject(), node.Multiplex);
        NetworkTuning.Apply(config, Path.Combine(AppPaths.Data, "dns-cache.db"), enableIpv6);
        return config;
    }

    // The single place that turns a profile into its wire protocol outbound. RuntimeConfigBuilder
    // replaces the template's exit with this object, so a saved Hysteria2 profile never depends on
    // the template having shipped with a Hysteria2 outbound.
    public static JsonObject CreateOutbound(NodeProfile node)
    {
        node.Validate();
        if (node.IsVless)
        {
            return new JsonObject {
                ["type"]="vless", ["tag"]="usa-vps", ["server"]=node.Server, ["server_port"]=node.Port,
                ["uuid"]=node.Uuid, ["flow"]="xtls-rprx-vision", ["packet_encoding"]="xudp",
                ["connect_timeout"]=NetworkTuning.ConnectTimeout, ["tcp_fast_open"]=true,
                ["tcp_keep_alive"]=NetworkTuning.TcpKeepAlive, ["tcp_keep_alive_interval"]=NetworkTuning.TcpKeepAliveInterval,
                ["tls"]=new JsonObject { ["enabled"]=true, ["server_name"]=node.ServerName,
                    ["utls"]=new JsonObject { ["enabled"]=true, ["fingerprint"]="chrome" },
                    ["reality"]=new JsonObject { ["enabled"]=true, ["public_key"]=node.PublicKey, ["short_id"]=node.ShortId }
                }
            };
        }
        var tls = new JsonObject { ["enabled"]=true, ["server_name"]=string.IsNullOrWhiteSpace(node.ServerName) ? node.Server : node.ServerName,
            ["handshake_timeout"]=NetworkTuning.HysteriaHandshakeTimeout };
        if (!string.IsNullOrWhiteSpace(node.CertificatePin))
            tls["certificate_public_key_sha256"] = node.CertificatePin;
        else if (node.TlsInsecure)
            tls["insecure"] = true;
        else
            tls["insecure"] = false;
        if (node.IsTuic)
        {
            tls["alpn"] = new JsonArray("h3");
            return new JsonObject {
                ["type"]=NodeProfile.TuicProtocol, ["tag"]="usa-vps", ["server"]=node.Server, ["server_port"]=node.Port,
                ["uuid"]=node.Uuid, ["password"]=node.Password, ["congestion_control"]="bbr",
                ["udp_relay_mode"]="native", ["zero_rtt_handshake"]=false, ["tls"]=tls
            };
        }
        var outbound = new JsonObject {
            ["type"]="hysteria2", ["tag"]="usa-vps", ["server"]=node.Server, ["server_port"]=node.Port,
            ["password"]=node.Password, ["tls"]=tls
        };
        var hops = NodeProfile.ParseHopPorts(node.HopPorts);
        if (hops.Count > 0)
        {
            // With server_ports set the core dials only these; server_port stays for the profile.
            outbound["server_ports"] = new JsonArray(hops.Select(range => (JsonNode)$"{range.First}:{range.Last}").ToArray());
            outbound["hop_interval"] = NetworkTuning.HysteriaHopInterval;
        }
        return outbound;
    }
}
