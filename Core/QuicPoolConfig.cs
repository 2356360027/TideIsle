using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace VpsVpnApp.Core;

// Ephemeral local endpoints and credentials, never part of a shared node profile.
public sealed class QuicPoolPlan
{
    private readonly int[] _memberPorts;
    public int FrontendPort { get; }
    public int[] MemberPorts => (int[])_memberPorts.Clone();
    public string Password { get; }
    public int SessionCount => _memberPorts.Length;

    public QuicPoolPlan(int frontendPort, int[] memberPorts, string password)
    {
        ArgumentNullException.ThrowIfNull(memberPorts);
        if (memberPorts.Length is not (2 or 4 or 8)) throw new ArgumentOutOfRangeException(nameof(memberPorts));
        var ports = memberPorts.Append(frontendPort).ToArray();
        if (ports.Any(port => port is < 1 or > 65535) || ports.Distinct().Count() != ports.Length ||
            ports.Any(port => port is AppPaths.ProxyPort or AppPaths.ApiPort))
            throw new ArgumentException("并行会话的回环端口无效或重复。");
        if (string.IsNullOrWhiteSpace(password) || password.Length < 32 ||
            password.Any(character => character is < '!' or > '~'))
            throw new ArgumentException("并行会话需要独立的随机本地凭据。", nameof(password));
        FrontendPort = frontendPort;
        _memberPorts = (int[])memberPorts.Clone();
        Password = password;
    }

    public static QuicPoolPlan Create(int count)
    {
        if (count is not (2 or 4 or 8)) throw new ArgumentOutOfRangeException(nameof(count));
        var reservations = new List<TcpListener>();
        try
        {
            while (reservations.Count < count + 1)
            {
                var listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                var port = ((IPEndPoint)listener.LocalEndpoint).Port;
                if (port is AppPaths.ProxyPort or AppPaths.ApiPort) { listener.Stop(); continue; }
                reservations.Add(listener);
            }
            var ports = reservations.Select(listener => ((IPEndPoint)listener.LocalEndpoint).Port).ToArray();
            return new QuicPoolPlan(ports[0], ports.Skip(1).ToArray(),
                Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        }
        finally { foreach (var listener in reservations) listener.Stop(); }
    }

    public override string ToString() => $"QUIC 会话数 {SessionCount}（本地凭据已隐藏）";
}

public static class QuicPoolConfig
{
    public const string PoolTag = "privatelink-quic-parallel";
    public const string LocalUser = "preflight";
    public static string MemberTag(int index) => index == 0 ? NetworkTuning.ExitTag : $"privatelink-quic-member-{index + 1}";
    public static string InboundTag(int index) => $"privatelink-quic-local-{index + 1}";
    private static bool OwnOutbound(string? tag) => tag == PoolTag || Enumerable.Range(1, 7).Any(index => tag == MemberTag(index));
    private static bool OwnInbound(string? tag) => Enumerable.Range(0, 8).Any(index => tag == InboundTag(index));

    // Keep usa-vps a real authenticated QUIC outbound: UDP, DoH, preflight and
    // old node importers must not accidentally point back into the dispatcher.
    public static void Apply(JsonObject root, QuicPoolPlan plan)
    {
        ArgumentNullException.ThrowIfNull(root);
        ArgumentNullException.ThrowIfNull(plan);
        Collapse(root);
        var outbounds = root["outbounds"] as JsonArray ?? throw Invalid();
        var primary = outbounds.SingleOrDefault(value => (string?)value?["tag"] == NetworkTuning.ExitTag)?.AsObject()
            ?? throw Invalid();
        if ((string?)primary["type"] is not ("hysteria2" or "tuic")) throw Invalid();
        var inbounds = root["inbounds"] as JsonArray ?? throw Invalid();
        var route = root["route"] as JsonObject ?? throw Invalid();
        var rules = route["rules"] as JsonArray ?? throw Invalid();
        if ((string?)route["final"] != NetworkTuning.ExitTag) throw Invalid();
        var ports = plan.MemberPorts;
        // Existing DNS capture stays first. Backend routes precede every normal
        // TCP catch-all, so a relayed connection can never enter this pool twice.
        var position = rules.Count > 0 && (string?)rules[0]?["action"] == "hijack-dns" ? 1 : 0;
        for (var index = 0; index < plan.SessionCount; index++)
        {
            if (index != 0)
            {
                var member = primary.DeepClone().AsObject();
                member["tag"] = MemberTag(index);
                outbounds.Add(member);
            }
            inbounds.Add(new JsonObject
            {
                ["type"] = "mixed", ["tag"] = InboundTag(index), ["listen"] = "127.0.0.1",
                ["listen_port"] = ports[index],
                ["users"] = new JsonArray(new JsonObject { ["username"] = LocalUser, ["password"] = plan.Password })
            });
            rules.Insert(position++, new JsonObject
            {
                ["inbound"] = new JsonArray(InboundTag(index)), ["action"] = "route", ["outbound"] = MemberTag(index)
            });
        }
        outbounds.Add(new JsonObject
        {
            ["type"] = "socks", ["tag"] = PoolTag, ["server"] = "127.0.0.1", ["server_port"] = plan.FrontendPort,
            ["version"] = "5", ["username"] = LocalUser, ["password"] = plan.Password, ["network"] = "tcp",
            ["connect_timeout"] = "3s"
        });
        rules.Add(new JsonObject { ["network"] = "tcp", ["action"] = "route", ["outbound"] = PoolTag });
        Validate(root);
    }

    // Called before rebuilding a generated config, switching protocols, or
    // constructing isolated preflight/maintenance cores. Does not alter profiles.
    public static void Collapse(JsonObject root)
    {
        if (root["outbounds"] is JsonArray outbounds)
            for (var index = outbounds.Count - 1; index >= 0; index--)
                if (OwnOutbound((string?)outbounds[index]?["tag"])) outbounds.RemoveAt(index);
        if (root["inbounds"] is JsonArray inbounds)
            for (var index = inbounds.Count - 1; index >= 0; index--)
                if (OwnInbound((string?)inbounds[index]?["tag"])) inbounds.RemoveAt(index);
        if (root["route"]?["rules"] is JsonArray rules)
            for (var index = rules.Count - 1; index >= 0; index--)
                if ((string?)rules[index]?["outbound"] == PoolTag ||
                    rules[index]?["inbound"] is JsonArray tags && tags.Any(tag => OwnInbound((string?)tag)))
                    rules.RemoveAt(index);
    }

    // Validate the entire local chain, not just the original usa-vps TLS flag.
    // Fail closed on a changed peer, missing auth, loop, duplicate tag or orphan.
    public static void Validate(JsonObject root)
    {
        var outbounds = root["outbounds"] as JsonArray ?? throw Invalid();
        var inbounds = root["inbounds"] as JsonArray ?? throw Invalid();
        var rules = root["route"]?["rules"] as JsonArray ?? throw Invalid();
        var pool = outbounds.Where(value => (string?)value?["tag"] == PoolTag).ToArray();
        var locals = inbounds.Where(value => OwnInbound((string?)value?["tag"])).ToArray();
        var clones = outbounds.Where(value => OwnOutbound((string?)value?["tag"]) && (string?)value?["tag"] != PoolTag).ToArray();
        var references = rules.Where(value => (string?)value?["outbound"] == PoolTag ||
            value?["inbound"] is JsonArray tags && tags.Any(tag => OwnInbound((string?)tag))).ToArray();
        if (pool.Length == 0)
        {
            if (locals.Length != 0 || clones.Length != 0 || references.Length != 0) throw Invalid();
            return;
        }
        if (pool.Length != 1 || locals.Length is not (2 or 4 or 8) || clones.Length != locals.Length - 1 ||
            references.Length != locals.Length + 1 || (string?)root["route"]?["final"] != NetworkTuning.ExitTag)
            throw Invalid();
        if (outbounds.Select(value => (string?)value?["tag"]).Distinct().Count() != outbounds.Count ||
            inbounds.Select(value => (string?)value?["tag"]).Distinct().Count() != inbounds.Count) throw Invalid();
        var dispatcher = pool[0]!;
        var password = (string?)dispatcher["password"];
        var frontend = (int?)dispatcher["server_port"];
        if ((string?)dispatcher["type"] != "socks" || (string?)dispatcher["server"] != "127.0.0.1" ||
            (string?)dispatcher["version"] != "5" || (string?)dispatcher["username"] != LocalUser ||
            (string?)dispatcher["network"] != "tcp" || dispatcher["detour"] is not null ||
            frontend is null or < 1 or > 65535 || string.IsNullOrWhiteSpace(password) || password.Length < 32)
            throw Invalid();
        var primary = outbounds.SingleOrDefault(value => (string?)value?["tag"] == NetworkTuning.ExitTag)?.AsObject() ?? throw Invalid();
        if ((string?)primary["type"] is not ("hysteria2" or "tuic") ||
            (bool?)primary["tls"]?["enabled"] != true || (bool?)primary["tls"]?["insecure"] == true ||
            primary["detour"] is not null) throw Invalid();
        var ports = new HashSet<int> { frontend.Value };
        var catchall = rules.Select((value, index) => (value, index))
            .Where(entry => (string?)entry.value?["outbound"] == PoolTag).ToArray();
        if (catchall.Length != 1 || catchall[0].index != rules.Count - 1 ||
            !JsonNode.DeepEquals(catchall[0].value,
                new JsonObject { ["network"] = "tcp", ["action"] = "route", ["outbound"] = PoolTag })) throw Invalid();
        for (var index = 0; index < locals.Length; index++)
        {
            var member = outbounds.SingleOrDefault(value => (string?)value?["tag"] == MemberTag(index))?.DeepClone() ?? throw Invalid();
            member["tag"] = NetworkTuning.ExitTag;
            if (!JsonNode.DeepEquals(member, primary)) throw Invalid();
            var local = inbounds.SingleOrDefault(value => (string?)value?["tag"] == InboundTag(index));
            var port = (int?)local?["listen_port"];
            if ((string?)local?["type"] != "mixed" || (string?)local?["listen"] != "127.0.0.1" ||
                port is null or < 1 or > 65535 || !ports.Add(port.Value) ||
                !JsonNode.DeepEquals(local?["users"], new JsonArray(new JsonObject { ["username"] = LocalUser, ["password"] = password })))
                throw Invalid();
            var expectedRule = new JsonObject
            {
                ["inbound"] = new JsonArray(InboundTag(index)), ["action"] = "route", ["outbound"] = MemberTag(index)
            };
            var matching = rules.Select((value, position) => (value, position))
                .Where(entry => entry.value?["inbound"] is JsonArray tags && tags.Any(tag => (string?)tag == InboundTag(index))).ToArray();
            if (matching.Length != 1 || matching[0].position >= catchall[0].index ||
                !JsonNode.DeepEquals(matching[0].value, expectedRule)) throw Invalid();
        }
        if (root["dns"]?["servers"] is JsonArray servers && servers.Any(server => (string?)server?["detour"] == PoolTag)) throw Invalid();
    }

    private static InvalidDataException Invalid() => new("并行会话配置不完整或未锁定到同一认证节点，已拒绝启动。");
}
