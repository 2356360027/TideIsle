using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VpsVpnApp.Core;

internal readonly record struct TrafficCounters(long Received, long Sent, int Active)
{
    public static TrafficCounters Parse(JsonElement root)
    {
        if (!root.TryGetProperty("downloadTotal",out var down) || !down.TryGetInt64(out var received) || received < 0 ||
            !root.TryGetProperty("uploadTotal",out var up) || !up.TryGetInt64(out var sent) || sent < 0 ||
            !root.TryGetProperty("connections",out var links) || links.ValueKind is not (JsonValueKind.Array or JsonValueKind.Null))
            throw new InvalidDataException("核心计数不可用。");
        return new(received,sent,links.ValueKind == JsonValueKind.Array ? links.GetArrayLength() : 0);
    }
}

internal readonly record struct TrafficPoint(double At, double? Down, double? Up, int? Active);

internal sealed class TrafficWindow
{
    private TrafficCounters? _last;
    private double _at;
    private readonly Queue<TrafficPoint> _samples = new();
    internal IReadOnlyCollection<TrafficPoint> Samples => _samples;
    internal TrafficCounters? Current => _last;
    internal void Push(double seconds, TrafficCounters? counters)
    {
        if (_samples.Count > 0 && seconds <= _at) return;
        var elapsed = seconds - _at;
        double? down=null, up=null;
        if (_last is { } prev && counters is { } current && elapsed is > 0 and <= 4 &&
            current.Received >= prev.Received && current.Sent >= prev.Sent)
        {
            down = (current.Received-prev.Received)/elapsed;
            up = (current.Sent-prev.Sent)/elapsed;
        }
        _last=counters;
        _at=seconds;
        _samples.Enqueue(new(seconds,down,up,counters?.Active));
        while (_samples.Count > 90 || _samples.Peek().At < seconds-60) _samples.Dequeue();
    }
    internal static string Size(double bytes)
    {
        string[] units=["B","KiB","MiB","GiB","TiB"];
        int i=0;
        while (bytes >= 1024 && i < units.Length-1) { bytes/=1024; i++; }
        return bytes.ToString(i==0 || bytes>=100 ? "0" : "0.0") + " " + units[i];
    }
}

// A controller is local to one generated core config. Never use a LAN listener,
// the user's proxy or a redirect. Only totals and an array length leave ReadAsync.
internal sealed class TrafficSource(int port, string token)
{
    internal static TrafficSource Attach(JsonObject root,MuxControl? mux)
    {
        if (mux!=null) return new(mux.ApiPort,mux.Secret);
        var excluded = root["inbounds"]?.AsArray().Select(item => (int?)item?["listen_port"]).ToHashSet() ?? [];
        int selected;
        do
        {
            using var reservation = new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
            reservation.Bind(new IPEndPoint(IPAddress.Loopback,0));
            selected=((IPEndPoint)reservation.LocalEndPoint!).Port;
        } while (excluded.Contains(selected));
        string secret=Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        root["experimental"] ??= new JsonObject();
        root["experimental"]!["clash_api"]=new JsonObject
        {
            ["external_controller"]="127.0.0.1:"+selected, ["secret"]=secret
        };
        return new(selected,secret);
    }

    internal HttpClient Open()
    {
        var client=new HttpClient(new SocketsHttpHandler { UseProxy=false,AllowAutoRedirect=false,UseCookies=false })
        {
            BaseAddress=new Uri($"http://127.0.0.1:{port}/"),
            MaxResponseContentBufferSize=8*1024*1024,Timeout=TimeSpan.FromSeconds(2)
        };
        client.DefaultRequestHeaders.Authorization=new("Bearer",token);
        return client;
    }

    internal static async Task<TrafficCounters> ReadAsync(HttpClient client,CancellationToken cancellation)
    {
        using var response=await client.GetAsync("connections",cancellation).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        using var json=JsonDocument.Parse(await response.Content.ReadAsStreamAsync(cancellation).ConfigureAwait(false));
        return TrafficCounters.Parse(json.RootElement);
    }
}
