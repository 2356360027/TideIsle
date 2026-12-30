using System.Diagnostics;
using System.Reflection;
using VpsVpnApp;
using VpsVpnApp.Core;

internal static class ReliabilityChecks
{
    // Offline: temporary files and an unshown view only. No registry, network, profiles or
    // core processes are touched.
    internal static void RunOffline()
    {
        VerifyProxyLease();
        VerifyLogRotation();
        VerifyCoreOwnership();
        VerifyLogView();
        VerifyMuxPoolHealth();
        VerifyIdleTracker();
        VerifyClashApiParsing();
        VerifyCoreLogCondenser();
        VerifyWebsiteSocketCloses();
        VerifyOutboundFailureBursts();
        VerifyCondenserDisposal();
        VerifyCondenserConcurrentDisposal();
        VerifyCoreRestartPolicy();
        VerifySingleInstance();
        VerifyTrayFallback();
        Console.WriteLine("PASS proxy crash recovery lease, bounded logs, own-core process matching, pool health, log bursts, " +
            "core restarts, single instance and tray fallback");
    }

    private static void VerifyMuxPoolHealth()
    {
        var t = new DateTime(2026, 9, 22, 12, 0, 0, DateTimeKind.Utc);
        var health = new MuxPoolHealth();
        // 128 KB probe times in ms; slow means over 1600 ms or cut off at TimeoutMs, null means
        // the session was not measured.
        double?[] healthy = [300, 350, 280, 400, 320, 310, 290, 900];
        Assert(!health.Observe(t, healthy) && health.LastSlow == 0, "A healthy pool was flagged");
        // One slow session is tolerated: it may simply be busy with its own download.
        Assert(!health.Observe(t.AddSeconds(60), [300, 2500, 280, 400, 320, 310, 290, 900]) && health.LastSlow == 1,
            "One busy session triggered a replacement");
        double?[] degraded = [300, 2500, null, 400, 320, 310, 290, MuxWarmHold.TimeoutMs];
        Assert(!health.Observe(t.AddSeconds(120), degraded) && health.LastSlow == 2 && health.LastMeasured == 7,
            "A single bad round triggered a replacement");
        Assert(health.Observe(t.AddSeconds(180), degraded), "A pool that stayed slow was kept");
        Assert(!health.Accept([300, 2500, 280, 400, 320, 310, 1700, 900]), "A fresh pool that is itself slow was accepted");
        Assert(!health.Accept([null, null, null, null, null, 300, 350, 280]), "A fresh pool measured on 3 of 8 sessions was accepted");
        double?[] fresh = [300, 350, 280, 400, 320, 310, 290, 1700];
        Assert(health.Accept(fresh), "A good fresh pool was rejected");
        health.Attempted(t.AddSeconds(185), switched: true, fresh);
        Assert(health.LastSlow == 1, "Switching did not adopt the new pool's state");
        health.Observe(t.AddSeconds(245), degraded);
        Assert(!health.Observe(t.AddSeconds(305), degraded), "Replaced again within the cooldown");
        Assert(health.Observe(t.AddSeconds(185 + 300), degraded), "A slow pool was kept after the cooldown");
        Assert(MuxPoolHealth.Median([null, null]) is null && health.CountSlow([null, 300, MuxWarmHold.TimeoutMs]) == 1,
            "Unmeasured sessions counted as slow, or timed-out ones did not");
        Assert(MuxPoolHealth.Format([412.4, MuxWarmHold.TimeoutMs, null]) == "412/≥5000/未测", "Probe times were logged wrongly");

        // 2026-09-22/23 regression: the probe server had closed every idle tunnel before each
        // round, the whole round came back unmeasured and the pool was replaced every 5 minutes.
        var unmeasured = Enumerable.Repeat<double?>(null, NetworkTuning.MuxMaxConnections).ToArray();
        var quiet = new MuxPoolHealth();
        Assert(!quiet.Observe(t, unmeasured) && !quiet.Observe(t.AddSeconds(75), unmeasured) && !quiet.Observe(t.AddSeconds(150), unmeasured) &&
            quiet.LastSlow == 0 && quiet.LastMeasured == 0, "Probe tunnels closed by the far server made the pool count as slow");
        Assert(MuxPoolSwitcher.KeepAliveInterval + MuxPoolSwitcher.PollInterval < MuxWarmHold.TargetIdleTimeout,
            "Probe tunnels can sit idle past the probe server's keep-alive timeout between requests");
    }

    private static void VerifyIdleTracker()
    {
        const string A = NetworkTuning.MuxPoolA, B = NetworkTuning.MuxPoolB;
        var t = new DateTime(2026, 9, 22, 12, 0, 0, DateTimeKind.Utc);
        var idle = TimeSpan.FromSeconds(60);
        var tracker = new MuxIdleTracker();
        tracker.Observe(t, [new("a1", A, 10), new("b1", B, 5), new("b2", B, 7), new("lan", null, 1)]);
        MuxConnection[] later = [new("a1", A, 20), new("b1", B, 5), new("b2", B, 9), new("lan", null, 1)];
        tracker.Observe(t.AddSeconds(30), later);
        Assert(tracker.Idle(t.AddSeconds(30), later, B, idle).Count == 0, "Connections closed before the idle window");
        tracker.Observe(t.AddSeconds(61), later);
        Assert(tracker.Idle(t.AddSeconds(61), later, B, idle).SequenceEqual(["b1"]), "Wrong idle connections on the old pool");
        Assert(tracker.Idle(t.AddSeconds(61), later, A, idle).Count == 0, "A connection that moved bytes 31 s ago counted as idle");
        tracker.Observe(t.AddSeconds(95), [new("b1", B, 5)]);
        tracker.Observe(t.AddSeconds(96), [new("b1", B, 5), new("b2", B, 9)]);
        Assert(tracker.Idle(t.AddSeconds(96), [new("b2", B, 9)], B, idle).Count == 0, "A connection that reappeared kept its old history");
    }

    private static void VerifyClashApiParsing()
    {
        using var document = System.Text.Json.JsonDocument.Parse("""
            {"downloadTotal":9,"uploadTotal":9,"memory":52428800,"connections":[
              {"id":"1","upload":10,"download":20,"chains":["usa-vps-b","usa-vps"]},
              {"id":"2","upload":0,"download":5,"chains":["lan"]},
              {"id":"3","chains":["usa-vps-a","usa-vps"]},
              {"upload":1}
            ]}
            """);
        var snapshot = ClashApiClient.ParseConnections(document.RootElement);
        Assert(snapshot.MemoryBytes == 52428800 && snapshot.TotalBytes == 18 && snapshot.Connections.Count == 3, "Connection snapshot parsed incorrectly");
        Assert(snapshot.Connections[0] == new MuxConnection("1", NetworkTuning.MuxPoolB, 30), "Pool connection parsed incorrectly");
        Assert(snapshot.Connections[1].Pool is null && snapshot.Connections[2] == new MuxConnection("3", NetworkTuning.MuxPoolA, 0),
            "Connections outside or inside the pools were misattributed");
    }

    private static void VerifyCoreLogCondenser()
    {
        var lines = new List<string>();
        string[] Seen() { lock (lines) return lines.ToArray(); }
        var timing = new CoreLogTiming(Quiet: TimeSpan.FromMilliseconds(300), Longest: TimeSpan.FromMilliseconds(1000),
            SiteWindow: TimeSpan.FromMilliseconds(600));
        const string Stamp = "+0800 2026-09-23 00:30:08 ";
        using (var condenser = new CoreLogCondenser(line => { lock (lines) lines.Add(line); }, timing))
        {
            condenser.Add(Stamp + "ERROR [1 2m] connection: connection download closed: http2: client connection force closed via ClientConn.Close");
            condenser.Add(Stamp + "\u001b[31mERROR\u001b[0m [2 5s] connection: connection download closed: other");
            for (var i = 0; i < 40; i++)
                condenser.Add("ERROR [3 1m] connection: connection download closed: http2: client connection force closed via ClientConn.Close");
            // An app on this PC closed its side: nothing about the tunnel.
            condenser.Add(Stamp + "ERROR [4 2.98s] connection: connection download closed: write tcp4 198.19.0.1:53921->198.19.0.2:10454: wsasend: An established connection was aborted by the software in your host machine.");
            condenser.Add(Stamp + "ERROR [5 1m22s] connection: connection download closed: write tcp 127.0.0.1:53916->127.0.0.1:54634: wsasend: An established connection was aborted by the software in your host machine.");
            condenser.Add(Stamp + "ERROR [6 2s] connection: connection download closed: close tcp4 198.19.0.1:53921->198.19.0.2:10671: shutdown: An existing connection was forcibly closed by the remote host.");
            condenser.Add(Stamp + "ERROR [6b 2s] connection: connection download closed: raw-read tcp 198.19.0.1:53923->198.19.0.2:10454: An existing connection was forcibly closed by the remote host.");
            // The same error on the leg to the VPS is a tunnel problem and must stay visible.
            const string vpsReset = "ERROR [7 9s] connection: read tcp4 192.168.0.10:51000->198.51.100.10:8443: wsarecv: An existing connection was forcibly closed by the remote host.";
            condenser.Add(Stamp + vpsReset);
            var seen = Seen();
            Assert(seen.Length == 2 && seen[0] == "ERROR [2 5s] connection: connection download closed: other",
                "Unrelated core lines were held, dropped or kept their colour codes and core time stamp");
            Assert(seen[1] == vpsReset, "An error on the leg to the VPS was dropped as local noise");
            Thread.Sleep(1200);
            seen = Seen();
            Assert(seen.Length == 3 && seen[2].Contains("41 个应用连接"), "Burst was not reported as one line");

            // A Wi-Fi drop can write thousands of these within a minute.
            for (var i = 0; i < 50; i++)
                condenser.Add(Stamp + "ERROR [8 1ms] connection: open connection to api2.cursor.sh:443 using outbound/vless[usa-vps]: dial tcp 198.51.100.10:8443: no route to internet");
            condenser.Add("ERROR [9 1ms] connection: open connection to ifconfig.me:443 using outbound/vless[usa-vps]: dial tcp 198.51.100.10:8443: no route to internet");
            condenser.Add("ERROR [10 0ms] router: process DNS packet: dial tcp 198.51.100.10:8443: no route to internet");
            // Server-reported forwarding failures retain their supplied reasons without
            // assigning blame to the destination or excluding a network problem.
            for (var i = 0; i < 3; i++)
                condenser.Add(Stamp + "ERROR [11 190ms] connection: connection download closed: remote error: open connection to inputsuggestions.msdxcdn.microsoft.com:443 using outbound/direct[internet]: lookup inputsuggestions.msdxcdn.microsoft.com: (exchange4: NXDOMAIN | exchange6: NXDOMAIN)");
            condenser.Add("ERROR [12 459ms] connection: connection download closed: remote error: open connection to refused.example:443 using outbound/direct[internet]: dial tcp 192.0.2.50:443: connect: connection refused");
            Assert(Seen().Length == 3, "Burst lines were logged one by one");
            Thread.Sleep(1000);
            seen = Seen();
            var offline = seen.SingleOrDefault(line => line.StartsWith("本机网络不通"));
            Assert(offline is not null && offline.Contains("52 个连接") && offline.Contains("api2.cursor.sh 50 次") && offline.Contains("DNS 查询 1 次"),
                "A local network outage was not summarised in one line: " + offline);
            var sites = seen.SingleOrDefault(line => line.StartsWith("服务器转发失败"));
            Assert(sites is not null && sites.Contains("2 个目标") && sites.Contains("共 4 次") &&
                sites.Contains("inputsuggestions.msdxcdn.microsoft.com 3 次（域名不存在）") && sites.Contains("refused.example 1 次（拒绝连接）"),
                "Server forwarding failures were not summarised in one line: " + sites);
            Assert(!sites!.Contains("与隧道无关") && !sites.Contains("不接受海外连接"),
                "A server forwarding failure was assigned an unproven cause: " + sites);

            // Existing server-error envelope, including errors that do not identify a cause.
            condenser.Add("ERROR [12 2s] connection: connection download closed: remote error: open connection to timeout.example:443 using outbound/direct[internet]: dial tcp 203.0.113.1:443: i/o timeout");
            condenser.Add("ERROR [12 2s] connection: connection download closed: remote error: open connection to unreachable.example:443 using outbound/direct[internet]: dial tcp 203.0.113.2:443: connect: network is unreachable");
            condenser.Add("ERROR [12 2s] connection: connection download closed: remote error: open connection to empty.example:443 using outbound/direct[internet]: lookup empty.example: empty result");
            condenser.Add("ERROR [12 2s] connection: connection download closed: remote error: open connection to unknown.example:443 using outbound/direct[internet]: ");
            Thread.Sleep(1000);
            sites = Seen().Last(line => line.StartsWith("服务器转发失败"));
            Assert(sites.Contains("timeout.example 1 次（超时）") && sites.Contains("unreachable.example 1 次（网络不可达）") &&
                sites.Contains("empty.example 1 次（DNS 无有效记录）") && sites.Contains("unknown.example 1 次（服务端未提供具体原因）"),
                "A supplied forwarding reason was lost or an unspecified reason was guessed: " + sites);

            // A burst that never pauses is still reported while it lasts, then the rest at its end.
            var started = DateTime.UtcNow;
            while (DateTime.UtcNow - started < TimeSpan.FromMilliseconds(1600))
            {
                condenser.Add("ERROR [13 1ms] connection: open connection to api2.cursor.sh:443 using outbound/vless[usa-vps]: dial tcp 198.51.100.10:8443: no route to internet");
                Thread.Sleep(50);
            }
            Assert(Seen().Count(line => line.StartsWith("本机网络不通")) == 2, "A continuing outage was only reported once it ended");
            Thread.Sleep(700);
            Assert(Seen().Count(line => line.StartsWith("本机网络不通")) == 3, "The end of an outage was not reported");

            condenser.Add("\u001b[31mFATAL\u001b[0m[0000] start service: start inbound/tun[vpn-tun]: configure tun interface: Access is denied.");
            Assert(condenser.ExitReason == "start service: start inbound/tun[vpn-tun]: configure tun interface: Access is denied.",
                "The core's fatal error was not kept for the exit message: " + condenser.ExitReason);
            Assert(Seen()[^1].StartsWith("FATAL"), "The core's fatal error was not logged");
            condenser.Add("ERROR http2: client connection lost");
        }
        var final = Seen();
        Assert(final[^1].Contains("1 个应用连接"), "Pending burst was lost on dispose");
    }

    private static void VerifyWebsiteSocketCloses()
    {
        var lines = new List<string>();
        var timing = new CoreLogTiming(TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(3));
        const string node = "198.51.100.20:8444";
        const string cnMicrosoft = "ERROR [3885697 2m5s] connection: connection download closed: raw-read tcp 192.168.0.10:51751->203.0.113.96:443: An existing connection was forcibly closed by the remote host.";
        const string usMicrosoft = "ERROR [2648088622 2m9s] connection: connection download closed: raw-read tcp 192.168.0.10:64022->192.0.2.134:443: An existing connection was forcibly closed by the remote host.";
        const string localAbort = "ERROR [8 2s] connection: connection download closed: write tcp 192.168.0.10:51001->203.0.113.10:443: wsasend: An established connection was aborted by the software in your host machine.";
        const string other = "ERROR [2 5s] connection: connection download closed: other";
        const string vpsReset = "ERROR [7 9s] connection: read tcp4 192.168.0.10:51000->198.51.100.20:8444: wsarecv: An existing connection was forcibly closed by the remote host.";
        const string v6Site = "ERROR [9 2s] connection: connection download closed: raw-read tcp [2001:db8::2]:51002->[2001:db8::9]:443: An existing connection was forcibly closed by the remote host.";
        const string v6Node = "ERROR [10 2s] connection: read tcp6 [2001:db8::2]:51003->[2001:db8::1]:443: wsarecv: An existing connection was forcibly closed by the remote host.";
        using (var condenser = new CoreLogCondenser(lines.Add, timing, nodeEndpoint: node))
        {
            condenser.Add(cnMicrosoft);
            condenser.Add(usMicrosoft);
            condenser.Add(localAbort);
            condenser.Add(other);
            condenser.Add(vpsReset);
            condenser.Add(v6Site);
        }
        Assert(lines.SequenceEqual([other, vpsReset]),
            "A website keep-alive RST was logged as a tunnel error, or a VPS reset was hidden: " + string.Join(" | ", lines));

        lines.Clear();
        using (var condenser = new CoreLogCondenser(lines.Add, timing, nodeEndpoint: "2001:db8::1:443"))
        {
            condenser.Add(v6Site);
            condenser.Add(v6Node);
        }
        Assert(lines.SequenceEqual([v6Node]),
            "An IPv6 website RST was kept or an IPv6 node reset was dropped: " + string.Join(" | ", lines));
    }

    private static void VerifyOutboundFailureBursts()
    {
        // Dispose flushes deterministically; this test does not depend on timer scheduling.
        var timing = new CoreLogTiming(TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(3));
        var lines = new List<string>();
        const string first = "ERROR [1 14.99s] connection: open connection to ifconfig.me:443 using outbound/hysteria2[usa-vps]: context deadline exceeded";
        using (var condenser = new CoreLogCondenser(lines.Add, timing, nodeEndpoint: "203.0.113.10:8444"))
        {
            condenser.Add(first);
            for (var i = 1; i < 50; i++)
                condenser.Add($"ERROR [{i + 1} 2.8s] connection: open connection to target-{i}.example:443 using outbound/hysteria2[usa-vps]: context deadline exceeded");
            Assert(lines.SequenceEqual([first]), "A node timeout flood hid its first error or emitted every connection");
        }
        Assert(lines.Count == 2 && lines[1].StartsWith("节点出站连接失败") &&
            lines[1].Contains("203.0.113.10:8444（hysteria2[usa-vps]）") && lines[1].Contains("50 个连接超时") &&
            !lines.Any(line => line.Contains("本机网络不通") || line.Contains("服务器转发失败")),
            "The 50-connection QUIC failure was lost, misattributed or stripped of its node/protocol");

        lines.Clear();
        using (var condenser = new CoreLogCondenser(lines.Add, timing))
        {
            for (var i = 0; i < 3; i++)
                condenser.Add("ERROR [2 5s] connection: open connection to api.ipify.org:443 using outbound/vless[usa-vps]: dial tcp 203.0.113.10:443: i/o timeout");
            for (var i = 0; i < 2; i++)
                condenser.Add("ERROR [3 5s] connection: open connection to api.ipify.org:443 using outbound/vless[usa-vps]: dial tcp 203.0.113.20:443: i/o timeout");
            condenser.Add("ERROR [4 5s] connection: open connection to api.ipify.org:443 using outbound/vless[backup]: dial tcp [2001:db8::1]:443: connect: i/o timeout");
            Assert(lines.Count == 3, "Different node failures did not retain their own first raw error");
        }
        var summaries = lines.Where(line => line.StartsWith("节点出站连接失败")).ToArray();
        Assert(summaries.Length == 3 && summaries.Any(line => line.Contains("203.0.113.10:443") && line.Contains("3 个连接超时")) &&
            summaries.Any(line => line.Contains("203.0.113.20:443") && line.Contains("2 个连接超时")) &&
            summaries.Any(line => line.Contains("[2001:db8::1]:443") && line.Contains("1 个连接超时")),
            "Failures from different node addresses were merged or their counts were wrong");

        lines.Clear();
        const string tls = "ERROR [5 180ms] connection: open connection to api.ipify.org:443 using outbound/vless[usa-vps]: TLS handshake: reality verification failed";
        const string unknown = "ERROR [6 2s] connection: open connection to api.ipify.org:443 using outbound/hysteria2[usa-vps]: unexpected protocol response";
        const string remote = "ERROR [7 2s] connection: connection download closed: remote error: open connection to remote.example:443 using outbound/direct[internet]: dial tcp 203.0.113.1:443: i/o timeout";
        const string fatal = "FATAL[0001] start service: context deadline exceeded";
        using (var condenser = new CoreLogCondenser(lines.Add, timing, nodeEndpoint: "203.0.113.20:443"))
        {
            condenser.Add(tls);
            condenser.Add(tls);
            condenser.Add(unknown);
            condenser.Add(remote);
            condenser.Add(fatal);
            Assert(lines.SequenceEqual([tls, unknown, fatal]) && condenser.ExitReason == "start service: context deadline exceeded",
                "TLS errors, unknown errors or FATAL output lost their original evidence");
        }
        Assert(lines.Count(line => line.StartsWith("节点出站连接失败")) == 1 &&
            lines.Any(line => line.Contains("203.0.113.20:443（vless[usa-vps]）") && line.Contains("2 个连接未通过 TLS 认证")) &&
            lines.Any(line => line.StartsWith("服务器转发失败") && line.Contains("remote.example 1 次（超时）")),
            "TLS failures were not condensed or remote forwarding failures changed classification");

        lines.Clear();
        using (var condenser = new CoreLogCondenser(lines.Add, timing))
        {
            condenser.Add(first);
            condenser.Add(first);
        }
        Assert(lines.Count == 2 && lines[1].Contains("outbound/hysteria2[usa-vps]") && !lines[1].Contains("ifconfig.me"),
            "A QUIC error without node metadata mistook its destination website for the server");
    }

    private static void VerifyCondenserDisposal()
    {
        var timing = new CoreLogTiming(TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(3));
        var lines = new List<string>();
        const string socks = "ERROR [1 1ms] connection: open connection to example.com:443 using outbound/socks[privatelink-quic-parallel]: dial tcp 127.0.0.1:23000: connectex: connection refused";
        const string fatal = "FATAL[0001] original fatal evidence";
        var condenser = new CoreLogCondenser(lines.Add, timing);
        condenser.Add(socks);
        condenser.Add(fatal);
        condenser.Add("ERROR http2: client connection lost");
        condenser.Add("ERROR http2: client connection lost");
        Assert(lines.SequenceEqual([socks, fatal]), "An online local SOCKS failure was hidden or a pending burst emitted early");
        condenser.Dispose();
        Assert(lines.Count == 3 && lines[^1].Contains("2 个应用连接"), "Shutdown lost its existing pending burst");
        var final = lines.ToArray();
        condenser.Dispose();
        foreach (var late in new[]
        {
            "INFO late raw line", socks, "FATAL[0002] stale fatal after shutdown", "ERROR http2: client connection lost",
            "ERROR [2 2s] connection: open connection to api.ipify.org:443 using outbound/hysteria2[usa-vps]: context deadline exceeded"
        }) condenser.Add(late);
        condenser.Add(null!); // A disposed receiver must not even parse a late input.
        Assert(lines.SequenceEqual(final) && condenser.ExitReason == "original fatal evidence",
            "A disposed condenser emitted late raw/SOCKS/fatal output or overwrote its exit reason");

        // Logging can synchronously trigger shutdown. The same-thread re-entry
        // must neither deadlock nor reopen the receiver for the next Add.
        CoreLogCondenser? reentrant = null;
        var reentrantLines = new List<string>();
        reentrant = new CoreLogCondenser(line =>
        {
            reentrantLines.Add(line);
            if (line == "INFO trigger shutdown")
            {
                reentrant!.Dispose();
                reentrant.Add(socks);
            }
        }, timing);
        reentrant.Add("ERROR http2: client connection lost");
        reentrant.Add("INFO trigger shutdown");
        Assert(reentrantLines.Count == 2 && reentrantLines[1].Contains("1 个应用连接"),
            "Reentrant shutdown lost its flush or accepted output after stopping");
        reentrant.Dispose();
    }

    private static void VerifyCondenserConcurrentDisposal()
    {
        // Events choose the interleaving: an emission is already inside the
        // callback when another thread disposes. No network or load race is used.
        foreach (var timerEmission in new[] { false, true })
        {
            using var entered = new ManualResetEventSlim();
            using var release = new ManualResetEventSlim();
            using var disposing = new ManualResetEventSlim();
            using var disposed = new ManualResetEventSlim();
            var lines = new List<string>();
            var timing = new CoreLogTiming(TimeSpan.FromMilliseconds(1), TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(3));
            var emittedAfterDispose = 0;
            using var condenser = new CoreLogCondenser(line =>
            {
                entered.Set();
                if (!release.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException("The disposal test did not release its log callback.");
                if (disposed.IsSet) Interlocked.Increment(ref emittedAfterDispose);
                lock (lines) lines.Add(line);
            }, timing);
            var adding = Task.Factory.StartNew(() => condenser.Add(timerEmission
                ? "ERROR http2: client connection lost" : "INFO concurrent raw line"),
                CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            Task? stopping = null;
            try
            {
                Assert(entered.Wait(TimeSpan.FromSeconds(5)), "The controlled raw/timer callback never started");
                stopping = Task.Factory.StartNew(() =>
                {
                    disposing.Set();
                    condenser.Dispose();
                    disposed.Set();
                }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                Assert(disposing.Wait(TimeSpan.FromSeconds(5)), "The concurrent disposal task never started");
                Assert(!disposed.Wait(TimeSpan.FromMilliseconds(100)), "Dispose returned while an older callback could still emit");
            }
            finally { release.Set(); }
            Assert(adding.Wait(TimeSpan.FromSeconds(5)) && stopping is not null && stopping.Wait(TimeSpan.FromSeconds(5)),
                "Add/timer and Dispose deadlocked");
            condenser.Add("FATAL[0002] late concurrent fatal");
            condenser.Dispose();
            lock (lines) Assert(lines.Count == 1 && emittedAfterDispose == 0,
                "A concurrent raw/timer emission escaped the completed disposal boundary");
        }
    }

    private static void VerifyCoreRestartPolicy()
    {
        var t = new DateTime(2026, 9, 18, 11, 18, 26, DateTimeKind.Utc);
        var policy = new CoreRestartPolicy();
        Assert(policy.Allow(t) && policy.Allow(t.AddMinutes(1)) && policy.Allow(t.AddMinutes(2)), "An occasional core exit was not recovered");
        Assert(!policy.Allow(t.AddMinutes(3)), "A core that keeps dying was restarted without end");
        Assert(policy.Allow(t.AddMinutes(14)), "An exit long after the last ones was not recovered");
        policy.Reset();
        Assert(policy.Allow(t.AddMinutes(15)) && policy.Allow(t.AddMinutes(15)) && policy.Allow(t.AddMinutes(15)), "Connecting again did not clear the exit history");

        var waits = new List<TimeSpan>();
        Task Wait(TimeSpan span) { waits.Add(span); return Task.CompletedTask; }
        var attempts = new List<int>();
        Assert(CoreRestartPolicy.RetryAsync(n => { attempts.Add(n); return Task.FromResult(n == 3); }, () => true, Wait).GetAwaiter().GetResult() &&
            attempts.SequenceEqual([1, 2, 3]) && waits.SequenceEqual(CoreRestartPolicy.Delays), "Reconnect did not retry with increasing waits");
        attempts.Clear();
        Assert(!CoreRestartPolicy.RetryAsync(n => { attempts.Add(n); return Task.FromResult(false); }, () => true, Wait).GetAwaiter().GetResult() &&
            attempts.Count == CoreRestartPolicy.Delays.Length, "Reconnect did not stop after its last attempt");
        attempts.Clear();
        Assert(!CoreRestartPolicy.RetryAsync(n => { attempts.Add(n); return Task.FromResult(true); }, () => false, Wait).GetAwaiter().GetResult() &&
            attempts.Count == 0, "Reconnect went on after 断开");
        // 2026-09-18 11:18: an immediate restart failed while the old core's adapter was going away.
        Assert(CoreRestartPolicy.Delays[0] >= TimeSpan.FromSeconds(1), "The first restart does not wait");
    }

    private static void VerifySingleInstance()
    {
        var key = SingleInstance.KeyFor(Path.Combine(Path.GetTempPath(), "privatelink-instance-" + Guid.NewGuid().ToString("N")));
        Assert(key != SingleInstance.KeyFor(Path.GetTempPath()), "Two installations share one instance lock");
        using var shown = new ManualResetEventSlim();
        using (var first = SingleInstance.Acquire(key))
        {
            Assert(first is not null, "The first launch was refused");
            first!.OnShowRequested(shown.Set);
            // Another thread stands in for the second process: a mutex is re-entrant per thread.
            var second = Task.Run(() => { using var copy = SingleInstance.Acquire(key); return copy is null; }).GetAwaiter().GetResult();
            Assert(second, "A second launch started a competing copy");
            Assert(shown.Wait(TimeSpan.FromSeconds(3)), "The running copy was not asked to show its window");
        }
        Assert(Task.Run(() => { using var next = SingleInstance.Acquire(key); return next is not null; }).GetAwaiter().GetResult(),
            "The lock outlived the copy that held it");
    }

    private static void VerifyTrayFallback()
    {
        using (var icon = AppIcon.Load(Path.Combine(Path.GetTempPath(), "missing-" + Guid.NewGuid().ToString("N") + ".ico")))
            Assert(icon.Width > 0, "No tray icon without the icon file");
        using (var icon = AppIcon.Load(Path.Combine(AppPaths.Base, "PrivateLink.ico")))
            Assert(icon.Width > 0, "The icon file was not loaded");
        using var view = new MainForm(initializeRuntime: false);
        view.Show();
        typeof(MainForm).GetMethod("HideToTray", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(view, null);
        Assert(view.Visible, "Without a tray icon the window was hidden where it could not be reopened");
    }

    private static void VerifyProxyLease()
    {
        var folder = Path.Combine(Path.GetTempPath(), "privatelink-lease-" + Guid.NewGuid().ToString("N"));
        try
        {
            var path = Path.Combine(folder, "connection-lease.json");
            Assert(ProxyLease.Load(path) is null, "Missing lease was not treated as a clean exit");
            var lease = ProxyLease.ForCurrentProcess(1, "127.0.0.1:7892", 0, "127.0.0.1:7892", "corp.local;<local>", ProxyLease.DefaultProxyOverride);
            lease.Save(path);
            var loaded = ProxyLease.Load(path);
            Assert(loaded == lease, "Lease did not survive a restart");
            Assert(loaded!.OwnerIsRunning(), "A second launch would undo the proxy of a running instance");
            Assert(!(lease with { OwnerProcessId = int.MaxValue }).OwnerIsRunning(), "A crashed owner was treated as running");
            Assert(!(lease with { OwnerStartUtc = lease.OwnerStartUtc.AddMinutes(-5) }).OwnerIsRunning(),
                "A reused process id was treated as the owner");
            Assert(lease.MatchesApplied(0, "127.0.0.1:7892", ProxyLease.DefaultProxyOverride), "The proxy left by the crash was not recognised");
            Assert(!lease.MatchesApplied(1, "127.0.0.1:7892", ProxyLease.DefaultProxyOverride) &&
                !lease.MatchesApplied(0, "10.0.0.2:8080", ProxyLease.DefaultProxyOverride) &&
                !lease.MatchesApplied(0, "127.0.0.1:7892", "custom-override"),
                "A proxy the user changed after the crash would be overwritten");
            // Legacy leases written before ProxyOverride tracking still load and match.
            var legacyLease = ProxyLease.ForCurrentProcess(0, null, 1, AppPaths.ProxyAddress);
            Assert(legacyLease.MatchesApplied(1, AppPaths.ProxyAddress, "anything"),
                "A legacy lease without AppliedOverride did not match");
            Assert(ProxyLease.DefaultProxyOverride.Contains("localhost", StringComparison.Ordinal) &&
                ProxyLease.DefaultProxyOverride.Contains("127.*", StringComparison.Ordinal) &&
                ProxyLease.DefaultProxyOverride.Contains("<local>", StringComparison.Ordinal),
                "Default ProxyOverride is missing loopback/local bypass entries");
            File.WriteAllText(path, "{not json");
            Assert(ProxyLease.Load(path) is null, "A corrupt lease would break startup");
        }
        finally { if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true); }
    }

    private static void VerifyLogRotation()
    {
        var folder = Path.Combine(Path.GetTempPath(), "privatelink-log-" + Guid.NewGuid().ToString("N"));
        try
        {
            var path = Path.Combine(folder, "app.log");
            var line = new string('x', 30) + "\r\n";
            for (var i = 0; i < 50; i++) LogFile.Append(path, line, maxBytes: 256);
            Assert(new FileInfo(path).Length <= 256 + line.Length, "Current log grew past its limit");
            Assert(File.Exists(path + ".1") && new FileInfo(path + ".1").Length <= 256 + line.Length, "Previous log was not kept");
            Assert(Directory.GetFiles(folder).Length == 2, "Rotation kept more than one previous file");
        }
        finally { if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true); }
    }

    private static void VerifyCoreOwnership()
    {
        var own = Path.Combine(Path.GetTempPath(), "PrivateLink", "runtime", "sing-box.exe");
        Assert(CoreProcesses.IsOwn(own.ToUpperInvariant(), own), "Own leftover core was not recognised");
        Assert(CoreProcesses.IsOwn(Path.Combine(Path.GetTempPath(), "PrivateLink", "runtime", "..", "runtime", "sing-box.exe"), own),
            "An equivalent path to the own core was not recognised");
        Assert(!CoreProcesses.IsOwn(Path.Combine(Path.GetTempPath(), "OtherVpn", "sing-box.exe"), own),
            "Another program's sing-box would be killed");
        Assert(!CoreProcesses.IsOwn(null, own), "A process with an unreadable path would be killed");
        using var self = Process.GetCurrentProcess();
        Assert(CoreProcesses.ImagePath(self) is { } image && File.Exists(image), "Process image path is not readable");
    }

    private static void VerifyLogView()
    {
        using var view = new MainForm(initializeRuntime: false);
        var box = (TextBox)typeof(MainForm).GetField("_log", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(view)!;
        _ = box.Handle;
        var log = typeof(MainForm).GetMethod("Log", BindingFlags.NonPublic | BindingFlags.Instance)!;
        for (var i = 0; i < 1200; i++) log.Invoke(view, ["log view bound " + i]);
        Assert(box.Lines.Length is >= 500 and <= 1001, $"Activity log view is not bounded ({box.Lines.Length} lines)");
        Assert(box.Text.Contains("log view bound 1199"), "Newest log line was trimmed");
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
