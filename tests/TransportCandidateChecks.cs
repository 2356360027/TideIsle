using VpsVpnApp.Core;

internal static class TransportCandidateChecks
{
    internal static void RunOffline()
    {
        var vision = new NodeProfile("selected Vision", "203.0.113.44", 443,
            Guid.NewGuid().ToString(), "example.com", new string('A', 43), "abcd");
        var mux = vision with { Name = "saved mux", Port = 8443, Multiplex = true };
        var hy2 = new NodeProfile("saved Hysteria2", vision.Server, 8444, "", "example.com", "", "",
            false, NodeProfile.Hysteria2Protocol, "correct-horse-battery", Convert.ToBase64String(new byte[32]));
        var other = hy2 with { Name = "different exit", Server = "203.0.113.45" };

        Expect(TransportCandidatePolicy.Build(vision, [vision, hy2, other], false), vision, hy2);
        Expect(TransportCandidatePolicy.Build(vision, [hy2, other], true),
            NetworkTuning.PreferMultiplex(vision), vision, hy2);
        Expect(TransportCandidatePolicy.Build(mux, [vision, hy2, other], true), mux, hy2);
        Expect(TransportCandidatePolicy.Build(mux, [hy2], false), mux, hy2);
        Expect(TransportCandidatePolicy.Build(hy2, [mux, other, vision], false), hy2, vision, mux);
        Expect(TransportCandidatePolicy.Build(hy2, [mux, vision], true), hy2, vision, mux);

        var second443 = vision with { Name = "other 443 credentials", Uuid = Guid.Empty.ToString() };
        var otherPort = vision with { Name = "other saved listener", Port = 9443 };
        Expect(TransportCandidatePolicy.Build(hy2, [otherPort, mux, vision, second443], false),
            hy2, vision, second443, otherPort, mux);
        Expect(TransportCandidatePolicy.Build(vision, [], false), vision);
        Expect(TransportCandidatePolicy.Build(hy2, [other], false), hy2);

        // Names and casing of domain/protocol/UUID do not create another attempt. Passwords,
        // certificate pins, ports and effective transport settings remain distinct identities.
        var renamedHy2 = hy2 with { Name = "renamed", Protocol = "HYSTERIA2", ServerName = "EXAMPLE.COM" };
        var otherPassword = hy2 with { Name = "different password", Password = "Correct-horse-battery" };
        var otherPin = hy2 with { Name = "different certificate", CertificatePin = Convert.ToBase64String(Enumerable.Repeat((byte)1, 32).ToArray()) };
        var otherHyPort = hy2 with { Name = "different UDP port", Port = 9444 };
        Expect(TransportCandidatePolicy.Build(vision, [hy2, renamedHy2, hy2, otherPassword, otherPin, otherHyPort], false),
            vision, hy2, otherPassword, otherPin, otherHyPort);
        var renamedVision = vision with { Name = "renamed Vision", Protocol = "VLESS",
            Uuid = vision.Uuid.ToUpperInvariant(), ServerName = "EXAMPLE.COM", ShortId = "ABCD" };
        Expect(TransportCandidatePolicy.Build(hy2, [vision, renamedVision, vision, mux], false), hy2, vision, mux);

        // A hopping profile is followed by its own listener port: same credentials, same server.
        // A saved fixed-port copy of that listener is the same attempt, however the range is typed.
        var hopping = hy2 with { Name = "saved Hysteria2 hopping", HopPorts = "20000-20999" };
        var listener = hopping with { HopPorts = "" };
        Expect(TransportCandidatePolicy.Build(hopping, [vision, other], false), hopping, listener, vision);
        Expect(TransportCandidatePolicy.Build(vision, [hopping], false), vision, hopping, listener);
        Expect(TransportCandidatePolicy.Build(hopping, [hy2, mux, vision], true), hopping, listener, vision, mux);
        Expect(TransportCandidatePolicy.Build(vision, [hopping, hy2, hopping with { Name = "spaced", HopPorts = " 20000-20999" }], false),
            vision, hopping, listener);
        Expect(TransportCandidatePolicy.Build(hy2, [hopping], false), hy2);
        Assert(TransportCandidatePolicy.Build(hopping, [], false).All(node => node.Server == hopping.Server &&
            node.Password == hopping.Password && node.CertificatePin == hopping.CertificatePin && node.Port == hopping.Port),
            "The fixed-port fallback changed credentials or the listener");

        var invalidHy2 = hy2 with { Password = "short" };
        var invalidPin = hy2 with { CertificatePin = "not-a-pin" };
        var invalidVision = vision with { PublicKey = "bad" };
        var invalidPort = vision with { Port = 0 };
        var invalidNull = vision with { PublicKey = null! };
        var unknown = vision with { Protocol = "unsupported" };
        Expect(TransportCandidatePolicy.Build(vision, [invalidHy2, invalidPin, unknown, other], false), vision);
        Expect(TransportCandidatePolicy.Build(hy2, [invalidVision, invalidPort, invalidNull, unknown, other], false), hy2);
        Expect(TransportCandidatePolicy.Build(vision, [invalidHy2, hy2], false), vision, hy2);
        Expect(TransportCandidatePolicy.Build(hy2, [invalidVision, vision], false), hy2, vision);

        try
        {
            TransportCandidatePolicy.Build(invalidHy2, [vision], false);
            throw new InvalidOperationException("An invalid selected profile silently used a backup");
        }
        catch (InvalidDataException) { }

        var saved = new[] { hy2, otherPassword, otherPin };
        var before = saved.ToArray();
        var result = TransportCandidatePolicy.Build(vision, saved, true);
        Assert(saved.SequenceEqual(before), "Candidate selection mutated saved profiles");
        Assert(ReferenceEquals(result[1], vision) && ReferenceEquals(result[2], hy2),
            "Selected or saved credentials were rewritten");
        Assert(result.All(node => node.Server == vision.Server), "Candidate selection crossed exit IPs");
        Assert(result[0] == (vision with { Port = NetworkTuning.MultiplexPort, Multiplex = true }),
            "Synthetic mux candidate changed credentials");
        Console.WriteLine("PASS transport candidates: bidirectional same-IP fallback, mux preference, all saved listeners, " +
            "hop-port listener fallback, credential-sensitive deduplication, invalid backups and immutable selection");
    }

    private static void Expect(IReadOnlyList<NodeProfile> actual, params NodeProfile[] expected) =>
        Assert(actual.SequenceEqual(expected), "Unexpected transport candidate order or identity");

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
