namespace VpsVpnApp.Core;

// Only transport may change during a connection attempt. An alternate protocol must have its
// own saved credentials and the exact same server IP; this never selects another exit node.
public static class TransportCandidatePolicy
{
    public static IReadOnlyList<NodeProfile> Build(NodeProfile selected,
        IEnumerable<NodeProfile> saved, bool muxReachable)
    {
        ArgumentNullException.ThrowIfNull(selected);
        ArgumentNullException.ThrowIfNull(saved);
        // Preserve the normal validation error for the selected profile instead of silently
        // falling back from an invalid selection.
        selected.Validate();

        var result = new List<NodeProfile>();
        var identities = new HashSet<NodeProfile>();
        void Add(NodeProfile node)
        {
            if (identities.Add(Identity(node))) result.Add(node);
            // The hop ports are a server-side redirect to the listener on Port. If that
            // redirect is missing or the range is filtered, the listener itself may still answer.
            if (node.HasPortHopping) Add(node with { HopPorts = "" });
        }

        if (selected.IsVless && !selected.Multiplex && muxReachable)
            Add(NetworkTuning.PreferMultiplex(selected));
        Add(selected);

        var alternatives = saved.Where(candidate => IsValidAlternative(selected, candidate));
        if (selected.UsesQuic)
        {
            // An independently saved UDP protocol is worth trying before TCP on a path
            // where the latter may be filtered. Never manufacture its credentials.
            foreach (var node in alternatives.Where(node => node.UsesQuic &&
                !string.Equals(node.Protocol, selected.Protocol, StringComparison.OrdinalIgnoreCase))) Add(node);
            // Try every saved VLESS listener, keeping stable order within each priority.
            foreach (var node in alternatives.Where(node => node.IsVless)
                .OrderBy(node => node.Port == 443 ? 0 : 1))
                Add(node);
        }
        else
        {
            // Vision and an explicitly selected mux listener both need the UDP alternative.
            foreach (var node in alternatives.Where(node => node.UsesQuic)) Add(node);
        }
        return result.AsReadOnly();
    }

    private static bool IsValidAlternative(NodeProfile selected, NodeProfile? candidate)
    {
        if (candidate is null || candidate.Server != selected.Server ||
            (!candidate.IsVless && !candidate.UsesQuic))
            return false;
        // A malformed imported record can contain null even though these fields are declared
        // non-nullable. Skip it rather than making a healthy selected profile unusable.
        if (candidate.IsVless &&
            (candidate.Uuid is null || candidate.PublicKey is null || candidate.ShortId is null))
            return false;
        try { candidate.Validate(); return true; }
        catch (InvalidDataException) { return false; }
    }

    private static NodeProfile Identity(NodeProfile node) => node.IsHysteria2
        ? node with
        {
            Name = "", Protocol = NodeProfile.Hysteria2Protocol,
            Uuid = "", PublicKey = "", ShortId = "", Multiplex = false,
            ServerName = (string.IsNullOrWhiteSpace(node.ServerName) ? node.Server : node.ServerName).ToLowerInvariant(),
            TlsInsecure = string.IsNullOrWhiteSpace(node.CertificatePin) && node.TlsInsecure,
            HopPorts = string.Join(",", NodeProfile.ParseHopPorts(node.HopPorts).Select(range => $"{range.First}-{range.Last}"))
        }
        : node.IsTuic ? node with
        {
            Name = "", Protocol = NodeProfile.TuicProtocol,
            Uuid = Guid.Parse(node.Uuid).ToString(),
            ServerName = (string.IsNullOrWhiteSpace(node.ServerName) ? node.Server : node.ServerName).ToLowerInvariant(),
            PublicKey = "", ShortId = "", Multiplex = false, HopPorts = "", TlsInsecure = false
        }
        : node with
        {
            Name = "", Protocol = NodeProfile.VlessProtocol,
            Uuid = Guid.Parse(node.Uuid).ToString(),
            ServerName = node.ServerName.ToLowerInvariant(), ShortId = node.ShortId.ToLowerInvariant(),
            Password = "", CertificatePin = "", TlsInsecure = false
        };
}
