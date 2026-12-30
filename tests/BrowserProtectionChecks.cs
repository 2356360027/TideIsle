using Microsoft.Win32;
using VpsVpnApp.Core;

internal static class BrowserProtectionChecks
{
    // Pure policy checks only: never read or write the live registry or browser.
    internal static void RunOffline()
    {
        bool Protected(object? value, RegistryValueKind kind = RegistryValueKind.String) =>
            BrowserWebRtcProtection.IsProtectivePolicy(value, kind);
        var target = BrowserWebRtcProtection.PolicyJson;
        Assert(BrowserWebRtcProtection.PolicyName == "WebRtcIPHandlingUrl", "Unsupported Edge policy name");
        Assert(Protected(target), "Canonical protective policy rejected");
        var formatted = "[ { \"url\" : \"*\", \"handling\" : \"disable_non_proxied_udp\" } ]";
        Assert(Protected(formatted), "Equivalent policy would be rewritten instead of left untouched");
        Assert(!Protected("[{\"url\":\"https://example.com\",\"handling\":\"default\"},{\"url\":\"*\",\"handling\":\"disable_non_proxied_udp\"}]"),
            "Unsafe origin exception before wildcard accepted");
        // Conservatively reject permissive entries even if a current browser's
        // first-match ordering would make them unreachable after the wildcard.
        Assert(!Protected("[{\"url\":\"*\",\"handling\":\"disable_non_proxied_udp\"},{\"url\":\"https://example.com\",\"handling\":\"default\"}]"),
            "Permissive origin exception accepted");
        Assert(!Protected("[{\"url\":\"https://example.com\",\"handling\":\"disable_non_proxied_udp\"}]"),
            "Single-origin policy claims global protection");
        foreach (var malformed in new[] { "", "not-json", "null", "{}", "[]", "[{}]", "[1]",
                     "[{\"url\":1,\"handling\":\"disable_non_proxied_udp\"}]",
                     "[{\"url\":\"*\",\"handling\":1}]",
                     "[{\"url\":\"*\",\"handling\":\"default\"}]" })
            Assert(!Protected(malformed), "Invalid policy accepted: " + malformed);
        Assert(!Protected(null) && !Protected(1) && !Protected(target, RegistryValueKind.ExpandString)
            && !Protected(target, RegistryValueKind.MultiString), "Wrong registry type accepted");
        Assert(!Protected("[{\"url\":\"*\",\"handling\":\"default\",\"handling\":\"disable_non_proxied_udp\"}]"),
            "Ambiguous duplicate policy fields accepted");
        Assert(BrowserWebRtcProtection.IsExactAppliedPolicy(target, RegistryValueKind.String), "Own value not recognized");
        Assert(!BrowserWebRtcProtection.IsExactAppliedPolicy(" " + target, RegistryValueKind.String),
            "Equivalent user-edited value would be restored over");
        Assert(!BrowserWebRtcProtection.IsExactAppliedPolicy(target, RegistryValueKind.ExpandString),
            "User-edited registry type would be restored over");
        Console.WriteLine("PASS Edge WebRTC policy semantics, malformed values, idempotent evaluation and restoration ownership");
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
