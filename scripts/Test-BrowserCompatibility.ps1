#requires -Version 7.0
<#
.SYNOPSIS
Tests Bing/MSN responses through each selected node without changing the active VPN.
.DESCRIPTION
Reads the installed DPAPI catalogue using the current Windows account. Each node
gets a new, loopback-only proxy and private temporary credentials/cache. There is
no TUN, direct outbound, automatic fallback, node selection, system-proxy change,
or modification of installed files. Only the exact processes created here stop.

Only fixed HTTPS probes and allowlisted HTTPS redirects are requested. Requests
have per-site deadlines and a decompressed-body sampling limit. Reports contain
indices, HTTP metadata and hashes, not IP addresses, credentials, cookies, full
headers or response bodies. A text/xml response containing OK is an explicit
failure even when the HTTP status is 200. Passing this probe is not a substitute
for testing a logged-in browser session.
.EXAMPLE
pwsh -NoProfile -File .\scripts\Test-BrowserCompatibility.ps1 -ProfileIndex 0,1
.EXAMPLE
pwsh -NoProfile -File .\scripts\Test-BrowserCompatibility.ps1 -Rounds 2 -OutputPath .\work\browser-check.jsonl
#>
[CmdletBinding()]
param(
    # Strings also accept the single comma-separated argument passed by pwsh -File.
    [string[]]$ProfileIndex,
    [ValidateRange(1, 2)][int]$Rounds = 1,
    [ValidateRange(8, 30)][int]$MaxSeconds = 20,
    [ValidateRange(4, 512)][int]$MaxBodyKiB = 128,
    [string]$SourceDirectory,
    [string]$OutputPath
)
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$installation = if ($SourceDirectory) { [IO.Path]::GetFullPath($SourceDirectory) } else { Join-Path $projectRoot 'app' }
$workspace = [IO.Path]::GetFullPath((Join-Path $projectRoot 'work'))
$runId = [Guid]::NewGuid().ToString('N')
$folder = [IO.Path]::GetFullPath((Join-Path $workspace ('browser-compatibility-' + $runId)))
$folderCreated = $false
$writer = $null
$failed = $false
$profiles = $null
$selected = $null
$routesBefore = $null
$proxyBefore = $null
$setupStage = 'validate-directory'
$wantedIndices = @()
$probes = @(
    [pscustomobject]@{ Name = 'bing'; Uri = [Uri]'https://www.bing.com/' },
    [pscustomobject]@{ Name = 'msn'; Uri = [Uri]'https://www.msn.cn/' },
    [pscustomobject]@{ Name = 'edge-ntp'; Uri = [Uri]'https://ntp.msn.cn/edge/ntp' }
)
$allowedHosts = @('www.bing.com', 'bing.com', 'cn.bing.com', 'www.msn.cn',
    'msn.cn', 'www.msn.com', 'msn.com', 'ntp.msn.cn', 'ntp.msn.com')

function Write-Statistic([object]$Value) {
    $line = $Value | ConvertTo-Json -Depth 6 -Compress
    Write-Output $line
    if ($script:writer) { $script:writer.WriteLine($line); $script:writer.Flush() }
}

function New-ProcessInfo([string]$Executable, [string[]]$Arguments) {
    $info = [Diagnostics.ProcessStartInfo]::new($Executable)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.WorkingDirectory = $script:folder
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    return $info
}

function Get-NetworkSnapshot {
    # Hash settings locally. Never put proxy addresses or local network data in reports.
    $routes = Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop |
        Sort-Object InterfaceIndex, DestinationPrefix, NextHop, RouteMetric |
        Select-Object InterfaceIndex, DestinationPrefix, NextHop, RouteMetric
    $settings = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
    $proxy = [ordered]@{}
    foreach ($name in @('ProxyEnable', 'ProxyServer', 'AutoConfigURL', 'AutoDetect')) {
        $property = $settings.PSObject.Properties[$name]
        $proxy[$name] = if ($property) { $property.Value } else { $null }
    }
    return [pscustomobject]@{
        Routes = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
            [Text.Encoding]::UTF8.GetBytes(($routes | ConvertTo-Json -Compress))))
        Proxy = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
            [Text.Encoding]::UTF8.GetBytes(($proxy | ConvertTo-Json -Compress))))
    }
}

function New-ProbeClient([int]$Port) {
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $true
    $handler.Proxy = [Net.WebProxy]::new("http://127.0.0.1:$Port", $false)
    $handler.AllowAutoRedirect = $false
    $handler.UseCookies = $false
    $handler.AutomaticDecompression = [Net.DecompressionMethods]::GZip -bor
        [Net.DecompressionMethods]::Deflate -bor [Net.DecompressionMethods]::Brotli
    $client = [Net.Http.HttpClient]::new($handler, $true)
    $client.Timeout = [Threading.Timeout]::InfiniteTimeSpan
    $client.DefaultRequestHeaders.UserAgent.ParseAdd(
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36 Edg/154.0.0.0')
    $client.DefaultRequestHeaders.Accept.ParseAdd('text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8')
    $client.DefaultRequestHeaders.AcceptLanguage.ParseAdd('zh-CN,zh;q=0.9,en;q=0.8')
    return $client
}

function Test-AllowedRedirect([Uri]$Uri) {
    return $Uri.Scheme -eq 'https' -and $Uri.Port -eq 443 -and
        [string]::IsNullOrEmpty($Uri.UserInfo) -and $Uri.Host -in $script:allowedHosts
}

function Get-BodyClassification([int]$Status, [string]$MediaType, [byte[]]$Bytes, [bool]$Complete) {
    # The signature is deliberately narrow: do not label every XML document a bad proxy.
    $text = [Text.Encoding]::UTF8.GetString($Bytes).TrimStart([char]0xFEFF).Trim()
    $xml = $MediaType -match '^(?:application|text)/(?:[a-z0-9.+-]*\+)?xml$'
    if ($xml -and $Complete -and $text -eq 'OK') { return 'xml-ok-placeholder' }
    if ($xml -and $text.Length -gt 0 -and !$text.StartsWith('<')) { return 'xml-nonmarkup-body' }
    if ($Status -ne 200) { return 'unexpected-http-status' }
    if ($MediaType -in @('text/html', 'application/xhtml+xml') -and
        $text -match '(?is)^(?:<!doctype\s+html\b|<html\b|<!--|<\?xml\b)') { return 'html-document' }
    if ($xml) { return 'unexpected-xml-homepage' }
    if ($Bytes.Length -eq 0) { return 'empty-body' }
    return 'unexpected-document'
}

function Invoke-BoundedRequest([Net.Http.HttpClient]$Client, [Uri]$Uri, [int]$Seconds,
                               [int]$BodyLimit, [switch]$AllowRedirect) {
    $deadline = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds($Seconds))
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $redirects = 0
    try {
        while ($true) {
            $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get, $Uri)
            $request.Version = [Version]'1.1'
            $request.VersionPolicy = [Net.Http.HttpVersionPolicy]::RequestVersionExact
            $response = $null
            try {
                $response = $Client.SendAsync($request, [Net.Http.HttpCompletionOption]::ResponseHeadersRead,
                    $deadline.Token).GetAwaiter().GetResult()
                $status = [int]$response.StatusCode
                if ($status -in @(301, 302, 303, 307, 308)) {
                    if (!$AllowRedirect -or $redirects -ge 5 -or !$response.Headers.Location) {
                        throw [IO.InvalidDataException]::new('redirect-limit-or-disallowed')
                    }
                    $next = [Uri]::new($Uri, $response.Headers.Location)
                    if (!(Test-AllowedRedirect $next)) { throw [IO.InvalidDataException]::new('redirect-host-disallowed') }
                    $Uri = $next
                    $redirects++
                    continue
                }
                $mediaType = if ($response.Content.Headers.ContentType) {
                    $response.Content.Headers.ContentType.MediaType.ToLowerInvariant()
                } else { '' }
                $body = [IO.MemoryStream]::new()
                $stream = $null
                try {
                    $stream = $response.Content.ReadAsStreamAsync($deadline.Token).GetAwaiter().GetResult()
                    $buffer = [byte[]]::new([Math]::Min(8192, $BodyLimit + 1))
                    $complete = $false
                    while ($body.Length -le $BodyLimit) {
                        $remaining = [int][Math]::Min($buffer.Length, $BodyLimit + 1 - $body.Length)
                        $read = $stream.ReadAsync($buffer, 0, $remaining, $deadline.Token).GetAwaiter().GetResult()
                        if ($read -eq 0) { $complete = $true; break }
                        $body.Write($buffer, 0, $read)
                    }
                    $bytes = $body.ToArray()
                    return [pscustomobject]@{ Success = $true; Http = $status; MediaType = $mediaType;
                        Bytes = $bytes; Complete = $complete; Redirects = $redirects; FinalHost = $Uri.Host;
                        TotalMs = [Math]::Round($timer.Elapsed.TotalMilliseconds, 1); Error = $null }
                } finally {
                    if ($stream) { $stream.Dispose() }
                    $body.Dispose()
                }
            } finally {
                if ($response) { $response.Dispose() }
                $request.Dispose()
            }
        }
    } catch {
        # Never print exception messages, bodies, header values or URLs with query strings.
        $errorClass = if ($deadline.IsCancellationRequested) { 'request-timeout' }
            elseif ($_.Exception.GetBaseException() -is [IO.InvalidDataException]) { 'redirect-disallowed-or-limit' }
            else { 'request-failed' }
        return [pscustomobject]@{ Success = $false; Http = $null; MediaType = ''; Bytes = [byte[]]@();
            Complete = $false; Redirects = $redirects; FinalHost = $Uri.Host;
            TotalMs = [Math]::Round($timer.Elapsed.TotalMilliseconds, 1); Error = $errorClass }
    } finally { $deadline.Dispose() }
}

try {
    if ([IO.Path]::GetDirectoryName($folder) -ne $workspace -or
        [IO.Path]::GetFileName($folder) -notmatch '^browser-compatibility-[a-f0-9]{32}$' -or
        (Test-Path -LiteralPath $folder)) { throw 'Invalid temporary directory.' }
    $setupStage = 'parse-profile-indices'
    foreach ($argument in $ProfileIndex) {
        foreach ($token in $argument.Split(',')) {
            $parsedIndex = 0
            if (![int]::TryParse($token.Trim(), [ref]$parsedIndex) -or $parsedIndex -lt 0 -or $parsedIndex -gt 9999) {
                throw 'Profile indices must be integers between zero and 9999.'
            }
            $wantedIndices += $parsedIndex
        }
    }
    $wantedIndices = @($wantedIndices | Select-Object -Unique)
    $setupStage = 'load-assembly'
    [void][Reflection.Assembly]::LoadFrom((Join-Path $installation 'PrivateLink.dll'))
    $setupStage = 'decrypt-catalogue'
    $catalogBytes = [VpsVpnApp.Core.SecureFiles]::Crypt(
        [IO.File]::ReadAllBytes((Join-Path $installation 'data\profiles.dpapi')), $false)
    try {
        $setupStage = 'parse-catalogue'
        $catalog = [Text.Encoding]::UTF8.GetString($catalogBytes)
        $profiles = [Text.Json.JsonSerializer]::Deserialize($catalog, [VpsVpnApp.Core.NodeProfile[]])
    } finally { [Array]::Clear($catalogBytes); $catalog = $null }
    $setupStage = 'select-profiles'
    $selected = @(for ($index = 0; $index -lt $profiles.Count; $index++) {
        if ($wantedIndices.Count -and $index -notin $wantedIndices) { continue }
        [pscustomobject]@{ Index = $index; Node = $profiles[$index] }
    })
    if (!$selected.Count -or $selected.Count -gt 16) { throw 'Select between one and sixteen profiles.' }
    $setupStage = 'create-private-directory'
    [VpsVpnApp.Core.SecureFiles]::EnsureDirectory($folder)
    $folderCreated = $true
    $setupStage = 'open-report'
    $reportPath = if ($OutputPath) { [IO.Path]::GetFullPath($OutputPath) }
        else { Join-Path $workspace ('browser-compatibility-' + $runId + '.jsonl') }
    if ($reportPath.StartsWith($folder + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Report must not be inside the temporary directory.'
    }
    $reportStream = [IO.File]::Open($reportPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $writer = [IO.StreamWriter]::new($reportStream, [Text.UTF8Encoding]::new($false))
    $setupStage = 'snapshot-network'
    $before = Get-NetworkSnapshot
    $routesBefore = $before.Routes; $proxyBefore = $before.Proxy
    Write-Statistic ([ordered]@{ type = 'run'; timeUtc = [DateTimeOffset]::UtcNow.ToString('o');
        profiles = $selected.Count; rounds = $Rounds; maxSecondsPerSite = $MaxSeconds;
        maxDecompressedBytesPerSite = $MaxBodyKiB * 1KB + 1;
        path = 'isolated-loopback-proxy'; report = $reportPath })
    foreach ($entry in $selected) {
        $core = $null; $coreOut = $null; $coreError = $null; $client = $null; $config = $null
        $node = $entry.Node
        $phase = 'config-build'
        try {
            $node.Validate()
            $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
            try { $listener.Start(); $port = $listener.LocalEndpoint.Port }
            finally { $listener.Stop() }
            # Fresh profile, no imported routes/DNS/fallbacks and no credential-bearing template.
            $config = [VpsVpnApp.Core.ConfigFactory]::Build($node, [VpsVpnApp.Core.ConnectionMode]::Proxy,
                [Guid]::NewGuid().ToString('N'))
            $config['inbounds'][0]['listen_port'] = [Text.Json.Nodes.JsonValue]::Create([int]$port)
            $privateCache = $config['experimental']['cache_file'].DeepClone()
            $privateCache['path'] = [Text.Json.Nodes.JsonValue]::Create((Join-Path $folder ("dns-$($entry.Index).db")))
            [void]$config.Remove('experimental')
            $config['experimental'] = [Text.Json.Nodes.JsonObject]::new()
            $config['experimental']['cache_file'] = $privateCache
            $config['log'] = [Text.Json.Nodes.JsonNode]::Parse('{"level":"error","timestamp":false}')
            # No LAN/direct escape path, even if a probe or DNS response points to a private IP.
            $outbounds = $config['outbounds'].AsArray()
            for ($i = $outbounds.Count - 1; $i -ge 0; $i--) {
                if ([string]$outbounds[$i]['type'] -eq 'direct') { $outbounds.RemoveAt($i) }
            }
            $config['route']['rules'] = [Text.Json.Nodes.JsonNode]::Parse('[{"port":53,"action":"hijack-dns"}]')
            if ($config['inbounds'].AsArray().Count -ne 1 -or
                [string]$config['inbounds'][0]['type'] -ne 'mixed' -or
                [string]$config['inbounds'][0]['listen'] -ne '127.0.0.1' -or
                [string]$config['route']['final'] -ne 'usa-vps' -or
                [string]$config['dns']['servers'][0]['detour'] -ne 'usa-vps' -or
                @($outbounds | Where-Object { [string]$_['type'] -notin @('vless', 'hysteria2', 'tuic', 'selector') }).Count) {
                throw 'Isolation validation failed.'
            }
            $configPath = Join-Path $folder ("node-$($entry.Index).json")
            [VpsVpnApp.Core.SecureFiles]::Write($configPath, $config.ToJsonString())
            $corePath = Join-Path $installation 'runtime\sing-box.exe'
            $phase = 'config-check'
            $check = [Diagnostics.Process]::Start((New-ProcessInfo $corePath @('check', '-c', $configPath)))
            try {
                $checkOut = $check.StandardOutput.ReadToEndAsync()
                $checkError = $check.StandardError.ReadToEndAsync()
                if (!$check.WaitForExit(8000)) { $check.Kill(); $check.WaitForExit(); throw 'Configuration check timeout.' }
                [void]$checkOut.GetAwaiter().GetResult(); [void]$checkError.GetAwaiter().GetResult()
                if ($check.ExitCode -ne 0) { throw 'Configuration check failed.' }
            } finally {
                if (!$check.HasExited) { $check.Kill(); $check.WaitForExit() }
                $check.Dispose()
            }
            $phase = 'core-start'
            $core = [Diagnostics.Process]::Start((New-ProcessInfo $corePath @('run', '-c', $configPath)))
            $coreOut = $core.StandardOutput.ReadToEndAsync()
            $coreError = $core.StandardError.ReadToEndAsync()
            $startup = [Diagnostics.Stopwatch]::StartNew()
            while ($true) {
                if ($core.HasExited -or $startup.Elapsed.TotalSeconds -gt 8) { throw 'Core startup failed.' }
                $listeners = @(Get-NetTCPConnection -OwningProcess $core.Id -State Listen -ErrorAction SilentlyContinue)
                if ($listeners.Count) {
                    if (@($listeners | Where-Object { $_.LocalAddress -ne '127.0.0.1' -or $_.LocalPort -ne $port }).Count) {
                        throw 'Unexpected listening address.'
                    }
                    break
                }
                Start-Sleep -Milliseconds 100
            }
            $client = New-ProbeClient $port
            $phase = 'exit-verify'
            $exitProbe = Invoke-BoundedRequest $client ([Uri]'https://api.ipify.org') 8 128
            $exitText = [Text.Encoding]::UTF8.GetString($exitProbe.Bytes).Trim()
            $exitVerified = $exitProbe.Success -and $exitProbe.Http -eq 200 -and
                $exitProbe.Complete -and $exitText -eq $node.Server
            [Array]::Clear($exitProbe.Bytes); $exitText = $null
            Write-Statistic ([ordered]@{ type = 'exit'; timeUtc = [DateTimeOffset]::UtcNow.ToString('o');
                profileIndex = $entry.Index; protocol = $node.Protocol; multiplex = $node.Multiplex;
                success = [bool]$exitVerified; exitMatchesConfigured = [bool]$exitVerified })
            if (!$exitVerified) { throw 'Exit mismatch or unavailable.' }
            $phase = 'site-probe'
            for ($round = 1; $round -le $Rounds; $round++) {
                foreach ($probe in $probes) {
                    $result = Invoke-BoundedRequest $client $probe.Uri $MaxSeconds ($MaxBodyKiB * 1KB) -AllowRedirect
                    $classification = if ($result.Success) {
                        Get-BodyClassification $result.Http $result.MediaType $result.Bytes $result.Complete
                    } else { $result.Error }
                    $ok = $classification -eq 'html-document'
                    if (!$ok) { $failed = $true }
                    Write-Statistic ([ordered]@{ type = 'site'; timeUtc = [DateTimeOffset]::UtcNow.ToString('o');
                        profileIndex = $entry.Index; protocol = $node.Protocol; multiplex = $node.Multiplex;
                        round = $round; site = $probe.Name; success = [bool]$ok; classification = $classification;
                        http = $result.Http; contentType = $result.MediaType; finalHost = $result.FinalHost;
                        redirects = $result.Redirects; sampledBytes = $result.Bytes.Length; bodyComplete = $result.Complete;
                        sampleSha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($result.Bytes));
                        totalMs = $result.TotalMs })
                    [Array]::Clear($result.Bytes)
                }
            }
        } catch {
            $failed = $true
            Write-Statistic ([ordered]@{ type = 'error'; timeUtc = [DateTimeOffset]::UtcNow.ToString('o');
                profileIndex = $entry.Index; phase = $phase; success = $false; error = $phase + '-failed' })
        } finally {
            if ($client) { $client.Dispose() }
            if ($core) {
                # Exact Process object only: never enumerate/kill existing sing-box instances.
                if (!$core.HasExited) { $core.Kill(); $core.WaitForExit() }
                if ($coreOut) { [void]$coreOut.GetAwaiter().GetResult() }
                if ($coreError) { [void]$coreError.GetAwaiter().GetResult() }
                $core.Dispose()
            }
            $config = $null; $node = $null
        }
    }
} catch {
    $failed = $true
    Write-Statistic ([ordered]@{ type = 'error'; timeUtc = [DateTimeOffset]::UtcNow.ToString('o');
        phase = 'setup'; setupStage = $setupStage; success = $false; error = 'setup-failed';
        exceptionType = $_.Exception.GetType().Name; baseExceptionType = $_.Exception.GetBaseException().GetType().Name;
        scriptLine = $_.InvocationInfo.ScriptLineNumber })
} finally {
    if ($routesBefore -and $proxyBefore) {
        try {
            $after = Get-NetworkSnapshot
            $unchanged = $after.Routes -eq $routesBefore -and $after.Proxy -eq $proxyBefore
            if (!$unchanged) { $failed = $true }
            Write-Statistic ([ordered]@{ type = 'network-state'; routesUnchanged = $after.Routes -eq $routesBefore;
                proxySettingsUnchanged = $after.Proxy -eq $proxyBefore;
                note = 'A mismatch may also be caused by another application changing the network during the run.' })
        } catch {
            $failed = $true
            Write-Statistic ([ordered]@{ type = 'network-state'; success = $false; error = 'snapshot-failed' })
        }
    }
    # Only direct files in this fresh, verified GUID directory are eligible for deletion.
    # No recursive delete, no traversal into subdirectories, no following reparse points.
    if ($folderCreated -and [IO.Path]::GetDirectoryName($folder) -eq $workspace -and
        [IO.Path]::GetFileName($folder) -match '^browser-compatibility-[a-f0-9]{32}$') {
        try {
            if ([IO.File]::GetAttributes($folder) -band [IO.FileAttributes]::ReparsePoint) { throw 'Directory changed.' }
            foreach ($path in [IO.Directory]::EnumerateFiles($folder)) {
                if ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($path)) -ne $folder -or
                    ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint)) { throw 'File changed.' }
                [IO.File]::Delete($path)
            }
            [IO.Directory]::Delete($folder, $false)
        } catch {
            $failed = $true
            Write-Statistic ([ordered]@{ type = 'cleanup'; success = $false; error = 'cleanup-incomplete' })
        }
    }
    $profiles = $null; $selected = $null
    Write-Statistic ([ordered]@{ type = 'complete'; timeUtc = [DateTimeOffset]::UtcNow.ToString('o'); success = !$failed })
    if ($writer) { $writer.Dispose(); $writer = $null }
}
if ($failed) { exit 1 }
