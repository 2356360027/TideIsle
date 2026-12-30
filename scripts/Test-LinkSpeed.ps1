#requires -Version 7.0
<#
.SYNOPSIS
Bounded link measurements through an isolated loopback proxy.
.DESCRIPTION
Uses the installed DPAPI catalogue without changing routes, system proxy settings,
installed configuration, or other processes. ProfileIndex is zero-based. Every
download is at most 8 MiB; a run makes at most four downloads per selected node.
Only aggregate statistics are printed/saved. Temporary credentials and DNS cache
stay in a newly created private workspace folder and are removed after the run.
.EXAMPLE
pwsh -NoProfile -File .\scripts\Test-LinkSpeed.ps1 -ProfileIndex 0 -Rounds 1 -PayloadMiB 2
.EXAMPLE
pwsh -NoProfile -File .\scripts\Test-LinkSpeed.ps1 -ProfileIndex 1 -Multiplex -Rounds 1
.EXAMPLE
pwsh -NoProfile -File .\scripts\Test-LinkSpeed.ps1 -Protocol hysteria2 -Rounds 2 -CongestionMbps 30 -OutputPath .\work\link-speed.jsonl
#>
[CmdletBinding()]
param(
    [ValidateRange(0, 9999)][int[]]$ProfileIndex,
    [ValidateRange(1, 4)][int]$Rounds = 2,
    [ValidateRange(1, 8)][int]$PayloadMiB = 2,
    [ValidateRange(8, 30)][int]$MaxSeconds = 15,
    [ValidateRange(0, 1000)][int]$CongestionMbps = 0,
    [switch]$Multiplex,
    [string]$Server,
    [ValidateSet('vless', 'hysteria2', 'tuic')][string]$Protocol,
    [string]$SourceDirectory,
    [string]$OutputPath
)
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$installation = if ($SourceDirectory) { [IO.Path]::GetFullPath($SourceDirectory) } else { Join-Path $projectRoot 'app' }
$workspace = [IO.Path]::GetFullPath((Join-Path $projectRoot 'work'))
$folder = [IO.Path]::GetFullPath((Join-Path $workspace ('link-speed-' + [Guid]::NewGuid().ToString('N'))))
$folderCreated = $false
$writer = $null
$payloadBytes = [int64]$PayloadMiB * 1MB
$failed = $false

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

function Invoke-Curl([string]$Url, [int]$Port, [int]$Seconds, [switch]$Body) {
    # Explicit empty --noproxy overrides both NO_PROXY and inherited local settings.
    # No --location: redirects cannot send the probe to an unreviewed destination.
    $arguments = @('--silent', '--show-error', '--noproxy', '', '--proxy', "http://127.0.0.1:$Port",
        '--http1.1', '--ipv4', '--connect-timeout', '6', '--max-time', "$Seconds")
    if ($Body) { $arguments += @('--max-filesize', '128') }
    else { $arguments += @('--output', 'NUL', '--write-out', '%{json}', '--max-filesize', "$script:payloadBytes") }
    $process = $null
    try {
        $process = [Diagnostics.Process]::Start((New-ProcessInfo 'curl.exe' ($arguments + @($Url))))
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(($Seconds + 3) * 1000)) {
            $process.Kill()
            $process.WaitForExit()
            $code = 124
        } else { $code = $process.ExitCode }
        $text = $stdout.GetAwaiter().GetResult()
        [void]$stderr.GetAwaiter().GetResult()
        $metrics = $null
        if (!$Body) { try { $metrics = $text | ConvertFrom-Json } catch { } }
        return [pscustomobject]@{ Code = $code; Body = $(if ($Body) { $text.Trim() } else { $null }); Metrics = $metrics }
    } catch {
        # Curl stderr and exceptions may include proxy/config details. Emit only a code.
        return [pscustomobject]@{ Code = 125; Body = $null; Metrics = $null }
    } finally {
        if ($process) {
            if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
            $process.Dispose()
        }
    }
}

function Write-Probe([object]$Probe, [string]$Stage, [int]$Round, [int]$Index,
                     [object]$Node, [object]$Core, [double]$CpuBefore, [object]$Timer) {
    $cpuMs = $null; $cpuPercent = $null; $memoryMiB = $null
    try {
        $Core.Refresh()
        $cpuMs = [math]::Max(0, $Core.TotalProcessorTime.TotalMilliseconds - $CpuBefore)
        $cpuPercent = $cpuMs / [math]::Max(1, $Timer.Elapsed.TotalMilliseconds) * 100
        $memoryMiB = $Core.WorkingSet64 / 1MB
    } catch { }
    $metrics = $Probe.Metrics
    $valid = $Probe.Code -eq 0 -and $metrics -and (
        ($Stage -eq 'latency' -and $metrics.http_code -eq 204 -and $metrics.size_download -eq 0) -or
        ($Stage -eq 'download' -and $metrics.http_code -eq 200 -and $metrics.size_download -eq $script:payloadBytes))
    if (!$valid) { $script:failed = $true }
    Write-Statistic ([ordered]@{
        timeUtc = [DateTimeOffset]::UtcNow.ToString('o'); profileIndex = $Index
        server = $Node.Server; port = $Node.Port; protocol = $Node.Protocol; multiplex = $Node.Multiplex
        transport = $(if ($Node.IsTuic) { 'tuic-bbr' } elseif ($Node.IsHysteria2) { 'hysteria2-quic' } elseif ($Node.Multiplex) { 'vless-h2mux' } else { 'vless-vision' })
        congestionMbps = $(if ($Node.IsHysteria2) { $script:CongestionMbps } else { 0 })
        stage = $Stage; round = $Round; success = [bool]$valid; code = $Probe.Code
        http = $(if ($metrics) { [int]$metrics.http_code } else { $null })
        bytes = $(if ($metrics) { [int64]$metrics.size_download } else { 0 })
        Mbps = $(if ($metrics) { [math]::Round($metrics.speed_download * 8 / 1e6, 3) } else { 0 })
        TTFB = $(if ($metrics) { [math]::Round($metrics.time_starttransfer * 1000, 2) } else { $null })
        total = $(if ($metrics) { [math]::Round($metrics.time_total, 3) } else { [math]::Round($Timer.Elapsed.TotalSeconds, 3) })
        coreCpuMs = $(if ($null -ne $cpuMs) { [math]::Round($cpuMs, 2) } else { $null })
        coreCpuPercent = $(if ($null -ne $cpuPercent) { [math]::Round($cpuPercent, 2) } else { $null })
        coreMemoryMiB = $(if ($null -ne $memoryMiB) { [math]::Round($memoryMiB, 2) } else { $null })
    })
}

try {
    if (([IO.Path]::GetDirectoryName($folder)) -ne $workspace -or
        ([IO.Path]::GetFileName($folder)) -notmatch '^link-speed-[a-f0-9]{32}$' -or
        (Test-Path -LiteralPath $folder)) { throw 'Invalid diagnostic directory.' }
    [void][Reflection.Assembly]::LoadFrom((Join-Path $installation 'PrivateLink.dll'))
    $catalogBytes = [VpsVpnApp.Core.SecureFiles]::Crypt(
        [IO.File]::ReadAllBytes((Join-Path $installation 'data\profiles.dpapi')), $false)
    try {
        $catalog = [Text.Encoding]::UTF8.GetString($catalogBytes)
        $profiles = [Text.Json.JsonSerializer]::Deserialize($catalog, [VpsVpnApp.Core.NodeProfile[]])
    } finally { [Array]::Clear($catalogBytes); $catalog = $null }
    $selected = @(for ($index = 0; $index -lt $profiles.Count; $index++) {
        $node = $profiles[$index]
        if ($ProfileIndex.Count -and $index -notin $ProfileIndex) { continue }
        if ($Server -and $node.Server -ne $Server) { continue }
        if ($Protocol -and $node.Protocol -ne $Protocol) { continue }
        [pscustomobject]@{ Index = $index; Node = $node }
    })
    if (!$selected.Count) { throw 'No matching profiles.' }
    [VpsVpnApp.Core.SecureFiles]::EnsureDirectory($folder)
    $folderCreated = $true
    if ($OutputPath) {
        $reportPath = [IO.Path]::GetFullPath($OutputPath)
        # Report is statistics only. CreateNew prevents overwriting an existing file.
        $stream = [IO.File]::Open($reportPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
        $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false))
    }
    $templatePath = Join-Path $installation 'runtime\client-tun.json'
    $baseTemplate = if (Test-Path -LiteralPath $templatePath) {
        $t = [Text.Json.Nodes.JsonNode]::Parse([IO.File]::ReadAllText($templatePath)).AsObject()
        [void]$t.Remove('experimental')
        $t
    } else { $null }
    foreach ($entry in $selected) {
        $core = $null; $coreOut = $null; $coreError = $null
        $node = $entry.Node
        $phase = 'config-build'
        try {
            if ($Multiplex -and $node.IsVless) { $node = [VpsVpnApp.Core.NetworkTuning]::PreferMultiplex($node) }
            $node.Validate()
            $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
            try { $listener.Start(); $port = $listener.LocalEndpoint.Port }
            finally { $listener.Stop() }
            $template = if ($baseTemplate) { $baseTemplate } else {
                $t = [VpsVpnApp.Core.ConfigFactory]::Build($node, [VpsVpnApp.Core.ConnectionMode]::Proxy,
                    [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)))
                [VpsVpnApp.Core.NetworkTuning]::StripTemplateLocalState($t)
                $t
            }
            $config = [VpsVpnApp.Core.RuntimeConfigBuilder]::Build($template, $node,
                [VpsVpnApp.Core.ConnectionMode]::Proxy, (Join-Path $folder ("dns-$($entry.Index).db")))
            $config['inbounds'][0]['listen_port'] = [Text.Json.Nodes.JsonValue]::Create([int]$port)
            # Preserve only the cache that Build placed inside this private test folder.
            $privateCache = $config['experimental']['cache_file'].DeepClone()
            [void]$config.Remove('experimental')
            $config['experimental'] = [Text.Json.Nodes.JsonObject]::new()
            $config['experimental']['cache_file'] = $privateCache
            $config['log'] = [Text.Json.Nodes.JsonNode]::Parse('{"level":"error","timestamp":false}')
            if ($CongestionMbps -gt 0 -and $node.IsHysteria2) {
                foreach ($outbound in $config['outbounds'].AsArray()) {
                    if ([string]$outbound['type'] -eq 'hysteria2') {
                        $outbound['up_mbps'] = [Text.Json.Nodes.JsonValue]::Create($CongestionMbps)
                        $outbound['down_mbps'] = [Text.Json.Nodes.JsonValue]::Create($CongestionMbps)
                    }
                }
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
                $socket = [Net.Sockets.TcpClient]::new()
                try { $socket.Connect('127.0.0.1', $port); break }
                catch { Start-Sleep -Milliseconds 100 }
                finally { $socket.Dispose() }
            }
            $phase = 'exit-verify'
            $exitProbe = Invoke-Curl 'https://api.ipify.org' $port 8 -Body
            $exitVerified = $exitProbe.Code -eq 0 -and $exitProbe.Body -eq $node.Server
            Write-Statistic ([ordered]@{ timeUtc = [DateTimeOffset]::UtcNow.ToString('o'); profileIndex = $entry.Index
                server = $node.Server; port = $node.Port; protocol = $node.Protocol; multiplex = $node.Multiplex
                transport = $(if ($node.IsTuic) { 'tuic-bbr' } elseif ($node.IsHysteria2) { 'hysteria2-quic' } elseif ($node.Multiplex) { 'vless-h2mux' } else { 'vless-vision' })
                stage = 'exit'; success = [bool]$exitVerified; code = $exitProbe.Code })
            if (!$exitVerified) { throw 'Exit mismatch or unavailable.' }
            $phase = 'measure'
            for ($round = 1; $round -le $Rounds; $round++) {
                foreach ($stage in @('latency', 'download')) {
                    $cpuBefore = 0.0
                    try { $cpuBefore = $core.TotalProcessorTime.TotalMilliseconds } catch { }
                    $timer = [Diagnostics.Stopwatch]::StartNew()
                    $url = if ($stage -eq 'latency') { 'https://www.gstatic.com/generate_204' }
                           else { "https://speed.cloudflare.com/__down?bytes=$payloadBytes&test=$([Guid]::NewGuid().ToString('N'))" }
                    $probe = Invoke-Curl $url $port $MaxSeconds
                    Write-Probe $probe $stage $round $entry.Index $node $core $cpuBefore $timer
                }
            }
        } catch {
            $failed = $true
            Write-Statistic ([ordered]@{ timeUtc = [DateTimeOffset]::UtcNow.ToString('o'); profileIndex = $entry.Index
                server = $node.Server; port = $node.Port; protocol = $node.Protocol; multiplex = $node.Multiplex
                transport = $(if ($node.IsTuic) { 'tuic-bbr' } elseif ($node.IsHysteria2) { 'hysteria2-quic' } elseif ($node.Multiplex) { 'vless-h2mux' } else { 'vless-vision' })
                stage = $phase; success = $false; error = ($phase + '-failed') })
        } finally {
            if ($core) {
                # This exact Process object is the only running core this script can stop.
                if (!$core.HasExited) { $core.Kill(); $core.WaitForExit() }
                if ($coreOut) { [void]$coreOut.GetAwaiter().GetResult() }
                if ($coreError) { [void]$coreError.GetAwaiter().GetResult() }
                $core.Dispose()
            }
        }
    }
} catch {
    $failed = $true
    Write-Statistic ([ordered]@{ timeUtc = [DateTimeOffset]::UtcNow.ToString('o'); stage = 'setup'
        success = $false; error = 'setup-failed'; exceptionType = $_.Exception.GetType().Name })
} finally {
    if ($writer) { $writer.Dispose(); $writer = $null }
    # Only a new GUID directory directly inside the verified workspace is eligible.
    # Reject reparse points; cleanup never descends into or recursively deletes directories.
    if ($folderCreated -and ([IO.Path]::GetDirectoryName($folder)) -eq $workspace -and
        ([IO.Path]::GetFileName($folder)) -match '^link-speed-[a-f0-9]{32}$') {
        try {
            $attributes = [IO.File]::GetAttributes($folder)
            if ($attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Directory changed.' }
            foreach ($path in [IO.Directory]::EnumerateFiles($folder)) {
                if (([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($path))) -ne $folder -or
                    ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint)) { throw 'File changed.' }
                [IO.File]::Delete($path)
            }
            [IO.Directory]::Delete($folder, $false)
        } catch {
            $failed = $true
            Write-Statistic ([ordered]@{ timeUtc = [DateTimeOffset]::UtcNow.ToString('o'); stage = 'cleanup'
                success = $false; error = 'cleanup-incomplete' })
        }
    }
}
if ($failed) { exit 1 }
