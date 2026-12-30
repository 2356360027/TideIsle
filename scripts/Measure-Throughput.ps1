#requires -Version 7.0
<#
.SYNOPSIS
Bounded, comparable direct and selected-node upload/download measurements.
.DESCRIPTION
BytesMiB is PER STREAM. Aggregate Mbps includes request startup and first-byte
waiting and is based on wall-clock time. It is reported only when every request
finishes with HTTP 200, curl exit 0, and the exact requested byte count. Partial
uploads are not treated as acknowledged application throughput.

Proxy mode creates one private, authenticated loopback core, validates its public
exit, and has no direct/LAN outbound, TUN, API or inherited bypass rules. Even a
127.0.0.1 target is sent THROUGH the chosen node (for a VPS-only loopback receiver).
Direct mode overrides proxy variables and curlrc, and can bind a physical IPv4.
No installed settings, route, catalogue, or other process is changed. Output and
optional JSON report contain selected metrics only, never addresses or credentials.
Curl 8.3.0 or newer is required. Transfer metrics and errors are written directly
to ACL-protected temporary files, not drained by blocked .NET worker threads.
TransferStartAtUtc optionally coordinates independently started cores: all setup
and exit validation finish before a common UTC gate. Waiting is limited to 45 s;
arriving over 500 ms late fails without starting a transfer.
.EXAMPLE
pwsh -NoProfile -File .\scripts\Measure-Throughput.ps1 -Connection Direct -Direction Upload -BytesMiB 16 -Interface 192.168.1.10
.EXAMPLE
pwsh -NoProfile -File .\scripts\Measure-Throughput.ps1 -Connection Proxy -ProfileIndex 1 -Direction Download -Streams 4 -BytesMiB 8
.EXAMPLE
pwsh -NoProfile -File .\scripts\Measure-Throughput.ps1 -Connection Proxy -ProfileIndex 0 -BaseUrl http://127.0.0.1:18888 -Direction Upload -BytesMiB 16
#>
[CmdletBinding()]
param(
    [ValidateSet('Direct','Proxy')][string]$Connection = 'Direct',
    [ValidateRange(0,9999)][int]$ProfileIndex = 0,
    [ValidateSet('Download','Upload')][string]$Direction = 'Download',
    [ValidateSet(1,2,4,8)][int]$Streams = 1,
    [ValidateSet(1,2,4,8)][int]$QuicSessions = 1,
    [ValidateRange(0,144)][int]$HysteriaTotalMbps = 0,
    [ValidateRange(1,64)][int]$BytesMiB = 32,
    [ValidateRange(3,60)][int]$MaxSeconds = 20,
    [string]$Interface,
    [string]$BaseUrl = 'https://speed.cloudflare.com',
    [string]$TargetLabel,
    [string]$SourceDirectory,
    [string]$TransferStartAtUtc,
    [string]$OutputPath
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$project = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$installation = if ($SourceDirectory) { [IO.Path]::GetFullPath($SourceDirectory) } else { Join-Path $project 'app' }
$parent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar)
$folder = [IO.Path]::GetFullPath((Join-Path $parent ('PrivateLink-throughput-' + [Guid]::NewGuid().ToString('N'))))
$created = $false
$core = $null; $coreOut = $null; $coreError = $null
$quicPool = $null; $quicPoolPlan = $null; $readyQuicMembers = 0
# Keep a conservative worker floor for the remaining core/small-request pipes.
# Bulk curl metrics use private files and do not consume pipe-reader workers.
$workerMinimum = 0; $completionMinimum = 0
[Threading.ThreadPool]::GetMinThreads([ref]$workerMinimum,[ref]$completionMinimum)
[void][Threading.ThreadPool]::SetMinThreads([math]::Max(64,$workerMinimum),$completionMinimum)
$curlProcesses = [Collections.Generic.List[object]]::new()
$expectedBytes = [int64]$BytesMiB * 1MB
$protocol = 'direct'; $phase = 'setup'; $report = $null
$proxyConfig = $null; $proxyPort = 0
$reportStream = $null
$plannedTransferStart = $null
$actualTransferStart = $null
$actualTransferEnd = $null

function New-PrivateDirectory {
    if ([IO.Path]::GetDirectoryName($folder) -cne $parent -or
        [IO.Path]::GetFileName($folder) -notmatch '^PrivateLink-throughput-[a-f0-9]{32}$' -or
        [IO.Directory]::Exists($folder) -or [IO.File]::Exists($folder)) { throw 'Unsafe temporary path.' }
    [void][IO.Directory]::CreateDirectory($folder)
    $script:created = $true
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,
        [Security.Principal.SecurityIdentifier]::new([Security.Principal.WellKnownSidType]::LocalSystemSid, $null))) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl',
            'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]::new($folder), $acl)
}

function New-ProcessInfo([string]$Executable, [string[]]$Arguments, [switch]$NoRedirect) {
    $info = [Diagnostics.ProcessStartInfo]::new($Executable)
    $info.UseShellExecute = $false; $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = !$NoRedirect; $info.RedirectStandardError = !$NoRedirect
    $info.WorkingDirectory = $folder
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    return $info
}

function Curl-Arguments {
    # -q is first: neither the user's curlrc nor proxy environment can alter a run.
    $arguments = @('-q','--silent','--show-error','--ipv4','--http1.1','--connect-timeout','6')
    if ($Connection -eq 'Proxy') {
        $arguments += @('--config',$proxyConfig,'--noproxy','')
    } else {
        $arguments += @('--proxy','','--noproxy','*')
        if ($Interface) { $arguments += @('--interface',$Interface) }
    }
    return ,$arguments
}

function Invoke-SmallCurl([string]$Url) {
    $process = [Diagnostics.Process]::Start((New-ProcessInfo 'curl.exe' ((Curl-Arguments) +
        @('--max-time','10','--max-filesize','128',$Url))))
    try {
        $out = $process.StandardOutput.ReadToEndAsync(); $err = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(13000)) { $process.Kill(); $process.WaitForExit(); return $null }
        $value = $out.GetAwaiter().GetResult().Trim(); [void]$err.GetAwaiter().GetResult()
        if ($process.ExitCode -eq 0) { return $value }
        return $null
    } finally {
        if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
        $process.Dispose()
    }
}

function Stop-CoreProcess([object]$Process) {
    if ($Process -and !$Process.HasExited) { $Process.Kill(); $Process.WaitForExit(3000) | Out-Null }
}

try {
    if ($TransferStartAtUtc) {
        $parsedStart = [DateTimeOffset]::MinValue
        if ($TransferStartAtUtc -notmatch '(?:Z|\+00:00)$' -or
            ![DateTimeOffset]::TryParse($TransferStartAtUtc,[Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::None,[ref]$parsedStart) -or $parsedStart.Offset -ne [TimeSpan]::Zero) {
            throw 'TransferStartAtUtc must be an explicit UTC timestamp (Z or +00:00).'
        }
        $plannedTransferStart = $parsedStart.ToUniversalTime()
    }
    $base = $null
    if (![Uri]::TryCreate($BaseUrl, [UriKind]::Absolute, [ref]$base) -or $base.Scheme -notin @('http','https') -or
        $base.UserInfo -or $base.Query -or $base.Fragment) { throw 'Invalid measurement URL.' }
    if ($base.Scheme -eq 'http' -and !$base.IsLoopback) { throw 'Plain HTTP is allowed only for an explicit loopback receiver.' }
    if ($Interface) {
        $bindIp = $null
        if (![Net.IPAddress]::TryParse($Interface,[ref]$bindIp) -or $bindIp.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
            throw 'Interface must be the physical adapter IPv4 address.'
        }
    }
    if (!$TargetLabel) {
        $TargetLabel = if ($base.Host -eq 'speed.cloudflare.com') { 'cloudflare' }
            elseif ($base.IsLoopback -and $Connection -eq 'Proxy') { 'vps-loopback' }
            elseif ($base.IsLoopback) { 'local-synthetic' } else { 'custom-https' }
    }
    if ($TargetLabel.Length -gt 80 -or $TargetLabel -match '[\r\n]') { throw 'Invalid target label.' }
    if ($OutputPath) {
        $reportStream = [IO.File]::Open([IO.Path]::GetFullPath($OutputPath),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    }
    New-PrivateDirectory
    $phase = 'curl-version-check'
    $versionProcess = [Diagnostics.Process]::Start((New-ProcessInfo 'curl.exe' @('-q','--version')))
    try {
        $versionOut = $versionProcess.StandardOutput.ReadToEndAsync()
        $versionError = $versionProcess.StandardError.ReadToEndAsync()
        if (!$versionProcess.WaitForExit(3000)) { Stop-CoreProcess $versionProcess; throw 'curl version check timed out.' }
        $versionText = $versionOut.GetAwaiter().GetResult()
        [void]$versionError.GetAwaiter().GetResult()
        if ($versionProcess.ExitCode -ne 0 -or $versionText -notmatch '^curl (\d+)\.(\d+)\.(\d+)') {
            throw 'Cannot verify curl version.'
        }
        $curlVersion = [version]::new([int]$Matches[1],[int]$Matches[2],[int]$Matches[3])
        if ($curlVersion -lt [version]'8.3.0') { throw 'curl >= 8.3.0 is required for private-file metrics.' }
    } finally { Stop-CoreProcess $versionProcess; $versionProcess.Dispose() }
    $phase = 'setup'
    if ($Connection -eq 'Proxy') {
        $phase = 'profile'
        [void][Reflection.Assembly]::LoadFrom((Join-Path $installation 'PrivateLink.dll'))
        $plain = [VpsVpnApp.Core.SecureFiles]::Crypt([IO.File]::ReadAllBytes((Join-Path $installation 'data\profiles.dpapi')), $false)
        try {
            $profiles = [Text.Json.JsonSerializer]::Deserialize([Text.Encoding]::UTF8.GetString($plain),[VpsVpnApp.Core.NodeProfile[]])
            if ($ProfileIndex -ge $profiles.Length) { throw 'Profile index is out of range.' }
            $node = $profiles[$ProfileIndex]; $node.Validate(); $protocol = $node.Protocol
        } finally { [Array]::Clear($plain); $profiles = $null }
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
        try { $listener.Start(); $proxyPort = $listener.LocalEndpoint.Port } finally { $listener.Stop() }
        $templatePath = Join-Path $installation 'runtime\client-tun.json'
        $template = if (Test-Path -LiteralPath $templatePath) {
            [Text.Json.Nodes.JsonNode]::Parse([IO.File]::ReadAllText($templatePath)).AsObject()
        } else {
            $t = [VpsVpnApp.Core.ConfigFactory]::Build($node, [VpsVpnApp.Core.ConnectionMode]::Proxy,
                [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)))
            [VpsVpnApp.Core.NetworkTuning]::StripTemplateLocalState($t)
            $t
        }
        $config = [VpsVpnApp.Core.RuntimeConfigBuilder]::Build($template,$node,[VpsVpnApp.Core.ConnectionMode]::Proxy,(Join-Path $folder 'unused.db'))
        [VpsVpnApp.Core.NetworkTuning]::CollapseMuxPools($config)
        $exit = @($config['outbounds'].AsArray() | Where-Object { [string]$_['tag'] -eq 'usa-vps' })
        if ($exit.Count -ne 1 -or [string]$exit[0]['type'] -notin @('vless','hysteria2','tuic')) { throw 'Unexpected node outbound.' }
        $onlyExit = $exit[0].DeepClone()
        if ($Interface) { $onlyExit['inet4_bind_address'] = [Text.Json.Nodes.JsonValue]::Create($Interface) }
        $config['outbounds'] = [Text.Json.Nodes.JsonArray]::new()
        $config['outbounds'].Add($onlyExit)
        $localPassword = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
        $inbound = [Text.Json.Nodes.JsonNode]::Parse('{"type":"mixed","tag":"throughput-local","listen":"127.0.0.1","users":[{"username":"throughput"}]}')
        $inbound['listen_port'] = [Text.Json.Nodes.JsonValue]::Create([int]$proxyPort)
        $inbound['users'][0]['password'] = [Text.Json.Nodes.JsonValue]::Create($localPassword)
        $config['inbounds'] = [Text.Json.Nodes.JsonArray]::new(); $config['inbounds'].Add($inbound)
        $config['route']['rules'] = [Text.Json.Nodes.JsonArray]::new()
        $config['route']['final'] = [Text.Json.Nodes.JsonValue]::Create('usa-vps')
        $config['route']['default_domain_resolver'] = [Text.Json.Nodes.JsonValue]::Create('remote-dns')
        $config['dns'] = [Text.Json.Nodes.JsonNode]::Parse('{"servers":[{"type":"https","tag":"remote-dns","server":"1.1.1.1","server_port":443,"path":"/dns-query","detour":"usa-vps","tls":{"enabled":true,"server_name":"cloudflare-dns.com"}}],"final":"remote-dns","strategy":"ipv4_only","timeout":"2s"}')
        [void]$config.Remove('experimental')
        $config['log'] = [Text.Json.Nodes.JsonNode]::Parse('{"level":"error","timestamp":false}')
        if ($HysteriaTotalMbps -gt 0) {
            if (!$node.IsHysteria2 -or $HysteriaTotalMbps -lt $QuicSessions) { throw 'The bounded bandwidth experiment requires a Hysteria2 node and a positive per-session target.' }
            $memberMbps = [int][math]::Floor($HysteriaTotalMbps / $QuicSessions)
            $config['outbounds'][0]['up_mbps'] = [Text.Json.Nodes.JsonValue]::Create($memberMbps)
            $config['outbounds'][0]['down_mbps'] = [Text.Json.Nodes.JsonValue]::Create($memberMbps)
        }
        if ($QuicSessions -gt 1) {
            if (!$node.UsesQuic) { throw 'Parallel sessions require a QUIC node.' }
            $quicPoolPlan = [VpsVpnApp.Core.QuicPoolPlan]::Create($QuicSessions)
            [VpsVpnApp.Core.QuicPoolConfig]::Apply($config,$quicPoolPlan)
        }
        $configPath = Join-Path $folder 'core.json'
        [VpsVpnApp.Core.SecureFiles]::Write($configPath,$config.ToJsonString())
        $proxyConfig = Join-Path $folder 'curl-private.conf'
        [IO.File]::WriteAllText($proxyConfig,"proxy = `"socks5h://127.0.0.1:$proxyPort`"`nproxy-user = `"throughput:$localPassword`"`nnoproxy = `"`"`n",[Text.UTF8Encoding]::new($false))
        $localPassword = $null
        $corePath = Join-Path $installation 'runtime\sing-box.exe'
        $phase = 'core-check'
        $check = [Diagnostics.Process]::Start((New-ProcessInfo $corePath @('check','-c',$configPath)))
        try {
            $out = $check.StandardOutput.ReadToEndAsync(); $err = $check.StandardError.ReadToEndAsync()
            if (!$check.WaitForExit(8000)) { Stop-CoreProcess $check; throw 'Core configuration check timed out.' }
            [void]$out.GetAwaiter().GetResult(); [void]$err.GetAwaiter().GetResult()
            if ($check.ExitCode -ne 0) { throw 'Core configuration check failed.' }
        } finally { Stop-CoreProcess $check; $check.Dispose() }
        $phase = 'core-start'
        if ($quicPoolPlan) {
            $quicPool = [VpsVpnApp.Core.QuicSessionPool]::new($quicPoolPlan)
            $quicPool.Start()
        }
        $core = [Diagnostics.Process]::Start((New-ProcessInfo $corePath @('run','-c',$configPath)))
        $coreOut = $core.StandardOutput.ReadToEndAsync(); $coreError = $core.StandardError.ReadToEndAsync()
        $ready = [Diagnostics.Stopwatch]::StartNew()
        while ($true) {
            if ($core.HasExited -or $ready.Elapsed.TotalSeconds -gt 8) { throw 'Core did not become ready.' }
            $socket = [Net.Sockets.TcpClient]::new()
            try { $socket.Connect('127.0.0.1',$proxyPort); break }
            catch { Start-Sleep -Milliseconds 50 } finally { $socket.Dispose() }
        }
        $phase = 'exit-verification'
        if ($quicPool) {
            $readyQuicMembers = $quicPool.VerifyMembersAsync($node.Server,[Threading.CancellationToken]::None).GetAwaiter().GetResult()
            if ($readyQuicMembers -ne $QuicSessions) { throw 'Every experimental QUIC member must verify before measurement.' }
        }
        $matching = 0
        foreach ($endpoint in @('https://api.ipify.org','https://checkip.amazonaws.com','https://icanhazip.com')) {
            $address = Invoke-SmallCurl $endpoint
            $parsed = $null
            if ($address -and [Net.IPAddress]::TryParse($address,[ref]$parsed)) {
                if ($address -cne $node.Server) { throw 'Unexpected exit address.' }
                $matching++
            }
            if ($matching -ge 2) { break }
        }
        if ($matching -lt 2) { throw 'Two matching exit checks are required.' }
        $node = $null; $address = $null
    }
    $phase = 'transfer'
    $uploadPath = Join-Path $folder 'upload-zero.bin'
    if ($Direction -eq 'Upload') {
        $upload = [IO.File]::Create($uploadPath)
        try { $upload.SetLength($expectedBytes) } finally { $upload.Dispose() }
    }
    if ($null -ne $plannedTransferStart) {
        $phase = 'transfer-start-gate'
        $gateWait = [Diagnostics.Stopwatch]::StartNew()
        if (($plannedTransferStart-[DateTimeOffset]::UtcNow).TotalSeconds -gt 45) {
            throw 'The transfer gate is beyond the 45-second wait limit.'
        }
        while ($true) {
            $remainingMs = ($plannedTransferStart-[DateTimeOffset]::UtcNow).TotalMilliseconds
            if ($remainingMs -le 0) { break }
            if ($gateWait.Elapsed.TotalSeconds -ge 45) { throw 'The transfer gate wait exceeded 45 seconds.' }
            if ($core -and $core.HasExited) { throw 'The core exited while waiting for the transfer gate.' }
            Start-Sleep -Milliseconds ([int][math]::Max(1,[math]::Min(50,$remainingMs)))
        }
        $actualTransferStart = [DateTimeOffset]::UtcNow
        if (($actualTransferStart-$plannedTransferStart).TotalMilliseconds -gt 500) {
            $actualTransferStart = $null
            throw 'The transfer gate was missed by more than 500 milliseconds.'
        }
    } else { $actualTransferStart = [DateTimeOffset]::UtcNow }
    $phase = 'transfer'
    $coreCpuBefore = if ($core) { $core.TotalProcessorTime.TotalMilliseconds } else { $null }
    $wall = [Diagnostics.Stopwatch]::StartNew()
    for ($streamIndex=0; $streamIndex -lt $Streams; $streamIndex++) {
        $url = $BaseUrl.TrimEnd('/') + $(if ($Direction -eq 'Upload') { '/__up' } else { '/__down?bytes=' + $expectedBytes })
        # The diagnostic VPS receiver accepts only ?bytes=N and sends no-store.
        # Keep the cache-busting nonce for the public Cloudflare endpoint.
        if ($Direction -eq 'Download' -and !$base.IsLoopback) { $url += '&run=' + [Guid]::NewGuid().ToString('N') }
        $metricName = "curl-metric-$streamIndex.json"
        $errorName = "curl-error-$streamIndex.txt"
        $metricPath = Join-Path $folder $metricName
        $errorPath = Join-Path $folder $errorName
        # Precreate under the private directory so both files inherit its ACL.
        [IO.File]::WriteAllText($metricPath,'',[Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText($errorPath,'',[Text.UTF8Encoding]::new($false))
        # If curl cannot open %output{}, it keeps the previous write-out target.
        # Set that target to the private stderr file, never the user's stdout.
        $writeOut = '%{stderr}%output{' + $metricName + '}%{json}'
        $arguments = (Curl-Arguments) + @('--max-time',[string]$MaxSeconds,'--output','NUL',
            '--stderr',$errorName,'--write-out',$writeOut)
        if ($Direction -eq 'Upload') { $arguments += @('--data-binary',('@'+$uploadPath),'--header','Content-Type: application/octet-stream','--header','Expect:') }
        else { $arguments += @('--max-filesize',[string]$expectedBytes) }
        $process = [Diagnostics.Process]::Start((New-ProcessInfo 'curl.exe' ($arguments + @($url)) -NoRedirect))
        $curlProcesses.Add([pscustomobject]@{Process=$process; MetricPath=$metricPath; StartedMs=$wall.Elapsed.TotalMilliseconds; Forced=$false})
    }
    while (@($curlProcesses | Where-Object { !$_.Process.HasExited }).Count -gt 0) {
        if ($wall.Elapsed.TotalSeconds -gt ($MaxSeconds+5)) {
            foreach ($item in $curlProcesses) {
                if (!$item.Process.HasExited) { $item.Forced=$true; $item.Process.Kill(); $item.Process.WaitForExit() }
            }
            break
        }
        Start-Sleep -Milliseconds 20
    }
    $wall.Stop()
    $actualTransferEnd = [DateTimeOffset]::UtcNow
    $cpuMs = if ($core) { [math]::Max(0,$core.TotalProcessorTime.TotalMilliseconds-$coreCpuBefore) } else { $null }
    $details = [Collections.Generic.List[object]]::new()
    [int64]$observed = 0; [int64]$confirmed = 0; $curlCpuMs = 0.0
    foreach ($item in $curlProcesses) {
        $process = $item.Process
        $text = if ([IO.File]::Exists($item.MetricPath)) { [IO.File]::ReadAllText($item.MetricPath) } else { '' }
        $metric = $null; try { $metric = $text | ConvertFrom-Json } catch { }
        $code = if ($item.Forced) { 124 } else { $process.ExitCode }
        $http = if ($metric) { [int]$metric.http_code } else { 0 }
        $bytes = if (!$metric) { [int64]0 } elseif ($Direction -eq 'Upload') { [int64]$metric.size_upload } else { [int64]$metric.size_download }
        $complete = $code -eq 0 -and $http -eq 200 -and $bytes -eq $expectedBytes
        $observed += $bytes
        if ($complete) { $confirmed += $bytes }
        try { $curlCpuMs += $process.TotalProcessorTime.TotalMilliseconds } catch { }
        $details.Add([pscustomobject]@{
            curlExit=$code; http=$http; reportedBytes=$bytes; expectedBytes=$expectedBytes; complete=[bool]$complete
            totalSeconds=$(if($metric){[math]::Round([double]$metric.time_total,4)}else{$null})
            ttfbMs=$(if($metric){[math]::Round([double]$metric.time_starttransfer*1000,2)}else{$null})
        })
    }
    $allComplete = @($details | Where-Object { !$_.complete }).Count -eq 0
    $seconds = [math]::Max(0.0001,$wall.Elapsed.TotalSeconds)
    $report = [ordered]@{
        timeUtc=$actualTransferEnd.ToString('o'); transferStartUtc=$actualTransferStart.ToString('o')
        plannedTransferStartUtc=$(if($null -ne $plannedTransferStart){$plannedTransferStart.ToString('o')}else{$null})
        gateLatenessMs=$(if($null -ne $plannedTransferStart){[math]::Round(($actualTransferStart-$plannedTransferStart).TotalMilliseconds,2)}else{$null})
        connection=$Connection.ToLowerInvariant(); protocol=$protocol; measurementIo='curl-private-files'
        profileIndex=$(if($Connection -eq 'Proxy'){$ProfileIndex}else{$null}); targetLabel=$TargetLabel
        direction=$Direction.ToLowerInvariant(); streams=$Streams; bytesPerStream=$expectedBytes; physicalBind=[bool]$Interface
        quicSessions=$QuicSessions; readyQuicMembers=$readyQuicMembers
        requestedHysteriaTotalMbps=$HysteriaTotalMbps
        actualHysteriaTargetMbps=$(if($HysteriaTotalMbps -gt 0){$memberMbps*$QuicSessions}else{0})
        exitVerified=$(if($Connection -eq 'Proxy'){$true}else{$null}); complete=[bool]$allComplete
        totalExpectedBytes=$expectedBytes*$Streams; reportedBytes=$observed; confirmedBytes=$confirmed
        wallSeconds=[math]::Round($seconds,4)
        aggregateMbps=$(if($allComplete){[math]::Round($confirmed*8/1e6/$seconds,3)}else{$null})
        partialReportedBytes=$(if($allComplete){0}else{$observed}); partialIsAcknowledgedThroughput=$false
        startSkewMs=[math]::Round(($curlProcesses[-1].StartedMs-$curlProcesses[0].StartedMs),2)
        coreCpuMs=$(if($null -ne $cpuMs){[math]::Round($cpuMs,2)}else{$null})
        coreCpuPercentOneLogicalCore=$(if($null -ne $cpuMs){[math]::Round($cpuMs/($seconds*1000)*100,2)}else{$null})
        curlCpuMs=[math]::Round($curlCpuMs,2); requests=$details.ToArray()
    }
} catch {
    $report = [ordered]@{
        timeUtc=[DateTimeOffset]::UtcNow.ToString('o'); connection=$Connection.ToLowerInvariant(); protocol=$protocol
        transferStartUtc=$(if($null -ne $actualTransferStart){$actualTransferStart.ToString('o')}else{$null})
        plannedTransferStartUtc=$(if($null -ne $plannedTransferStart){$plannedTransferStart.ToString('o')}else{$null})
        direction=$Direction.ToLowerInvariant(); streams=$Streams; targetLabel=$TargetLabel
        complete=$false; stage=$phase; errorType=$_.Exception.GetType().Name; aggregateMbps=$null
        measurementIo='curl-private-files'
    }
    if ($phase -eq 'curl-version-check') { $report['requirement']='curl >= 8.3.0 with private-file write-out support is required.' }
} finally {
    if ($quicPool) { $quicPool.Dispose() }
    foreach ($item in $curlProcesses) { try { Stop-CoreProcess $item.Process; $item.Process.Dispose() } catch { } }
    if ($core) {
        try { Stop-CoreProcess $core; [void]$coreOut.GetAwaiter().GetResult(); [void]$coreError.GetAwaiter().GetResult() }
        finally { $core.Dispose() }
    }
    if ($created) {
        try {
            if ([IO.Path]::GetDirectoryName($folder) -cne $parent -or
                [IO.Path]::GetFileName($folder) -notmatch '^PrivateLink-throughput-[a-f0-9]{32}$' -or
                ([IO.File]::GetAttributes($folder) -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe cleanup path.' }
            foreach ($file in [IO.Directory]::EnumerateFiles($folder)) {
                if (([IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe cleanup entry.' }
                [IO.File]::Delete($file)
            }
            [IO.Directory]::Delete($folder,$false)
        } catch { if ($report) { $report['cleanupFailed']=$true; $report['complete']=$false } }
    }
}
try {
    $line = $report | ConvertTo-Json -Depth 8 -Compress
    Write-Output $line
    if ($reportStream) {
        $writer = [IO.StreamWriter]::new($reportStream,[Text.UTF8Encoding]::new($false))
        try { $writer.WriteLine($line); $writer.Flush() } finally { $writer.Dispose(); $reportStream=$null }
    }
} finally { if ($reportStream) { $reportStream.Dispose() } }
if (!$report.complete) { exit 1 }
