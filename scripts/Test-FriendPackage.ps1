param([Parameter(Mandatory)][string]$Exe, [switch]$Network)
$ErrorActionPreference = 'Stop'

# Generated VLESS configs may use a selector; QUIC keeps usa-vps as its
# authenticated native outbound even when local parallel-session routes exist.
function Get-ProtectedPrimary($Config) {
    if ($Config.route.final -ne 'usa-vps') { throw 'Unexpected final route.' }
    $exits = @($Config.outbounds | Where-Object { $_.tag -eq 'usa-vps' })
    if ($exits.Count -ne 1) { throw 'Expected exactly one primary outbound.' }
    $primary = $exits[0]
    $members = @($primary)
    if ($primary.type -eq 'selector') {
        $tags = @($primary.outbounds)
        if ($tags.Count -lt 1 -or @($tags | Select-Object -Unique).Count -ne $tags.Count -or
            $primary.default -notin $tags) { throw 'Invalid primary selector.' }
        $members = @(foreach ($tag in $tags) {
            $found = @($Config.outbounds | Where-Object { $_.tag -eq $tag })
            if ($found.Count -ne 1) { throw 'Missing or ambiguous selector member.' }
            $found[0]
        })
        $primary = @($members | Where-Object { $_.tag -eq $exits[0].default })[0]
    }
    foreach ($member in $members) {
        if ($member.type -notin @('vless', 'hysteria2', 'tuic') -or !$member.tls.enabled -or
            $member.tls.insecure -or $member.detour) { throw 'Native TLS transport protection missing.' }
        $address = $null
        if (![Net.IPAddress]::TryParse([string]$member.server, [ref]$address) -or
            $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw 'Expected an IPv4 VPS endpoint.' }
        if ($member.type -eq 'vless') {
            if (!$member.tls.reality.enabled -or !$member.tls.reality.public_key -or !$member.uuid) {
                throw 'REALITY transport protection missing.'
            }
        } else {
            $pin = [string]$member.tls.certificate_public_key_sha256
            if ($pin) {
                try { $validPin = [Convert]::FromBase64String($pin).Length -eq 32 } catch { $validPin = $false }
                if (!$validPin) { throw 'Invalid TLS certificate public-key pin.' }
            } elseif ([Uri]::CheckHostName([string]$member.tls.server_name) -ne [UriHostNameType]::Dns) {
                throw 'QUIC transport needs a valid certificate name or public-key pin.'
            }
            if (!$member.password -or ($member.type -eq 'tuic' -and !$member.uuid)) { throw 'QUIC authentication missing.' }
        }
        foreach ($field in @('type', 'server', 'server_port', 'uuid', 'password')) {
            if ([string]$member.$field -cne [string]$primary.$field) { throw 'Selector members do not share the authenticated endpoint.' }
        }
        if (($member.tls | ConvertTo-Json -Depth 20 -Compress) -cne ($primary.tls | ConvertTo-Json -Depth 20 -Compress)) {
            throw 'Selector members do not share TLS protection.'
        }
    }
    return $primary
}

$Exe = (Resolve-Path -LiteralPath $Exe).Path
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$isolated = Join-Path $projectRoot ('work\friend-check-' + [Guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $isolated)
$isolatedExe = Join-Path $isolated 'PrivateLink 朋友版.exe'
Copy-Item -LiteralPath $Exe -Destination $isolatedExe
if ((Get-FileHash -LiteralPath $Exe).Hash -ne (Get-FileHash -LiteralPath $isolatedExe).Hash) { throw 'Copy hash mismatch.' }

# Start only the copied EXE, with no companion files and an invalid .NET root.
$info = [Diagnostics.ProcessStartInfo]::new($isolatedExe)
$info.WorkingDirectory = $isolated
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $true
$info.ArgumentList.Add('--package-self-test')
$info.Environment['DOTNET_ROOT'] = Join-Path $isolated 'no-dotnet-installed'
$info.Environment['DOTNET_ROOT_X64'] = $info.Environment['DOTNET_ROOT']
$info.Environment['DOTNET_MULTILEVEL_LOOKUP'] = '0'
$info.Environment['COREHOST_TRACE'] = '1'
$check = [Diagnostics.Process]::Start($info)
$stdout = $check.StandardOutput.ReadToEndAsync()
$stderr = $check.StandardError.ReadToEndAsync()
try {
    if (!$check.WaitForExit(45000)) { $check.Kill($true); throw 'Package diagnostic timed out.' }
    $output = $stdout.GetAwaiter().GetResult()
    $hostTrace = $stderr.GetAwaiter().GetResult()
    if ($check.ExitCode -ne 0) { throw 'Package diagnostic failed; no credentials were printed.' }
    if ($hostTrace -notmatch 'Executing as a self-contained app') { throw 'Host did not confirm self-contained execution.' }
    Write-Output 'PASS copied EXE starts alone from a path with spaces/Chinese; host trace confirms self-contained execution.'
    Write-Output $output.Trim()
} finally { $check.Dispose() }

$folderLine = @($output -split '\r?\n' | Where-Object { $_.StartsWith('Package test directory: ') })
if ($folderLine.Count -ne 1) { throw 'Diagnostic folder missing.' }
$folder = $folderLine[0].Substring('Package test directory: '.Length)
$allowedParent = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'PrivateLink-Friend'
if ((Split-Path -Parent $folder) -ne $allowedParent -or (Split-Path -Leaf $folder) -notmatch '^self-test-[a-f0-9]{32}$') { throw 'Unexpected diagnostic folder.' }
$data = Join-Path $folder 'data'
$tun = Get-Content -LiteralPath (Join-Path $data 'runtime-tun.json') -Raw | ConvertFrom-Json
$primary = Get-ProtectedPrimary $tun
$template = Get-Content -LiteralPath (Join-Path $folder 'runtime\client-tun.json') -Raw | ConvertFrom-Json
$bundledPrimary = Get-ProtectedPrimary $template
foreach ($field in @('type', 'server', 'server_port', 'uuid', 'password')) {
    if ([string]$primary.$field -cne [string]$bundledPrimary.$field) { throw 'Generated transport differs from the bundled node.' }
}
if (($primary.tls | ConvertTo-Json -Depth 20 -Compress) -cne ($bundledPrimary.tls | ConvertTo-Json -Depth 20 -Compress)) {
    throw 'Generated TLS protection differs from the bundled node.'
}
if (@($tun.inbounds | Where-Object { $_.type -eq 'tun' }).Count -ne 1) { throw 'TUN missing.' }
if (!(Test-Path -LiteralPath (Join-Path $data 'profiles.dpapi'))) { throw 'Fresh local encrypted profile was not created.' }
if ($template.experimental.clash_api) { throw 'Owner API configuration must not be bundled.' }
Write-Output "PASS fresh local DPAPI profile, protected $($primary.type) transport, TUN route and clean template."

if ($Network) {
    # Independent loopback proxy only: never creates TUN, edits the system proxy,
    # stops another core, or writes to the owner's installed runtime/data.
    $config = Get-Content -LiteralPath (Join-Path $data 'runtime-proxy.json') -Raw | ConvertFrom-Json
    $networkPrimary = Get-ProtectedPrimary $config
    foreach ($field in @('type', 'server', 'server_port', 'uuid', 'password')) {
        if ([string]$networkPrimary.$field -cne [string]$primary.$field) { throw 'Proxy transport differs from the bundled node.' }
    }
    if (($networkPrimary.tls | ConvertTo-Json -Depth 20 -Compress) -cne ($primary.tls | ConvertTo-Json -Depth 20 -Compress)) {
        throw 'Proxy TLS protection differs from the bundled node.'
    }
    # Test the actual native transport without requiring the GUI-owned QUIC
    # dispatcher or mux control service, and without starting any extra listener.
    $networkPrimary.tag = 'usa-vps'
    $config.outbounds = @($networkPrimary)
    $config.route.rules = @([pscustomobject]@{ port = 53; action = 'hijack-dns' })
    $config.experimental.PSObject.Properties.Remove('clash_api')
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    $listener.Stop()
    $config.inbounds = @([pscustomobject]@{ type = 'mixed'; tag = 'package-probe'; listen = '127.0.0.1'; listen_port = $port })
    $configPath = Join-Path $data 'network-probe.json'
    $config | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $configPath -Encoding utf8NoBOM
    $coreInfo = [Diagnostics.ProcessStartInfo]::new((Join-Path $folder 'runtime\sing-box.exe'))
    $coreInfo.WorkingDirectory = Join-Path $folder 'runtime'
    $coreInfo.UseShellExecute = $false
    $coreInfo.CreateNoWindow = $true
    $coreInfo.RedirectStandardError = $true
    foreach ($arg in @('run','-c',$configPath)) { $coreInfo.ArgumentList.Add($arg) }
    $core = [Diagnostics.Process]::Start($coreInfo)
    $coreError = $core.StandardError.ReadToEndAsync()
    $http = $null
    try {
        $deadline = [Diagnostics.Stopwatch]::StartNew()
        while ($true) {
            if ($core.HasExited) { throw 'Isolated core exited early.' }
            $socket = [Net.Sockets.TcpClient]::new()
            try { $socket.Connect('127.0.0.1', $port); break }
            catch { if ($deadline.Elapsed.TotalSeconds -gt 8) { throw 'Isolated core startup timeout.' }; Start-Sleep -Milliseconds 100 }
            finally { $socket.Dispose() }
        }
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.Proxy = [Net.WebProxy]::new("http://127.0.0.1:$port")
        $handler.UseProxy = $true
        $http = [Net.Http.HttpClient]::new($handler)
        $http.Timeout = [TimeSpan]::FromSeconds(12)
        $successCount = 0
        foreach ($url in @('https://api.ipify.org','https://checkip.amazonaws.com','https://icanhazip.com')) {
            try {
                $exitIp = $http.GetStringAsync($url).GetAwaiter().GetResult().Trim()
            } catch { continue }
            $address = $null
            if (![Net.IPAddress]::TryParse($exitIp, [ref]$address)) { continue }
            if ($address.ToString() -ne $primary.server) { throw 'Packaged node returned an unexpected valid exit IP.' }
            $successCount++
        }
        if ($successCount -lt 2) { throw 'Packaged node needs matching VPS exit checks from at least two HTTPS services.' }
        Write-Output 'PASS packaged native node connects; at least two HTTPS services confirm the VPS exit, with no mismatched valid IP; no system network settings changed.'
    } finally {
        if ($http) { $http.Dispose() }
        if (!$core.HasExited) { $core.Kill($true); $core.WaitForExit() }
        [void]$coreError.GetAwaiter().GetResult()
        $core.Dispose()
    }
}
Write-Output 'PASS friend package verification complete.'
