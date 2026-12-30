<#
.SYNOPSIS
Checks, without credentials, whether a QUIC (Hysteria2) listener answers on UDP ports.
.DESCRIPTION
Sends one QUIC packet carrying a version number no server supports. A QUIC listener must
answer that with a Version Negotiation packet (RFC 9000, section 6), so a reply shows that
UDP reaches the port in both directions and that a QUIC server is behind it. Nothing is
authenticated and no connection is opened; the listener's password is not involved.

Ports are written like the client's hop ports: "443,20000-20999". Every single port is
tested; of a range, both ends and -Samples random ports in between.

A port with no answer may be closed, filtered on the way, or a Hysteria2 listener that
uses obfuscation (it ignores plain QUIC). Windows PowerShell 5.1 or later.
.EXAMPLE
.\scripts\Test-QuicPort.ps1 -Server 203.0.113.10 -Ports "443,20000-20999"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Server,
    [Parameter(Mandatory)][string]$Ports,
    [ValidateRange(0, 64)][int]$Samples = 4,
    [ValidateRange(200, 10000)][int]$TimeoutMs = 2000,
    [ValidateRange(1, 5)][int]$Attempts = 2
)
$ErrorActionPreference = 'Stop'
$address = [Net.IPAddress]::Parse($Server)

$targets = New-Object System.Collections.Generic.List[int]
foreach ($part in $Ports.Split(',')) {
    $bounds = $part.Trim().Split('-')
    $first = 0; $last = 0
    if ($bounds.Length -gt 2 -or ![int]::TryParse($bounds[0], [ref]$first) -or ![int]::TryParse($bounds[-1], [ref]$last) -or
        $first -lt 1 -or $last -gt 65535 -or $first -gt $last) { throw "Invalid port or range: $part" }
    $chosen = @($first, $last)
    if ($last - $first -gt 1) {
        $inside = @(($first + 1)..($last - 1))
        $chosen += @($inside | Get-Random -Count ([Math]::Min($Samples, $inside.Count)))
    }
    foreach ($port in ($chosen | Sort-Object -Unique)) { if (!$targets.Contains($port)) { $targets.Add($port) } }
}

function Test-Port([int]$Port) {
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $client = [Net.Sockets.UdpClient]::new($address.AddressFamily)
    try {
        $client.Client.ReceiveTimeout = $TimeoutMs
        $client.Connect($address, $Port)
        for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
            # Long header, a reserved version (0x?a?a?a?a), 8-byte connection IDs, padded to the
            # 1200 bytes below which a server need not answer.
            $packet = New-Object byte[] 1200
            $ids = New-Object byte[] 16
            $random.GetBytes($ids)
            $packet[0] = 0xC0
            $packet[1] = 0x1A; $packet[2] = 0x2A; $packet[3] = 0x3A; $packet[4] = 0x4A
            $packet[5] = 8; [Array]::Copy($ids, 0, $packet, 6, 8)
            $packet[14] = 8; [Array]::Copy($ids, 8, $packet, 15, 8)
            $timer = [Diagnostics.Stopwatch]::StartNew()
            [void]$client.Send($packet, $packet.Length)
            try {
                $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
                $reply = $client.Receive([ref]$remote)
                $ms = $timer.ElapsedMilliseconds
                # Version Negotiation: version 0, and our source ID comes back as the destination ID.
                $negotiation = $reply.Length -ge 23 -and ($reply[0] -band 0x80) -and
                    $reply[1] -eq 0 -and $reply[2] -eq 0 -and $reply[3] -eq 0 -and $reply[4] -eq 0 -and $reply[5] -eq 8
                if ($negotiation) { for ($i = 0; $i -lt 8; $i++) { if ($reply[6 + $i] -ne $ids[8 + $i]) { $negotiation = $false } } }
                if ($negotiation) { return [pscustomobject]@{ Port = $Port; Quic = $true; Ms = $ms; Attempt = $attempt; Note = '' } }
                return [pscustomobject]@{ Port = $Port; Quic = $false; Ms = $ms; Attempt = $attempt; Note = 'answered, but not QUIC' }
            } catch [Net.Sockets.SocketException] {
                $note = if ($_.Exception.SocketErrorCode -eq 'ConnectionReset') { 'port closed (ICMP unreachable)' } else { 'no answer' }
                if ($attempt -eq $Attempts) { return [pscustomobject]@{ Port = $Port; Quic = $false; Ms = $null; Attempt = $attempt; Note = $note } }
            }
        }
    } finally { $client.Dispose(); $random.Dispose() }
}

$results = @(foreach ($port in $targets) { Test-Port $port })
$results | Format-Table Port, Quic, Ms, Attempt, Note -AutoSize | Out-String | Write-Output
$failed = @($results | Where-Object { !$_.Quic })
Write-Output ("{0}/{1} UDP ports answered as QUIC on {2}" -f ($results.Count - $failed.Count), $results.Count, $Server)
if ($failed.Count) { exit 1 }
