<#
.SYNOPSIS
Downloads (or extracts from local archives) and SHA-256 verifies official sing-box 1.14.0
and Wintun 0.14.1 into the runtime directory for Windows x64.
.DESCRIPTION
Works on Windows PowerShell 5.1 and PowerShell 7+. If GitHub is slow or blocked before
the VPN is running, you can download both official zips on your VPS, scp them to Windows,
and pass -SingBoxZip and -WintunZip to this script for SHA-256 verified extraction.
.EXAMPLE
.\scripts\Download-Runtime.ps1
.EXAMPLE
.\scripts\Download-Runtime.ps1 -SingBoxZip .\tmp\sing-box-1.14.0-windows-amd64.zip -WintunZip .\tmp\wintun-0.14.1.zip
#>
[CmdletBinding()]
param(
    [string]$Destination,
    [string]$SingBoxZip,
    [string]$WintunZip,
    [string]$Proxy
)
$ErrorActionPreference = 'Stop'

$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$targetDir = if ($Destination) { [IO.Path]::GetFullPath($Destination) } else { Join-Path $projectRoot 'runtime' }

$singBoxVersion = '1.14.0'
$singBoxUrl = "https://github.com/SagerNet/sing-box/releases/download/v$singBoxVersion/sing-box-$singBoxVersion-windows-amd64.zip"
$singBoxExpectedSha256 = 'AAD0EDE010EAFA7B277E520464F3A66FDE820103D737EFF739F40F3CC9451DCC'

$wintunUrl = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
$wintunExpectedSha256 = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'

function Test-HashMatch([string]$Path, [string]$Expected) {
    if (!(Test-Path -LiteralPath $Path)) { return $false }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant() -eq $Expected.ToUpperInvariant()
}

function Invoke-DownloadFile([string]$Url, [string]$OutFile) {
    $curlArgs = @('--fail', '--location', '--silent', '--show-error', '--connect-timeout', '15', '--max-time', '180', '--output', $OutFile)
    if ($Proxy) { $curlArgs += @('--proxy', $Proxy) }
    $curlArgs += $Url
    & curl.exe @curlArgs
    if ($LASTEXITCODE -ne 0) {
        throw "下载失败：$Url（curl 退出码 $LASTEXITCODE）。若本机无法直连 GitHub，可先在 VPS 上下载该压缩包后 scp 到本机，再使用 -SingBoxZip / -WintunZip 参数。"
    }
}

$null = New-Item -ItemType Directory -Path $targetDir -Force
$singBoxOut = Join-Path $targetDir 'sing-box.exe'
$wintunOut = Join-Path $targetDir 'wintun.dll'

$needSingBox = !(Test-HashMatch $singBoxOut $singBoxExpectedSha256)
$needWintun = !(Test-HashMatch $wintunOut $wintunExpectedSha256)

if (!$needSingBox -and !$needWintun) {
    Write-Output "PASS runtime files already present and SHA-256 verified in $targetDir"
    return
}

$tempDir = Join-Path ([IO.Path]::GetTempPath()) ('PrivateLink-runtime-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $tempDir -Force
try {
    if ($needSingBox) {
        $zipPath = if ($SingBoxZip) { [IO.Path]::GetFullPath($SingBoxZip) } else {
            $dl = Join-Path $tempDir 'sing-box.zip'
            Write-Output "Downloading official sing-box $singBoxVersion (windows-amd64)..."
            Invoke-DownloadFile $singBoxUrl $dl
            $dl
        }
        $extractDir = Join-Path $tempDir 'sing-box'
        Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force
        $found = Get-ChildItem -LiteralPath $extractDir -Recurse -File -Filter 'sing-box.exe' | Select-Object -First 1
        if (!$found) { throw 'Archive did not contain sing-box.exe.' }
        if (!(Test-HashMatch $found.FullName $singBoxExpectedSha256)) {
            throw "sing-box.exe SHA-256 校验失败，已拒绝写入！期望：$singBoxExpectedSha256"
        }
        Copy-Item -LiteralPath $found.FullName -Destination $singBoxOut -Force
        Write-Output "PASS verified sing-box.exe -> $singBoxOut"
    } else {
        Write-Output "PASS sing-box.exe already verified."
    }

    if ($needWintun) {
        $zipPath = if ($WintunZip) { [IO.Path]::GetFullPath($WintunZip) } else {
            $dl = Join-Path $tempDir 'wintun.zip'
            Write-Output 'Downloading official Wintun 0.14.1...'
            Invoke-DownloadFile $wintunUrl $dl
            $dl
        }
        $extractDir = Join-Path $tempDir 'wintun'
        Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force
        $found = Join-Path $extractDir 'wintun\bin\amd64\wintun.dll'
        if (!(Test-Path -LiteralPath $found)) { throw 'Archive did not contain wintun\bin\amd64\wintun.dll.' }
        if (!(Test-HashMatch $found $wintunExpectedSha256)) {
            throw "wintun.dll SHA-256 校验失败，已拒绝写入！期望：$wintunExpectedSha256"
        }
        Copy-Item -LiteralPath $found -Destination $wintunOut -Force
        Write-Output "PASS verified wintun.dll -> $wintunOut"
    } else {
        Write-Output "PASS wintun.dll already verified."
    }
} finally {
    if (Test-Path -LiteralPath $tempDir) { Remove-Item -LiteralPath $tempDir -Recurse -Force }
}
