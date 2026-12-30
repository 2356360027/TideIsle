<#
.SYNOPSIS
Builds PrivateLink in Release mode and copies the app + runtime into an installation folder.
.DESCRIPTION
Preserves existing data/ (profiles.dpapi, logs, WebRTC policy backup) and refuses to overwrite
while TideIsle.exe in the target folder is still running. Works on Windows PowerShell 5.1+.
.EXAMPLE
.\scripts\Build-App.ps1
.EXAMPLE
.\scripts\Build-App.ps1 -Destination .\app -CreateDesktopShortcut
#>
[CmdletBinding()]
param(
    [string]$Destination,
    [switch]$CreateDesktopShortcut
)
$ErrorActionPreference = 'Stop'

$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$targetDir = if ($Destination) { [IO.Path]::GetFullPath($Destination) } else { Join-Path $projectRoot 'app' }
$builtDir = Join-Path $projectRoot 'bin\Release\net8.0-windows'
$appFiles = @('TideIsle.exe', 'PrivateLink.dll', 'PrivateLink.pdb',
    'PrivateLink.deps.json', 'PrivateLink.runtimeconfig.json', 'PrivateLink.ico',
    'Renci.SshNet.dll','BouncyCastle.Cryptography.dll',
    'Microsoft.Extensions.Logging.Abstractions.dll','Microsoft.Extensions.DependencyInjection.Abstractions.dll')

function Assert-ClientStopped {
    if (Test-Path -LiteralPath (Join-Path $targetDir 'PrivateLink.exe')) { throw 'Choose a new directory for TideIsle.' }
    if (!(Test-Path -LiteralPath (Join-Path $targetDir 'TideIsle.exe'))) { return }
    $running = Get-CimInstance Win32_Process | Where-Object {
        $_.Name -in @('TideIsle.exe', 'sing-box.exe') -and
        (!$_.ExecutablePath -or $_.ExecutablePath.StartsWith($targetDir + '\', [StringComparison]::OrdinalIgnoreCase))
    }
    if ($running) {
        throw '请先断开并从系统托盘退出 PrivateLink（管理员进程路径可能不可读）；脚本不会强制结束进程。'
    }
}

Assert-ClientStopped

$preserved = @{}
$dataDir = Join-Path $targetDir 'data'
if (Test-Path -LiteralPath $dataDir) {
    Get-ChildItem -LiteralPath $dataDir -Recurse -File | ForEach-Object {
        $preserved[$_.FullName] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    }
}

& dotnet build (Join-Path $projectRoot 'VpsVpnApp.csproj') -c Release
if ($LASTEXITCODE -ne 0) { throw 'dotnet build 失败。' }

$single = Join-Path $projectRoot 'bin\next-publish'
& dotnet publish (Join-Path $projectRoot 'VpsVpnApp.csproj') -c Release -r win-x64 --self-contained true -p:DebugType=None -p:DebugSymbols=false -p:EnableSourceLink=false -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o $single
if ($LASTEXITCODE -ne 0) { throw 'Single-file publish failed.' }

Assert-ClientStopped
$null = New-Item -ItemType Directory -Path $targetDir, (Join-Path $targetDir 'runtime') -Force

foreach ($name in $appFiles) {
    $srcFile = if ($name -eq 'TideIsle.exe') { Join-Path $single 'PrivateLink.exe' } else { Join-Path $builtDir $name }
    if (!(Test-Path -LiteralPath $srcFile)) { throw "缺少构建产物：$name" }
    $dstFile = Join-Path $targetDir $name
    Copy-Item -LiteralPath $srcFile -Destination $dstFile -Force
    if ((Get-FileHash -LiteralPath $srcFile -Algorithm SHA256).Hash -ne
        (Get-FileHash -LiteralPath $dstFile -Algorithm SHA256).Hash) {
        throw "文件校验失败：$name"
    }
}

$runtimeSrc = Join-Path $projectRoot 'runtime'
$runtimeDst = Join-Path $targetDir 'runtime'
foreach ($bin in @('sing-box.exe', 'wintun.dll')) {
    $s = Join-Path $runtimeSrc $bin
    $d = Join-Path $runtimeDst $bin
    if (Test-Path -LiteralPath $s) {
        Copy-Item -LiteralPath $s -Destination $d -Force
    } elseif (!(Test-Path -LiteralPath $d)) {
        Write-Warning "未找到 runtime\$bin，请运行 .\scripts\Download-Runtime.ps1 下载官方运行核心。"
    }
}

foreach ($path in $preserved.Keys) {
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $preserved[$path]) {
        throw "已有数据文件发生意外变动：$path"
    }
}

if ($CreateDesktopShortcut) {
    $desktop = [Environment]::GetFolderPath('Desktop')
    $lnkPath = Join-Path $desktop 'TideIsle 1.0.lnk'
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($lnkPath)
    $shortcut.TargetPath = Join-Path $targetDir 'TideIsle.exe'
    $shortcut.WorkingDirectory = $targetDir
    $shortcut.IconLocation = Join-Path $targetDir 'PrivateLink.ico'
    $shortcut.Description = 'TideIsle'
    $shortcut.Save()
    Write-Output "PASS Desktop shortcut created: $lnkPath"
}

Write-Output "PASS TideIsle built and installed to: $targetDir"


