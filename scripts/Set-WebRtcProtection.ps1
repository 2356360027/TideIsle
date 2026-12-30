param(
    [switch]$Restore,
    [string]$AppDirectory
)
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 cannot load the app's .NET 8 assembly.
if ($PSVersionTable.PSEdition -ne 'Core') {
    $modernShell = Get-Command pwsh.exe -ErrorAction SilentlyContinue
    if (!$modernShell) { throw '此脚本需要 PowerShell 7.4 或以上版本，请安装后在管理员 pwsh 中运行。' }
    $forwardArguments = @('-NoProfile', '-File', $PSCommandPath)
    if ($Restore) { $forwardArguments += '-Restore' }
    if ($AppDirectory) { $forwardArguments += @('-AppDirectory', $AppDirectory) }
    & $modernShell.Source @forwardArguments
    if ($LASTEXITCODE -ne 0) { throw 'PowerShell 7 中的 WebRTC 策略操作失败，请查看以上错误。' }
    return
}
if ([Environment]::Version.Major -lt 8) { throw '请使用 PowerShell 7.4 或以上版本，以加载 .NET 8 程序集。' }
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$library = Join-Path $projectRoot 'bin\Release\net8.0-windows\PrivateLink.dll'
$installDir = if ($AppDirectory) { [IO.Path]::GetFullPath($AppDirectory) } else { Join-Path $projectRoot 'app' }
$backup = Join-Path $installDir 'data\edge-webrtc-policy-backup.json'

# This applies the fix to the existing browser while the installed VPN keeps running.
# Build in the regular output directory; never overwrite the running installation.
& dotnet build (Join-Path $projectRoot 'VpsVpnApp.csproj') -c Release
if ($LASTEXITCODE -ne 0) { throw '构建失败，未修改浏览器策略。' }
[void][Reflection.Assembly]::LoadFrom($library)
if ($Restore) {
    if (![VpsVpnApp.Core.BrowserWebRtcProtection]::RestoreEdgePolicy($backup)) {
        throw '没有可恢复的备份，或策略已被手动修改；未覆盖当前设置。'
    }
    Write-Output '已恢复原 Edge WebRTC 策略；重新打开网页后生效。'
} else {
    $result = [VpsVpnApp.Core.BrowserWebRtcProtection]::EnsureEdgePolicy($backup)
    Write-Output $result.Message
}
