# PowerShell 7, Windows x64. Use a fresh output directory for each build.
[CmdletBinding()]
param([string]$App='app',[string]$Output='dist')
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$exe=Get-Item (Join-Path $App 'TideIsle.exe')
if($exe.VersionInfo.FileVersion -ne '1.0.0.0'){throw 'Build TideIsle 1.0.0 first'}
& "$PSScriptRoot/Test-ReleasePrivacy.ps1" -Executable $exe.FullName
$base='TideIsle-1.0.0-win-x64'
$dist=New-Item -ItemType Directory -Path $Output
$pkg=New-Item -ItemType Directory -Path (Join-Path $dist 'portable')
Copy-Item -LiteralPath $exe.FullName,(Join-Path $root '快速开始.txt') -Destination $pkg
foreach($name in 'bouncycastle-license.md','components.txt','dotnet-license.txt','dotnet-notices.txt','ssh-net-license.txt'){
    Copy-Item -LiteralPath (Join-Path $root "notices/$name") -Destination $pkg
}
$zip=Join-Path $dist "$base.zip"
$msi=Join-Path $dist "$base.msi"
& "$PSScriptRoot/Build-Installer.ps1" -Source $pkg.FullName -Output $msi
[IO.Compression.ZipFile]::CreateFromDirectory($pkg.FullName,$zip,[IO.Compression.CompressionLevel]::Fastest,$false)
Get-FileHash $msi,$zip,$exe.FullName | ForEach-Object { $_.Hash+'  '+(Split-Path $_.Path -Leaf) } |
    Set-Content (Join-Path $dist 'SHA256SUMS.txt') -Encoding ascii
