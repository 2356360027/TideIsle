[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if (Get-Process -Name PrivateLink -ErrorAction SilentlyContinue) {
    throw '请先从系统托盘退出新旧两版 PrivateLink。本脚本不会停止进程。'
}
$root = Split-Path $PSScriptRoot -Parent
$old = Join-Path (Split-Path $root -Parent) 'PrivateLink-Source-Share\app\data\profiles.dpapi'
$data = Join-Path $root 'app\data'
$target = Join-Path $data 'profiles.dpapi'
if (!(Test-Path -LiteralPath $old -PathType Leaf)) { throw '未在同级原版目录找到加密节点文件。' }
if (Test-Path -LiteralPath $target) { throw '新版已有节点文件，已停止以防覆盖。' }
if (!(Test-Path -LiteralPath $data)) { New-Item -ItemType Directory -Path $data | Out-Null }
if ((Get-Item -LiteralPath $data).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw '请使用普通数据目录。' }
[IO.File]::Copy($old,$target,$false)
if ((Get-FileHash -LiteralPath $old).Hash -ne (Get-FileHash -LiteralPath $target).Hash) { throw '文件校验失败，请勿启动新版。' }
Write-Output '已复制加密节点并校验一致。请使用同一 Windows 帐户启动新版。'
