param(
    [string]$OutputDirectory,
    [string]$SourceDirectory
)
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$installation = if ($SourceDirectory) { [IO.Path]::GetFullPath($SourceDirectory) } else { Join-Path $projectRoot 'app' }
if (!$OutputDirectory) { $OutputDirectory = Join-Path $projectRoot ('dist\friend-' + (Get-Date -Format 'yyyyMMdd-HHmmss')) }
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $OutputDirectory) { throw 'Output directory already exists; choose a new directory.' }

# Keep credentials in an ignored, access-restricted staging directory. Only four
# explicit resources enter the EXE; no owner data, logs, DNS cache or SSH secrets.
& dotnet build (Join-Path $projectRoot 'VpsVpnApp.csproj') -c Release -p:UseAppHost=false "-p:OutputPath=$(Join-Path $projectRoot 'bin\friend-tools\')"
if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }
[void][Reflection.Assembly]::LoadFrom((Join-Path $projectRoot 'bin\friend-tools\PrivateLink.dll'))
$payload = Join-Path $projectRoot ('work\friend-payload-' + [Guid]::NewGuid().ToString('N'))
[VpsVpnApp.Core.SecureFiles]::EnsureDirectory($payload)
$protected = @{}
foreach ($path in @('PrivateLink.exe','PrivateLink.dll','PrivateLink.pdb','runtime\sing-box.exe','runtime\wintun.dll','runtime\client-tun.json','data\profiles.dpapi')) {
    $full = Join-Path $installation $path
    if (Test-Path -LiteralPath $full) { $protected[$full] = (Get-FileHash -LiteralPath $full).Hash }
}
try {
    $catalog = Join-Path $installation 'data\profiles.dpapi'
    if (Test-Path -LiteralPath $catalog) {
        $bytes = [VpsVpnApp.Core.SecureFiles]::Crypt([IO.File]::ReadAllBytes($catalog), $false)
        $nodes = [Text.Json.JsonSerializer]::Deserialize([Text.Encoding]::UTF8.GetString($bytes), [VpsVpnApp.Core.NodeProfile[]])
        if (!$nodes -or $nodes.Count -eq 0) { throw 'No saved nodes available.' }
        $node = $nodes[0]
        # A multiplex profile connects only through its multiplex port. The same node's Vision
        # profile tries that port first and falls back to its own (TransportCandidatesAsync),
        # so bundle it when the list has one.
        if ($node.Multiplex) {
            $first = $node
            $vision = @($nodes | Where-Object {
                $mux = [VpsVpnApp.Core.NetworkTuning]::PreferMultiplex($_)
                !$_.Multiplex -and $mux.Port -eq $first.Port -and $mux.Server -ceq $first.Server -and $mux.Uuid -ceq $first.Uuid -and
                    $mux.ServerName -ceq $first.ServerName -and $mux.PublicKey -ceq $first.PublicKey -and $mux.ShortId -ceq $first.ShortId
            })
            if ($vision.Count -gt 0) {
                $node = $vision[0]
                Write-Output "First saved node is multiplex-only; bundling the same node's port $($node.Port) profile, which tries $($first.Port) first and falls back."
            }
        }
    } else {
        $node = [VpsVpnApp.Core.NodeProfile]::ImportSingBox([IO.File]::ReadAllText((Join-Path $installation 'runtime\client-tun.json')))
    }
    $node.Validate()
    # Generate a minimal fresh template, never copy the owner's runtime JSON or API secret.
    $secret = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $template = [VpsVpnApp.Core.ConfigFactory]::Build($node, [VpsVpnApp.Core.ConnectionMode]::Tun, $secret)
    [VpsVpnApp.Core.NetworkTuning]::StripTemplateLocalState($template)
    [VpsVpnApp.Core.SecureFiles]::Write((Join-Path $payload 'client-tun.json'), $template.ToJsonString())
    foreach ($name in @('sing-box.exe','wintun.dll')) {
        Copy-Item -LiteralPath (Join-Path $installation "runtime\$name") -Destination (Join-Path $payload $name)
    }
    Write-Output "Selected existing node: port=$($node.Port), multiplex=$($node.Multiplex); credentials will not be printed."
    & dotnet publish (Join-Path $projectRoot 'VpsVpnApp.csproj') -c Release -r win-x64 --self-contained true `
        -p:FriendPackage=true "-p:FriendPayloadDirectory=$payload" -p:PublishSingleFile=true `
        -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true `
        -p:PublishTrimmed=false -p:DebugType=None -p:DebugSymbols=false -p:UseAppHost=true `
        -p:RuntimeFrameworkVersion=8.0.28 -o $OutputDirectory
    if ($LASTEXITCODE -ne 0) { throw 'Single-file publish failed.' }
    $files = @(Get-ChildItem -LiteralPath $OutputDirectory -Recurse -File)
    if ($files.Count -ne 1 -or $files[0].Name -ne 'PrivateLink.exe') { throw 'Publish did not produce exactly one EXE.' }
    Rename-Item -LiteralPath $files[0].FullName -NewName 'PrivateLink-Friend.exe'
    $exe = Join-Path $OutputDirectory 'PrivateLink-Friend.exe'
    foreach ($path in $protected.Keys) {
        if ((Get-FileHash -LiteralPath $path).Hash -ne $protected[$path]) { throw 'An owner installation file changed during packaging; please review before sharing.' }
    }
    Write-Output "PASS standalone Windows x64 package: $exe"
    Write-Output "Size: $([Math]::Round((Get-Item -LiteralPath $exe).Length / 1MB, 1)) MiB"
    Write-Output "SHA256: $((Get-FileHash -LiteralPath $exe).Hash)"
    Write-Output 'PASS owner program, core, template and encrypted profiles unchanged.'
} finally {
    # Delete only this invocation's three known staging files, never recurse.
    foreach ($name in @('client-tun.json','sing-box.exe','wintun.dll')) {
        $file = Join-Path $payload $name
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
    }
    if (Test-Path -LiteralPath $payload) { Remove-Item -LiteralPath $payload }
}
