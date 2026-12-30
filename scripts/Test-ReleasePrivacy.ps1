# PowerShell 7, .NET 8 single-file bundle. Do not log suspected private values.
param([Parameter(Mandatory)][string]$Executable)
$ErrorActionPreference='Stop'
$path=(Resolve-Path -LiteralPath $Executable).Path
$bytes=[IO.File]::ReadAllBytes($path)
$latin=[Text.Encoding]::Latin1
$start=$latin.GetString($bytes,0,[Math]::Min($bytes.Length,33554432)).IndexOf(
    $latin.GetString([Convert]::FromHexString('8B1202B96A612038727B930214D7A03213F5B9E6EFAE3318EE3B2DCE24B36AAE')),
    [StringComparison]::Ordinal)
if($start -lt 8){throw 'Unknown single-file header'}
$reader=[IO.BinaryReader]::new([IO.MemoryStream]::new($bytes))
try{
    $reader.BaseStream.Position=[BitConverter]::ToInt64($bytes,$start-8)
    if($reader.ReadInt32() -ne 6){throw 'Unexpected bundle format'}
    $null=$reader.ReadInt32()
    $count=$reader.ReadInt32()
    $null=$reader.ReadString()
    $reader.BaseStream.Position+=40
    $checked=$false
    for($i=0;$i -lt $count;$i++){
        $offset=$reader.ReadInt64()
        $size=$reader.ReadInt64()
        $compressed=$reader.ReadInt64()
        $null=$reader.ReadByte()
        $name=$reader.ReadString()
        if($name -match '(?i)(\.pdb$|\.dpapi$|\.log$|\.pem$|\.key$|client.*\.json$|[\\/](?:data|profiles)[\\/])'){throw 'Disallowed payload'}
        if($name -ne 'PrivateLink.dll'){continue}
        $resume=$reader.BaseStream.Position
        $reader.BaseStream.Position=$offset
        if($compressed){
            $inflater=[IO.Compression.DeflateStream]::new($reader.BaseStream,[IO.Compression.CompressionMode]::Decompress,$true)
            $buf=[IO.MemoryStream]::new()
            try{$inflater.CopyTo($buf); $raw=$buf.ToArray()}finally{$inflater.Dispose();$buf.Dispose()}
        }else{$raw=$reader.ReadBytes($size)}
        $reader.BaseStream.Position=$resume
        if($raw.Length -ne $size){throw 'Incomplete application assembly'}
        $text=$latin.GetString($raw)
        # Only exclude the exact hash-pinned upstream files. Both contain generic path literals.
        # sing-box embeds a copy of Wintun. Process the outer file first.
        $pins=[ordered]@{
            'sing-box.exe'='AAD0EDE010EAFA7B277E520464F3A66FDE820103D737EFF739F40F3CC9451DCC'
            'wintun.dll'='E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
        }
        foreach($file in $pins.Keys){
            $runtime=Join-Path $PSScriptRoot "../runtime/$file"
            if((Get-FileHash -LiteralPath $runtime).Hash -ne $pins[$file]){throw 'Unexpected upstream dependency'}
            $payload=$latin.GetString([IO.File]::ReadAllBytes($runtime))
            $at=$text.IndexOf($payload.Substring(0,2048),[StringComparison]::Ordinal)
            if($at -lt 0 -or [string]::CompareOrdinal($text,$at,$payload,0,$payload.Length) -ne 0){throw 'Expected component not embedded'}
            $text=$text.Remove($at,$payload.Length)
        }
        foreach($prefix in @(':\Users\',':/Users/','\.codex\','/home/','/Users/')){
            foreach($encoding in @([Text.Encoding]::UTF8,[Text.Encoding]::Unicode)){
                if($text.Contains($latin.GetString($encoding.GetBytes($prefix)),[StringComparison]::OrdinalIgnoreCase)){
                    throw 'Private build path found. Publish without debug symbols.'
                }
            }
        }
        $checked=$true
    }
    if(!$checked){throw 'Application assembly missing'}
    Write-Output 'PASS application path scan and bundle filenames'
}finally{$reader.Dispose()}

