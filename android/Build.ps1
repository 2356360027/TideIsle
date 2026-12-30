# PowerShell 7. No user SDK or global signing settings are changed.
param([string]$Sdk="$PSScriptRoot/../bin")
$ErrorActionPreference='Stop'
$root=(Resolve-Path $Sdk).Path
$t="$root/tools/android-15"
$api="$root/platform/android-35/android.jar"
$dir=Join-Path $root ('apk-'+[IO.Path]::GetRandomFileName())
foreach($name in '', 'generated','classes','dex','lib','lib/arm64-v8a'){ New-Item -ItemType Directory -Path (Join-Path $dir $name) |Out-Null }
function Invoke-CheckedBuild([string]$Name,[string[]]$Options){
    & $Name @Options
    if($LASTEXITCODE){throw "Build step failed: $Name"}
}
Invoke-CheckedBuild "$t/aapt2.exe" @('compile','--dir',"$PSScriptRoot/res",'-o',"$dir/res.zip")
Invoke-CheckedBuild "$t/aapt2.exe" @('link','-o',"$dir/unsigned.apk",'-A',"$PSScriptRoot/assets",'--manifest',"$PSScriptRoot/AndroidManifest.xml",'-I',$api,'--java',"$dir/generated","$dir/res.zip")
$files=@(Get-ChildItem "$PSScriptRoot/src","$dir/generated" -Filter *.java -Recurse|ForEach-Object FullName)
Invoke-CheckedBuild javac (@('-encoding','UTF-8','-g:none','--release','8','-Xlint:-options','-classpath',$api,'-d',"$dir/classes")+$files)
$classes=@(Get-ChildItem "$dir/classes" -Filter *.class -Recurse|ForEach-Object FullName)
Invoke-CheckedBuild java (@('-cp',"$t/lib/d8.jar",'com.android.tools.r8.D8','--release','--min-api','29','--lib',$api,'--output',"$dir/dex")+$classes)
Copy-Item "$root/sing-box-1.14.12-android-arm64/sing-box" "$dir/lib/arm64-v8a/libtidecore.so"
Copy-Item "$root/hev/jni/arm64-v8a/libhev-socks5-tunnel.so" "$dir/lib/arm64-v8a"
$zip=[IO.Compression.ZipFile]::Open("$dir/unsigned.apk",'Update')
try{
    foreach($file in 'classes.dex','lib/arm64-v8a/libtidecore.so','lib/arm64-v8a/libhev-socks5-tunnel.so'){
        $path=if($file -eq 'classes.dex'){"$dir/dex/$file"}else{"$dir/$file"}
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$path,$file,[IO.Compression.CompressionLevel]::Optimal)
    }
}finally{$zip.Dispose()}
Invoke-CheckedBuild "$t/zipalign.exe" @('-P','16','-f','4',"$dir/unsigned.apk","$dir/aligned.apk")
$cert="$root/tide-beta.p12"
$sealed="$root/tide-beta.dpapi"
try{
    if(!(Test-Path $cert)){
        $env:TIDE_BUILD_PASS=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
        $protected=ConvertTo-SecureString $env:TIDE_BUILD_PASS -AsPlainText -Force
        ConvertFrom-SecureString $protected|Set-Content $sealed
        Invoke-CheckedBuild keytool @('-genkeypair','-storetype','PKCS12','-keystore',$cert,'-storepass:env','TIDE_BUILD_PASS','-keyalg','RSA','-keysize','3072','-alias','beta','-validity','7300','-dname','CN=TideIsle Android Beta')
    }else{
        $env:TIDE_BUILD_PASS=[Net.NetworkCredential]::new('',(ConvertTo-SecureString (Get-Content $sealed))).Password
    }
    $apk="$root/TideIsle-1.4.0-beta2-arm64.apk"
    Invoke-CheckedBuild java @('-jar',"$t/lib/apksigner.jar",'sign','--ks',$cert,'--ks-pass','env:TIDE_BUILD_PASS','--v4-signing-enabled','false','--out',$apk,"$dir/aligned.apk")
    Invoke-CheckedBuild java @('-jar',"$t/lib/apksigner.jar",'verify','--verbose',$apk)
    (Get-FileHash $apk).Hash
}finally{$env:TIDE_BUILD_PASS=$null}
