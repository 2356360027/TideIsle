# PowerShell 7 for Windows. Run after reviewing the Android SDK license.
$ErrorActionPreference='Stop'
New-Item -ItemType Directory -Force "$PSScriptRoot/../bin" | Out-Null
Push-Location "$PSScriptRoot/../bin"
try{
$ProgressPreference='SilentlyContinue'
foreach($it in @(@('platform-35_r02.zip','0988CACAD01B38A18A47BAC14A0695F246BC76C1B06C0EEB8EB0DC825AB0C8E0','platform'),@('build-tools_r35_windows.zip','5753C679A1B90BCF6FBC9945A2CE39DFB9E74F1DF0831A1E1866AE5B594326F0','tools'))){
 $name=$it[0];if(!(Test-Path $name)){Invoke-WebRequest "https://dl.google.com/android/repository/$name" -OutFile $name -TimeoutSec 240}
 if((Get-FileHash $name -Algorithm SHA256).Hash -ne $it[1]){throw 'Google metadata mismatch'}
 if(!(Test-Path $it[2])){Expand-Archive $name -DestinationPath $it[2]};"Verified $name"
}
$ProgressPreference='SilentlyContinue'
foreach($entry in @(@('https://repo.maven.apache.org/maven2/com/zaneschepke/hevtunnel/1.0.1/hevtunnel-1.0.1.aar','8d0843c73155c0c67ef53e05b1fe0bb3140483763340108f8a599a19eeb34613','hev.zip'),@('https://github.com/SagerNet/sing-box/releases/download/v1.14.12/sing-box-1.14.12-android-arm64.tar.gz','21ecf9dd0530d0498bd1e1d18a348754c5ee94b3cd0cb0c902b6653e97f4a070','android-core-1.14.12.tar.gz'))){
 if(!(Test-Path $entry[2])){Invoke-WebRequest $entry[0] -OutFile $entry[2] -TimeoutSec 230}
 if((Get-FileHash $entry[2]).Hash -ne $entry[1]){throw 'Dependency SHA256 mismatch'}
 "Verified $($entry[2])"
}
if(!(Test-Path hev)){Expand-Archive hev.zip -DestinationPath hev}
tar -xf android-core-1.14.12.tar.gz
if($LASTEXITCODE){throw 'Cannot extract Android core'}
}finally{Pop-Location}
