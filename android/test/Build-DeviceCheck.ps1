$ErrorActionPreference='Stop'
$android=Split-Path $PSScriptRoot -Parent
$root=(Resolve-Path "$android/../bin").Path
$dir=Join-Path $root ('device-'+[IO.Path]::GetRandomFileName())
New-Item -ItemType Directory $dir,"$dir/assets"|Out-Null
Copy-Item "$android/src","$android/res" $dir -Recurse
Copy-Item "$PSScriptRoot/DeviceCheck.java" "$dir/src"
Copy-Item "$android/assets/*.srs" "$dir/assets"
Copy-Item "$root/mock.code","$root/mock.tide" "$dir/assets"
'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app.tideisle.offline" android:versionCode="1">
 <uses-sdk android:minSdkVersion="29" android:targetSdkVersion="35"/>
 <application android:label="汐屿离线自测" android:extractNativeLibs="true" android:allowBackup="false" android:theme="@android:style/Theme.Material.Light.NoActionBar">
 <activity android:name="app.tideisle.android.Home" android:exported="false"/>
 </application>
 <instrumentation android:name="app.tideisle.android.DeviceCheck" android:targetPackage="app.tideisle.offline"/>
</manifest>' |Set-Content "$dir/AndroidManifest.xml"
(Get-Content "$android/Build.ps1" -Raw).Replace("'--manifest'", "'--custom-package','app.tideisle.android','--manifest'").Replace('TideIsle-1.4.0-beta2-arm64.apk','offline-device-check.apk')|Set-Content "$dir/build.ps1"
& "$dir/build.ps1" -Sdk $root
