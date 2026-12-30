# Run with PowerShell 7 x64 after Build-App.ps1. No installation takes place.
[CmdletBinding()]
param([string]$Source='bin/portable',[string]$Output='TideIsle-1.0.0-win-x64.msi')
$ErrorActionPreference='Stop'
$root=(Resolve-Path $Source).Path
$dest=[IO.Path]::GetFullPath($Output,$PWD.Path)
if(Test-Path -LiteralPath $dest){throw 'Installer already exists. Choose a fresh output path.'}
$stage=New-Item -ItemType Directory -Path (Join-Path $PWD ('bin/pkg-'+[IO.Path]::GetRandomFileName()))
$names=@('TideIsle.exe','快速开始.txt','bouncycastle-license.md','components.txt','dotnet-license.txt','dotnet-notices.txt','ssh-net-license.txt')
$version='1.0.0'
$app=Get-Item (Join-Path $root $names[0])
if($app.VersionInfo.FileVersion -ne "$version.0"){throw 'Unexpected version'}
$ddf=@('.OPTION EXPLICIT','.Set CabinetNameTemplate=tide.cab','.Set DiskDirectory1=.','.Set MaxDiskSize=0','.Set MaxCabinetSize=0','.Set Cabinet=on','.Set Compress=off')
for($i=0;$i -lt $names.Count;$i++){
    Copy-Item -LiteralPath (Join-Path $root $names[$i]) -Destination (Join-Path $stage "part$i")
    $ddf+="part$i F$i"
}
Push-Location $stage
try{
    $ddf | Set-Content -Encoding ascii disk.ddf
    makecab.exe /F disk.ddf | Out-Null
    if($LASTEXITCODE -or !(Test-Path tide.cab)){throw 'CAB creation failed'}
}finally{Pop-Location}
function Invoke-ComMethod($o,$name,[object[]]$values=@()){
    for($k=0;$k -lt $values.Count;$k++){ $values[$k]=$values[$k].PSObject.BaseObject }
    $o.GetType().InvokeMember($name,'InvokeMethod',$null,$o,$values)
}
function New-Code([string]$tag){
    $bytes=[Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes("TideIsle.brand1.windows.x64.$tag"))
    ([guid]::new([byte[]]$bytes[0..15])).ToString('B').ToUpperInvariant()
}
$installer=New-Object -ComObject WindowsInstaller.Installer
$path=Join-Path $stage 'product.msi'
$db=Invoke-ComMethod $installer OpenDatabase @($path,3)
function Invoke-Sql([string]$sql,$record=$null){
    try{
        $v=Invoke-ComMethod $db OpenView @($sql)
        if($null -eq $record){Invoke-ComMethod $v Execute}else{Invoke-ComMethod $v Execute @($record)}
        Invoke-ComMethod $v Close
    }catch{throw ("MSI statement failed: "+($sql -replace '[{][^}]+[}]','[id]')+" "+$_.Exception.Message)}
}
function New-Table([string]$name,[string]$fields,[string]$key){
    $defs=($fields.Split(',')|ForEach-Object{$item=$_.Trim().Split(' ',2);'['+$item[0]+'] '+$item[1]}) -join ', '
    $sql="CREATE TABLE [$name] ($defs PRIMARY KEY [$key])"
    Invoke-Sql ($sql.Replace('[',[char]96).Replace(']',[char]96))
}
function Add-Row([string]$name,[string]$fields,[object[]]$values){
    $cols=($fields.Split(',')|ForEach-Object{([string][char]96)+$_+[char]96}) -join ','
    $argsSql=($values|ForEach-Object{if($_ -is [string]){"'"+$_.Replace("'","''")+"'"}else{[string]$_}}) -join ','
    Invoke-Sql ("INSERT INTO [$name] ($cols) VALUES ($argsSql)".Replace('[',[char]96).Replace(']',[char]96))
}
# The installer uses only ASCII identifiers and filenames for the database. Keep the localized guide inside the CAB.
New-Table Property 'Property CHAR(72) NOT NULL,Value CHAR(0) NOT NULL LOCALIZABLE' Property
$props=@{ProductName='TideIsle 1.0';ProductCode=(New-Code "product.$version");UpgradeCode=(New-Code 'upgrade');ProductVersion=$version;Manufacturer='TideIsle';ProductLanguage='1033';ARPNOMODIFY='1';ARPCONTACT='TideIsle';ARPURLINFOABOUT='https://github.com/2356360027/PrivateLink-Next';INSTALLLEVEL='1';ARPPRODUCTICON='Tide.ico'}
foreach($key in $props.Keys){Add-Row Property 'Property,Value' @($key,$props[$key])}
New-Table Directory 'Directory CHAR(72) NOT NULL,Directory_Parent CHAR(72),DefaultDir CHAR(255) NOT NULL LOCALIZABLE' Directory
Add-Row Directory 'Directory,DefaultDir' @('TARGETDIR','SourceDir')
Add-Row Directory 'Directory,Directory_Parent,DefaultDir' @('LocalAppDataFolder','TARGETDIR','.')
Add-Row Directory 'Directory,Directory_Parent,DefaultDir' @('ProgramMenuFolder','TARGETDIR','.')
Add-Row Directory 'Directory,Directory_Parent,DefaultDir' @('INSTALLDIR','LocalAppDataFolder','TIDEV1|TideIsle-1')
New-Table Feature 'Feature CHAR(38) NOT NULL,Feature_Parent CHAR(38),Title CHAR(64) LOCALIZABLE,Description CHAR(255) LOCALIZABLE,Display SHORT,Level SHORT NOT NULL,Directory_ CHAR(72),Attributes SHORT NOT NULL' Feature
Add-Row Feature 'Feature,Title,Display,Level,Directory_,Attributes' @('Main','TideIsle',1,1,'INSTALLDIR',0)
New-Table Component 'Component CHAR(72) NOT NULL,ComponentId CHAR(38),Directory_ CHAR(72) NOT NULL,Attributes SHORT NOT NULL,Condition CHAR(255),KeyPath CHAR(72)' Component
New-Table Registry 'Registry CHAR(72) NOT NULL,Root SHORT NOT NULL,Key CHAR(255) NOT NULL LOCALIZABLE,Name CHAR(255) LOCALIZABLE,Value CHAR(0) LOCALIZABLE,Component_ CHAR(72) NOT NULL' Registry
Add-Row Registry 'Registry,Root,Key,Name,Value,Component_' @('Marker',1,'Software\TideIsle\Brand1','Version',$version,'Client')
Add-Row Component 'Component,ComponentId,Directory_,Attributes,KeyPath' @('Client',(New-Code 'client'),'INSTALLDIR',260,'Marker')
Invoke-Sql 'CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)'
Add-Row FeatureComponents 'Feature_,Component_' @('Main','Client')
New-Table File 'File CHAR(72) NOT NULL,Component_ CHAR(72) NOT NULL,FileName CHAR(255) NOT NULL LOCALIZABLE,FileSize LONG NOT NULL,Version CHAR(72),Language CHAR(20),Attributes SHORT,Sequence SHORT NOT NULL' File
for($i=0;$i -lt $names.Count;$i++){
    $name=$names[$i]
    if($i -eq 1){$name='QuickStart.txt'}
    $fn=if($i -eq 0){$name}else{"DOC$i."+[IO.Path]::GetExtension($name).TrimStart('.')+"|$name"}
    $length=[int](Get-Item -LiteralPath (Join-Path $root $names[$i])).Length
    if($i -eq 0){Add-Row File 'File,Component_,FileName,FileSize,Version,Attributes,Sequence' @("F$i",'Client',$fn,$length,"$version.0",512,1)}
    else{Add-Row File 'File,Component_,FileName,FileSize,Attributes,Sequence' @("F$i",'Client',$fn,$length,512,($i+1))}
}
New-Table Media 'DiskId SHORT NOT NULL,LastSequence SHORT NOT NULL,DiskPrompt CHAR(64) LOCALIZABLE,Cabinet CHAR(255),VolumeLabel CHAR(32),Source CHAR(72)' DiskId
Add-Row Media 'DiskId,LastSequence,Cabinet' @(1,$names.Count,'#tide.cab')
New-Table Shortcut 'Shortcut CHAR(72) NOT NULL,Directory_ CHAR(72) NOT NULL,Name CHAR(128) NOT NULL LOCALIZABLE,Component_ CHAR(72) NOT NULL,Target CHAR(72) NOT NULL,Arguments CHAR(255),Description CHAR(255) LOCALIZABLE,Hotkey SHORT,Icon_ CHAR(72),IconIndex SHORT,ShowCmd SHORT,WkDir CHAR(72),DisplayResourceDLL CHAR(255),DisplayResourceId SHORT,DescriptionResourceDLL CHAR(255),DescriptionResourceId SHORT' Shortcut
Invoke-Sql "INSERT INTO ``Shortcut`` (``Shortcut``,``Directory_``,``Name``,``Component_``,``Target``,``WkDir``,``Icon_``,``IconIndex``) VALUES ('StartMenu','ProgramMenuFolder','TIDEV1|TideIsle 1.0','Client','[#F0]','INSTALLDIR','Tide.ico',0)"
New-Table Icon 'Name CHAR(72) NOT NULL,Data OBJECT NOT NULL' Name
function Add-Binary($sql,$file){
    $rec=Invoke-ComMethod $installer CreateRecord @(1)
    Invoke-ComMethod $rec SetStream @(1,$file)
    Invoke-Sql $sql $rec
}
Add-Binary "INSERT INTO ``Icon`` (``Name``,``Data``) VALUES ('Tide.ico',?)" (Resolve-Path "$PSScriptRoot/../PrivateLink.ico").Path
Add-Binary "INSERT INTO ``_Streams`` (``Name``,``Data``) VALUES ('tide.cab',?)" (Join-Path $stage 'tide.cab')
New-Table LaunchCondition 'Condition CHAR(255) NOT NULL,Description CHAR(255) NOT NULL LOCALIZABLE' Condition
Add-Row LaunchCondition 'Condition,Description' @('Installed OR (VersionNT64 AND WindowsBuild >= 9600)','TideIsle requires 64-bit Windows 10 or 11.')
$actions=@{LaunchConditions=100;CostInitialize=800;FileCost=900;CostFinalize=1000;InstallValidate=1400;InstallInitialize=1500;ProcessComponents=1600;UnpublishFeatures=1800;RemoveRegistryValues=2600;RemoveShortcuts=3200;RemoveFiles=3500;InstallFiles=4000;CreateShortcuts=4500;WriteRegistryValues=5000;RegisterUser=6000;RegisterProduct=6100;PublishFeatures=6300;PublishProduct=6400;InstallFinalize=6600}
foreach($table in 'InstallExecuteSequence','InstallUISequence','AdminExecuteSequence','AdminUISequence'){
    New-Table $table 'Action CHAR(72) NOT NULL,Condition CHAR(255),Sequence SHORT' Action
    $seq=switch ($table){
        'InstallExecuteSequence' {$actions}
        'AdminExecuteSequence' {@{CostInitialize=800;FileCost=900;CostFinalize=1000;InstallValidate=1400;InstallInitialize=1500;InstallAdminPackage=3900;InstallFiles=4000;InstallFinalize=6600}}
        default {@{CostInitialize=800;FileCost=900;CostFinalize=1000;ExecuteAction=1300}}
    }
    foreach($key in $seq.Keys){Add-Row $table 'Action,Sequence' @($key,$seq[$key])}
}
$summary=$db.GetType().InvokeMember('SummaryInformation','GetProperty',$null,$db,@(20))
$meta=@{2='Installation Database';3='TideIsle';4='TideIsle';7='x64;1033';9=([guid]::NewGuid().ToString('B').ToUpperInvariant());14=500;15=10;18='TideIsle package builder';19=2}
foreach($key in $meta.Keys){
    $summary.GetType().InvokeMember('Property','SetProperty',$null,$summary,@([int]$key,$meta[$key]))
}
Invoke-ComMethod $summary Persist
Invoke-ComMethod $db Commit
[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($summary)
[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($db)
Copy-Item -LiteralPath $path -Destination $dest
Write-Output "Built $dest"



