# Packs the stand-in app as a real Store-type package, signs it with a throwaway key and installs it.
param($Electron, $AppFolder)
$ErrorActionPreference = 'Stop'
$box = Join-Path $env:RUNNER_TEMP 'store'
New-Item -ItemType Directory -Force "$box\in\Assets" | Out-Null
Copy-Item "$Electron\*" "$box\in" -Recurse
Rename-Item "$box\in\electron.exe" 'awreader.exe'
Copy-Item $AppFolder "$box\in\resources\app" -Recurse
Add-Type -AssemblyName System.Drawing
foreach ($n in 44, 150) { $b = New-Object Drawing.Bitmap $n, $n; [Drawing.Graphics]::FromImage($b).Clear([Drawing.Color]::Teal); $b.Save("$box\in\Assets\Logo$n.png") }
@'
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10" xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities" IgnorableNamespaces="uap rescap">
  <Identity Name="AgentWatch.StandIn" Publisher="CN=AgentWatchTest" Version="1.0.0.0" ProcessorArchitecture="x64"/>
  <Properties><DisplayName>Stand-in app</DisplayName><PublisherDisplayName>Agent Watch test</PublisherDisplayName><Logo>Assets\Logo150.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.26100.0"/></Dependencies>
  <Resources><Resource Language="en-us"/></Resources>
  <Applications><Application Id="App" Executable="awreader.exe" EntryPoint="Windows.FullTrustApplication">
    <uap:VisualElements DisplayName="Stand-in app" Description="Test" BackgroundColor="transparent" Square150x150Logo="Assets\Logo150.png" Square44x44Logo="Assets\Logo44.png"/>
  </Application></Applications>
  <Capabilities><rescap:Capability Name="runFullTrust"/></Capabilities>
</Package>
'@ | Set-Content "$box\in\AppxManifest.xml" -Encoding utf8
$kit = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\10.*\x64\makeappx.exe' | Sort-Object FullName | Select-Object -Last 1
& $kit.FullName pack /d "$box\in" /p "$box\app.msix" /o | Select-Object -Last 1
Import-Module PKI
$key = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=AgentWatchTest' -CertStoreLocation Cert:\CurrentUser\My | Select-Object -Last 1
Export-Certificate -Cert $key -FilePath "$box\k.cer" | Out-Null
Import-Certificate "$box\k.cer" -CertStoreLocation Cert:\LocalMachine\TrustedPeople | Out-Null
& (Join-Path $kit.DirectoryName 'signtool.exe') sign /fd SHA256 /sha1 $key.Thumbprint "$box\app.msix" | Select-Object -Last 1
Add-AppxPackage "$box\app.msix"
$p = Get-AppxPackage AgentWatch.StandIn
"$($p.InstallLocation)"
"$($p.PackageFamilyName)!App" | Set-Content "$box\id.txt"
