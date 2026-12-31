# build-msix.ps1 - compile, package, sign and install the Sentinel camera helper.
# ASCII only: Windows PowerShell 5.1 misreads UTF-8-without-BOM CJK.
#   .\build-msix.ps1            # compile + package + install
#   .\build-msix.ps1 -SkipBuild # skip compile (use existing sentinelcam.exe)
# Camera access is left to Windows Settings; this script only trusts the package certificate.
param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$layout = Join-Path $root 'layout'
$msix = Join-Path $root 'SentinelCam.msix'
$makeappx = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\makeappx.exe'
$signtool = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'

if (-not $SkipBuild) {
  $src = Join-Path $root 'src\Program.cs'
  $exe = Join-Path $root 'sentinelcam.exe'
  $csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
  $winmd = 'C:\Program Files (x86)\Windows Kits\10\UnionMetadata\10.0.26100.0\Windows.winmd'
  $g = 'C:\Windows\Microsoft.NET\assembly\GAC_MSIL'
  $refs = @(
    $winmd,
    "$g\System.Runtime.WindowsRuntime\v4.0_4.0.0.0__b77a5c561934e089\System.Runtime.WindowsRuntime.dll",
    "$g\System.Runtime\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Runtime.dll",
    "$g\System.ObjectModel\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.ObjectModel.dll",
    "$g\System.Threading.Tasks\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Threading.Tasks.dll"
  ) | ForEach-Object { '/r:' + $_ }
  & $csc /nologo /target:winexe /out:$exe @refs $src
  if ($LASTEXITCODE -ne 0) { throw "compile failed: $LASTEXITCODE" }
}

if (-not (Test-Path (Join-Path $root 'sentinelcam.exe'))) { throw 'sentinelcam.exe missing; compile first' }

Remove-Item $layout -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $layout | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $layout 'Assets') | Out-Null
Copy-Item (Join-Path $root 'sentinelcam.exe') $layout
Copy-Item (Join-Path $root 'appxmanifest.xml') $layout
Copy-Item (Join-Path $root 'Assets\*') (Join-Path $layout 'Assets')

& $makeappx pack /d $layout /p $msix /o | Out-Null
if ($LASTEXITCODE -ne 0) { throw "makeappx failed: $LASTEXITCODE" }

$cert = Get-ChildItem Cert:\CurrentUser\My |
  Where-Object { $_.Subject -eq 'CN=SentinelCam' } | Select-Object -First 1
if (-not $cert) {
  $cert = New-SelfSignedCertificate -Type Custom -Subject 'CN=SentinelCam' `
    -KeyUsage DigitalSignature -FriendlyName 'SentinelCam' `
    -CertStoreLocation 'Cert:\CurrentUser\My' -KeyExportPolicy Exportable `
    -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}')
}
$cer = Join-Path $root 'SentinelCam.cer'
Export-Certificate -Cert $cert -FilePath $cer -Force | Out-Null
Import-Certificate -FilePath $cer -CertStoreLocation 'Cert:\CurrentUser\TrustedPeople' | Out-Null

$pwdPlain = [guid]::NewGuid().ToString('N')
$pwd = ConvertTo-SecureString -String $pwdPlain -Force -AsPlainText
$pfx = Join-Path $env:TEMP ('SentinelCam-' + $pwdPlain + '.pfx')
Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $pwd -Force | Out-Null
& $signtool sign /fd SHA256 /f $pfx /p $pwdPlain /td SHA256 $msix | Out-Null
$signRc = $LASTEXITCODE
Remove-Item $pfx -Force -ErrorAction SilentlyContinue
if ($signRc -ne 0) { throw "signtool failed: $signRc" }

$pkg = Get-AppxPackage -Name 'SentinelCam' -ErrorAction SilentlyContinue
if ($pkg) {
  Add-AppxPackage -Path $msix -ForceUpdateFromAnyVersion
} else {
  Add-AppxPackage -Path $msix
}
$pkg = Get-AppxPackage -Name 'SentinelCam'
if (-not $pkg) { throw 'package not registered after Add-AppxPackage' }
$pfn = $pkg.PackageFamilyName

"PFN=$pfn"
"INSTALL=$($pkg.InstallLocation)"
"ALIAS=$(Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\sentinelcam.exe')"
