# build-installer.ps1 - build Sentinel.exe bundle and wrap it into an Inno Setup installer.
# ASCII ONLY (Windows PowerShell 5.1 reads UTF-8-without-BOM as ANSI).
#   .\build-installer.ps1                 # full build (engine + installer)
#   .\build-installer.ps1 -SkipEngine     # reuse build\dist\Sentinel
param(
  [switch]$SkipEngine,
  [string]$Version = ''
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$proj = Split-Path -Parent $root
$dist = Join-Path $root 'dist'
$stageRoot = Join-Path $root 'stage'
$stageApp = Join-Path $stageRoot 'app'

$verDoc = Get-Content -LiteralPath (Join-Path $proj 'version.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if (-not $Version) { $Version = [string]$verDoc.version }

if (-not $SkipEngine) {
  & (Join-Path $root 'build-engine.ps1')
  if ($LASTEXITCODE -ne 0) { throw 'engine build failed' }
}
$bundle = Join-Path $dist 'Sentinel'
if (-not (Test-Path (Join-Path $bundle 'Sentinel.exe'))) { throw ('bundle missing: ' + $bundle) }

# --- stage ---------------------------------------------------------------------
if (Test-Path $stageApp) { Remove-Item -LiteralPath $stageApp -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stageApp | Out-Null
Get-ChildItem -LiteralPath $bundle -Force | Copy-Item -Destination $stageApp -Recurse -Force

# --- locate Inno Setup ----------------------------------------------------------
$iscc = $null
$candidates = @()
if ($env:INNO_SETUP_ISCC) { $candidates += $env:INNO_SETUP_ISCC }
if ($env:LOCALAPPDATA) {
  $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 7\ISCC.exe')
  $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
}
$candidates += 'C:\Program Files (x86)\Inno Setup 7\ISCC.exe'
$candidates += 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
foreach ($c in $candidates) { if ($c -and (Test-Path $c)) { $iscc = $c; break } }
if (-not $iscc) { throw 'ISCC.exe not found; install Inno Setup 6/7 or set INNO_SETUP_ISCC' }

# --- compile --------------------------------------------------------------------
Push-Location $root
try {
  & $iscc "/DAppVersion=$Version" "/DStageDir=$stageApp" "/DOutputDir=$dist" (Join-Path $root 'Sentinel.iss')
  if ($LASTEXITCODE -ne 0) { throw ('ISCC failed with exit code ' + $LASTEXITCODE) }
} finally {
  Pop-Location
}

$setup = Join-Path $dist ('Sentinel-Setup-' + $Version + '.exe')
if (-not (Test-Path $setup)) { throw ('installer not produced: ' + $setup) }
$sig = Get-AuthenticodeSignature -LiteralPath $setup
$receipt = [pscustomobject]@{
  product = 'Sentinel'
  version = $Version
  built_at = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
  installer = 'dist/' + (Split-Path $setup -Leaf)
  bytes = (Get-Item -LiteralPath $setup).Length
  sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $setup).Hash
  signature = [string]$sig.Status
  stage = 'stage/app'
}
$receiptPath = Join-Path $root 'installer-receipt.json'
$receipt | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $receiptPath -Encoding UTF8
Write-Host ('installer: ' + $setup + ' (' + [math]::Round((Get-Item $setup).Length / 1MB, 1) + ' MB)')
Write-Host ('receipt: ' + $receiptPath)
