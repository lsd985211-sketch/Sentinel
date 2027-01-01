# build-engine.ps1 - build the PyInstaller onedir bundle for Sentinel.
# ASCII ONLY (Windows PowerShell 5.1 reads UTF-8-without-BOM as ANSI).
#   .\build-engine.ps1              # clean build
#   .\build-engine.ps1 -NoClean     # incremental
param(
  [switch]$NoClean
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$proj = Split-Path -Parent $root
$dist = Join-Path $root 'dist'
$work = Join-Path $root 'work'
$out  = Join-Path $dist 'Sentinel'

# --- build interpreter: needs PyInstaller 6.x + Pillow + tzdata -----------------
$py = $null
$candidates = @()
if ($env:SENTINEL_BUILD_PYTHON) { $candidates += $env:SENTINEL_BUILD_PYTHON }
if ($env:LOCALAPPDATA) { $candidates += (Join-Path $env:LOCALAPPDATA 'SentinelBuild\venv\Scripts\python.exe') }
$onPath = Get-Command python -ErrorAction SilentlyContinue
if ($onPath) { $candidates += $onPath.Source }
foreach ($cand in $candidates) {
  if (-not (Test-Path $cand)) { continue }
  & $cand -c "import PyInstaller, PIL" 2>$null
  if ($LASTEXITCODE -eq 0) { $py = $cand; break }
}
if (-not $py) {
  throw 'build interpreter with PyInstaller not found. Create one: python -m venv %LOCALAPPDATA%\SentinelBuild\venv; install pillow, tzdata, pyinstaller.'
}
$pyVer = (& $py -c "import sys;print('%d.%d' % sys.version_info[:2])")
$piVer = (& $py -c "import PyInstaller;print(PyInstaller.__version__)")
$verDoc = Get-Content -LiteralPath (Join-Path $proj 'version.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if ($pyVer -ne [string]$verDoc.python) {
  throw ('build interpreter is Python ' + $pyVer + ' but version.json requires ' + $verDoc.python)
}

# --- clean ---------------------------------------------------------------------
if (-not $NoClean) {
  foreach ($d in @($out, $work)) {
    if (Test-Path $d) { Remove-Item -LiteralPath $d -Recurse -Force }
  }
}

# --- build ---------------------------------------------------------------------
Push-Location $root
try {
  & $py -m PyInstaller --noconfirm --clean --distpath $dist --workpath $work (Join-Path $root 'sentinel.spec')
  if ($LASTEXITCODE -ne 0) { throw ('PyInstaller failed with exit code ' + $LASTEXITCODE) }
} finally {
  Pop-Location
}

# --- stage files that must sit NEXT TO the exe (not inside _internal) -----------
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $csc)) { throw 'Framework64 C# compiler missing' }
& $csc /nologo ('/win32icon:' + (Join-Path $proj 'icons\sentinel.ico')) /target:exe /optimize+ /reference:System.Windows.Forms.dll /reference:System.Drawing.dll (('/out:' + (Join-Path $out 'SentinelBlackout.exe'))) (Join-Path $proj 'blackout\Program.cs')
if ($LASTEXITCODE -ne 0) { throw 'blackout helper build failed' }
# Task gate: one native process per scheduled wake-up instead of the frozen Python bundle.
# winexe keeps it windowless; 65001 matters because Program.cs carries UTF-8 comments.
& $csc /nologo ('/win32icon:' + (Join-Path $proj 'icons\sentinel.ico')) /target:winexe /optimize+ /codepage:65001 (('/out:' + (Join-Path $out 'SentinelGate.exe'))) (Join-Path $proj 'gate\Program.cs')
if ($LASTEXITCODE -ne 0) { throw 'gate helper build failed' }
Copy-Item -LiteralPath (Join-Path $proj 'version.json') -Destination $out -Force
# SeedConfig in the installer reads {app}\sentinel_config.json; keep it beside the exe too.
Copy-Item -LiteralPath (Join-Path $proj 'sentinel_config.json') -Destination $out -Force
foreach ($name in @('register-sentinel-task.ps1', 'collect-security-events.ps1', 'run-sentinel.ps1')) {
  Copy-Item -LiteralPath (Join-Path $proj $name) -Destination $out -Force
}
# Single copy beside the executables, same lookup as the installer.
$camSrc = Join-Path $proj 'sentinel_cam'
if (!(Test-Path -LiteralPath (Join-Path $camSrc 'SentinelCam.msix'))) {
  throw 'Build the camera helper first (see BUILD.md).'
}
Copy-Item -LiteralPath (Join-Path $proj 'LICENSE') -Destination (Join-Path $out 'LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $proj '使用说明.md') -Destination (Join-Path $out 'README.md')
Copy-Item -LiteralPath (Join-Path $proj 'notices') -Destination $out -Recurse
$camDst = Join-Path $out 'camera'
New-Item -ItemType Directory -Force -Path $camDst | Out-Null
foreach ($n in @('SentinelCam.msix','SentinelCam.cer','pfn.txt')) {
  Copy-Item -LiteralPath (Join-Path $proj ('sentinel_cam\' + $n)) -Destination $camDst
}

# --- receipt -------------------------------------------------------------------
$exeFiles = @('Sentinel.exe', 'SentinelConsole.exe', 'SentinelTask.exe', 'SentinelBlackout.exe', 'SentinelGate.exe')
$hashes = @()
$total = 0
foreach ($f in Get-ChildItem -LiteralPath $out -Recurse -File) { $total += $f.Length }
foreach ($name in $exeFiles) {
  $p = Join-Path $out $name
  $sig = Get-AuthenticodeSignature -LiteralPath $p
  $hashes += [pscustomobject]@{
    name = $name
    sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash
    signature = [string]$sig.Status
    bytes = (Get-Item -LiteralPath $p).Length
  }
}
$receipt = [pscustomobject]@{
  product = 'Sentinel'
  version = [string]$verDoc.version
  schema_version = $verDoc.schema_version
  built_at = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
  python = $pyVer
  pyinstaller = $piVer
  dist = 'dist/Sentinel'
  total_bytes = $total
  files = $hashes
}
$receiptPath = Join-Path $root 'build-receipt.json'
$receipt | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $receiptPath -Encoding UTF8
Write-Host ('built ' + $out + ' (' + [math]::Round($total / 1MB, 1) + ' MB)')
Write-Host ('receipt: ' + $receiptPath)
