# run-sentinel.ps1 - dev-mode entry point for Sentinel Mode (core / CLI / console).
# ASCII ONLY: Windows PowerShell 5.1 reads UTF-8-without-BOM as ANSI and chokes on CJK.
#   .\run-sentinel.ps1 status
#   .\run-sentinel.ps1 arm
#   .\run-sentinel.ps1 core        # run the resident sentinel core (used by the scheduled task)
#   .\run-sentinel.ps1 watchdog     # one watchdog pass (used by the per-minute task)
#   .\run-sentinel.ps1 console      # open the Tk console
param(
  [string]$Mode = 'status',
  [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

# Packaged layout (build\dist\Sentinel\* or installed Program Files\Sentinel):
# run the frozen executables directly; no system Python needed.
if ((Test-Path (Join-Path $root 'Sentinel.exe')) -and (Test-Path (Join-Path $root 'SentinelTask.exe'))) {
  switch ($Mode) {
    'core'     { & (Join-Path $root 'SentinelTask.exe') core run; exit $LASTEXITCODE }
    'watchdog' { & (Join-Path $root 'SentinelTask.exe') watchdog @Rest; exit $LASTEXITCODE }
    'guard'    { & (Join-Path $root 'SentinelTask.exe') guard @Rest; exit $LASTEXITCODE }
    'console'  { Start-Process -FilePath (Join-Path $root 'SentinelConsole.exe'); exit 0 }
    default    { & (Join-Path $root 'Sentinel.exe') $Mode @Rest; exit $LASTEXITCODE }
  }
}

# Dev layout: pick the interpreter declared in version.json (default 3.12).
$want = '3.12'
$verPath = Join-Path $root 'version.json'
if (Test-Path $verPath) {
  try {
    $verDoc = Get-Content -LiteralPath $verPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($verDoc.python) { $want = [string]$verDoc.python }
  } catch { }
}
$wantDir = 'python' + ($want -replace '\.', '')
$candidates = @()
if ($env:SENTINEL_PYTHON) { $candidates += $env:SENTINEL_PYTHON }
$onPath = Get-Command python -ErrorAction SilentlyContinue
if ($onPath) { $candidates += $onPath.Source }

$py = $null
foreach ($cand in $candidates) {
  if (-not (Test-Path $cand)) { continue }
  $got = (& $cand -c "import sys;print('%d.%d' % sys.version_info[:2])" 2>$null)
  if ($LASTEXITCODE -eq 0 -and $got -eq $want) { $py = $cand; break }
  if (-not $py) { $py = $cand }   # fallback: first runnable interpreter
}
if (-not $py) { throw ('python ' + $want + ' not found; install it or set SENTINEL_PYTHON') }

if ($Mode -eq 'core') {
  & $py (Join-Path $root 'sentinel_core.py') run
  exit $LASTEXITCODE
}

# Independent watchdog: a separate process decides restart/lock from the heartbeat file.
if ($Mode -eq 'watchdog') {
  & $py (Join-Path $root 'sentinel_watchdog.py') @Rest
  exit $LASTEXITCODE
}

if ($Mode -eq 'console') {
  $script = Join-Path $root 'sentinel_console.py'
  $pyw = Join-Path (Split-Path -Parent $py) 'pythonw.exe'
  if (Test-Path $pyw) {
    Start-Process -FilePath $pyw -ArgumentList ('"' + $script + '"')
    exit 0
  }
  & $py $script
  exit $LASTEXITCODE
}

& $py (Join-Path $root 'sentinel_cli.py') $Mode @Rest
exit $LASTEXITCODE
