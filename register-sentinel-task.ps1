# register-sentinel-task.ps1 - register/unregister the Sentinel core + watchdog tasks.
# ASCII ONLY: Windows PowerShell 5.1 reads UTF-8-without-BOM as ANSI and chokes on CJK.
#   .\register-sentinel-task.ps1            # user, AtLogon core + per-minute watchdog
#   .\register-sentinel-task.ps1 -Highest   # RunLevel=HighestAvailable (needs an ELEVATED shell)
#   .\register-sentinel-task.ps1 -CollectorSystem  # collector runs as SYSTEM (elevated shell)
#   .\register-sentinel-task.ps1 -SystemGuard      # pre-login guard runs as SYSTEM (elevated)
#   .\register-sentinel-task.ps1 -CollectorOnly    # ONLY the collector + audit policy (elevated)
#   .\register-sentinel-task.ps1 -Unregister
#
# The Security-log collector is the ONLY part that needs admin: 4625 failed-logon events
# cannot be read by a normal user. It runs as SYSTEM every minute and writes a read-only
# feed to C:\ProgramData\Sentinel; the Sentinel core stays unelevated and only reads it.
# -CollectorOnly never registers the core/watchdog tasks (safe for a trial).
param([switch]$Unregister, [switch]$Highest, [switch]$CollectorSystem,
      [switch]$CollectorOnly, [switch]$SystemGuard)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
# Two layouts:
#   packaged  -> SentinelTask.exe next to this script (installed Program Files or build\dist)
#   dev       -> pythonw.exe + sentinel_*.py, interpreter chosen from version.json
$taskExe = Join-Path $root 'SentinelTask.exe'
# Native gate (installed layout only): one tiny process per wake-up when disarmed.
$gateExe = Join-Path $root 'SentinelGate.exe'
$useGate = Test-Path -LiteralPath $gateExe
if (Test-Path $taskExe) {
  $pyw = $taskExe
  $argsLine = 'core run-at-logon'
  $watchdogArgs = 'watchdog'
  $guardArgs = 'guard'
} else {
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
    if (-not $py) { $py = $cand }
  }
  if (-not $py) { throw ('python ' + $want + ' not found; install it or set SENTINEL_PYTHON') }
  # Launch the GUI-subsystem pythonw.exe directly for the core/watchdog. powershell.exe
  # -WindowStyle Hidden still creates a console window that is briefly visible (a flash
  # every minute on the desktop); pythonw.exe never allocates a console at all.
  $pyw = Join-Path (Split-Path -Parent $py) 'pythonw.exe'
  if (-not (Test-Path $pyw)) { $pyw = $py }
  $coreScript = Join-Path $root 'sentinel_core.py'
  $watchdogScript = Join-Path $root 'sentinel_watchdog.py'
  $guardScript = Join-Path $root 'sentinel_system_guard.py'
  $argsLine = '"' + $coreScript + '" run-at-logon'
  $watchdogArgs = '"' + $watchdogScript + '"'
  $guardArgs = '"' + $guardScript + '"'
}
$TaskName = 'SentinelCoreRunner'
$LegacyTaskName = 'SentinelAgentRunner'
$WatchdogTaskName = 'SentinelWatchdog'
$GuardTaskName = 'SentinelSystemGuard'
$CollectorTaskName = 'SentinelSecurityCollector'
$collectorScript = Join-Path $root 'collect-security-events.ps1'
# Owner state file: used by the gate for the armed decision, and passed to the
# collector so it can skip Task Scheduler COM + ProfileList resolution every run.
$ownerState = Join-Path $env:LOCALAPPDATA 'Sentinel\state.json'
$collectorArgs = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $collectorScript + '" -StatePath "' + $ownerState + '"'
# Disarmed: start one native gate process (~0.02s) instead of PowerShell every 10s.
# It exits 0 when not armed, so task history no longer shows 0x80070001 failures.
if ($useGate) {
  $collectorGateCommand = $gateExe
  $collectorGateArgs = 'collector --state "' + $ownerState + '" --script "' + $collectorScript + '"'
} else {
  $collectorGateCommand = 'cmd.exe'
  $collectorGateArgs = '/c findstr /c:"\"armed\": true" "' + $ownerState + '" >nul 2>&amp;1 &amp;&amp; powershell.exe ' + $collectorArgs
}
$dataDir = 'C:\ProgramData\Sentinel'

if ($Unregister) {
  $names = if ($CollectorOnly) { @($CollectorTaskName) } else {
    @($GuardTaskName, $WatchdogTaskName, $CollectorTaskName, $TaskName, $LegacyTaskName)
  }
  foreach ($name in $names) {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
      Unregister-ScheduledTask -TaskName $name -Confirm:$false; "OK unregistered $name"
    } else { "not found: $name" }
  }
  exit 0
}

function Register-SentinelCollector {
  $null = New-Item -ItemType Directory -Force -Path $dataDir
  # SIDs instead of names so it works on localized Windows:
  #   S-1-5-18 SYSTEM, S-1-5-32-544 Administrators, S-1-5-32-545 Users (read-only)
  icacls $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)R' | Out-Null
  # 4625 requires "Audit Logon" FAILURE to be enabled. GUID avoids localized names.
  try {
    $audit = (auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /failure:enable 2>&1 | Out-String).Trim()
    "auditpol(logon failure)=$audit"
  } catch { "auditpol failed: $($_.Exception.Message)" }
  if ($CollectorSystem -or $CollectorOnly) {
    $collectorPrincipal = '<UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel>'
  } else {
    $collectorPrincipal = $principalXml
  }
  # Task Scheduler rejects repetition intervals below 1 minute ("PT20S" is out of range).
  # Workaround: six 1-minute triggers staggered by 10s -> effective ~10s cadence.
  $collectorBase = (Get-Date).AddMinutes(1)
  $collectorTriggers = @()
  foreach ($off in 0, 10, 20, 30, 40, 50) {
    $t = $collectorBase.AddSeconds($off).ToString('yyyy-MM-ddTHH:mm:ss')
    $collectorTriggers += "<TimeTrigger><StartBoundary>$t</StartBoundary><Enabled>true</Enabled><Repetition><Interval>PT1M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition></TimeTrigger>"
  }
  $collectorXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Sentinel privileged Security-log collector (4625/4624/4801/4800).</Description></RegistrationInfo>
  <Principals><Principal id="Author">$collectorPrincipal</Principal></Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <ExecutionTimeLimit>PT1M</ExecutionTimeLimit>
    <StartWhenAvailable>true</StartWhenAvailable>
  </Settings>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled><Delay>PT15S</Delay></BootTrigger>
    $($collectorTriggers -join '')
  </Triggers>
  <Actions Context="Author"><Exec><Command>$collectorGateCommand</Command><Arguments>$collectorGateArgs</Arguments></Exec></Actions>
</Task>
"@
  Register-ScheduledTask -TaskName $CollectorTaskName -Xml $collectorXml -Force -ErrorAction Stop | Out-Null
  "OK registered $CollectorTaskName (boot + 6 staggered triggers, ~10s cadence, feed -> $dataDir)"
}

function Register-SentinelSystemGuard {
  # Pre-login protection: SYSTEM, starts at boot, stands down once a user logs on.
  $guardXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Sentinel SYSTEM guard: failed logons at the logon screen -> e-mail exemption -> shutdown.</Description></RegistrationInfo>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RestartOnFailure><Count>999</Count><Interval>PT1M</Interval></RestartOnFailure>
  </Settings>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled><Delay>PT10S</Delay></BootTrigger>
    <!-- Take over again on logoff / back to the logon screen; the guard exits
         by itself while a user is logged on, so it never stays resident. -->
    <SessionStateChangeTrigger><Enabled>true</Enabled><StateChange>ConsoleDisconnect</StateChange></SessionStateChangeTrigger>
  </Triggers>
  <Actions Context="Author"><Exec><Command>$pyw</Command><Arguments>$guardArgs</Arguments></Exec></Actions>
</Task>
"@
  Register-ScheduledTask -TaskName $GuardTaskName -Xml $guardXml -Force -ErrorAction Stop | Out-Null
  "OK registered $GuardTaskName (SYSTEM, at boot, pre-login guard)"
}

if ($CollectorOnly) {
  Register-SentinelCollector
  exit 0
}

# The core decides on its own whether to monitor: if state.json is not armed it exits at
# once, so registering this task never silently arms the machine.
$runLevel = if ($Highest) { 'HighestAvailable' } else { 'LeastPrivilege' }
$principalXml = '<UserId>' + "$env:USERDOMAIN\$env:USERNAME" + '</UserId><LogonType>InteractiveToken</LogonType><RunLevel>' + $runLevel + '</RunLevel>'
$triggers = '<LogonTrigger><Enabled>true</Enabled><Delay>PT15S</Delay></LogonTrigger>'

$xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Sentinel Mode resident core (runs only when armed).</Description></RegistrationInfo>
  <Principals><Principal id="Author">$principalXml</Principal></Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RestartOnFailure><Count>3</Count><Interval>PT1M</Interval></RestartOnFailure>
  </Settings>
  <Triggers>$triggers</Triggers>
  <Actions Context="Author"><Exec><Command>$pyw</Command><Arguments>$argsLine</Arguments></Exec></Actions>
</Task>
"@
Register-ScheduledTask -TaskName $TaskName -Xml $xml -Force -ErrorAction Stop | Out-Null
"OK registered $TaskName (user/AtLogon, $runLevel, InteractiveToken)"

# Watchdog: a separate process every minute. It is the redundancy layer for "core died but
# state.json still says armed". IgnoreNew prevents overlapping runs; 2 min cap keeps one
# stuck pass from blocking the next.
# With the native gate installed, a disarmed machine pays ~0.02s per minute instead of
# starting the whole frozen Python bundle; while armed the gate always forwards.
if ($useGate) {
  $watchdogCommand = $gateExe
  $watchdogCommandArgs = 'watchdog --state "' + (Join-Path $env:LOCALAPPDATA 'Sentinel\state.json') + '" --task "' + $pyw + '"'
} else {
  $watchdogCommand = $pyw
  $watchdogCommandArgs = $watchdogArgs
}
$start = (Get-Date).AddMinutes(1).ToString('yyyy-MM-ddTHH:mm:ss')
$watchdogXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Sentinel watchdog: restarts a dead core; locks the session after repeated heartbeat misses.</Description></RegistrationInfo>
  <Principals><Principal id="Author">$principalXml</Principal></Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit>
    <StartWhenAvailable>true</StartWhenAvailable>
  </Settings>
  <Triggers>
    <TimeTrigger>
      <StartBoundary>$start</StartBoundary>
      <Enabled>true</Enabled>
      <Repetition><Interval>PT1M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
    </TimeTrigger>
  </Triggers>
  <Actions Context="Author"><Exec><Command>$watchdogCommand</Command><Arguments>$watchdogCommandArgs</Arguments></Exec></Actions>
</Task>
"@
Register-ScheduledTask -TaskName $WatchdogTaskName -Xml $watchdogXml -Force -ErrorAction Stop | Out-Null
"OK registered $WatchdogTaskName (every 1 min, $runLevel, InteractiveToken)"

# ---- Security-log collector (the ONLY part that needs admin) ----
if ($Highest -or $CollectorSystem) {
  Register-SentinelCollector
} else {
  "collector skipped: run again from an ELEVATED shell with -CollectorOnly (recommended)"
}

# ---- Pre-login SYSTEM guard (requires admin) ----
if ($CollectorSystem -or $SystemGuard) {
  Register-SentinelSystemGuard
} else {
  "system guard skipped: run again from an ELEVATED shell with -CollectorSystem"
}
