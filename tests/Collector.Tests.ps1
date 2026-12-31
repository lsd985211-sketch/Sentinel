# Pure fixtures. This test never reads the live Windows event log.
$ErrorActionPreference='Stop'
$root=Join-Path ([IO.Path]::GetTempPath()) ('Sentinel-QA-'+[guid]::NewGuid().ToString('N'))
$impl=Join-Path (Split-Path -Parent $PSScriptRoot) 'collect-security-events.ps1'
function Get-WinEvent {
    [CmdletBinding()]param([hashtable]$FilterHashtable,[switch]$Oldest)
    if(!$Oldest){throw 'Not oldest'}
    if($mode -eq 'error'){throw 'synthetic query error'}
    if($mode -eq 'empty'){
        $er=New-Object System.Management.Automation.ErrorRecord ([Exception]::new('empty')),'NoMatchingEventsFound',([System.Management.Automation.ErrorCategory]::ObjectNotFound),$null
        $PSCmdlet.ThrowTerminatingError($er)
    }
    for($i=1;$i -le $expected;$i++){
        $when=if($mode -eq 'tie'){$origin}else{$origin.AddSeconds($i)}
        if($when -ge $FilterHashtable.StartTime){[pscustomobject]@{TimeCreated=$when;Id=4800;RecordId=$i}}
    }
}
if((Get-Command Get-WinEvent).CommandType -ne 'Function'){throw 'Mock unavailable'}
function Check-Result($ok,[string]$message){if(!$ok){throw "$caseName $message"}}
function Read-Fixture($file){Get-Content -LiteralPath $file -Raw | ConvertFrom-Json}
function Invoke-Fixture{
    $global:LASTEXITCODE=0
    & $impl -OutDir $dir -StatePath $state
    return $LASTEXITCODE
}
$origin=[datetime]::Today.AddDays(-1).AddTicks(1234567)
foreach($caseName in 'basic','empty','queryFailure','sameTime','manyTies','below','exact','plusOne','backlog','feedFail','checkpointFail','statusFail','paused','migration','badCursor','rotation','overlap'){
    $dir=Join-Path $root $caseName
    $null=New-Item -ItemType Directory -Path $dir
    $state=Join-Path $dir 'state.json';$checkpoint=Join-Path $dir 'collector-state.json'
    $file=Join-Path $dir 'security-events.jsonl';$report=Join-Path $dir 'collector-status.json'
    $expected=3;$mode='simple';$hold=$null
    Set-Content $state (ConvertTo-Json @{armed=($caseName -ne 'paused')})
    Set-Content $checkpoint (ConvertTo-Json @{last_ts=$origin.ToString('o')})
    switch($caseName){
      'empty'{$mode='empty';$expected=0}
      'queryFailure'{$mode='error'}
      'sameTime'{$mode='tie';$expected=1}
      'manyTies'{$mode='tie';$expected=1300}
      'below'{$expected=999}
      'exact'{$expected=1000}
      'plusOne'{$expected=1001}
      'backlog'{$expected=1250}
      'feedFail'{$hold=[IO.File]::Open($file,'Create','ReadWrite','Read')}
      'checkpointFail'{$hold=[IO.File]::Open($checkpoint,'Open','Read','Read')}
      'statusFail'{$hold=[IO.File]::Open($report,'Create','ReadWrite','Read')}
      'badCursor'{Set-Content $checkpoint '{bad'}
      'migration'{$mode='tie';Set-Content $file (ConvertTo-Json @{ts=$origin.ToString('o');rid='1'} -Compress) -Encoding UTF8}
      'rotation'{[IO.File]::WriteAllText($file,(' ' * 5242881));Set-Content $checkpoint (ConvertTo-Json @{last_ts=$origin.ToString('o');boundary_ids=@()})}
      'overlap'{$hold=[IO.File]::Open((Join-Path $dir 'collector.lock'),'Create','ReadWrite','None')}
    }
    try{$result=Invoke-Fixture}finally{if($hold){$hold.Dispose()}}
    if($caseName -in 'feedFail','checkpointFail','statusFail','queryFailure','badCursor','overlap'){
        Check-Result ($result -eq 1) "must fail, got $result"
        if($caseName -in 'feedFail','queryFailure','checkpointFail'){
            Check-Result ([bool](Read-Fixture $report).error) 'error absent'
            Check-Result (([datetime](Read-Fixture $checkpoint).last_ts) -eq $origin) 'cursor advanced on error'
        }
        if($caseName -eq 'feedFail'){Check-Result ((Read-Fixture $report).count -eq 0) 'reported unwritten rows'}
        if($caseName -eq 'badCursor'){Set-Content $checkpoint (ConvertTo-Json @{last_ts=$origin.ToString('o')})}
        $mode='simple'
    }elseif($caseName -eq 'paused'){
        Check-Result (!(Test-Path $file) -and !(Test-Path $report)) 'paused should not write'
        "PASS $caseName";continue
    }else{
        Check-Result ($result -eq 0) "failed $result"
        Check-Result ((Read-Fixture $report).truncated -eq ($expected -gt 1000)) 'bad truncation flag'
        if($caseName -eq 'rotation'){Check-Result (Test-Path ($file+'.1')) 'rotation missing'}
    }
    Check-Result ((Invoke-Fixture) -eq 0) 'retry failed'
    Check-Result ((Invoke-Fixture) -eq 0) 'replay failed'
    $actual=@(if(Test-Path $file){Get-Content -LiteralPath $file | ConvertFrom-Json | ForEach-Object {$_.rid}})
    Check-Result ($actual.Count -eq $expected) "actual $($actual.Count), expected $expected"
    Check-Result (@($actual|Sort-Object -Unique).Count -eq $expected) 'duplicates'
    Check-Result (!(Read-Fixture $report).error) 'stale error'
    "PASS $caseName"
}
"Fixtures: $root"

