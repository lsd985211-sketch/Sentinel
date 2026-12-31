# Sentinel 1.0.22 collector. Windows PowerShell 5.1 / PowerShell 7.
# Requires the existing task's explicit owner state. No registration or system changes.
[CmdletBinding()]
param([string]$OutDir='C:\ProgramData\Sentinel',[string]$StatePath='')
$ErrorActionPreference='Stop'
$enc=New-Object System.Text.UTF8Encoding($false)
$feed=Join-Path $OutDir 'security-events.jsonl'
$cursor=Join-Path $OutDir 'collector-state.json'
$status=Join-Path $OutDir 'collector-status.json'
$pending=Join-Path $OutDir 'collector-pending.json'
$lock=$null
$now=[datetimeoffset]::Now
$committed=0
$more=$false
$stage='owner'
$rc=0
function Read-SentinelDocument([string]$Path) {
    $value=[IO.File]::ReadAllText($Path,$enc) | ConvertFrom-Json
    if($null -eq $value -or $value -isnot [pscustomobject]) {throw 'Expected a JSON object'}
    return $value
}
function Convert-SentinelTime($Value) {
    if($Value -is [datetime]) {return [datetimeoffset]$Value}
    if($Value -is [datetimeoffset]) {return $Value}
    return [datetimeoffset]::Parse([string]$Value,[cultureinfo]::InvariantCulture)
}
function Get-SentinelDigest([string]$Path) {
    if(![IO.File]::Exists($Path)){return '-'}
    $stream=[IO.File]::OpenRead($Path)
    try{
        $hash=[Security.Cryptography.SHA256]::Create()
        try{return [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','')}
        finally{$hash.Dispose()}
    }finally{$stream.Dispose()}
}
function Publish-SentinelFile([string]$Temp,[string]$Path,[bool]$Rotate=$false) {
    if([IO.File]::Exists($Path)){
        $backup=$Temp+'.prior'
        if($Rotate){$backup=$Path+'.1'}
        [IO.File]::Replace($Temp,$Path,$backup)
        if(!$Rotate){[IO.File]::Delete($backup)}
    }else{[IO.File]::Move($Temp,$Path)}
}
function Write-SentinelDocument([string]$Path,$Value) {
    $tmp=$Path+'.'+[guid]::NewGuid().ToString('N')+'.new'
    try{
        $bytes=$enc.GetBytes(($Value | ConvertTo-Json -Compress -Depth 6))
        $fs=[IO.File]::Open($tmp,'CreateNew','Write','None')
        try{$fs.Write($bytes,0,$bytes.Length);$fs.Flush($true)} finally{$fs.Dispose()}
        Publish-SentinelFile $tmp $Path
    }finally{if([IO.File]::Exists($tmp)){[IO.File]::Delete($tmp)}}
}
function Write-SentinelStatus([string]$Problem,[bool]$Paused=$false) {
    Write-SentinelDocument $status ([ordered]@{
        ts=[datetimeoffset]::Now.ToString('o');count=$committed;error=$Problem
        truncated=$more;paused=$Paused;stage=$stage;recovered=$recovered
    })
}
$recovered=0
try{
    if(!$StatePath){throw 'Explicit owner state is required'}
    $owner=Read-SentinelDocument $StatePath
    if($owner.armed -isnot [bool]){throw 'Owner state is indeterminate'}
    if(!$owner.armed){return}
    $stage='lock'
    $null=[IO.Directory]::CreateDirectory($OutDir)
    $lock=[IO.File]::Open((Join-Path $OutDir 'collector.lock'),'OpenOrCreate','ReadWrite','None')
    $stage='recovery'
    # The receipt contains only hashes, a count and the next cursor. Reconcile
    # either side of the atomic feed replacement before attempting another batch.
    if([IO.File]::Exists($pending)){
        $receipt=Read-SentinelDocument $pending
        $live=Get-SentinelDigest $feed
        if($live -eq $receipt.after){
            Write-SentinelDocument $cursor $receipt.next
            $recovered=[int]$receipt.count
        }elseif($live -ne $receipt.before){throw 'Feed changed during recovery'}
        [IO.File]::Delete($pending)
    }
    $stage='cursor'
    $since=$now.AddMinutes(-2)
    $seen=@{}
    if([IO.File]::Exists($cursor)){
        $old=Read-SentinelDocument $cursor
        $since=Convert-SentinelTime $old.last_ts
        foreach($rid in @($old.boundary_ids)){if($rid){$seen[[string]$rid]=$true}}
        # Read the boundary from an older v1 file only on first migration.
        if($null -eq $old.boundary_ids -and [IO.File]::Exists($feed)){
            foreach($line in @(Get-Content -LiteralPath $feed -Encoding UTF8 -Tail 1001)){
                if(!$line){continue}
                $row=$line | ConvertFrom-Json
                if($row.rid -and (Convert-SentinelTime $row.ts) -eq $since){$seen[[string]$row.rid]=$true}
            }
        }
    }
    $stage='query'
    try{
        $filter=@{LogName='Security'; ID=4625,4624,4801,4800; StartTime=$since.LocalDateTime.AddSeconds(-1)}
        $events=@(Get-WinEvent -FilterHashtable $filter -Oldest -ErrorAction Stop |
            Where-Object {
                $at=[datetimeoffset]$_.TimeCreated
                $at -gt $since -or ($at -eq $since -and !$seen.ContainsKey([string]$_.RecordId))
            } | Select-Object -First 1001)
    }catch{
        if(($_.FullyQualifiedErrorId -split ',')[0] -ne 'NoMatchingEventsFound'){throw}
        $events=@()
    }
    $more=$events.Count -gt 1000
    $stage='encode'
    $lines=New-Object Text.StringBuilder
    $edge=$since
    $batch=@{}
    $n=0
    foreach($e in @($events | Select-Object -First 1000 | Sort-Object TimeCreated,RecordId)){
        $at=[datetimeoffset]$e.TimeCreated
        $rid=[string]$e.RecordId
        if(!$rid){throw 'Missing record id'}
        $key=$at.UtcTicks.ToString()+'-'+$rid
        if($batch.ContainsKey($key)){continue}
        $batch[$key]=$true
        if($at -gt $edge){$seen=@{};$edge=$at}
        $seen[$rid]=$true
        $lt='';$user=''
        if($e.Id -eq 4624 -or $e.Id -eq 4625){
            $index=if($e.Id -eq 4624){8}else{10}
            $lt=[string]$e.Properties[$index].Value
            $user=[string]$e.Properties[5].Value
        }
        $fields=@{}
        if($e.PSObject.Methods['ToXml']){
            $doc=[xml]$e.ToXml()
            foreach($node in $doc.Event.EventData.Data){$fields[[string]$node.Name]=[string]$node.'#text'}
        }
        if($fields.TargetUserName){$user=$fields.TargetUserName}
        if($fields.LogonType){$lt=$fields.LogonType}
        $obj=[ordered]@{ts=$at.ToString('o');id=[string]$e.Id;logon_type=$lt;user=$user;rid=$rid;
            sid=$fields.TargetUserSid;domain=$fields.TargetDomainName;session_id=$fields.SessionId;
            logon_id=$fields.TargetLogonId;status=$fields.Status;substatus=$fields.SubStatus}
        $null=$lines.Append(($obj|ConvertTo-Json -Compress)).Append([char]10)
        $n++
    }
    if(!$n -and $now -gt $edge){$edge=$now;$seen=@{}}
    $next=[ordered]@{last_ts=$edge.ToString('o');boundary_ids=@($seen.Keys)}
    if($n){
        $stage='feed'
        $tmp=$feed+'.'+[guid]::NewGuid().ToString('N')+'.new'
        try{
            $before=Get-SentinelDigest $feed
            $rotate=[IO.File]::Exists($feed) -and (Get-Item -LiteralPath $feed).Length -ge 5MB
            if(!$rotate -and [IO.File]::Exists($feed)){[IO.File]::Copy($feed,$tmp)}
            $fs=[IO.File]::Open($tmp,'OpenOrCreate','ReadWrite','None')
            try{
                if($fs.Length -gt 0){
                    $fs.Position=$fs.Length-1
                    if($fs.ReadByte() -ne 10){$fs.WriteByte(10)}
                }
                $bytes=$enc.GetBytes($lines.ToString())
                $fs.Write($bytes,0,$bytes.Length);$fs.Flush($true)
            }finally{$fs.Dispose()}
            $receipt=[ordered]@{before=$before;after=(Get-SentinelDigest $tmp);next=$next;count=$n}
            Write-SentinelDocument $pending $receipt
            Publish-SentinelFile $tmp $feed $rotate
            $committed=$n
        }finally{if([IO.File]::Exists($tmp)){[IO.File]::Delete($tmp)}}
    }
    $stage='commit'
    Write-SentinelDocument $cursor $next
    if($n){[IO.File]::Delete($pending)}
    $stage='status'
    Write-SentinelStatus ''
}catch{
    $rc=1
    $problem=$stage+' / '+$_.Exception.GetType().Name
    if($lock -and $stage -ne 'status'){
        try{Write-SentinelStatus $problem}catch{[Console]::Error.WriteLine('collector: status unavailable')}
    }
    [Console]::Error.WriteLine('collector: '+$problem)
}finally{
    if($lock){$lock.Dispose()}
}
exit $rc

