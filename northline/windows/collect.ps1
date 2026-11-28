#requires -Version 5.1
# Read a JSON request from stdin. Only the fixed local channels and numeric cursors enter event queries.
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json
$specs = [ordered]@{
    security = @('Security', @(1102,4625,4688,4697,4720,4732))
    defender = @('Microsoft-Windows-Windows Defender/Operational', @(1000,1001,1116,1117,5001))
    sysmon = @('Microsoft-Windows-Sysmon/Operational', @(1,3,11,13,22,25))
}
$providers = @{
    security = @('Microsoft-Windows-Security-Auditing','Microsoft-Windows-Eventlog')
    defender = @('Microsoft-Windows-Windows Defender')
    sysmon = @('Microsoft-Windows-Sysmon')
}
$allowed = @('TargetUserName','SubjectUserName','IpAddress','LogonType','NewProcessName',
    'ParentProcessName','ServiceName','ServiceFileName','MemberSid','TargetSid','Image','ParentImage',
    'ProcessGuid','ParentProcessGuid','DestinationIp','DestinationPort','QueryName','TargetObject',
    'TargetFilename','Hashes','ThreatName','Path','ActionName','User')
if ($request.command_lines -eq $true) { $allowed += 'CommandLine' }

function Read-Records([hashtable]$Parameters) {
    try { Get-WinEvent @Parameters -ErrorAction Stop }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    }
}
function Get-Stamp($Event) { $Event.TimeCreated.ToUniversalTime().ToString('o') }

$output = [ordered]@{}
foreach ($key in $specs.Keys) {
    $log = $specs[$key][0]
    $old = $request.cursors.$key
    try {
        $latest = Read-Records @{LogName=$log;MaxEvents=1}
        if (!$latest) {
            $output[$key] = @{status='ok'; cursor=@{id=0;stamp=''}; events=@(); gap=($old -and $old.id -gt 0)}
            continue
        }
        $tip = [long]$latest.RecordId
        $tipCursor = @{id=$tip;stamp=(Get-Stamp $latest)}
        if ($null -eq $old) {
            $output[$key] = @{status='ok';cursor=$tipCursor;events=@();gap=$false}
            continue
        }
        $after = [long]$old.id
        $gap = $false
        if ($after -gt 0) {
            $anchor = Read-Records @{LogName=$log;FilterXPath="*[System[EventRecordID=$after]]";MaxEvents=1}
            if (!$anchor -or (Get-Stamp $anchor) -ne $old.stamp) { $after=0; $gap=$true }
        }
        $batch = [Math]::Max(1, [Math]::Min(50,[int]$request.limit))
        $ids = ($specs[$key][1] | ForEach-Object { "EventID=$_" }) -join ' or '
        $filter = "*[System[(EventRecordID > $after) and (EventRecordID <= $tip) and ($ids)]]"
        $found = @(Read-Records @{LogName=$log;FilterXPath=$filter;Oldest=$true;MaxEvents=$batch})
        $events = @(
            foreach ($event in $found) {
                if ($providers[$key] -notcontains $event.ProviderName) { continue }
                [xml]$xml = $event.ToXml()
                $fields = @{}
                foreach ($node in $xml.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']")) {
                    $name = $node.GetAttribute('Name') -replace ' ',''
                    if ($name -in $allowed) {
                        $val = [string]$node.InnerText
                        $fields[$name] = $val.Substring(0,[Math]::Min($val.Length,512))
                    }
                }
                # Log-clear events use UserData rather than EventData on some Windows versions.
                if ($event.Id -eq 1102) {
                    $user = $xml.SelectSingleNode("//*[local-name()='SubjectUserName']")
                    if ($user) { $fields.SubjectUserName = $user.InnerText.Substring(0,[Math]::Min($user.InnerText.Length,512)) }
                }
                @{channel=$key;code=[int]$event.Id;record=[long]$event.RecordId;time=(Get-Stamp $event);fields=$fields}
            }
        )
        $cursor = $tipCursor
        if ($found.Count -eq $batch) {
            $tail = $found[-1]
            $cursor = @{id=[long]$tail.RecordId;stamp=(Get-Stamp $tail)}
        }
        $output[$key] = @{status='ok';cursor=$cursor;events=$events;gap=$gap}
    } catch {
        $output[$key] = @{status=('unavailable: ' + $_.Exception.GetType().Name);events=@();gap=$false}
    }
}
ConvertTo-Json -InputObject $output -Depth 7 -Compress
