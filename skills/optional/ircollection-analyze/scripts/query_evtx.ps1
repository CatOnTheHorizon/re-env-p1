[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$InputPath,
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [string]$FilePattern,
    [int[]]$EventId,
    [string]$Provider,
    [string]$Start,
    [string]$End,
    [string[]]$Term = @(),
    [ValidateRange(1,100000)][int]$MaxEvents = 5000,
    [switch]$IncludeMessage
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$sourcePath = (Resolve-Path -LiteralPath $InputPath).Path
$sourceItem = Get-Item -LiteralPath $sourcePath
$sourceRoot = if ($sourceItem.PSIsContainer) { $sourceItem } else { $sourceItem.Directory }
$ancestor = $sourceRoot
while ($null -ne $ancestor) {
    if (Test-Path -LiteralPath (Join-Path $ancestor.FullName 'case_info.json')) { $sourceRoot = $ancestor; break }
    $ancestor = $ancestor.Parent
}
$outputPath = [IO.Path]::GetFullPath($OutputDirectory)
if ($outputPath.Equals($sourceRoot.FullName, [StringComparison]::OrdinalIgnoreCase) -or $outputPath.StartsWith($sourceRoot.FullName.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Output must be outside the source evidence bundle.'
}
function Parse-OffsetTime([string]$Value) {
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    if ($Value -notmatch '(Z|[+-]\d{2}:\d{2})$') { throw 'Start and End require an explicit offset or Z.' }
    return [DateTimeOffset]::Parse($Value, [Globalization.CultureInfo]::InvariantCulture).LocalDateTime
}
$startTime = Parse-OffsetTime $Start
$endTime = Parse-OffsetTime $End
if ($null -ne $startTime -and $null -ne $endTime -and $startTime -gt $endTime) { throw 'Start exceeds End.' }
if (-not $FilePattern -and ($EventId -or $Provider)) { throw 'Use -FilePattern when overriding EventId or Provider.' }
if (-not (Test-Path -LiteralPath $outputPath)) { New-Item -ItemType Directory -Path $outputPath | Out-Null }
$jsonPath = Join-Path $outputPath 'events.jsonl'
$summaryPath = Join-Path $outputPath 'evtx_summary.json'
if ((Test-Path -LiteralPath $jsonPath) -or (Test-Path -LiteralPath $summaryPath)) { throw 'Use a fresh output directory; existing results are not overwritten.' }
$utf8 = New-Object Text.UTF8Encoding($false)
$eventStream = [IO.StreamWriter]::new([IO.File]::Open($jsonPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write), $utf8)
$coverage = New-Object 'Collections.Generic.List[object]'
$queries = New-Object 'Collections.Generic.List[object]'
$parseErrors = New-Object 'Collections.Generic.List[object]'
$selectedFiles = @{}

function Event-Record($Event, [string]$Path) {
    $settings = New-Object Xml.XmlReaderSettings
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $raw = $Event.ToXml()
    $reader = [Xml.XmlReader]::Create([IO.StringReader]::new($raw), $settings)
    $document = New-Object Xml.XmlDocument
    $document.XmlResolver = $null
    try { $document.Load($reader) } finally { $reader.Dispose() }
    $system = $document.SelectSingleNode("/*[local-name()='Event']/*[local-name()='System']")
    $data = [ordered]@{}
    $index = 0
    foreach ($node in $document.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']")) {
        $name = $node.GetAttribute('Name')
        if ([string]::IsNullOrWhiteSpace($name)) { $name = 'Field' + $index }
        if ($data.Contains($name)) { $name = $name + '_' + $index }
        $data[$name] = $node.InnerText
        $index++
    }
    $userData = $document.SelectSingleNode("/*[local-name()='Event']/*[local-name()='UserData']")
    $binaryNode = $document.SelectSingleNode("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Binary']")
    $productCodes = @()
    $binary = if ($null -ne $binaryNode) { $binaryNode.InnerText } else { '' }
    if ($Event.ProviderName -eq 'MsiInstaller' -and $binary -match '^(?:[0-9a-fA-F]{2})+$') {
        $bytes = New-Object byte[] ($binary.Length / 2)
        for ($i=0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($binary.Substring($i * 2, 2), 16) }
        $productCodes = @([regex]::Matches([Text.Encoding]::ASCII.GetString($bytes), '\{[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}') | ForEach-Object { $_.Value } | Select-Object -Unique)
    }
    $security = $system.SelectSingleNode("*[local-name()='Security']")
    $record = [ordered]@{
        evidence = $Path
        computer = [string]$system.SelectSingleNode("*[local-name()='Computer']").InnerText
        channel = $Event.LogName
        provider = $Event.ProviderName
        event_id = $Event.Id
        record_id = $Event.RecordId
        timestamp_utc = [string]$system.SelectSingleNode("*[local-name()='TimeCreated']").GetAttribute('SystemTime')
        provider_process_id = $Event.ProcessId
        security_sid = if ($null -ne $security) { $security.GetAttribute('UserID') } else { '' }
        data = $data
        user_data_xml = if ($null -ne $userData) { $userData.OuterXml } else { '' }
        binary_hex = $binary
        msi_guid_candidates = $productCodes
    }
    if ($IncludeMessage) {
        try { $record['message'] = $Event.FormatDescription() }
        catch { $record['message_error'] = $_.Exception.Message }
    }
    return $record
}

$files = if ($sourceItem.PSIsContainer) { @(Get-ChildItem -LiteralPath $sourcePath -Recurse -File -Filter '*.evtx') } else { @($sourceItem) }
$plans = @()
if ($FilePattern) {
    $plans += @{Pattern=$FilePattern;Ids=$EventId;Provider=$Provider;Label='custom'}
} else {
    $plans = @(
        @{Pattern='Application.evtx';Provider='MsiInstaller';Label='msi-transactions'},
        @{Pattern='System.evtx';Ids=@(104,7045,7040,6005,6006,6008);Label='services-and-log-state'},
        @{Pattern='Security.evtx';Ids=@(1102,4697,4698,4699,4700,4701,4702,4719,4720,4722,4724,4726,4732,4733);Label='security-changes'},
        @{Pattern='Security.evtx';Ids=@(4624,4625,4648,4776);Label='authentication'},
        @{Pattern='Security.evtx';Ids=@(4688);Label='process-creation'},
        @{Pattern='Security.evtx';Ids=@(5140,5145);Label='share-access'},
        @{Pattern='*Windows Defender*Operational.evtx';Ids=@(1116,1117,1119,5001,5007,5010,5012);Label='defender'},
        @{Pattern='Windows PowerShell.evtx';Ids=@(400,403);Label='powershell-host'},
        @{Pattern='*PowerShell*Operational.evtx';Ids=@(4103,4104);Label='powershell-scripts'},
        @{Pattern='*TaskScheduler*Operational.evtx';Ids=@(106,140,141,200,201);Label='tasks'},
        @{Pattern='*WMI-Activity*Operational.evtx';Ids=@(5859,5860,5861);Label='wmi-subscriptions'},
        @{Pattern='*RemoteConnectionManager*Operational.evtx';Ids=@(1149);Label='rdp-auth'},
        @{Pattern='*LocalSessionManager*Operational.evtx';Ids=@(21,24,25);Label='rdp-session'},
        @{Pattern='*RdpCoreTS*Operational.evtx';Ids=@(131,140);Label='rdp-transport'},
        @{Pattern='*WinRM*Operational.evtx';Ids=@(6,91,142);Label='winrm'},
        @{Pattern='*Bits-Client*Operational.evtx';Ids=@(3,4,59,60,61);Label='bits'}
    )
}
try {
    foreach ($plan in $plans) {
        $matched = @($files | Where-Object { $_.Name -like $plan.Pattern })
        if ($matched.Count -eq 0) { $queries.Add(@{label=$plan.Label;pattern=$plan.Pattern;status='channel_absent'}); continue }
        foreach ($file in $matched) {
            if (-not $selectedFiles.ContainsKey($file.FullName)) {
                $selectedFiles[$file.FullName] = $true
                $span = [ordered]@{evidence=$file.FullName;bytes=$file.Length}
                foreach ($direction in @('oldest','newest')) {
                    try {
                        $edge = Get-WinEvent -Path $file.FullName -Oldest:($direction -eq 'oldest') -MaxEvents 1 -ErrorAction Stop
                        $span[$direction + '_utc'] = $edge.TimeCreated.ToUniversalTime().ToString('o')
                        $span[$direction + '_record'] = $edge.RecordId
                        $span['computer'] = $edge.MachineName
                    } catch {
                        $span[$direction + '_status'] = if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { 'empty' } else { 'parse_error' }
                        $span[$direction + '_error'] = $_.Exception.Message
                    }
                }
                $coverage.Add($span)
            }
            $filter = @{Path=$file.FullName}
            if ($plan['Ids']) { $filter.Id = $plan['Ids'] }
            if ($plan['Provider']) { $filter.ProviderName = $plan['Provider'] }
            if ($null -ne $startTime) { $filter.StartTime = $startTime }
            if ($null -ne $endTime) { $filter.EndTime = $endTime }
            $query = [ordered]@{label=$plan.Label;evidence=$file.FullName;ids=$plan['Ids'];provider=$plan['Provider'];start=$Start;end=$End;terms=$Term;limit=$MaxEvents;examined=0;written=0;truncated=$false;status='ok'}
            try {
                $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents ($MaxEvents + 1) -ErrorAction Stop)
                $query.truncated = $events.Count -gt $MaxEvents
                foreach ($event in ($events | Select-Object -First $MaxEvents)) {
                    $query.examined++
                    try {
                        $record = Event-Record $event $file.FullName
                        $serialized = $record | ConvertTo-Json -Depth 12 -Compress
                        if ($Term.Count -gt 0) {
                            $termMatch = $false
                            $searchText = (@($record.data.Values) + @($record.user_data_xml, $record.binary_hex) + @($record.msi_guid_candidates)) -join "`n"
                            if ($record.Contains('message')) { $searchText += "`n" + $record.message }
                            foreach ($needle in $Term) { if ($searchText.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $termMatch=$true; break } }
                            if (-not $termMatch) { continue }
                        }
                        $eventStream.WriteLine($serialized)
                        $query.written++
                    } catch { $parseErrors.Add(@{evidence=$file.FullName;record_id=$event.RecordId;error=$_.Exception.Message}) }
                }
            } catch {
                $query.status = if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { 'no_matching_events' } else { 'query_error' }
                $query['error_id'] = $_.FullyQualifiedErrorId
                $query['error'] = $_.Exception.Message
            }
            $queries.Add($query)
        }
    }
} finally { $eventStream.Dispose() }
$summary = [ordered]@{source=$sourcePath;evtx_files=$files.Count;coverage=$coverage.ToArray();queries=$queries.ToArray();parse_errors=$parseErrors.ToArray();interpretation='Triage exports observations only. Caps apply before literal terms; narrow time/provider/IDs if truncated. Provider ProcessID is not necessarily the subject or client PID. Review EventData/UserData and MSI status codes.'}
$summaryWriter = [IO.StreamWriter]::new([IO.File]::Open($summaryPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write), $utf8)
try { $summaryWriter.WriteLine(($summary | ConvertTo-Json -Depth 12)) } finally { $summaryWriter.Dispose() }
Write-Output ('queries={0} parse_errors={1} output={2}' -f $queries.Count,$parseErrors.Count,$outputPath)
