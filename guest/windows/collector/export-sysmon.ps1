<#
.SYNOPSIS
    SENTINEL reviewed Sysmon event collector and JSONL exporter.
.DESCRIPTION
    Modes:
      - Check:  Verify Sysmon service + Microsoft-Windows-Sysmon/Operational log + output path.
      - Start:  Record UTC baseline timestamp in StatePath and remove stale OutputPath.
      - Export: Query Microsoft-Windows-Sysmon/Operational events since baseline and write JSONL
                matching backend/app/engines/dynamic/telemetry.py.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Check", "Start", "Export")]
    [string]$Mode,

    [Parameter(Mandatory = $true)]
    [string]$StatePath,

    [Parameter(Mandatory = $true)]
    [string]$OutputPath,

    [int]$MaxEvents = 10000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$SysmonLog = "Microsoft-Windows-Sysmon/Operational"

function Assert-SysmonReady {
    $svc = Get-Service -Name "Sysmon64", "Sysmon" -ErrorAction SilentlyContinue |
        Where-Object { $_.Status -eq "Running" } |
        Select-Object -First 1
    if ($null -eq $svc) {
        throw "Sysmon service is not running"
    }
    $null = Get-WinEvent -ListLog $SysmonLog -ErrorAction Stop
    return $svc.Name
}

function Ensure-ParentDir {
    param([string]$FilePath)
    $parent = Split-Path -Parent $FilePath
    if ($parent -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
}

function ConvertTo-SysmonRecord {
    # Convert one Sysmon event XML element to the flat JSONL record the backend expects.
    # Sysmon stores each field as <Data Name="...">value</Data>. An empty value (for example
    # RuleName) has no text node, so reading the '#text' property throws under
    # Set-StrictMode -Version Latest. InnerText returns an empty string for both empty and
    # non-empty Data elements. The XPath is namespace-agnostic and also tolerates an event
    # without EventData.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Xml.XmlElement]$Event,

        [Parameter(Mandatory = $true)]
        [int]$EventId,

        [AllowNull()]
        [Nullable[datetime]]$TimeCreated
    )

    $record = [ordered]@{
        EventID = $EventId
    }

    foreach ($field in $Event.SelectNodes("*[local-name()='EventData']/*[local-name()='Data']")) {
        $name = [string]$field.GetAttribute("Name")
        if ($name) {
            $record[$name] = [string]$field.InnerText
        }
    }

    if (-not $record.Contains("UtcTime") -and $TimeCreated.HasValue) {
        $record["UtcTime"] = $TimeCreated.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss.fff")
    }
    return $record
}

# Dot-sourcing is used by the regression test to load ConvertTo-SysmonRecord without touching
# the live event log. Normal invocation still runs the requested mode.
if ($MyInvocation.InvocationName -ne ".") {
    $svcName = Assert-SysmonReady

    if ($Mode -eq "Check") {
        Ensure-ParentDir $OutputPath
        Ensure-ParentDir $StatePath
        $null = Get-WinEvent -LogName $SysmonLog -MaxEvents 1 -ErrorAction SilentlyContinue
        Write-Output "OK:$svcName"
        exit 0
    }

    if ($Mode -eq "Start") {
        Ensure-ParentDir $StatePath
        Ensure-ParentDir $OutputPath
        if (Test-Path -LiteralPath $OutputPath) {
            Remove-Item -LiteralPath $OutputPath -Force
        }
        # Subtract 2 seconds so events fired immediately around launch are not missed by clock rounding.
        $sinceUtc = (Get-Date).ToUniversalTime().AddSeconds(-2)
        $state = @{
            since_utc = $sinceUtc.ToString("o")
            sysmon_service = $svcName
            started_at_utc = (Get-Date).ToUniversalTime().ToString("o")
        }
        $state | ConvertTo-Json | Set-Content -LiteralPath $StatePath -Encoding UTF8
        Write-Output "STARTED:$($sinceUtc.ToString('o'))"
        exit 0
    }

    if ($Mode -eq "Export") {
        Ensure-ParentDir $OutputPath
        $sinceUtc = (Get-Date).ToUniversalTime().AddMinutes(-15)
        if (Test-Path -LiteralPath $StatePath -PathType Leaf) {
            $state = Get-Content -LiteralPath $StatePath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($state.since_utc) {
                $sinceUtc = [DateTime]::Parse($state.since_utc).ToUniversalTime()
            }
        }

        $events = @()
        try {
            $events = @(Get-WinEvent -FilterHashtable @{
                LogName = $SysmonLog
                StartTime = $sinceUtc.ToLocalTime()
            } -Oldest -MaxEvents $MaxEvents -ErrorAction Stop)
        } catch {
            # Get-WinEvent throws "No events were found" when the query matches zero records.
            if ($_.Exception.Message -notmatch "No events were found") {
                throw
            }
            $events = @()
        }

        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $writer = New-Object System.IO.StreamWriter($OutputPath, $false, $utf8NoBom)
        $written = 0
        try {
            foreach ($ev in $events) {
                [xml]$doc = $ev.ToXml()
                $record = ConvertTo-SysmonRecord -Event $doc.DocumentElement -EventId ([int]$ev.Id) -TimeCreated $ev.TimeCreated
                $line = ($record | ConvertTo-Json -Compress -Depth 4)
                $writer.WriteLine($line)
                $written++
            }
        } finally {
            $writer.Dispose()
        }
        Write-Output "EXPORTED:$written"
        exit 0
    }
}
