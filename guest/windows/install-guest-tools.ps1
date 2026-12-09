<#
.SYNOPSIS
    Offline, operator-invoked installer for SENTINEL Windows guest tooling.
.DESCRIPTION
    Run ONCE as Administrator inside the isolated Windows VM before powering off and taking
    the clean snapshot (VMWARE_WIN_SNAPSHOT).
    Never downloads anything from the internet and is never invoked by the backend.
    Verifies Microsoft Authenticode signature (and optional pinned SHA-256) on Sysmon64.exe,
    installs Sysmon with the reviewed sysmon-config.xml, copies reviewed collector/launcher/
    preflight scripts into C:\Sentinel\collector with read-only permissions for GuestUser,
    and grants GuestUser membership in 'Event Log Readers' so Sysmon events can be exported
    without Administrator privileges.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SysmonExePath,

    [Parameter(Mandatory = $true)]
    [string]$GuestUser,

    [string]$ExpectedSysmonSha256 = "",

    [string]$InstallDir = "C:\Sentinel"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run install-guest-tools.ps1 from an elevated Administrator PowerShell prompt."
}

if (-not (Test-Path -LiteralPath $SysmonExePath -PathType Leaf)) {
    throw "Sysmon executable not found at '$SysmonExePath'. Download Sysmon offline from Microsoft Sysinternals and verify its signature/hash first."
}

$sig = Get-AuthenticodeSignature -LiteralPath $SysmonExePath
if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "Microsoft") {
    throw "Sysmon Authenticode signature validation failed (Status=$($sig.Status), Subject=$($sig.SignerCertificate.Subject))."
}

$sysmonHash = (Get-FileHash -LiteralPath $SysmonExePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($ExpectedSysmonSha256 -and ($sysmonHash -ne $ExpectedSysmonSha256.Trim().ToLowerInvariant())) {
    throw "Sysmon SHA-256 mismatch! Expected '$ExpectedSysmonSha256', got '$sysmonHash'."
}

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$configSrc = Join-Path $scriptRoot "sysmon-config.xml"
$collectorSrc = Join-Path $scriptRoot "collector"

foreach ($req in @($configSrc, (Join-Path $collectorSrc "preflight-check.ps1"), (Join-Path $collectorSrc "export-sysmon.ps1"), (Join-Path $collectorSrc "launch-sample.ps1"))) {
    if (-not (Test-Path -LiteralPath $req -PathType Leaf)) {
        throw "Missing required repository guest file: $req"
    }
}

$collectorDst = Join-Path $InstallDir "collector"
$runDst = Join-Path $InstallDir "run"
$telemetryDst = Join-Path $InstallDir "telemetry"
foreach ($dir in @($InstallDir, $collectorDst, $runDst, $telemetryDst)) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}

Copy-Item -LiteralPath $configSrc -Destination (Join-Path $InstallDir "sysmon-config.xml") -Force
Copy-Item -LiteralPath (Join-Path $collectorSrc "preflight-check.ps1") -Destination (Join-Path $collectorDst "preflight-check.ps1") -Force
Copy-Item -LiteralPath (Join-Path $collectorSrc "export-sysmon.ps1") -Destination (Join-Path $collectorDst "export-sysmon.ps1") -Force
Copy-Item -LiteralPath (Join-Path $collectorSrc "launch-sample.ps1") -Destination (Join-Path $collectorDst "launch-sample.ps1") -Force

# Lock down InstallDir and collector scripts so GuestUser can read/execute but NOT modify them.
icacls $InstallDir /inheritance:r /grant "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "${GuestUser}:(OI)(CI)RX" | Out-Null
icacls $runDst /grant "${GuestUser}:(OI)(CI)M" | Out-Null
icacls $telemetryDst /grant "${GuestUser}:(OI)(CI)M" | Out-Null

# Grant low-privilege GuestUser read access to Sysmon operational log via Event Log Readers.
$localUser = Get-LocalUser -Name $GuestUser -ErrorAction Stop
if ($localUser) {
    try {
        Add-LocalGroupMember -Group "Event Log Readers" -Member $GuestUser -ErrorAction Stop
    } catch {
        if ($_.Exception.Message -notmatch "already a member") {
            throw
        }
    }
}

# Install or update Sysmon configuration
$existingSvc = Get-Service -Name "Sysmon64", "Sysmon" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $existingSvc) {
    & $SysmonExePath -accepteula -i (Join-Path $InstallDir "sysmon-config.xml")
} else {
    & $SysmonExePath -c (Join-Path $InstallDir "sysmon-config.xml")
}
if ($LASTEXITCODE -ne 0) {
    throw "Sysmon installation/configuration exited with code $LASTEXITCODE"
}

Write-Host "SENTINEL guest tools installed."
Write-Host "  Sysmon SHA-256: $sysmonHash"
Write-Host "  InstallDir:     $InstallDir"
Write-Host "  GuestUser:      $GuestUser (Event Log Readers)"
Write-Host "Next: reboot/log in once as '$GuestUser' to verify Event Log Readers group membership, then power off the VM completely and take snapshot VMWARE_WIN_SNAPSHOT."
