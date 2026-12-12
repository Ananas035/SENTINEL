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

    [string]$InstallDir = "C:\Sentinel",

    # The role the backend is configured to verify (VMWARE_GUEST_PRIVILEGE). UAC stays enabled
    # in both modes; administrator mode means the account is a member of the local
    # Administrators group and will receive a normal consent prompt for elevating samples.
    [ValidateSet("standard", "administrator")]
    [string]$GuestPrivilege = "standard"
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

# An earlier run may have locked the collector down for this same account (administrator role),
# so restore temporary write access before refreshing the reviewed files. The final ACL below
# removes it again.
icacls $collectorDst /grant "Administrators:(OI)(CI)F" | Out-Null

Copy-Item -LiteralPath $configSrc -Destination (Join-Path $InstallDir "sysmon-config.xml") -Force
Copy-Item -LiteralPath (Join-Path $collectorSrc "preflight-check.ps1") -Destination (Join-Path $collectorDst "preflight-check.ps1") -Force
Copy-Item -LiteralPath (Join-Path $collectorSrc "export-sysmon.ps1") -Destination (Join-Path $collectorDst "export-sysmon.ps1") -Force
Copy-Item -LiteralPath (Join-Path $collectorSrc "launch-sample.ps1") -Destination (Join-Path $collectorDst "launch-sample.ps1") -Force

# The backend pins these exact bytes in tools-manifest.json and blocks execution on any
# mismatch, so verify the copies now instead of discovering the problem at the next preflight.
# This catches a transfer that rewrote line endings (clipboard, shared folder, or a host
# checkout with core.autocrlf=true) and a manifest that is stale relative to the reviewed files.
$manifestPath = Join-Path $scriptRoot "tools-manifest.json"
if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $installedScripts = [ordered]@{
        "sysmon-config.xml"   = Join-Path $InstallDir "sysmon-config.xml"
        "preflight-check.ps1" = Join-Path $collectorDst "preflight-check.ps1"
        "export-sysmon.ps1"   = Join-Path $collectorDst "export-sysmon.ps1"
        "launch-sample.ps1"   = Join-Path $collectorDst "launch-sample.ps1"
    }
    foreach ($name in $installedScripts.Keys) {
        $entry = $manifest.reviewed_scripts.$name
        if ($null -eq $entry -or -not $entry.sha256) {
            throw "tools-manifest.json has no pinned SHA-256 for '$name'; refusing to install unverified tooling."
        }
        $expected = $entry.sha256.Trim().ToLowerInvariant()
        $actual = (Get-FileHash -LiteralPath $installedScripts[$name] -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "Installed '$name' SHA-256 $actual does not match tools-manifest.json ($expected). The copy changed the bytes (line endings?) or the manifest is stale; re-sync the reviewed files and retry."
        }
        Write-Host "  verified $name $actual"
    }
} else {
    Write-Warning "tools-manifest.json was not found next to the installer, so the copied file hashes were not verified. The backend will still refuse to run if they do not match."
}

# Lock down InstallDir and collector scripts so GuestUser can read/execute but NOT modify them.
icacls $InstallDir /inheritance:r /grant "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "${GuestUser}:(OI)(CI)RX" | Out-Null
icacls $runDst /grant "${GuestUser}:(OI)(CI)M" | Out-Null
icacls $telemetryDst /grant "${GuestUser}:(OI)(CI)M" | Out-Null

if ($GuestPrivilege -eq "administrator") {
    # Administrators membership would otherwise grant the guest account write access through the
    # inherited ACE on the collector folder. Keep the reviewed scripts read-only for that account
    # too, so it can write only to run/ and telemetry/ while SYSTEM retains full control.
    icacls $collectorDst /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "${GuestUser}:(OI)(CI)RX" /remove:g "Administrators" | Out-Null
}

# UAC must stay enabled in both configured roles. Never disable it or pre-approve elevation.
$enableLua = (Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -ErrorAction Stop).EnableLUA
if ([int]$enableLua -ne 1) {
    throw "UAC (EnableLUA) is disabled. Re-enable UAC before configuring the SENTINEL guest."
}

$localUser = Get-LocalUser -Name $GuestUser -ErrorAction Stop
if ($localUser) {
    if ($GuestPrivilege -eq "administrator") {
        try {
            Add-LocalGroupMember -Group "Administrators" -Member $GuestUser -ErrorAction Stop
        } catch {
            if ($_.Exception.Message -notmatch "already a member") {
                throw
            }
        }
    }
    # Event Log Readers is harmless for an administrator and keeps the collector working for a
    # standard account.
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
Write-Host "  GuestUser:      $GuestUser (configured role: $GuestPrivilege; UAC enabled)"
Write-Host "Next: reboot/log in once as '$GuestUser' to verify its group membership, then power off the VM completely and take snapshot VMWARE_WIN_SNAPSHOT."
