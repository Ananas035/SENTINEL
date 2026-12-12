<#
.SYNOPSIS
    SENTINEL fixed, non-shell-interpolated sample launcher inside the Windows guest.
.DESCRIPTION
    Re-verifies the staged sample's SHA-256 and regular-file status, then starts it via
    Start-Process -PassThru (no shell invocation). UAC stays enabled: if the sample asks for
    administrator elevation and the launcher token is filtered, Windows shows the normal consent
    prompt and this script waits for the operator's answer.

    The launcher writes execution.json before it may block on UAC, so the host can show
    "awaiting guest UAC approval" instead of hanging or reporting a false success. It then
    rewrites the same file with one of:
      awaiting_uac -> launching -> launched
      awaiting_uac -> denied        (the operator cancelled the prompt)
      preparing   -> failed         (verification or Start-Process failed)

    The host enforces the bounded UAC timeout and terminates the launcher if no answer arrives.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SamplePath,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-fA-F0-9]{64}$')]
    [string]$ExpectedSha256,

    [Parameter(Mandatory = $true)]
    [string]$ExecutionMetaPath,

    [ValidateSet("standard", "administrator")]
    [string]$PrivilegeMode = "",

    [int]$UacTimeoutSeconds = 60
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$metaDir = Split-Path -Parent $ExecutionMetaPath
if ($metaDir -and -not (Test-Path -LiteralPath $metaDir -PathType Container)) {
    New-Item -ItemType Directory -Path $metaDir -Force | Out-Null
}

function Write-ExecutionMeta {
    param([hashtable]$Meta)
    # Write-then-move so a host read never sees a half-written JSON document.
    $temporary = "$ExecutionMetaPath.tmp"
    $json = $Meta | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($temporary, $json, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $temporary -Destination $ExecutionMetaPath -Force
}

function Get-AccountIsAdministrator {
    try {
        $admins = @(Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop)
        return @($admins | Where-Object {
            $leaf = ($_.Name -split "\\")[-1]
            $leaf -ieq $env:USERNAME
        }).Count -gt 0
    } catch {
        try {
            $groupText = (& whoami.exe /groups 2>$null) -join "`n"
            if ($groupText -match 'S-1-5-32-544') { return $true }
            if ($groupText) { return $false }
        } catch {}
    }
    return $null
}

function Test-RequiresElevation {
    param([string]$Path)
    # The requestedExecutionLevel lives in the embedded application manifest. Windows stores it
    # as raw bytes, normally ASCII/UTF-8 and sometimes UTF-16. This is a conservative detector,
    # not a substitute for actually attempting the launch.
    try {
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
        if ($ascii -match 'requestedExecutionLevel[^>]*requireAdministrator') { return $true }
        $unicode = [System.Text.Encoding]::Unicode.GetString($bytes)
        if ($unicode -match 'requestedExecutionLevel[^>]*requireAdministrator') { return $true }
    } catch {}
    return $false
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$tokenElevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$accountIsAdmin = Get-AccountIsAdministrator
$uacEnabled = $null
try {
    $uacValue = (Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -ErrorAction Stop).EnableLUA
    $uacEnabled = ([int]$uacValue -eq 1)
} catch {
    $uacEnabled = $null
}

$base = @{
    launcher_pid = [int]$PID
    sample_path = $SamplePath
    sample_sha256 = $null
    privilege_mode = if ($PrivilegeMode) { $PrivilegeMode } else { $null }
    account_is_admin = $accountIsAdmin
    token_elevated = $tokenElevated
    uac_enabled = $uacEnabled
    elevation_required = $null
    uac_status = "unknown"
    status = "preparing"
    updated_at_utc = (Get-Date).ToUniversalTime().ToString("o")
}

if (-not (Test-Path -LiteralPath $SamplePath -PathType Leaf)) {
    $base.status = "failed"
    $base.error = "Staged sample not found at $SamplePath"
    Write-ExecutionMeta -Meta $base
    throw $base.error
}

$item = Get-Item -LiteralPath $SamplePath -Force
if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    $base.status = "failed"
    $base.error = "Refusing to launch a reparse point / symlink"
    Write-ExecutionMeta -Meta $base
    throw $base.error
}
if ($item.Extension.ToLowerInvariant() -ne ".exe") {
    $base.status = "failed"
    $base.error = "Controlled automatic launch supports .exe PE binaries only (got '$($item.Extension)')"
    Write-ExecutionMeta -Meta $base
    throw $base.error
}

$actualHash = (Get-FileHash -LiteralPath $SamplePath -Algorithm SHA256).Hash.ToLowerInvariant()
$base.sample_sha256 = $actualHash
if ($actualHash -ne $ExpectedSha256.ToLowerInvariant()) {
    $base.status = "failed"
    $base.error = "Guest sample SHA-256 mismatch right before launch"
    Write-ExecutionMeta -Meta $base
    throw $base.error
}

$requiresElevation = Test-RequiresElevation -Path $SamplePath
$base.elevation_required = $requiresElevation
$willPrompt = ($requiresElevation -and $accountIsAdmin -eq $true -and $uacEnabled -eq $true -and -not $tokenElevated)

$workDir = Split-Path -Parent $SamplePath
$launchedAt = (Get-Date).ToUniversalTime().ToString("o")

if ($willPrompt) {
    $base.status = "awaiting_uac"
    $base.uac_status = "awaiting_approval"
    $base.requested_at_utc = (Get-Date).ToUniversalTime().ToString("o")
} else {
    $base.status = "launching"
    $base.uac_status = if ($requiresElevation -and $tokenElevated) { "approved" } else { "not_required" }
}
$base.updated_at_utc = (Get-Date).ToUniversalTime().ToString("o")
Write-ExecutionMeta -Meta $base

try {
    # -Verb RunAs is what actually raises the Windows consent prompt. Without it a
    # requireAdministrator binary fails immediately with error 740 instead of asking.
    $startArgs = @{
        FilePath = $SamplePath
        WorkingDirectory = $workDir
        PassThru = $true
    }
    if ($willPrompt) { $startArgs["Verb"] = "RunAs" }
    $proc = Start-Process @startArgs
    $base.status = "launched"
    $base.pid = [int]$proc.Id
    $base.process_name = [string]$proc.ProcessName
    $base.launched_at_utc = $launchedAt
    $base.launch_method = "powershell_start_process"
    $base.uac_status = if ($willPrompt) { "approved" } else { $base.uac_status }
    $base.updated_at_utc = (Get-Date).ToUniversalTime().ToString("o")
    Write-ExecutionMeta -Meta $base
    Write-Output "LAUNCHED:$($proc.Id)"
} catch {
    $native = $null
    try { $native = [int]$_.Exception.NativeErrorCode } catch { $native = $null }
    $message = [string]$_.Exception.Message
    $cancelled = ($native -eq 1223) -or ($message -match "cancel|canceled|cancelled|denied by the user")
    $elevationUnavailable = ($native -eq 740)
    if ($cancelled) {
        $base.status = "denied"
        $base.uac_status = "denied"
        $base.error = "The guest UAC elevation request was denied or cancelled"
    } elseif ($elevationUnavailable) {
        $base.status = "failed"
        $base.uac_status = "unknown"
        $base.error = "The guest UAC elevation request could not be shown (error 740); no silent elevation is attempted"
    } else {
        $base.status = "failed"
        $base.uac_status = "unknown"
        $base.error = "Start-Process failed before the sample launched: $message"
    }
    $base.updated_at_utc = (Get-Date).ToUniversalTime().ToString("o")
    Write-ExecutionMeta -Meta $base
    throw $base.error
}
