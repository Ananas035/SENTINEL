<#
.SYNOPSIS
    SENTINEL fixed, non-shell-interpolated sample launcher inside the Windows guest.
.DESCRIPTION
    Re-verifies the staged sample's SHA-256 and regular-file status, starts it via
    Start-Process -PassThru (no shell invocation), and writes execution.json with the
    resulting PID and UTC launch timestamp.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SamplePath,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-fA-F0-9]{64}$')]
    [string]$ExpectedSha256,

    [Parameter(Mandatory = $true)]
    [string]$ExecutionMetaPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$metaDir = Split-Path -Parent $ExecutionMetaPath
if ($metaDir -and -not (Test-Path -LiteralPath $metaDir -PathType Container)) {
    New-Item -ItemType Directory -Path $metaDir -Force | Out-Null
}

if (-not (Test-Path -LiteralPath $SamplePath -PathType Leaf)) {
    throw "Staged sample not found at $SamplePath"
}

$item = Get-Item -LiteralPath $SamplePath -Force
if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    throw "Refusing to launch a reparse point / symlink"
}
if ($item.Extension.ToLowerInvariant() -ne ".exe") {
    throw "Controlled automatic launch supports .exe PE binaries only (got '$($item.Extension)')"
}

$actualHash = (Get-FileHash -LiteralPath $SamplePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualHash -ne $ExpectedSha256.ToLowerInvariant()) {
    throw "Guest sample SHA-256 mismatch right before launch"
}

$workDir = Split-Path -Parent $SamplePath
$launchedAt = (Get-Date).ToUniversalTime().ToString("o")
$proc = Start-Process -FilePath $SamplePath -WorkingDirectory $workDir -PassThru

$meta = [ordered]@{
    status = "launched"
    pid = [int]$proc.Id
    process_name = [string]$proc.ProcessName
    sample_path = $SamplePath
    sample_sha256 = $actualHash
    launched_at_utc = $launchedAt
    launch_method = "powershell_start_process"
}
$meta | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ExecutionMetaPath -Encoding UTF8
Write-Output "LAUNCHED:$($proc.Id)"
