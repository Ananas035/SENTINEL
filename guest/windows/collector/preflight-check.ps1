<#
.SYNOPSIS
    SENTINEL guest-side fail-closed preflight and network isolation verifier.
.DESCRIPTION
    Runs inside the Windows analysis guest via vmrun runProgramInGuest with fixed
    parameters (no shell-interpreted user input). Writes a structured JSON report
    for the host backend to read back and validate.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ReportPath,

    [Parameter(Mandatory = $true)]
    [string]$SamplePath,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-fA-F0-9]{64}$')]
    [string]$ExpectedSha256,

    [Parameter(Mandatory = $true)]
    [string]$CollectorScriptPath,

    [Parameter(Mandatory = $true)]
    [string]$LauncherScriptPath,

    [Parameter(Mandatory = $true)]
    [string]$TelemetryPath,

    [string]$HostProbeTargets = "",

    # The configured role of the dedicated guest account: standard or administrator.
    # -RequireNonAdmin is kept as a legacy alias; the host always passes -ExpectedPrivilege.
    [ValidateSet("standard", "administrator")]
    [string]$ExpectedPrivilege = "",

    [switch]$RequireNonAdmin
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-TcpReachable {
    param(
        [string]$HostAddress,
        [int]$Port,
        [int]$TimeoutMs = 1500
    )
    $client = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect($HostAddress, $Port, $null, $null)
        $connected = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if ($connected -and $client.Connected) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        if ($null -ne $client) {
            try { $client.Close() } catch {}
        }
    }
}

function Test-PingReachable {
    param([string]$Target)
    try {
        $ping = New-Object System.Net.NetworkInformation.Ping
        $reply = $ping.Send($Target, 1200)
        return ($null -ne $reply -and $reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success)
    } catch {
        return $false
    }
}

$checks = @()
$reasons = @()

# 1. Guest identity, configured role, and UAC policy.
# `IsInRole(Administrator)` is the launcher token's elevation state. Under UAC an administrator
# account runs with a filtered token, so it is False even for a real administrator. The
# configured role must therefore be checked against local Administrators group membership.
$expectedPrivilege = $ExpectedPrivilege
if (-not $expectedPrivilege) {
    # Fallback only for a manually run script. The host always passes -ExpectedPrivilege.
    $expectedPrivilege = if ($RequireNonAdmin.IsPresent) { "standard" } else { "administrator" }
}

$tokenElevated = $false
$accountIsAdmin = $null
$uacEnabled = $null
$privilegeOk = $false
$uacOk = $false
$identity = @{
    hostname = $env:COMPUTERNAME
    username = $env:USERNAME
    user = "$env:USERDOMAIN\$env:USERNAME"
    is_admin = $false  # backward-compatible: token elevation, not account membership
    account_is_admin = $null
    token_elevated = $false
    uac_enabled = $null
    privilege_mode = $expectedPrivilege
}
try {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $tokenElevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $identity.is_admin = $tokenElevated
    $identity.token_elevated = $tokenElevated
} catch {
    $checks += @{ name = "guest_identity"; status = "failed"; detail = "identity could not be read: $($_.Exception.Message)" }
    $reasons += "guest_privilege_unverified"
}

try {
    $admins = @(Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop)
    $accountIsAdmin = @($admins | Where-Object {
        $leaf = ($_.Name -split "\\")[-1]
        $leaf -ieq $env:USERNAME
    }).Count -gt 0
} catch {
    # Fallback for systems where Get-LocalGroupMember cannot read the group. `whoami /groups`
    # lists the Administrators SID even for a filtered UAC token (deny-only), which is what we
    # need in order to distinguish account membership from token elevation.
    try {
        $groupText = (& whoami.exe /groups 2>$null) -join "`n"
        if ($groupText -match 'S-1-5-32-544') {
            $accountIsAdmin = $true
        } elseif ($groupText) {
            $accountIsAdmin = $false
        }
    } catch {
        $accountIsAdmin = $null
    }
}

try {
    $uacValue = (Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -ErrorAction Stop).EnableLUA
    $uacEnabled = ([int]$uacValue -eq 1)
} catch {
    $uacEnabled = $null
}

$identity.account_is_admin = $accountIsAdmin
$identity.uac_enabled = $uacEnabled

if ($null -eq $accountIsAdmin) {
    $checks += @{ name = "guest_privilege"; status = "failed"; detail = "local Administrators group membership could not be verified" }
    $reasons += "guest_privilege_unverified"
} elseif ($expectedPrivilege -eq "administrator") {
    if ($accountIsAdmin) {
        $privilegeOk = $true
        $checks += @{ name = "guest_privilege"; status = "passed"; detail = "user=$($env:USERNAME) configured=administrator account_is_admin=True token_elevated=$tokenElevated" }
    } else {
        $checks += @{ name = "guest_privilege"; status = "failed"; detail = "user=$($env:USERNAME) is not a member of the local Administrators group; configured role is administrator" }
        $reasons += "guest_account_not_administrator"
    }
} else {
    if ($accountIsAdmin) {
        $checks += @{ name = "guest_privilege"; status = "failed"; detail = "user=$($env:USERNAME) is a member of the local Administrators group; configured role is standard" }
        $reasons += "guest_account_is_admin"
    } else {
        $privilegeOk = $true
        $checks += @{ name = "guest_privilege"; status = "passed"; detail = "user=$($env:USERNAME) configured=standard account_is_admin=False token_elevated=$tokenElevated" }
    }
}

if ($uacEnabled -eq $true) {
    $uacOk = $true
    $checks += @{ name = "uac_policy"; status = "passed"; detail = "UAC (EnableLUA) is enabled" }
} elseif ($uacEnabled -eq $false) {
    $checks += @{ name = "uac_policy"; status = "failed"; detail = "UAC (EnableLUA) is disabled; enable it before running samples" }
    $reasons += "uac_not_enabled"
} else {
    $checks += @{ name = "uac_policy"; status = "failed"; detail = "UAC policy could not be read" }
    $reasons += "uac_state_unverified"
}

# 2. Guest-side sample existence and SHA-256 verification
$sampleHashActual = $null
try {
    if (-not (Test-Path -LiteralPath $SamplePath -PathType Leaf)) {
        $checks += @{ name = "guest_sample_hash"; status = "failed"; detail = "staged sample file missing" }
        $reasons += "sample_missing_in_guest"
    } else {
        $sampleHashActual = (Get-FileHash -LiteralPath $SamplePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($sampleHashActual -eq $ExpectedSha256.ToLowerInvariant()) {
            $checks += @{ name = "guest_sample_hash"; status = "passed"; detail = "SHA-256 matched in guest" }
        } else {
            $checks += @{ name = "guest_sample_hash"; status = "failed"; detail = "guest SHA-256 mismatch" }
            $reasons += "guest_sample_hash_mismatch"
        }
    }
} catch {
    $checks += @{ name = "guest_sample_hash"; status = "failed"; detail = $_.Exception.Message }
    $reasons += "guest_sample_hash_error"
}

# 3. Guest tooling & collector readiness
$sysmonOk = $false
$collectorOk = $false
$launcherOk = $false
try {
    $svc = Get-Service -Name "Sysmon64", "Sysmon" -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" } | Select-Object -First 1
    if ($null -eq $svc) {
        $checks += @{ name = "sysmon_service"; status = "failed"; detail = "Sysmon service is not running" }
        $reasons += "sysmon_not_running"
    } else {
        $null = Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" -ErrorAction Stop
        $null = Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 1 -ErrorAction SilentlyContinue
        $sysmonOk = $true
        $checks += @{ name = "sysmon_service"; status = "passed"; detail = "$($svc.Name) running and log readable" }
    }
} catch {
    $checks += @{ name = "sysmon_service"; status = "failed"; detail = "Sysmon operational log unreadable: $($_.Exception.Message)" }
    $reasons += "sysmon_log_unreadable"
}

$collectorSha256 = $null
if (Test-Path -LiteralPath $CollectorScriptPath -PathType Leaf) {
    $collectorOk = $true
    $collectorSha256 = (Get-FileHash -LiteralPath $CollectorScriptPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $checks += @{ name = "collector_script"; status = "passed"; detail = "collector script present (sha256=$($collectorSha256.Substring(0, 12))...)" }
} else {
    $checks += @{ name = "collector_script"; status = "failed"; detail = "collector script missing" }
    $reasons += "collector_script_missing"
}

$launcherSha256 = $null
if (Test-Path -LiteralPath $LauncherScriptPath -PathType Leaf) {
    $launcherOk = $true
    $launcherSha256 = (Get-FileHash -LiteralPath $LauncherScriptPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $checks += @{ name = "launcher_script"; status = "passed"; detail = "launcher script present (sha256=$($launcherSha256.Substring(0, 12))...)" }
} else {
    $checks += @{ name = "launcher_script"; status = "failed"; detail = "launcher script missing" }
    $reasons += "launcher_script_missing"
}

# 4. Telemetry and work directory write readiness
$cleanupReady = $false
try {
    $telemetryDir = Split-Path -Parent $TelemetryPath
    if (-not (Test-Path -LiteralPath $telemetryDir -PathType Container)) {
        New-Item -ItemType Directory -Path $telemetryDir -Force | Out-Null
    }
    $probeFile = Join-Path $telemetryDir ".sentinel-write-probe"
    Set-Content -LiteralPath $probeFile -Value "ok" -Encoding UTF8
    Remove-Item -LiteralPath $probeFile -Force
    $cleanupReady = $true
    $checks += @{ name = "telemetry_dir"; status = "passed"; detail = "telemetry directory writable" }
} catch {
    $checks += @{ name = "telemetry_dir"; status = "failed"; detail = "telemetry directory not writable: $($_.Exception.Message)" }
    $reasons += "telemetry_dir_not_writable"
}

# 5. Active fail-closed network isolation check
$internetReachable = $false
$hostReachable = $false
$isolationVerified = $false
$isolationDetails = @()

try {
    $activeConfigs = @(Get-NetIPConfiguration -ErrorAction Stop | Where-Object {
        $_.NetAdapter.Status -eq "Up" -and $_.IPv4Address
    })

    $gateways = @()
    $dnsServers = @()
    foreach ($cfg in $activeConfigs) {
        if ($cfg.IPv4DefaultGateway) {
            foreach ($gw in $cfg.IPv4DefaultGateway) {
                if ($gw.NextHop) { $gateways += $gw.NextHop }
            }
        }
        if ($cfg.DNSServer) {
            foreach ($d in $cfg.DNSServer) {
                if ($d.AddressFamily -eq 2 -and $d.ServerAddresses) {
                    $dnsServers += $d.ServerAddresses
                }
            }
        }
    }
    $gateways = @($gateways | Select-Object -Unique)
    $dnsServers = @($dnsServers | Where-Object { $_ -ne "127.0.0.1" } | Select-Object -Unique)

    # Probe public internet endpoints (must NOT be reachable)
    foreach ($pub in @(@("1.1.1.1", 443), @("8.8.8.8", 53))) {
        if (Test-TcpReachable -HostAddress $pub[0] -Port $pub[1]) {
            $internetReachable = $true
            $isolationDetails += "TCP reachable to public IP $($pub[0]):$($pub[1])"
        }
    }
    if (-not $internetReachable) {
        try {
            $dnsProbe = Resolve-DnsName -Name "example.com" -DnsOnly -QuickTimeout -ErrorAction Stop
            if ($dnsProbe) {
                $internetReachable = $true
                $isolationDetails += "external DNS resolution succeeded"
            }
        } catch {
            # Expected in an isolated VM
        }
    }

    # Probe default gateways, DHCP servers, subnet .1, and any explicit host probe targets
    $hostTargets = New-Object System.Collections.Generic.List[string]
    foreach ($gw in $gateways) { $hostTargets.Add($gw) }
    foreach ($dns in $dnsServers) { $hostTargets.Add($dns) }
    foreach ($cfg in $activeConfigs) {
        foreach ($ipObj in $cfg.IPv4Address) {
            $octets = $ipObj.IPAddress.Split(".")
            if ($octets.Length -eq 4) {
                $hostTargets.Add("$($octets[0]).$($octets[1]).$($octets[2]).1")
            }
        }
    }

    $checkedTargets = @($hostTargets | Select-Object -Unique)
    foreach ($target in $checkedTargets) {
        if (Test-PingReachable -Target $target) {
            $hostReachable = $true
            $isolationDetails += "ICMP reply from host/gateway address $target"
        }
        foreach ($port in @(445, 135, 3389, 5985, 8000)) {
            if (Test-TcpReachable -HostAddress $target -Port $port -TimeoutMs 800) {
                $hostReachable = $true
                $isolationDetails += "TCP reachable to host/gateway ${target}:$port"
            }
        }
    }

    if ($HostProbeTargets) {
        foreach ($entry in ($HostProbeTargets -split ",")) {
            $trimmed = $entry.Trim()
            if (-not $trimmed) { continue }
            $parts = $trimmed -split ":"
            $probeHost = $parts[0].Trim()
            if ($parts.Length -eq 2 -and ($parts[1] -as [int])) {
                if (Test-TcpReachable -HostAddress $probeHost -Port ([int]$parts[1]) -TimeoutMs 1000) {
                    $hostReachable = $true
                    $isolationDetails += "configured host probe target reachable"
                }
            } elseif ($probeHost) {
                if (Test-PingReachable -Target $probeHost) {
                    $hostReachable = $true
                    $isolationDetails += "configured host probe target responded to ICMP"
                }
            }
        }
    }

    if ($internetReachable) {
        $reasons += "internet_reachable"
    }
    if ($hostReachable) {
        $reasons += "host_reachable"
    }
    if (-not $internetReachable -and -not $hostReachable) {
        $isolationVerified = $true
        $checks += @{
            name = "network_isolation"
            status = "passed"
            detail = "no internet or host/gateway reachability detected (up_ipv4_adapters=$($activeConfigs.Count))"
        }
    } else {
        $checks += @{
            name = "network_isolation"
            status = "failed"
            detail = ($isolationDetails -join "; ")
        }
    }
} catch {
    $isolationVerified = $false
    $checks += @{ name = "network_isolation"; status = "failed"; detail = "isolation probe failed: $($_.Exception.Message)" }
    $reasons += "isolation_unverified"
}

$passed = ($reasons.Count -eq 0) -and $privilegeOk -and $uacOk -and $sysmonOk -and $collectorOk -and $launcherOk -and $cleanupReady -and $isolationVerified

$report = @{
    passed = $passed
    privilege_mode = $expectedPrivilege
    account_is_admin = $accountIsAdmin
    token_elevated = $tokenElevated
    uac_enabled = $uacEnabled
    isolation_verified = $isolationVerified
    internet_reachable = $internetReachable
    host_reachable = $hostReachable
    sysmon_ready = $sysmonOk
    collector_ready = $collectorOk
    launcher_ready = $launcherOk
    collector_sha256 = $collectorSha256
    launcher_sha256 = $launcherSha256
    cleanup_ready = $cleanupReady
    sample_sha256 = $sampleHashActual
    identity = $identity
    reasons = $reasons
    checks = $checks
    checked_at_utc = (Get-Date).ToUniversalTime().ToString("o")
}

$reportDir = Split-Path -Parent $ReportPath
if (-not (Test-Path -LiteralPath $reportDir -PathType Container)) {
    New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
}
$report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ReportPath -Encoding UTF8
