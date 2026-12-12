# SENTINEL Windows Guest Tooling Setup

This folder contains the reviewed, offline guest-side configuration and PowerShell scripts required for **controlled sample execution** and **Sysmon telemetry collection** inside the isolated Windows analysis VM.

Nothing in this folder is ever executed on the host, and the backend never downloads or installs software into the guest at runtime.

## Reviewed Toolset

| Component | Source | Version / Pinning | Permissions | Purpose |
|---|---|---|---|---|
| **VMware Tools** | VMware Workstation guest ISO | Matches host VMware Workstation | `SYSTEM` service (`VMTools`) | Required for `vmrun` guest operations (`copyFileFromHostToGuest`, `copyFileFromGuestToHost`, `runProgramInGuest`, `listProcessesInGuest`, `killProcessInGuest`, `fileExistsInGuest`, `deleteFileInGuest`). |
| **Microsoft Sysinternals Sysmon** (`Sysmon64.exe`) | Official Microsoft Sysinternals (`https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon`) | Pinned manually by operator at install time; verify Microsoft Authenticode signature and SHA-256 (`tools-manifest.json`) | Kernel driver + `SYSTEM` service (`Sysmon64`) | Records Event IDs `1` (process create), `3` (network connect), `5` (process terminate), `11` (file create), `12/13/14` (registry), `22` (DNS). |
| **`sysmon-config.xml`** | This repository (`guest/windows/sysmon-config.xml`) | Schema `4.90`, pinned SHA-256 in `tools-manifest.json` | Read-only to guest user | Scopes Sysmon to the exact Event IDs expected by `telemetry.py` and suppresses noisy events. |
| **Windows PowerShell 5.1** | Built-in Windows OS (`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`) | Built-in OS component | Dedicated guest account (`VMWARE_GUEST_USER`) | Executes the fixed, reviewed collector, preflight, and launcher scripts without shell-interpolated user input. |
| **`preflight-check.ps1`** | This repository (`guest/windows/collector/preflight-check.ps1`) | Pinned SHA-256 in `tools-manifest.json` | Read/execute only (`RX`) for `VMWARE_GUEST_USER` | Verifies the configured guest role, sample SHA-256, Sysmon + collector readiness, writable telemetry directory, and fail-closed active network isolation. |
| **`export-sysmon.ps1`** | This repository (`guest/windows/collector/export-sysmon.ps1`) | Pinned SHA-256 in `tools-manifest.json` | Read/execute only (`RX`) for `VMWARE_GUEST_USER` (`Event Log Readers`) | Records start baseline and exports Sysmon events as JSONL to `VMWARE_GUEST_TELEMETRY_PATH`. |
| **`launch-sample.ps1`** | This repository (`guest/windows/collector/launch-sample.ps1`) | Pinned SHA-256 in `tools-manifest.json` | Read/execute only (`RX`) for `VMWARE_GUEST_USER` | Re-verifies staged `.exe` SHA-256, launches with `Start-Process -PassThru`, and records PID/launch timestamp. |

## Offline Guest Preparation Procedure

1. Keep the VM network isolated (Host-only or isolated custom VMnet with host firewall / disabled host adapter routing so the guest cannot reach the host or internet).
2. Transfer `guest\windows\` and your downloaded, verified `Sysmon64.exe` into the VM once during setup (e.g., via shared setup ISO or temporary copy before snapshot).
3. Inside the VM, open an **elevated Administrator PowerShell** and verify `Sysmon64.exe` signature and SHA-256:
   ```powershell
   Get-AuthenticodeSignature .\Sysmon64.exe
   Get-FileHash .\Sysmon64.exe -Algorithm SHA256
   ```
   Record the exact Sysmon version and SHA-256 in your deployment notes / `tools-manifest.json`.
4. Run the installer with `-ExpectedSysmonSha256`:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install-guest-tools.ps1 `
     -SysmonExePath .\Sysmon64.exe `
     -GuestUser <GuestUser> `
     -ExpectedSysmonSha256 <SHA256_HEX>
   ```
5. Log out and sign in once as the guest account (`VMWARE_GUEST_USER`) so the `Event Log Readers` membership takes effect and the Desktop folder exists. Confirm `export-sysmon.ps1 -Mode Check` succeeds as that account:
   ```powershell
   powershell -NoProfile -File C:\Sentinel\collector\export-sysmon.ps1 `
     -Mode Check `
     -StatePath C:\Sentinel\run\collector-state.json `
     -OutputPath C:\Sentinel\telemetry\sysmon.jsonl
   ```
6. Remove any temporary setup installers from the guest, **power the Windows VM completely OFF** (do not suspend or snapshot while running), and take the clean snapshot named in `VMWARE_WIN_SNAPSHOT`.
7. In `backend/.env`, set `VMWARE_GUEST_TELEMETRY_PATH=C:\Sentinel\telemetry\sysmon.jsonl`. Keep `VMWARE_EXECUTION_ENABLED=false` until preflight isolation and cleanup/recovery are verified on the real VM.
8. If any reviewed script under `guest/windows/` changes, re-run this installer inside a clean guest and take a new snapshot. The backend copies each script back to the host and compares its SHA-256 with `tools-manifest.json` before launch; a mismatch blocks execution rather than trusting a modified guest script.
