# Sentinel — Setup

Tested layout: Windows 10/11 host (VMware later), but nothing here is Windows-only.

## 1. Prerequisites
| Need | Version | Notes |
|---|---|---|
| Python | 3.11–3.13 (tested on 3.13) | `python --version`. Do not use 3.14+ yet: `yara-python` (required for PE) has prebuilt wheels only up to 3.13 (checked on PyPI, Nov 2026), so on newer Python pip tries to compile it and fails without C build tools. Re-check when a newer `yara-python` is released. On Windows: `py -3.13 -m venv .venv` |
| Node.js | 20+ | for the frontend |
| MongoDB | 6+ | local `mongod` on the default port, or a connection string |
| Detect It Easy CLI (`diec`) | any recent | **required for PE/ELF coverage**, not installed by pip |
| capa (CLI) | 7+ (tested with 10.0.0) | optional; if missing, its analyzer is skipped and shown as `unavailable` |
| YARA rules | any `.yar`/`.yara` set | **required for PE**; the `yara-python` library comes from `backend/requirements.txt` |
| VMware Workstation Pro + a Windows VM | any recent | only for dynamic analysis, see section 3b |

## 2. Backend
```
python -m venv .venv
.venv\Scripts\activate            # Linux/macOS: source .venv/bin/activate
pip install -r backend/requirements.txt
cd backend
copy .env.example .env            # Linux/macOS: cp .env.example .env
```
Edit `backend/.env`:
1. `AUTH_SECRET_KEY` — **required**, 32+ characters. Generate one:
   `python -c "import secrets; print(secrets.token_urlsafe(48))"`
2. `MONGO_URI` / `MONGO_DB_NAME` if Mongo is not on `127.0.0.1:27017`.
3. External tool paths (section 3).

Run:
```
uvicorn app.main:app --reload
```
API docs: http://127.0.0.1:8000/api/docs · health: `/api/health`.

## 3. External tools (DIE, capa, YARA rules)
Large tools and rule sets are not in the zip or git. Install them anywhere you like, then put their paths in `backend/.env`.
Nothing is searched for: a path that is empty or wrong simply means that tool is missing.
```
STATIC_DIEC_PATH=D:/tools/die/diec.exe          # required for a benign PE verdict
STATIC_DIE_DB_DIR=D:/tools/die/db               # optional: only its hash is recorded in results
STATIC_YARA_RULES_DIR=D:/tools/YARA/rules       # required for a benign PE verdict (.yar/.yara, searched recursively)
STATIC_CAPA_PATH=D:/tools/capa/capa.exe         # optional
STATIC_CAPA_RULES_DIR=D:/tools/capa/rules       # optional, passed to capa with -r
STATIC_CAPA_SIGNATURES_DIR=                     # optional, passed with -s (needed by the pip capa, bundled in capa.exe)
```
Relative paths are resolved from `backend/`.

**The platform runs without any of them.** A missing tool is skipped: its analyzer shows as `unavailable` in the
result with the reason, and the analysis still finishes with everything else.

**Tool check at startup.** When the backend starts, it prints one line per analyzer in the terminal, for example:
```
WARNING app.engines.registry static analysis tool check
  [OK]      pe_structure     required for pe       ready
  [MISSING] die              required for elf, pe  STATIC_DIEC_PATH is not set
  [MISSING] capa             optional              STATIC_CAPA_PATH is not set
  A PE cannot get a benign verdict until the required tools above are configured in .env.
```
`[OK]` means it can run, `[MISSING]` says which setting to fix. Restart the backend after changing `.env`.

**Why a PE is not called benign without DIE and YARA:** a clean result from a scan that did not run would be false.
Without them coverage is `partial` and the verdict becomes `insufficient_evidence` (suspicious or malicious-leaning
verdicts from the remaining evidence are still shown). That is intentional; nothing is faked.

## 3b. Dynamic analysis VM (VMware)
Dynamic analysis supports two modes controlled by `VMWARE_EXECUTION_ENABLED` in `backend/.env`:
- **Safe preparation & manual inspection (`VMWARE_EXECUTION_ENABLED=false`, default for new installs):** restores the clean snapshot, checks `.vmx` networking, boots the VM, copies and SHA-256 verifies the sample, opens the pre-execution inspection window for `VMWARE_INSPECTION_SECONDS` (default 600s / 10 minutes), optionally imports an existing Sysmon JSONL export, removes the sample, and powers the VM off. Execution is disabled, so "Finish inspection and continue" and expiry both only advance to cleanup.
- **Controlled automatic execution (`VMWARE_EXECUTION_ENABLED=true`):** opens the same pre-execution inspection window first, then runs only after the operator chooses **Finish inspection and continue** (or expiry, when `VMWARE_AUTO_EXECUTE_AFTER_INSPECTION=true` was explicitly set). It requires offline guest tooling (`guest/windows/`), runs fail-closed safety preflight checks (VM identity, powered-off snapshot, `.vmx` network, Tools + login, host+guest SHA-256, collector/launcher readiness, and active guest-side internet/host isolation probes), starts the Sysmon collector baseline, launches the verified `.exe` via the fixed reviewed launcher (`launch-sample.ps1`) with no shell-interpreted input, monitors up to `observation_seconds` (120s default, 30–600s) or manual stop, confirms process termination, exports and imports Sysmon JSONL telemetry, removes the sample and temporary collector files, and powers the VM off.

The configured development VM has `VMWARE_EXECUTION_ENABLED=true` and `VMWARE_AUTO_EXECUTE_AFTER_INSPECTION=false`: expiry cleans up, and execution happens only after the operator explicitly clicks **Finish inspection and continue**. This was verified end-to-end on 2026-12-09 (see the verified block below). A new installation should still start with `false` until its own isolation and cleanup are proven.

One-time VM preparation, by hand:
1. Create the Windows VM in VMware Workstation and install **VMware Tools** in it.
2. Set its network adapter to **Host-only** (or a custom isolated VMnet) and, for a strong guarantee, disconnect the NIC at power-on by setting `ethernet0.startConnected = "FALSE"` in the `.vmx` while leaving `ethernet0.connectionType = "hostonly"` (the engine refuses NAT/bridged adapters). Verify isolation from inside the guest: the adapter must report `Disconnected`, routes must be loopback-only, and the host gateway, DNS, and internet must be unreachable. The configured VM uses the disconnected-NIC method; do not rely on the adapter type alone.
3. Create a low-privilege local account in the guest (this is `VMWARE_GUEST_USER`) and log in with it once, so its profile and
   Desktop folder exist. The sample is copied directly to that user's Desktop (`C:\Users\<user>\Desktop`); set
   `VMWARE_GUEST_SAMPLE_DIR` only if you want to use another existing folder. The configured `sentinel` account is **not** in local Administrators; it is only in `Event Log Readers`, has medium integrity, can write `C:\Sentinel\run` and `C:\Sentinel\telemetry`, and can read (not write) `C:\Sentinel\collector`.
4. For controlled execution and Sysmon telemetry, install the reviewed offline guest tools (`guest/windows/README.md`) as Administrator inside the VM using `guest/windows/install-guest-tools.ps1` and a locally downloaded, Authenticode- and SHA-256-verified `Sysmon64.exe`. Never install tools from the backend at runtime. The configured guest has Sysmon 15.22 (SHA-256 `83d31f2478dc6716cfdbf69e5c384bf043072b5f0d8d7b2eea365f709fda4352`, Authenticode valid, service `Sysmon64` running) and the reviewed config (SHA-256 `d39836af1904c44203c49f475b1e1539d3d7ad761e96c99f6d42845c2611c8fa`).
5. Power the VM **completely off** and take a snapshot of it in that clean state. Its name is `VMWARE_WIN_SNAPSHOT`. The configured VM uses `clean-sysmon-v2`, created powered off after the tooling and low-privilege changes. It was reverted and booted to confirm Tools, tooling, the non-admin account, and isolation survive; the previous `clean-sysmon` was deleted only after v2 passed.
   Take the snapshot with the VM off: execution preflight refuses snapshots that restore already running (`VMWARE_REQUIRE_POWERED_OFF_SNAPSHOT=true`).
6. Put the required `VMWARE_` values in `backend/.env` (see `backend/.env.example`) and restart the backend. The terminal prints
   a check table (`dynamic analysis requirements check`) with `[OK]`/`[MISSING]` for each.
7. Guest telemetry path: set `VMWARE_GUEST_TELEMETRY_PATH=C:\Sentinel\telemetry\sysmon.jsonl` (required when `VMWARE_EXECUTION_ENABLED=true`; optional when `false`). `VMWARE_TELEMETRY_MAX_BYTES` (default 32 MiB) and `VMWARE_TELEMETRY_MAX_EVENTS` (default 10000; the configured `.env` uses 30000) bound the import. Missing or empty exports are always reported as coverage gaps, never as "nothing happened".

**Verified on the configured VM (2026-12-09).** The VM is `Windows 10 x64` (`uuid.bios 56 4d e7 c5 78 54 41 a5-dc 97 54 37 7c 8f 9f 23`), snapshot `clean-sysmon-v2`, VMware Tools running, `sentinel` non-administrator with only `Event Log Readers`. With the NIC disconnected at power-on the guest reported `Disconnected`, loopback-only routes, and no reachability to the host gateway (`192.168.146.1`), `1.1.1.1`, or `8.8.8.8`. Two controlled runs used a host-side copy of signed `notepad.exe` (SHA-256 `2d0b3948c1edc5c6a1d1f3e3658613252cfbbfa1b98b46cb7cc8e5bf2efb158f`, Authenticode valid, signer `CN=Microsoft Windows`), never launched on the host: the second used the real configuration (`VMWARE_EXECUTION_ENABLED=true`, `VMWARE_AUTO_EXECUTE_AFTER_INSPECTION=false`) and the explicit **Finish inspection and continue** action. All nine preflight checks passed; the guest launcher started PID 3324, the process exited, 1,016 unique events were imported, the sample and temporary files were removed, the VM powered off, and `dynamic_vm_state` returned to `idle` without quarantine. No uploaded or suspicious sample was executed.

What each run does: restore the snapshot, check the adapter type in the `.vmx`, start the VM (unless the restored snapshot is
already running), wait for VMware Tools, copy the sample directly to the guest user's Desktop, verify the file exists in the
guest, read it back to compare its SHA-256 with the uploaded sample, then open the pre-execution manual inspection window.
The guest filename is `SENTINEL-sample` with the uploaded extension preserved (for example, `SENTINEL-sample.exe`).

During the inspection window the run stays `running` at stage `inspection_window`. The analysis page shows a live
countdown and two distinct actions:
- **Finish inspection and continue** ends the window. With execution enabled it advances to the fail-closed preflight and,
  only if every check passes, executes the sample; the button and its confirmation say so explicitly. With execution
  disabled it only advances to cleanup.
- **Stop inspection and clean up now** ends the window without ever launching the sample, deletes the staged sample, and
  powers the VM off.

At expiry the same rule applies: the sample is executed only when `VMWARE_EXECUTION_ENABLED=true` **and**
`VMWARE_AUTO_EXECUTE_AFTER_INSPECTION=true` were both explicitly set, after the fail-closed preflight. The default
`false` means expiry always cleans up without executing, and the UI states which case applies. The configured `.env`
keeps `VMWARE_AUTO_EXECUTE_AFTER_INSPECTION=false`, so timeout never implies consent. During controlled execution,
**Stop execution and clean up now** terminates the guest process, exports telemetry, removes artifacts, and powers the
VM off.

Cleanup deletes the staged sample (clearing a Windows read-only attribute first, because the copy inherits it from the
host file), confirms it is gone, and powers the VM off (confirmed). The read-only flag is cleared through a fixed
PowerShell property write, not a direct `attrib.exe -R`: vmrun quotes each guest argument, so `attrib` receives `"-R"`
and silently does nothing. This cleanup/recovery path was verified on the configured VM on 2026-12-08 and again after
both real controlled runs on 2026-12-09. The result is not marked `clean` until both the delete and the power-off
succeed.
The window and its expiry are persisted in the `dynamic_vm_state` collection, so a backend restart during the window is
detected on the next startup: the VM is force-stopped, quarantined, and the interrupted run is marked failed. A restart
during an open window cannot be resumed with "continue"; recover it with the stop-VM action first.

Only one dynamic run uses the VM at a time. If the snapshot reset or the cleanup fails, the VM is hard-powered-off and
quarantined; later runs refuse with `vm_quarantined` until the stop-VM action recovers it. Recovery deletes the staged
sample and the known temporary files and confirms they are gone before clearing the flag. If the guest is reachable and
a delete fails, the quarantine stays and the API returns `vm_stop_failed` with the reason; repeated attempts retry the
same cleanup. A failed cleanup normally powers the VM off before quarantining it, so recovery often cannot inspect the
guest at all: in that case the flag is cleared only after the configured clean snapshot is confirmed to exist, because
every run restores that snapshot before staging, so a leftover file is discarded there. Recovery never reverts the
snapshot itself, and it keeps the quarantine if the snapshot is unusable. The next run still restores the clean
snapshot first. The quarantine is persisted, so it also survives a backend restart. On 2026-12-08 the reachable-guest
failure path, repeated retries, the successful recovery, and the powered-off branch were exercised on the configured
VM; the missing/unusable-snapshot branch is covered by tests only, because the snapshot must not be replaced or deleted
while verifying it. Both 2026-12-09 controlled runs ended with no quarantine.

If `VMWARE_GUEST_TELEMETRY_PATH` is set, the export is read back before cleanup, while the VM and VMware Tools are still
up. It is parsed on the host (no code runs in the guest): process create/terminate events become a process tree, network
and DNS events fill the Network tab, file and registry events fill Artifacts, and the raw records are stored in the
`dynamic_events` collection. Parent links use Sysmon's `ProcessGuid`; a PID fallback is used only when no GUIDs exist and
the PPID maps to exactly one process. Missing categories, an empty export, an unreadable export and an unconfigured path
are all shown as coverage gaps. The result never claims which process was the sample. See `backend/app/engines/dynamic/
telemetry.py` for the exact Sysmon JSONL contract.

The import was verified against a real Sysmon/EVTX export on 2026-12-09. Sysmon on this guest emits many separate log
records with identical event data for some registry notifications (one EventID 12 was repeated up to 58 times in a
10-minute diagnostic window). The host deduplicates by a stable full-record hash and records how many duplicates were
removed, so the persisted counts are honest. Because duplicates inflate the raw export and the guest query is
oldest-first, a run that hits `VMWARE_TELEMETRY_MAX_EVENTS` keeps the earliest events; raise the limit for long, noisy
runs if the result reports truncation. A guest event whose XML contains a control character can abort the export; the
engine then records telemetry as a coverage gap instead of inventing data. The collector baseline subtracts two seconds,
so an isolation probe issued just before the collector starts can appear as an early DNS/network event (observed once
with `example.com`); that is sandbox tooling, not the sample, and no process is ever labelled as sample lineage.

Know the limits: the guest password is passed to `vmrun` as a command-line argument (visible to other local users in the process list,
so use a dedicated throwaway guest account); the `.vmx` adapter check plus the active guest probes prove the configured
VM cannot reach the host gateway, DNS, or internet at that moment, but they are not a packet-filtering sandbox; the
file's existence is checked in the guest and its SHA-256 is compared by reading the copy back; deleting the staged sample
does not prove the guest is otherwise unchanged, and the clean snapshot is the real reset guarantee. The controlled
execution, timeout/termination, and stop branches are exercised with the `vmrun` stand-in where reproducing them on real
VMware would be unsafe; the happy path and explicit-continue path are verified on real VMware. Packet capture,
Suricata detections, and behavioral verdicts remain unimplemented, so a Dynamic result stays `inconclusive`.

## 4. Frontend
```
cd frontend
copy .env.example .env
npm install
npm run dev
```
Open http://localhost:5173 and create an account. Dev requests to `/api` are proxied to `VITE_DEV_API_TARGET`
(default `http://127.0.0.1:8000`).

## 5. Tests
```
cd backend
pip install -r requirements-dev.txt
pytest
```
API tests use an in-memory MongoDB stand-in (`mongomock`), so they do not need a running Mongo. Tests that need the real
Detect It Easy run automatically when `diec` is found (see section 3) and are skipped otherwise.

## 6. Troubleshooting
| Symptom | Cause / fix |
|---|---|
| App exits at start about `AUTH_SECRET_KEY` | unset, too short, or still `CHANGE_ME...` |
| `die: unavailable` in results | `diec` not found; run the tool check, set `STATIC_DIEC_PATH` |
| `yara: unavailable` | no `.yar`/`.yara` files in the rules folder, or `yara-python` failed to install |
| `capa: failed (... signatures path ... does not exist)` | pip-installed capa needs `STATIC_CAPA_SIGNATURES_DIR`; the standalone exe does not |
| `yara: partial (N rule file(s) failed to compile)` | some community rules need modules your YARA build lacks; those files are skipped, the rest ran |
| `die: failed (... not valid JSON / shape not recognised)` | your DIE build's `-j` output differs; send a sample output so the parser can be fixed |
| `authenticode: unavailable` on Linux | `oscrypto`/OpenSSL 3 bug, see the note in `backend/requirements.txt` |
| Dynamic run fails with `dynamic_not_configured` | one of the `VMWARE_` settings is empty or wrong; the message names it |
| Dynamic run fails with `network_not_isolated` | the VM's adapter is NAT/bridged; change it to Host-only, then retake the clean snapshot |
| Dynamic run fails at `start_vm` with a vmrun timeout | If the VM did start, the engine checks its running state and continues; otherwise inspect the VMware UI and backend error before retrying |
| Dynamic run fails at `wait_for_vmware_tools` | VMware Tools is not installed or not running in the snapshot, or the guest needs longer: raise `VMWARE_TOOLS_TIMEOUT_SECONDS` |
| Dynamic run fails at `copy_sample_to_guest` | check `VMWARE_GUEST_USER`/`VMWARE_GUEST_PASSWORD` and confirm the guest user's Desktop (or configured destination folder) exists |
| Upload rejected as unsupported | only types listed in `STORAGE_ALLOWED_FILE_TYPES` (currently `pe`) are accepted |