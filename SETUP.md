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
Dynamic analysis has one workflow; `VMWARE_EXECUTION_ENABLED` decides whether the sample is launched:
- **Preparation only (`VMWARE_EXECUTION_ENABLED=false`, default for new installs):** restores the clean snapshot, checks `.vmx` networking, boots the VM, copies and SHA-256 verifies the sample, optionally imports an existing Sysmon JSONL export, then removes the sample and powers the VM off. No manual inspection window opens and nothing is executed.
- **Automatic execution + UAC/app-window-gated post-launch inspection (`VMWARE_EXECUTION_ENABLED=true`):** after the same restore/boot/stage/hash steps it runs the fail-closed safety preflight (VM identity, powered-off snapshot, `.vmx` network, Tools + login, host+guest SHA-256, collector/launcher readiness, and active guest-side internet/host isolation probes), starts the Sysmon collector baseline, **automatically launches** the verified `.exe` through the fixed reviewed launcher (`launch-sample.ps1`, no shell-interpreted input), and waits for the sample. If Windows raises a UAC prompt, it is left visible in the guest console and reported as awaiting approval; the operator answers it, and Sentinel never clicks Yes or disables UAC. Once the launch is confirmed, a bounded window probe (`VMWARE_WINDOW_TIMEOUT_SECONDS`, default 60s) waits until the process still exists and its interactive application window is available. Only then does the single post-launch manual inspection window open for `VMWARE_INSPECTION_SECONDS` (default 600s); no manual countdown or phase starts while Windows is at UAC or the window is missing. A bounded `observation_seconds` process monitor (120s default, 30–600s) and the initial Sysmon export/import run **inside** that window. If the process exits first, the window times out, or the operator stops while waiting, no manual window opens and the run reports that reason before collecting telemetry and cleaning up. At finish/stop/expiry Sentinel terminates the sample if it is still running, runs the final cumulative Sysmon export/import (so events created during inspection are included), removes the sample and temporary collector files, verifies cleanup, and powers the VM off.

The configured development VM has `VMWARE_EXECUTION_ENABLED=true`, `VMWARE_GUEST_PRIVILEGE=administrator`, and `VMWARE_REQUIRE_NON_ADMIN_GUEST=false`. The automatic launch → UAC/app-window wait → inspection window → final export/cleanup flow was verified end-to-end on 2026-12-11 (inspection/finish) and 2026-12-12 (app-window gate) with purpose-built benign test programs (see the verified block below). A new installation should still start with `VMWARE_EXECUTION_ENABLED=false` until its own isolation and cleanup are proven.

One-time VM preparation, by hand:
1. Create the Windows VM in VMware Workstation and install **VMware Tools** in it.
2. Set its network adapter to **Host-only** (or a custom isolated VMnet) and, for a strong guarantee, disconnect the NIC at power-on by setting `ethernet0.startConnected = "FALSE"` in the `.vmx` while leaving `ethernet0.connectionType = "hostonly"` (the engine refuses NAT/bridged adapters). Verify isolation from inside the guest: the adapter must report `Disconnected`, routes must be loopback-only, and the host gateway, DNS, and internet must be unreachable. The configured VM keeps `ethernet0.connectionType = "hostonly"` and has the NIC **disabled inside the guest** (adapter `Disabled`, no active IPv4 address or route), which was verified with the same active probes; do not rely on the adapter type alone.
3. Create a dedicated local account in the guest (this is `VMWARE_GUEST_USER`) and log in with it once, so its profile and
   Desktop folder exist. The sample is copied directly to that user's Desktop (`C:\Users\<user>\Desktop`); set
   `VMWARE_GUEST_SAMPLE_DIR` only if you want to use another existing folder. The configured `sentinel` account is in local **Administrators** and **Event Log Readers** (`VMWARE_GUEST_PRIVILEGE=administrator`); UAC stays enabled. Administrator mode lets a sample that requests elevation run without the sandbox's own token being the blocker, but it also means a sample can make system-wide changes inside the disposable guest. The VM is restored from the clean snapshot before every run. The collector folder remains `SYSTEM:F` + `sentinel:RX`, so the account cannot modify the reviewed scripts.
4. For controlled execution and Sysmon telemetry, install the reviewed offline guest tools (`guest/windows/README.md`) as Administrator inside the VM using `guest/windows/install-guest-tools.ps1` and a locally downloaded, Authenticode- and SHA-256-verified `Sysmon64.exe`. Never install tools from the backend at runtime. The configured guest has Sysmon 15.30.0.0 (SHA-256 `1a5186d20f3ac172036ae67838dfd2368767ee2ff2bc551e9dfbb8eafdaab551`, Authenticode valid, service `Sysmon64` running) and the reviewed config (SHA-256 `d39836af1904c44203c49f475b1e1539d3d7ad761e96c99f6d42845c2611c8fa`). The installer verifies every copied file against `tools-manifest.json` immediately, and `.gitattributes` pins the reviewed guest tooling to LF; keep those line endings when syncing by hand, or the pinned SHA-256 values will not match.
5. Power the VM **completely off** and take a snapshot of it in that clean state. Its name is `VMWARE_WIN_SNAPSHOT`. The configured VM uses `clean-sysmon-v5` (see `backend/.env`). `clean-sysmon-v4` was created powered off on 2026-12-11 after the fixed scripts and Sysmon 15.30 were installed and verified, and it was reverted and booted to confirm Tools, tool hashes, the account/groups, Sysmon, and isolation survive. The six earlier snapshots (`clean-sysmon`, `clean-sysmon-admin-v1`, `clean-sysmon-admin-v2`, `clean-sysmon-v2`, `clean-sysmon-v3`, `clean-sysmon-v4`) remain preserved.
   Take the snapshot with the VM off: execution preflight refuses snapshots that restore already running (`VMWARE_REQUIRE_POWERED_OFF_SNAPSHOT=true`).
6. Put the required `VMWARE_` values in `backend/.env` (see `backend/.env.example`) and restart the backend. The terminal prints
   a check table (`dynamic analysis requirements check`) with `[OK]`/`[MISSING]` for each.
7. Guest telemetry path: set `VMWARE_GUEST_TELEMETRY_PATH=C:\Sentinel\telemetry\sysmon.jsonl` (required when `VMWARE_EXECUTION_ENABLED=true`; optional when `false`). `VMWARE_TELEMETRY_MAX_BYTES` (default 32 MiB) and `VMWARE_TELEMETRY_MAX_EVENTS` (default 10000; the configured `.env` uses 30000) bound the import. Missing or empty exports are always reported as coverage gaps, never as "nothing happened".

**Verified on the configured VM (2026-12-09; re-verified from `clean-sysmon-v4` on 2026-12-11 and from `clean-sysmon-v5` on 2026-12-12).** The VM is `Windows 10 x64 (2)` (`uuid.bios 56 4d 5a f5 cf 91 2f 5e-c6 48 15 2a 43 86 30 05`), configured clean snapshot `clean-sysmon-v5` (the 2026-12-11 runs used `clean-sysmon-v4`), VMware Tools running, `sentinel` in local `Administrators` and `Event Log Readers` (`VMWARE_GUEST_PRIVILEGE=administrator`), UAC enabled. With the NIC disabled in the snapshot (`ethernet0.connectionType="hostonly"`, no active guest IPv4 address or route) the guest reported no host (`192.168.146.1`), internet (`1.1.1.1`/`8.8.8.8`), or DNS reachability. Earlier 2026-12-09 runs used a host-side copy of signed `notepad.exe` (SHA-256 `2d0b3948c1edc5c6a1d1f3e3658613252cfbbfa1b98b46cb7cc8e5bf2efb158f`, Authenticode valid, signer `CN=Microsoft Windows`), never launched on the host. On 2026-12-11 the immediate post-launch flow was verified twice with purpose-built benign programs. `SentinelTelemetryTest.exe` (5,120 bytes, SHA-256 `dbca4e2fe21fe84d32f4c60ceea49badddd4596d631dbc20e53c8c5b9cec0143`) launched automatically as PID 3628 and exited naturally (`process_exited`); the inspection window opened about 1.1s after the confirmed launch, the initial import captured 1,153 events, and the run was finished through `POST /api/analyses/{id}/finish-vm`. `SentinelInspectionTest.exe` (4,096 bytes, SHA-256 `178a3a6fef397f765a519c3ef8be372d1d76411ab2a237a2b42c661a9e31f947`) exercised the still-running case: the window opened immediately with `process_running=true` and PID 3696, remained open while the sample created files at 5s intervals, and finish terminated the process with `termination_confirmed=true` and `stop_reason=manual_finish`. Its final cumulative export produced 2,043 unique events split 1,117 automated / 926 inspection-phase (26 file, 19 process, 2 network, 9 DNS, 1,987 registry; 0 malformed), including 4 files created during the window (`SENTINEL_INSPECTION_TEST/inspection-0…2.txt`). In both runs the 600s inspection window was ended through the API, cleanup removed the sample and temporary artifacts, the VM powered off, and `dynamic_vm_state` returned to `idle` without quarantine. On 2026-12-12 the new UAC/app-window gate was validated from `clean-sysmon-v5` with a purpose-built harmless WinForms program, `SentinelWindowTest.exe` (5,632 bytes, SHA-256 `caa9c1fe9b12cead8393b9ce2180b5e170b5b3cd9fde6f1eafb985da91aa6cab`): the run reported `awaiting_app_window`/`window_state=waiting` with **no** inspection window, only marked the window `ready` after the GUI existed (title `SENTINEL benign window test`, PID 6328), and then opened `inspection_window` with 599s remaining. Finish recorded `stop_reason=manual_finish`, 1,820 unique events were imported (1,305 automated + 515 inspection), cleanup was `clean`, the VM powered off, and the state returned to `idle` without quarantine. This sample did not request elevation (`uac_status=not_required`); the manual UAC-approval path is stand-in tested only. No uploaded or suspicious sample was executed. The browser rendered the same analysis page, including Process Tree and Artifacts.

**Guest script/Sysmon re-sync and `clean-sysmon-v4` (2026-12-11).** The guest copies of `preflight-check.ps1`, `export-sysmon.ps1`, `launch-sample.ps1`, and `sysmon-config.xml` were re-synced offline. Repo, manifest, and guest SHA-256 matched exactly: `a54666db439d828aad03e5f758f699414eed98f6a9812fa5a370a008a73d1056` (15,994 bytes), `e49c480a7fb95d5db68c02ce14f1bee92b62e8619f4e281df51d0a2af6e535e1` (5,560 bytes), `9c3bbd61b26d50f2530b39683f362c42e4c1553322f4e4115a9c96ccdde57a7b` (7,854 bytes), and `d39836af1904c44203c49f475b1e1539d3d7ad761e96c99f6d42845c2611c8fa` (3,184 bytes). All four are 0-CR/LF-only; `C:\Sentinel\collector` remains read-only for `sentinel`. The exporter fix (`ConvertTo-SysmonRecord`) parses empty Sysmon `<Data>` elements with namespace-agnostic XPath and `InnerText` under `Set-StrictMode -Version Latest`; `backend/tests/unit/dynamic/fixtures/sysmon-event-empty-data.xml` and `test_guest_export_script.py` cover the regression. In the guest, real `-Mode Check`, `-Mode Start`, and `-Mode Export` runs succeeded (`EXPORTED:200`; all 200 lines valid JSON, 0 malformed). Sysmon 15.30.0.0 was installed from the reviewed config (`C:\Windows\Sysmon64.exe`, SHA-256 `1a5186d20f3ac172036ae67838dfd2368767ee2ff2bc551e9dfbb8eafdaab551`), service `Sysmon64` is `Running`/`Automatic`, UAC `EnableLUA=1`, and the guest account/profile is `sentinel`. The VM was powered off, `clean-sysmon-v4` was created, then restored and booted to confirm the hashes, service, disabled NIC, and empty run/telemetry directories persist. The five older snapshots remain preserved; no quarantine and no sample.

What each run does: restore the snapshot, check the adapter type in the `.vmx`, start the VM (unless the restored snapshot is
already running), wait for VMware Tools, copy the sample directly to the guest user's Desktop, then read it back and compare
its SHA-256 with the uploaded sample. The guest filename is `SENTINEL-sample` with the uploaded extension preserved (for
example, `SENTINEL-sample.exe`). With execution enabled, the fail-closed preflight and collector start follow, then the
sample is launched automatically; with execution disabled the run removes the sample and powers the VM off without launching.
The launcher always runs in the guest console session so the sample's application window is visible on the desktop the
operator uses (and to the fixed window probe). When preflight proves the guest token is already elevated, no UAC prompt can
appear and the launch proceeds directly to the window wait; otherwise the console session is where the operator answers UAC,
and the host bounds that wait.

After a confirmed launch, the run stays `running` at stage `awaiting_app_window` while a fixed guest probe checks, within
`VMWARE_WINDOW_TIMEOUT_SECONDS`, whether the launched PID is still running and exposes an interactive application window.
The probe only reports facts: it never clicks, activates a window, or answers UAC. It runs in the guest console session
(hidden, without `-activeWindow`) so it can see the desktop's windows, and it uses top-level window enumeration rather than
opening the target process, so an elevated sample is still visible to it. The manual inspection window and its countdown
start only when both the process and its window are available; no manual phase is claimed while Windows is at UAC or while the
window is still missing.

The single **post-launch** manual window then opens and the sample may still be running or may already have exited. A bounded
process monitor runs inside the window and updates the process state; the analysis page shows a live countdown, the process
state, and two distinct actions:
- **Finish manual inspection and clean up** ends the window, terminates the sample if it is still running, runs the final
  cumulative Sysmon export/import, removes the sample and temporary artifacts, verifies cleanup, and powers the VM off.
- **Stop analysis and clean up now** ends the window, terminates the guest process if it is still running, exports and imports
  whatever telemetry is safely available, removes the artifacts, and powers the VM off immediately.

At expiry the run does the same; expiry never launches a second time and never implies consent. No action merely powers the VM
off without the persisted cleanup path. Both actions are idempotent under repeated clicks, timeouts, and backend restarts.
As soon as finish, stop, or expiry ends the window, the countdown stops and the page advances to `collecting_telemetry`
(persisted VM state `collecting`) before the sample is terminated and the final export runs; `cleaning_up` follows. The
finish/stop controls are only offered while the window is actually open, so a repeated click cannot start a second
transition. A direct finish/stop request during `collecting` is refused with `409`.
If the process exits before a window appears, if the window does not appear within the bound, or if the operator stops while
waiting, no manual window opens: the run reports that reason, terminates a still-running sample, imports the Sysmon events it
produced, verifies cleanup, and quarantines only if termination or cleanup cannot be confirmed.
During the launch/UAC wait before the window opens, the same **Stop analysis and clean up now** action terminates the pending
launcher/process, exports available telemetry, removes artifacts, and powers the VM off.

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
VMware would be unsafe; the UAC/app-window-gated happy path, natural exit, finish, and still-running sample are verified on
real VMware. Packet capture, Suricata detections, and behavioral verdicts remain unimplemented, so a Dynamic result stays
`inconclusive`.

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
| Dynamic run fails with `guest_script_hash_mismatch` | the installed guest copy differs from the reviewed repo file. Re-run `install-guest-tools.ps1` from the clean snapshot (it now verifies each copied byte against `tools-manifest.json`), keep LF line endings, then retake the clean snapshot. Do not edit the manifest to accept an unknown copy |
| Dynamic run fails at `start_vm` with a vmrun timeout | If the VM did start, the engine checks its running state and continues; otherwise inspect the VMware UI and backend error before retrying |
| Dynamic run fails at `wait_for_vmware_tools` | VMware Tools is not installed or not running in the snapshot, or the guest needs longer: raise `VMWARE_TOOLS_TIMEOUT_SECONDS` |
| Dynamic run fails at `copy_sample_to_guest` | check `VMWARE_GUEST_USER`/`VMWARE_GUEST_PASSWORD` and confirm the guest user's Desktop (or configured destination folder) exists |
| Upload rejected as unsupported | only types listed in `STORAGE_ALLOWED_FILE_TYPES` (currently `pe`) are accepted |