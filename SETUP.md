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

## 3b. Dynamic analysis VM (VMware) & Guacamole VNC live console
> **Guacamole + headless VMware VNC setup:** For step-by-step instructions on enabling VMware VNC, running `guacd` via Docker Compose, speeding up VM snapshots/startup/cleanup, and viewing the live headless VM in the browser, see **[guacamole/GUACAMOLE_VMWARE_SETUP.md](guacamole/GUACAMOLE_VMWARE_SETUP.md)**.

Today a dynamic run does exactly this: **restore the clean snapshot, start the Windows VM, copy the sample into it,
verify the copy's SHA-256, leave it running for a manual inspection window (10 minutes by default), optionally import a
Sysmon JSONL export the guest collector wrote, then delete the sample and power the VM off**. The sample is not executed
and the collector is not started yet, so the result is always `inconclusive` and says so. A missing or empty export is
reported as a coverage gap, never as "nothing happened".

One-time VM preparation, by hand:
1. Create the Windows VM in VMware Workstation and install **VMware Tools** in it.
2. Set its network adapter to **Host-only** (or a custom isolated VMnet). Do not use NAT or bridged: the engine refuses those.
3. Create a low-privilege local account in the guest (this is `VMWARE_GUEST_USER`) and log in with it once, so its profile and
   Desktop folder exist. The sample is copied directly to that user's Desktop (`C:\Users\<user>\Desktop`); set
   `VMWARE_GUEST_SAMPLE_DIR` only if you want to use another existing folder.
4. Power the VM **off** and take a snapshot of it in that clean state. Its name is `VMWARE_WIN_SNAPSHOT`.
   Take the snapshot with the VM off: a snapshot taken while it is on restores as a running VM with its network
   already up, before the network check can stop it.
5. Put the five required values in `backend/.env` (see `.env.example`) and restart the backend. The terminal prints
   a second check table (`dynamic analysis requirements check`) with `[OK]`/`[MISSING]` for each.
6. Optional telemetry import (not required for a run): set `VMWARE_GUEST_TELEMETRY_PATH` to the guest path where the
   reviewed Sysmon collector writes its JSONL export, for example `C:\telemetry\sysmon.jsonl`. Leave it empty to disable
   import. `VMWARE_TELEMETRY_MAX_BYTES` (default 32 MiB) and `VMWARE_TELEMETRY_MAX_EVENTS` (default 10000) bound the
   import. The collector itself and the controlled launch that would produce events are **not implemented yet**, so with
   today's code the export is normally absent and every run honestly reports a telemetry coverage gap.

What each run does: restore the snapshot, check the adapter type in the `.vmx`, start the VM (unless the restored snapshot is
already running), wait for VMware Tools, copy the sample directly to the guest user's Desktop, verify the file exists in the
guest, read it back to compare its SHA-256 with the uploaded sample, then leave the VM running for a manual inspection
window. The guest filename is `SENTINEL-sample` with the uploaded extension preserved (for example,
`SENTINEL-sample.exe`).

During the inspection window the run stays `running` at stage `inspection_window`. The analysis page shows a live
countdown and a **Stop inspection and clean up now** button; the sample is staged and available in the guest, but it is
never launched. When `VMWARE_INSPECTION_SECONDS` (default 600) expires, or you press the button, the same cleanup runs:
the staged sample is deleted (and confirmed gone) and the VM is powered off (and confirmed stopped). The result is not
marked `clean` until both succeed. The window and its expiry are persisted in the `dynamic_vm_state` collection, so a
backend restart during the window is detected on the next startup: the VM is force-stopped, quarantined, and the
interrupted run is marked failed.

Only one dynamic run uses the VM at a time. If the snapshot reset or the cleanup fails, the VM is hard-powered-off and
quarantined; later runs refuse with `vm_quarantined` until the stop-VM action force-stops the VM (removing the known
sample when the guest is reachable) and clears the flag. The next run still restores the clean snapshot first. The
quarantine is persisted, so it also survives a backend restart.

If `VMWARE_GUEST_TELEMETRY_PATH` is set, the export is read back before cleanup, while the VM and VMware Tools are still
up. It is parsed on the host (no code runs in the guest): process create/terminate events become a process tree, network
and DNS events fill the Network tab, file and registry events fill Artifacts, and the raw records are stored in the
`dynamic_events` collection. Parent links use Sysmon's `ProcessGuid`; a PID fallback is used only when no GUIDs exist and
the PPID maps to exactly one process. Missing categories, an empty export, an unreadable export and an unconfigured path
are all shown as coverage gaps. The result never claims which process was the sample. See `backend/app/engines/dynamic/
telemetry.py` for the exact Sysmon JSONL contract.

Know the limits: the guest password is passed to `vmrun` as a command-line argument (visible to other local users in the process list,
so use a dedicated throwaway guest account); the network check reads only the adapter type and does not prove isolation;
the file's existence is checked in the guest and its SHA-256 is compared by reading the copy back; deleting the staged sample
does not prove the guest is otherwise unchanged. Telemetry is imported only from whatever export the collector already
wrote; the JSONL field contract was written from Sysmon's documentation and tested with fixtures, not against a real
Sysmon/EVTX export. This was tested against a stand-in for `vmrun`, not real VMware.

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
