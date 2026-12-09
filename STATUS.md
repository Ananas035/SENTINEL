# Sentinel — Implementation Status

_Last updated: 2026-12-09_

Legend: ✅ done and tested · 🟡 done but with a stated limitation · ⬜ not started

## Phase 1 — Foundation ✅
| Area | State |
|---|---|
| FastAPI app factory, grouped env settings (`.env`), structured logging, error contract | ✅ |
| MongoDB (PyMongo async), repositories, indexes, revisioned result collections | ✅ (tested on `mongomock`, **not** a real MongoDB) |
| Auth: register / login / logout / me, bcrypt, JWT in httpOnly cookie | ✅ |
| Upload: streamed, hashed (MD5/SHA-1/SHA-256), size-limited, magic-byte typing, content-addressed storage | ✅ |
| Analysis IDs, per-run records, two independent modes (static, dynamic), owner isolation | ✅ |
| In-process job runner behind an interface, startup recovery of stuck runs | ✅ |
| React frontend: sign-in/sign-up (radar-in-shield), per-mode pages and settings, history, result pages | ✅ |
| Dynamic result UI (ANY.RUN-style layout) | 🟡 built against the planned shape; only the sparse result from the VM-preparation step exists so far; the sandbox pane states that no console/screenshots exist until Guacamole |

## Phase 2 — Static engine
### Implemented: PE pipeline 🟡
| Component | State |
|---|---|
| Models (`Finding`, `StaticResult` schema 4.1), analyzer contract, failure-isolating runner | ✅ |
| PE structure (validated: header-only/no-section PEs are rejected, not treated as parsed) | ✅ |
| Per-section entropy (inferred, low confidence, part of the `packing` group) | ✅ |
| Suspicious-import analysis | ✅ |
| Strings + IOC extraction (bounded, streaming) | ✅ |
| Authenticode, five states | 🟡 unsigned path tested for real; signed states tested with mocks only (verifier cannot load on the Linux dev box) |
| YARA (real `yara-python`): all rules compiled once and cached, one finding per matched rule, bad rule files skipped and reported (partial), **required for PE** | ✅ tested with real yara-python; also run against 754 community rule files (0 compile failures, 0 false hits on the benign test exe) |
| capa (CLI, JSON): one capability finding per non-library rule with MITRE/MBC ids, own timeout | ✅ parser built from and tested on **real capa 10.0.0 output**; real-capa test runs where capa and rules exist; not required for a verdict |
| Detect It Easy (`diec` CLI): metadata / signature / heuristic normalised separately, provenance recorded | 🟡 normalization and failure handling tested; **never run against the real tool yet**; the parser assumes the `-j` JSON shape (real-DIE tests run automatically once `diec` is found) |
| Scoring: one pure scorer, versioned JSON policy, polarity, confidence, overlap caps, evidence-sufficiency rules | 🟡 weights/thresholds are `placeholder-v0`, **not calibrated** |
| Engine wiring, result stored in `static_results`, result page + details view | ✅ |
| Tool paths set only in `.env`; a missing tool is skipped (`unavailable`); startup log lists every analyzer as OK / MISSING | ✅ |

### Rules the engine enforces (by tests)
- No DIE (missing/failed/partial) ⇒ coverage partial, score provisional, and **never** `benign_leaning`.
- Unparseable file ⇒ `insufficient_evidence`, no score. Nothing is fabricated.
- A failed analyzer is `failed`/`unavailable`, never "success with no findings".
- Overlapping packing evidence (DIE signature, DIE heuristic, entropy) is capped as one group.

### Not implemented yet ⬜
ELF · PDF · Office · `static-fast`/`static-heavy` queues · VirusTotal (opt-in) · calibrated weights · evaluation against a labelled dataset.

## Phase 3 — Dynamic engine
### Implemented: VM preparation, fail-closed execution path, guest tooling, and telemetry import 🟡
| Component | State |
|---|---|
| `vmrun` controller: restore clean snapshot, verify VM identity and snapshot existence, check `.vmx` network, start VM, wait for VMware Tools, copy/hash sample, run guest PowerShell helpers (`runProgramInGuest`), list/kill guest processes, read guest JSON/telemetry, delete files, stop VM | ✅ verified on the real configured VM (2026-12-08/09): snapshot restore, power on/off, VMware Tools readiness, guest copy, read-only-safe delete, guarded quarantine recovery, identity/network checks, host+guest SHA-256, `listProcessesInGuest`/`killProcessInGuest`, and telemetry import |
| Fail-closed safety preflight (`VMWARE_EXECUTION_ENABLED=true`): checks expected VM identity, powered-off snapshot (`is_running() == False` after revert), `.vmx` adapter, VMware Tools + guest login, host+guest SHA-256, host-side SHA-256 of all three reviewed guest scripts against `tools-manifest.json`, collector baseline confirmation, cleanup readiness, and active guest-side internet/host reachability probes (`guest/windows/collector/preflight-check.ps1`) | ✅ verified end-to-end on the real configured VM on 2026-12-09 (all nine checks passed); unsafe failure branches remain `VmrunStub`-tested |
| Controlled automatic execution (`VMWARE_EXECUTION_ENABLED=true`): explicit `POST /api/analyses/{id}/continue-vm` or (only when `VMWARE_AUTO_EXECUTE_AFTER_INSPECTION=true`) inspection expiry, then fail-closed preflight; non-shell launch via `guest/windows/collector/launch-sample.ps1`, bounded `observation_seconds` timeout, periodic process polling, `killProcessInGuest` on timeout or manual `stop-vm` cancellation with termination confirmation | ✅ verified on the real VM with a harmless signed `notepad.exe` copy: explicit continue → preflight → launch → process exit → telemetry import → cleanup. Expiry-with-auto-execute was also exercised in an earlier run, but the configured `.env` keeps `VMWARE_AUTO_EXECUTE_AFTER_INSPECTION=false`, so an operator action is required. Timeout/stop paths remain `VmrunStub`-tested |
| Guest tooling & offline setup (`guest/windows/`): `sysmon-config.xml`, `export-sysmon.ps1`, `preflight-check.ps1`, `launch-sample.ps1`, `install-guest-tools.ps1`, and `tools-manifest.json` (pinned repo SHA-256s, Authenticode verification for `Sysmon64.exe`, no runtime downloads) | ✅ installed offline in the real guest on 2026-12-09: Sysmon 15.22 (SHA-256 `83d31f…4352`, Authenticode valid), service running; config hash `d39836af…c8fa`; scripts hash-matched by preflight |
| Network check: refuses NAT/bridged adapters (and VMnet0/VMnet8) read from `.vmx`, plus active guest-side internet/host probes during execution preflight | ✅ `.vmx` host-only check plus active probes verified: adapter `Disconnected`, loopback-only routes, no host/gateway/DNS/internet reachability from inside the guest |
| One dynamic run at a time (lock); every run starts by restoring the snapshot | ✅ tested (the test fails if the lock is removed) |
| Settings only from `.env` (`VMWARE_*`); startup `[OK]/[MISSING]` table for the VM; incomplete settings fail the run with `dynamic_not_configured` | ✅ |
| Stored result `dynamic-0.1`: steps with times, `preflight`, `execution`, `cleanup`, `inspection` with `phase`/`ended_reason`, optional `post_execution_inspection`, `telemetry`, `environment`, `coverage` (verdict remains `inconclusive` until behavioral rules and PCAP/Suricata gates exist) | ✅ schema validated against the real run; UI renders these fields (build/lint checked), browser verification of the live result page remains manual |
| Guest hash check: the staged copy is read back and its SHA-256 compared with the uploaded sample; execution preflight and launcher also verify SHA-256 inside the guest | ✅ verified on the real VM (`verify_sample_hash` passed before launch) |
| Manual inspection window (`VMWARE_INSPECTION_SECONDS`, default 600, applies in both modes; optional `VMWARE_POST_EXECUTION_INSPECTION_SECONDS`, default 0): live countdown plus distinct **Finish inspection and continue** (preflight/execution only when enabled) and **Stop inspection and clean up now** (cleanup only) actions | ✅ verified on the real VM: the explicit continue ended the window early (`manual_continue`), then preflight and execution ran; expiry with auto-execute was exercised separately. Repeated clicks/stop races remain `VmrunStub`-tested |
| Persisted VM state: active inspection, active execution, cleaning, and quarantine live in `dynamic_vm_state`, so startup recovers interrupted sessions by force-stopping, quarantining, and failing the run | ✅ tested with `mongomock` + the `vmrun` stand-in; the smoke runs left `dynamic_vm_state` at `idle` with no quarantine |
| Cleanup and quarantine: clears a Windows read-only attribute before deleting the staged sample (fixed PowerShell property clear, bounded retries, then confirmed absent), removes temporary guest artifacts, powers VM off; unconfirmed process termination or failed cleanup quarantines the VM until `stop-vm` recovers it. Recovery removes the staged sample and temporary files and only clears the flag after confirming they are gone; while the guest is reachable a failed delete keeps the quarantine and returns a recovery error, and a powered-off guest (the usual post-failure state) is only cleared after the configured clean snapshot is confirmed to exist, because every run restores it before staging. Repeated stops and timeout races converge on one idempotent cleanup | ✅ cleanup verified on the real configured VM (2026-12-08/09) and after both real smoke runs (`sample_removed`, `artifacts_removed`, `vm_stopped`); quarantine recovery was verified on 2026-12-08. The snapshot-missing branch is tested with the `vmrun` stand-in only |
| Guest Sysmon JSONL import & derivation (`telemetry.py` + `dynamic_events`): bounded normalization, SHA-256 deduplication, GUID-first process lineage, network/DNS/file/registry views, and explicit coverage gaps | ✅ verified against a real Sysmon export: 873 and 1,016 unique events imported in two runs; Sysmon emitted many identical-EventData registry records, which deduplication removed (see Known limitations) |
| Errors and results contain no guest password, host path, or probe target | ✅ tested |

### Not implemented yet ⬜
REMnux/PCAP/Suricata network capture and offline detection, behavioral rule engine, verdict policy and coverage gate, Guacamole live console. Replaces the prototype's `dynamic.service.js` (which has a `sampleGuestPath` ReferenceError).

## Phase 4 — Reporting ⬜
Report generation (local Ollama LLM narrates only; detection stays deterministic, no ML).

## Later ⬜
Celery/Redis queues, WebSocket live telemetry, Guacamole console.

## Next steps (proposed order)
1. **Verify on your machine:** start the backend and read the tool check in the terminal, analyze a real exe, and send a sample `diec -j` output (normal + packed) so the DIE parser can be locked to the real format.
2. ELF → PDF → Office analyzer groups, enabling each type in `STORAGE_ALLOWED_FILE_TYPES` as it lands.
3. Dynamic analysis is now verified end-to-end on the configured VM (SETUP.md section 3b) with a harmless signed `notepad.exe` copy. Next: network capture (REMnux/Suricata), behavioral verdict policy, and the manual browser pass over a live result.
4. Phase 3 continued: isolated network capture + detection, then the versioned verdict/coverage gate.

## Known limitations
- Real-VM verification now covers identity/network checks, guest SHA-256, `listProcessesInGuest`/`killProcessInGuest`, Sysmon telemetry import, the inspection window, execution preflight, controlled launch, cleanup, and quarantine recovery (2026-12-08/09). Still unverified on real VMware: timeout/stop races that are unsafe to reproduce deliberately, the quarantine branch with a missing/unusable snapshot (stand-in only), network capture, and the browser rendering of a live run. `NEXT_STEPS.md` records the remaining PARTIAL items.
- Cleanup deletes the staged sample and powers the VM off, but it cannot prove the guest is otherwise unchanged. If cleanup or a reset fails, the VM is hard-stopped and quarantined in `dynamic_vm_state`; the quarantine survives a backend restart and blocks new dynamic runs until the stop-VM action clears it. An operator must still confirm the guest state after any failed run.
- The telemetry contract is now verified against a real Sysmon/EVTX export. Sysmon on the configured guest emits many separate log records with identical event data for some registry notifications (observed: 10,000 records, 7,840 unique JSONL lines, one EventID 12 repeated up to 58 times; two smoke runs had 873 and 1,016 unique events). The host deduplicates by a stable full-record hash and reports how many were removed, so the persisted event count is honest, but duplicates inflate the raw export: the guest export is capped by `VMWARE_TELEMETRY_MAX_EVENTS` (10,000 by default; 30,000 in the configured `.env`), and because the guest queries oldest-first, a capped export keeps the earliest events. A small event whose XML contains a control character can also abort the guest export; the engine then records telemetry as a coverage gap rather than inventing evidence. The collector baseline subtracts two seconds, so an isolation probe issued just before the collector starts can appear as an early DNS/network event (observed once with `example.com`); it is sandbox tooling, not the sample, and no process is ever labelled as sample lineage. Parent links use `ProcessGuid`; the PID fallback is used only when no GUIDs exist and a PPID maps to exactly one process, because PIDs can be reused. No process is labelled as sample lineage.
- Backend tests run on `mongomock`; run against a real MongoDB before relying on it.
- Real-DIE tests are skipped wherever `diec` is not installed (DIE could not be downloaded in the dev sandbox, so it is the one tool never run for real); real-capa tests are skipped without capa + a rules folder.
- capa runs inside the same job as everything else, so a large binary delays the whole result (up to `STATIC_CAPA_TIMEOUT_SECONDS`); the separate `static-heavy` queue arrives with Celery.
- capa and YARA weights are `placeholder-v0` guesses (capa weighted 0.5, capability-only matches score 0).
- The DIE database hash shows as `unrecorded` until `STATIC_DIE_DB_DIR` is set.