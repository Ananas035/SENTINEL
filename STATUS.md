# Sentinel — Implementation Status

_Last updated: 2026-11-27_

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
### Implemented: VM preparation and optional telemetry import 🟡
| Component | State |
|---|---|
| `vmrun` controller: restore clean snapshot, start VM (skipped if already running), wait for VMware Tools, copy sample into the guest, read it back, leave it running for a manual inspection window, optionally read a telemetry export, delete the sample, power the VM off | 🟡 tested against a **stand-in for `vmrun`**, never against real VMware |
| Network check: refuses NAT/bridged adapters (and VMnet0/VMnet8) read from the `.vmx`; powers the VM off when refused | 🟡 reads the adapter type only; does not prove isolation |
| One dynamic run at a time (lock); every run starts by restoring the snapshot | ✅ tested (the test fails if the lock is removed) |
| Settings only from `.env` (`VMWARE_*`); startup `[OK]/[MISSING]` table for the VM; incomplete settings fail the run with `dynamic_not_configured` | ✅ |
| Stored result `dynamic-0.1`: steps with times, environment, inspection window (start, expiry, end, early stop), coverage gaps, verdict always `inconclusive`, `cleanup_status: clean` (or `cleanup_failed`) | ✅ the result page tolerates this sparse shape by reading (not yet viewed in a browser) |
| Guest hash check: the staged copy is read back and its SHA-256 compared with the uploaded sample; a mismatch fails the run before execution | ✅ tested with the `vmrun` stand-in |
| Manual inspection window: after staging and verification the run stays `running` at stage `inspection_window` for `VMWARE_INSPECTION_SECONDS` (default 600), with a live countdown and a "Stop inspection and clean up now" action; the sample is available but never executed. Expiry and manual stop share one cleanup path | ✅ tested with the `vmrun` stand-in; real-VM behavior is not verified |
| Persisted VM state: the inspection window and quarantine live in `dynamic_vm_state`, so startup can detect an interrupted/expired window, force-stop the VM, quarantine it, and fail the interrupted run | ✅ tested with `mongomock` + the `vmrun` stand-in |
| Cleanup and quarantine: a successful run deletes the staged sample (confirmed absent) and powers the VM off (confirmed stopped); a failed step gets a best-effort delete and hard stop, and a failed reset or cleanup quarantines the VM so later runs refuse with `vm_quarantined` until the stop-VM action recovers it | ✅ tested with the `vmrun` stand-in; real-VM behavior is not verified |
| Optional guest telemetry import: when `VMWARE_GUEST_TELEMETRY_PATH` is set, the reviewed collector's Sysmon JSONL export is read back from the guest (bounded by `VMWARE_TELEMETRY_MAX_BYTES`/`VMWARE_TELEMETRY_MAX_EVENTS`), normalized, deduplicated by a stable event hash, and persisted in `dynamic_events` with the raw record | 🟡 tested with hand-written JSONL fixtures and the `vmrun` stand-in; not verified against a real Sysmon export |
| Telemetry derivation: process create/terminate nodes and parent edges (GUID-based, with a unique-PID fallback only when no GUIDs exist), network connections and DNS queries, file/registry artifacts, and coverage sources/gaps. Missing, empty, unreadable or unconfigured exports are gaps; no process is labelled as sample lineage | 🟡 tested with fixtures + mongomock; a missing export never fails the run and is never reported as "nothing happened" |
| Errors and results contain no guest password and no host path | ✅ tested |

### Not implemented yet ⬜
Executing the sample, the guest-side Sysmon collector that writes the export, REMnux/PCAP/Suricata, verdict policy and coverage gate. The import/processing contract above is ready but cannot receive real events until controlled launch is enabled. Replaces the prototype's `dynamic.service.js` (which has a `sampleGuestPath` ReferenceError).

## Phase 4 — Reporting ⬜
Report generation (local Ollama LLM narrates only; detection stays deterministic, no ML).

## Later ⬜
Celery/Redis queues, WebSocket live telemetry, Guacamole console.

## Next steps (proposed order)
1. **Verify on your machine:** start the backend and read the tool check in the terminal, analyze a real exe, and send a sample `diec -j` output (normal + packed) so the DIE parser can be locked to the real format.
2. ELF → PDF → Office analyzer groups, enabling each type in `STORAGE_ALLOWED_FILE_TYPES` as it lands.
3. Run one dynamic analysis on your machine against the real VM (SETUP.md section 3b) and send me the terminal output, so the `vmrun` calls can be confirmed.
4. Phase 3 continued: Sysmon + execution + telemetry.

## Known limitations
- The dynamic VM steps have never run against real VMware; the exact `vmrun` behaviour (restore of a powered-off snapshot, `start`, `checkToolsState`, `copyFileFromHostToGuest` into an existing guest folder) is taken from VMware's documentation. The guest login, VMware Tools readiness, the guest account's privileges, and that the clean snapshot is powered off are not verified on the configured VM; `NEXT_STEPS.md` marks the VM setup and real-VM verification as PARTIAL/BLOCKED.
- Cleanup deletes the staged sample and powers the VM off, but it cannot prove the guest is otherwise unchanged. If cleanup or a reset fails, the VM is hard-stopped and quarantined in `dynamic_vm_state`; the quarantine survives a backend restart and blocks new dynamic runs until the stop-VM action clears it. An operator must still confirm the guest state after any failed run.
- The telemetry import contract (Sysmon JSONL field names and event IDs) was written from Sysmon's documented fields and tested only with hand-written fixtures. It has not been checked against a real Sysmon/EVTX export, the guest-side collector does not exist yet, and no event can be collected until controlled launch is enabled. Parent links use `ProcessGuid`; the PID fallback is used only when no GUIDs exist and a PPID maps to exactly one process, because PIDs can be reused. No process is labelled as sample lineage.
- Backend tests run on `mongomock`; run against a real MongoDB before relying on it.
- Real-DIE tests are skipped wherever `diec` is not installed (DIE could not be downloaded in the dev sandbox, so it is the one tool never run for real); real-capa tests are skipped without capa + a rules folder.
- capa runs inside the same job as everything else, so a large binary delays the whole result (up to `STATIC_CAPA_TIMEOUT_SECONDS`); the separate `static-heavy` queue arrives with Celery.
- capa and YARA weights are `placeholder-v0` guesses (capa weighted 0.5, capability-only matches score 0).
- The DIE database hash shows as `unrecorded` until `STATIC_DIE_DB_DIR` is set.