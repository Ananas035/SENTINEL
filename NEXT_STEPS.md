# Sentinel — Project Next Steps

_Roadmap snapshot: 2026-11-27_

This roadmap turns the current code and the latest Static, Dynamic, Live Telemetry, and AI Reporting plans into an implementation sequence. It is a status-aware checklist, not a replacement for those detailed plans.

## Recommended order

1. Make the development environment start reliably with a reachable MongoDB and the runtime dependencies installed.
2. Validate and finish the Static PE path on the target Windows host, then add the remaining committed file formats.
3. Complete Dynamic analysis as a safe, observable end-to-end workflow, starting with a harmless test program.
4. Verify reporting and the evidence graph against completed results from each mode; update `STATUS.md` when that verification is complete.
5. Add optional queue separation, browser streaming, and console access after their core data and lifecycle paths are stable.

## Static mode

### PE — finish and validate the current path

- [ ] Start the backend against a reachable MongoDB and record the startup tool check.
- [ ] Configure a real `diec` executable, its pinned signature database, and YARA rules on the Windows development host.
- [ ] Run harmless known-good and packed PE samples through real DIE/YARA/capa tools. Confirm DIE's actual JSON output matches the parser and that missing or partial required coverage cannot yield a benign verdict.
- [ ] Replace `placeholder-v0` scoring weights and thresholds only after building a labeled calibration set; version the resulting policy and record its source and evaluation results.
- [ ] Measure the current PE pipeline on a realistic benign set, including signed installers and packed/compressed software, and report precision, recall, F1, false-positive rate, and insufficient-evidence outcomes.

### Remaining file formats

- [ ] Add ELF analysis with format parsing, entropy, DIE metadata, and executable hardening indicators with the correct safer-is-better polarity.
- [ ] Add PDF structural/metadata analysis and Office OOXML/OLE analysis, including macro, embedded-object, and relationship findings.
- [ ] Keep each format's analyzers, coverage gates, and findings in their own modules. Enable a file type for uploads only after its analyzer group is ready.
- [ ] Evaluate each format separately against labeled malicious and realistic benign samples; keep `insufficient_evidence` reachable when coverage or evidence is inadequate.

### Static performance and isolation

- [ ] Separate fast analyzers from capa/heavy work so a slow capability scan cannot delay a fast result.
- [ ] Configure and audit worker isolation, sample size/time limits, and bounded parsing/decompression for adversarial files.
- [ ] Keep analyzer versions, rule/database hashes, scoring policy versions, and coverage gaps in each result.

## Dynamic mode

The current implementation prepares a Windows VMware guest, restores a snapshot, starts it, stages and verifies the sample, leaves it running for a configurable manual inspection window, optionally imports a reviewed Sysmon JSONL export that the guest collector wrote (normalizing, deduplicating, persisting raw events and building process lineage), then removes the sample and powers the VM off. It does not execute the sample or run the collector yet, so current results are inconclusive and a missing export is reported as a coverage gap.

### Verify the VMware foundation

- [ ] **PARTIAL** Configure the intended Windows VM, VMware Tools, clean powered-off snapshot, low-privilege guest account, and host-only/custom isolated network. (Settings and `.vmx` were inspected previously: the snapshot name is set and the adapter is host-only. Not verified on the real VM: VMware Tools, the guest login, the account's privileges, and that the clean snapshot is powered off.)
- [ ] **BLOCKED** Verify snapshot restore, network checks, boot, Tools readiness, sample transfer, the inspection window (countdown and early stop), and cleanup against the real VMware installation using a harmless program. (Requires starting and operating the real VM with `vmrun`; not performed in this session. The SHA-256 check and inspection window are covered only by the `vmrun` stand-in, not by real-VM verification.)
- [x] Hash the guest-side sample and compare it with the uploaded sample before execution. (The staged copy is read back and its SHA-256 is compared; a mismatch fails the run. Tested with the `vmrun` stand-in; real-VM verification is still pending.)
- [x] Add a configurable manual inspection window after staging and verification. (`VMWARE_INSPECTION_SECONDS` defaults to 600. The run stays `running` at stage `inspection_window`; the API exposes the window's start, expiry and remaining seconds, and the UI shows a live countdown plus "Stop inspection and clean up now". The sample is never executed. Expiry and the stop-VM action use the same cleanup path and cannot clean twice. The window and quarantine are persisted in `dynamic_vm_state`; startup recovery force-stops the VM, quarantines it, and fails the interrupted run. Tested with the `vmrun` stand-in; real-VM verification is still pending.)
- [ ] **BLOCKED** Verify both sandbox roles and their routes; do not run real malicious samples until isolation, evidence preservation, and cleanup gates pass. (The repository defines only the `analyst` user role and the `windows-auto`/`windows-manual` profiles; "both sandbox roles" is not defined anywhere. A decision is needed on what the two roles are, which routes each may use, and whether the second profile is still in scope; route verification also needs the real VM.)

### Execute and collect host behavior

- [ ] **BLOCKED** Implement controlled launch for the supported Windows profiles, with explicit run status, stop reason, time limits, and manual-stop behavior. (Requires executing a sample in the real VM. The configured VM's isolation, guest state, and reset/cleanup path are not verified safe yet; see the BLOCKED real-VM verification item above. Launch/stop code can be built against the `vmrun` stand-in, but it must not be enabled until isolation and cleanup are verified.)
- [ ] **PARTIAL** Add the reviewed Sysmon/event collector and export path for process creation/termination, network connections, DNS, file, and registry events in the declared coverage. (The host-side export contract, bounded import path and declared coverage are implemented: `VMWARE_GUEST_TELEMETRY_PATH`, `app/engines/dynamic/telemetry.py`, `VmwareController.fetch_guest_telemetry`, and result/coverage fields. They are tested only with hand-written JSONL fixtures and the `vmrun` stand-in, not a real collector or Sysmon export. The guest-side collector itself and controlled launch remain BLOCKED; no event can be produced until execution is enabled and the real-VM isolation/cleanup gates pass.)
- [ ] **PARTIAL** Normalize, deduplicate, and persist raw event references and build process lineage without inventing PID attribution. Record missing telemetry as coverage gaps. (Implementing: `telemetry.normalize_event`, `deduplicate`, `build_process_tree`, `build_network_analysis`, `build_artifacts`; raw records persist in the `dynamic_events` collection through `DynamicEventRepository`, keyed by a stable event hash so re-import is a no-op. Parent links use `ParentProcessGuid`; a PID fallback is used only when no GUIDs exist and the PPID maps to exactly one process. Missing categories, empty/unreadable exports and an unconfigured export become coverage gaps. Tested with fixtures and mongomock; the contract is not yet verified against real Sysmon/EVTX output, which depends on the collector item above.)
- [x] Add cleanup and quarantine behavior so a failed reset cannot silently return a contaminated guest to service. (After a successful run the staged sample is deleted and the VM powered off. A failed step gets a best-effort delete and hard stop. A failed reset or cleanup quarantines the VM: later runs refuse with `vm_quarantined` until the stop-VM action force-stops the VM (removing the known sample when the guest is reachable) and clears it. The quarantine and inspection state are persisted across a backend restart and tested with the `vmrun` stand-in; real-VM behavior is not verified.)

### Network evidence and verdicts

- [ ] Configure isolated network simulation and REMnux packet capture; preserve capture readiness, time interval, drops, and artifact hashes.
- [ ] Run Suricata offline with a pinned ruleset, preserve EVE/raw artifacts, and retain rule ID/revision, raw severity, category, verdict effect, attribution scope, and processing failures.
- [ ] Implement the versioned verdict policy and coverage gate. Informational rules, missing alerts, crashes, and quiet runs must not be promoted to unsupported conclusions.
- [ ] Add reportable, session-scoped findings when process attribution is unavailable; distinguish simulated endpoints and connection attempts from real destinations and successful communication.
- [ ] Measure collection loss, attribution, capture completeness, cleanup reliability, and verdict quality on controlled behavior and realistic benign samples.

### UI and declared platform scope

- [ ] Replace the current sparse dynamic result with run health, process history/tree, coverage, artifacts, and processed network detections.
- [ ] If live telemetry is pursued, implement authenticated WebSocket delivery with sequence numbers, replay after reconnect, source health, and a clear delayed/partial state. Keep the Guacamole display separate from telemetry.
- [ ] Complete the declared Ubuntu/auditd execution profile if it remains in the project scope; do not present it as supported until its collection coverage is verified.

## Shared reporting and evidence graph

The workspace now contains a structured reporting engine, deterministic graph builder, recommendation selector, claim validator, local Ollama provider, API routes, and report UI. The next work is to verify and finish this path against real completed results; `STATUS.md` still labels reporting as unstarted and should be reconciled after that verification.

- [ ] Generate and inspect a report from a completed PE result with the LLM disabled; verify the deterministic fallback, citations, recommendations, coverage, and graph.
- [ ] When Dynamic execution results are available, verify a Dynamic-only report and graph, including session-level network findings without process attribution.
- [ ] Verify optional local Ollama narration and the bounded retry/fallback path. Confirm the deterministic verdict and coverage remain unchanged when the model is unavailable or its output is rejected.
- [ ] Check report source run IDs/revisions, recommendation evidence and advisory status, IOC/ATT&CK references, and graph relationships against the stored source results.
- [ ] Exercise the report and graph pages in the browser for empty, partial, failed, Static-only, and Dynamic-only results.
- [ ] Record claim rejection/fallback rates and review recommendation quality on held-out examples; keep sample data local to the configured provider.

## Project setup and release readiness

- [ ] Make `MONGO_URI` point to a reachable local or remote MongoDB before starting Uvicorn; confirm the exact development environment has installed `backend/requirements.txt`.
- [ ] Run the complete application against a real MongoDB in addition to the in-memory repository checks.
- [ ] Reconcile `STATUS.md` with the current workspace after each major milestone so it no longer reports completed reporting work as unstarted.
- [ ] Keep real malicious-sample evaluation, external tools, VM credentials, and infrastructure configuration separate from committed source and example configuration.

## Conditional future work

- Combined/Hybrid mode is not part of the current committed implementation sequence. Consider it only after Static and Dynamic modes are complete, hardened, and evaluated, and only if the schedule has confirmed slack. If added, it should display selected source results independently and must not invent a fused verdict or score.
- Hosted LLM providers, autonomous remediation, and live Suricata detection are outside the current MVP plans.
