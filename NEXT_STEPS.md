# Sentinel — Project Next Steps

_Roadmap snapshot: 2026-12-09_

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

The current implementation supports both safe VM preparation with a configurable 10-minute pre-execution manual inspection window and controlled sample execution with fail-closed safety preflight, reviewed guest tooling (`guest/windows/`), bounded execution timeout, process termination confirmation, Sysmon JSONL export/import, and verified cleanup/quarantine. Both modes open the same inspection window: **Finish inspection and continue** is the explicit action that can lead to execution (only with execution enabled and after the fail-closed preflight), while **Stop inspection and clean up now** only cleans up; expiry cleans up without executing unless `VMWARE_AUTO_EXECUTE_AFTER_INSPECTION=true` was set explicitly. On 2026-12-09 the configured VM was fully prepared (low-privilege `sentinel`, Sysmon 15.22, disconnected host-only NIC, snapshot `clean-sysmon-v2`) and both preparation and controlled execution were exercised with a harmless signed `notepad.exe` copy; the configured `.env` sets `VMWARE_EXECUTION_ENABLED=true` and keeps `VMWARE_AUTO_EXECUTE_AFTER_INSPECTION=false`, so an operator action is required. Results stay `inconclusive` until behavioral verdict policy and network capture are added. The cleanup/quarantine-recovery path was previously verified on the real VM on 2026-12-08.

### Verify the VMware foundation

- [x] Configure the intended Windows VM, VMware Tools, clean powered-off snapshot, low-privilege guest account, and host-only/custom isolated network. (Completed on the configured VM on 2026-12-09: `sentinel` is a standard user in `Event Log Readers` only, with medium integrity and write access limited to `C:\Sentinel\run`/`telemetry`; Sysmon 15.22 is installed and running; the NIC is disconnected at power-on (`ethernet0.startConnected="FALSE"`, connection type host-only) and the guest has loopback-only routes with no host/gateway/DNS/internet reachability; the powered-off snapshot is `clean-sysmon-v2`, which was reverted and booted to confirm the tools, non-admin account, and isolation persist. The earlier `clean-sysmon` was deleted only after v2 passed. See SETUP.md section 3b.)
- [x] Verify snapshot restore, network checks, boot, Tools readiness, sample transfer, the inspection window (countdown, early stop, finish-and-continue), and cleanup against the real VMware installation using a harmless program. (2026-12-08/09: `listSnapshots`, powered-off snapshot revert, `start`, Tools reaching `running`, guest copy, read-only-safe delete with confirmation, identity/network checks, host+guest SHA-256, `listProcessesInGuest`/`killProcessInGuest`, Sysmon telemetry import, the inspection window, execution preflight, controlled launch, and cleanup were all exercised on the real VM. On 2026-12-09 two runs used a host-side copy of signed `notepad.exe` (SHA-256 `2d0b3948…158f`, Authenticode valid, signer `CN=Microsoft Windows`): the final run used the real `.env` and the explicit **Finish inspection and continue** action, launched PID 3324, imported 1,016 unique events, removed the sample and temporary files, powered the VM off, and left no quarantine. The earlier run exercised expiry with auto-execute temporarily enabled. No uploaded or suspicious sample was executed. Timeout/stop races and the unusable-snapshot branch remain stand-in-tested only.)
- [x] Hash the guest-side sample and compare it with the uploaded sample before execution. (The staged copy is read back and its SHA-256 is compared on the host, and `guest/windows/collector/preflight-check.ps1` + `launch-sample.ps1` also verify SHA-256 inside the guest before launch; a mismatch fails the run. Verified on the real VM on 2026-12-09: the host read-back and the guest preflight/launcher checks all passed before launch.)
- [x] Add a configurable manual inspection window after staging and verification. (`VMWARE_INSPECTION_SECONDS` defaults to 600 and applies in both execution modes; optional `VMWARE_POST_EXECUTION_INSPECTION_SECONDS` defaults to 0. The run stays `running` at stage `inspection_window`; the API exposes the window's phase, start, expiry, remaining seconds, and `execution_enabled`/`auto_execute_after_inspection`, and the UI shows a live countdown plus two distinct actions: "Finish inspection and continue" (fail-closed preflight then execution when enabled, otherwise cleanup) and "Stop inspection and clean up now" (cleanup only, never executes). Expiry cleans up unless automatic execution was explicitly enabled; expiry never implies consent. The window and quarantine are persisted in `dynamic_vm_state`; startup recovery force-stops the VM, quarantines it, and fails the interrupted run, and a stale window cannot be resumed with continue. Verified on the real VM on 2026-12-09: the explicit continue ended the window early (`manual_continue`) and advanced to preflight/execution; expiry with auto-execute was exercised in a separate run. The configured `.env` keeps `VMWARE_AUTO_EXECUTE_AFTER_INSPECTION=false`. Repeated clicks and stop races remain stand-in-tested.)
- [ ] **BLOCKED** Verify both sandbox roles and their routes; do not run real malicious samples until isolation, evidence preservation, and cleanup gates pass. (The repository defines only the `analyst` user role and the `windows-auto`/`windows-manual` profiles; "both sandbox roles" is not defined anywhere. A decision is needed on what the two roles are, which routes each may use, and whether the second profile is still in scope; route verification also needs the real VM.)

### Execute and collect host behavior

- [x] Implement controlled launch for the supported Windows profiles, with explicit run status, stop reason, time limits, and manual-stop behavior. (Implemented for `windows-auto`: fail-closed preflight in `DynamicEngine` + `guest/windows/collector/preflight-check.ps1`, non-shell launcher `launch-sample.ps1`, bounded `observation_seconds` timeout, `killProcessInGuest` termination + confirmation, manual cancellation via `POST /api/analyses/{id}/stop-vm`, an explicit `POST /api/analyses/{id}/continue-vm` that only reaches preflight/execution when execution is enabled, and UI progress/result views. Verified on the real VM on 2026-12-09 with a harmless signed `notepad.exe` copy: explicit continue → all nine preflight checks → launch → process exit → telemetry → cleanup → power off, no quarantine. The configured `.env` sets `VMWARE_EXECUTION_ENABLED=true` and keeps `VMWARE_AUTO_EXECUTE_AFTER_INSPECTION=false`. Timeout/stop races remain `VmrunStub`-tested. `windows-manual` remains disabled until Guacamole lands.)
- [x] Add the reviewed Sysmon/event collector and export path for process creation/termination, network connections, DNS, file, and registry events in the declared coverage. (Implemented: `guest/windows/sysmon-config.xml`, offline `install-guest-tools.ps1`, `tools-manifest.json` with pinned hashes for repo scripts, `export-sysmon.ps1` `-Mode Check|Start|Export`, and host import via `VMWARE_GUEST_TELEMETRY_PATH` + `telemetry.py`. Before launch, the backend hashes all three guest scripts from a host-side copy, confirms the collector baseline, and blocks if either check fails. Installed offline in the real guest on 2026-12-09: Sysmon 15.22, service running, config SHA-256 `d39836af…c8fa`; two controlled runs imported 873 and 1,016 unique events. Sysmon on this guest emits many identical-EventData registry records; the host deduplicates them by stable full-record hash. Remaining collection work is network capture, not this collector.)
- [x] Normalize, deduplicate, and persist raw event references and build process lineage without inventing PID attribution. Record missing telemetry as coverage gaps. (`telemetry.normalize_event`, `deduplicate`, `build_process_tree`, `build_network_analysis`, `build_artifacts`; raw records persist in the `dynamic_events` collection through `DynamicEventRepository`, keyed by a stable event hash so re-import is a no-op. Parent links use `ParentProcessGuid`; a PID fallback is used only when no GUIDs exist and the PPID maps to exactly one process. Missing categories, empty/unreadable exports and an unconfigured export become coverage gaps. Verified against the real Sysmon export on 2026-12-09, including deduplication of duplicate registry notifications (up to 58 copies of one event in a diagnostic window); the raw-cap/truncation caveat is recorded in STATUS.md.)
- [x] Add cleanup and quarantine behavior so a failed reset cannot silently return a contaminated guest to service. (After a successful run the staged sample and temporary guest preflight/collector/execution artifacts are deleted and the VM powered off. The staged copy inherits the sample's Windows read-only attribute, which made `vmrun deleteFileInGuest` fail with access denied. The first workaround, a direct `attrib.exe -R <guest_path>` guest program, reported success but did not clear the attribute: vmrun quotes each guest argument, so `attrib` receives `"-R"` and silently does nothing. Cleanup now clears the property through a fixed PowerShell write, retries the delete a bounded number of times, and still confirms the file is gone. A failed step gets a best-effort delete and hard stop. Unconfirmed process termination, failed resets, failed cleanups, or backend restarts during active inspection/execution quarantine the VM in `dynamic_vm_state` so later runs refuse with `vm_quarantined` until the stop-VM action recovers it. Recovery also confirms the staged sample and temporary files are gone before clearing the flag; a failed delete while the guest is reachable keeps the quarantine and returns `vm_stop_failed`, while a powered-off guest is only cleared after the configured clean snapshot is confirmed to exist (every run restores it before staging). Repeated stop requests and timeouts converge on the same idempotent cleanup. Verified on the real configured VM on 2026-12-08 with a signed, never-launched read-only test copy: copy-in preserved ReadOnly, cleanup cleared it and deleted the file, a deny-delete file handle kept the quarantine across two stop attempts and cleared after release, and the powered-off branch cleared with the configured snapshot present. Both 2026-12-09 controlled runs also ended `clean` with no quarantine. The unusable-snapshot branch remains stand-in-tested only.)

### Network evidence and verdicts

- [ ] Configure isolated network simulation and REMnux packet capture; preserve capture readiness, time interval, drops, and artifact hashes.
- [ ] Run Suricata offline with a pinned ruleset, preserve EVE/raw artifacts, and retain rule ID/revision, raw severity, category, verdict effect, attribution scope, and processing failures.
- [ ] Implement the versioned verdict policy and coverage gate. Informational rules, missing alerts, crashes, and quiet runs must not be promoted to unsupported conclusions.
- [ ] Add reportable, session-scoped findings when process attribution is unavailable; distinguish simulated endpoints and connection attempts from real destinations and successful communication.
- [ ] Measure collection loss, attribution, capture completeness, cleanup reliability, and verdict quality on controlled behavior and realistic benign samples.

### UI and declared platform scope

- [ ] **PARTIAL** Replace the current sparse dynamic result with run health, process history/tree, coverage, artifacts, and processed network detections. (Preflight status, execution status, timeout/stop reason, telemetry status, cleanup/quarantine status, process tree, artifacts, and coverage are shown in `DynamicResultView`, `VerdictHeader`, `ProgressPanel`, and `FailedPanel`; processed network detections / Suricata EVE remain unimplemented.)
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
