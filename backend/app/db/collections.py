"""MongoDB collection names, defined once so no other file spells them out as plain strings.

- USERS: accounts (email, password hash).
- SAMPLES: one document per unique uploaded file, keyed by its SHA-256.
- ANALYSES: one document per analysis run (mode, status, stage, owner, options).
- STATIC_RESULTS / DYNAMIC_RESULTS: stored results, one document per run and revision.
- REPORTS: generated reports, one document per run and revision.
- DYNAMIC_VM_STATE: one document for the single sandbox VM (inspection window, quarantine).
  It is separate from a run because the quarantine must block every later dynamic run.
- DYNAMIC_EVENTS: normalized guest telemetry events, one document per event and run, keyed by a
  stable event key so re-importing an export is a no-op. The raw record is kept with each event.

Used by the repositories and by `indexes.py`.
"""

USERS = "users"
SAMPLES = "samples"
ANALYSES = "analyses"
STATIC_RESULTS = "static_results"
DYNAMIC_RESULTS = "dynamic_results"
REPORTS = "reports"
DYNAMIC_VM_STATE = "dynamic_vm_state"
DYNAMIC_EVENTS = "dynamic_events"
