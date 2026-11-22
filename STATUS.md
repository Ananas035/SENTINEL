# Sentinel — Implementation Status

_Last updated: 2026-11-20_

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
| Dynamic result UI (ANY.RUN-style layout) | 🟡 built, but never exercised with a real dynamic result (no dynamic engine yet); the sandbox pane states that no console/screenshots exist until Guacamole |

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
| Tool-path configuration + `python -m scripts.check_tools` | ✅ |

### Rules the engine enforces (by tests)
- No DIE (missing/failed/partial) ⇒ coverage partial, score provisional, and **never** `benign_leaning`.
- Unparseable file ⇒ `insufficient_evidence`, no score. Nothing is fabricated.
- A failed analyzer is `failed`/`unavailable`, never "success with no findings".
- Overlapping packing evidence (DIE signature, DIE heuristic, entropy) is capped as one group.

### Not implemented yet ⬜
ELF · PDF · Office · `static-fast`/`static-heavy` queues · VirusTotal (opt-in) · calibrated weights · evaluation against a labelled dataset.

## Phase 3 — Dynamic engine ⬜
VMware controller, Sysmon/EVTX export and parsing, process tree, verdict policy, coverage gate. Replaces the prototype's `dynamic.service.js` (which has a `sampleGuestPath` ReferenceError). Until then dynamic runs fail visibly with `engine_not_implemented`.

## Phase 4 — Reporting ⬜
Report generation (local Ollama LLM narrates only; detection stays deterministic, no ML).

## Later ⬜
Celery/Redis queues, WebSocket live telemetry, Guacamole console.

## Next steps (proposed order)
1. **Verify on your machine:** run `python -m scripts.check_tools`, analyze a real exe, and send a sample `diec -j` output (normal + packed) so the DIE parser can be locked to the real format.
2. ELF → PDF → Office analyzer groups, enabling each type in `STORAGE_ALLOWED_FILE_TYPES` as it lands.
3. Phase 3 dynamic engine.

## Known limitations
- Backend tests run on `mongomock`; run against a real MongoDB before relying on it.
- Real-DIE tests are skipped wherever `diec` is not installed (DIE could not be downloaded in the dev sandbox, so it is the one tool never run for real); real-capa tests are skipped without capa + a rules folder.
- capa runs inside the same job as everything else, so a large binary delays the whole result (up to `STATIC_CAPA_TIMEOUT_SECONDS`); the separate `static-heavy` queue arrives with Celery.
- capa and YARA weights are `placeholder-v0` guesses (capa weighted 0.5, capability-only matches score 0).
- A real DIE database that is not next to `diec` shows as `unrecorded` until `STATIC_DIE_DB_DIR` is set.
