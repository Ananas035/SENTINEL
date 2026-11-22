# Sentinel — Setup

Tested layout: Windows 10/11 host (VMware later), but nothing here is Windows-only.

## 1. Prerequisites
| Need | Version | Notes |
|---|---|---|
| Python | 3.11–3.13 (tested on 3.13) | `python --version`. Avoid newer releases until `pip install -r backend/requirements.txt` is confirmed to work on them: compiled packages such as `yara-python` and `bcrypt` may not have wheels yet. On Windows: `py -3.13 -m venv .venv` |
| Node.js | 20+ | for the frontend |
| MongoDB | 6+ | local `mongod` on the default port, or a connection string |
| Detect It Easy CLI (`diec`) | any recent | **required for PE/ELF coverage**, not installed by pip |
| capa (CLI) | 7+ (tested with 10.0.0) | optional; reports `unavailable` if missing |
| YARA rules | any `.yar`/`.yara` set | **required for PE**; the `yara-python` library comes from `backend/requirements.txt` |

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
or
```
uvicorn app.main:create_app --factory --reload
```

API docs: http://127.0.0.1:8000/api/docs · health: `/api/health`.

## 3. External tools (DIE, capa, YARA rules)
Large tools and rule sets are **not** in the zip or git. Put them in `backend/external/` (auto-detected) or point to them in `backend/.env`:
```
backend/external/
  die/diec.exe            (+ die/db/...)
  capa/capa.exe           (+ capa/rules/...  optional, passed to capa with -r)
  YARA/rules/*.yar        (searched recursively)
```
Explicit settings (these win over auto-detection):
```
STATIC_EXTERNAL_DIR=D:/tools                 # a different folder to search (relative paths resolve from backend/)
STATIC_DIEC_PATH=D:/tools/die/diec.exe
STATIC_DIE_DB_DIR=D:/tools/die/db            # optional; hashed into result provenance
STATIC_CAPA_PATH=D:/tools/capa/capa.exe
STATIC_CAPA_RULES_DIR=D:/tools/capa/rules    # optional (-r); empty = <external>/capa/rules if present, else capa's default
STATIC_CAPA_SIGNATURES_DIR=                  # optional (-s): needed for the pip-installed capa, bundled in the standalone exe
STATIC_YARA_RULES_DIR=D:/tools/YARA/rules    # empty = <external>/YARA/rules
```
Executables are looked up in this order: explicit path, then `STATIC_EXTERNAL_DIR`, then `PATH`.

**Check what Sentinel can see** (read-only, scans nothing), from `backend/`:
```
python -m scripts.check_tools
```
It ends with `READY` or `NOT READY` for a benign-capable PE verdict. A PE can only be judged `benign_leaning` when
the required analyzers (structure, DIE, YARA) all completed. If DIE or YARA is missing, analyses still run and show
that analyzer as `unavailable`, coverage becomes `partial`, and the verdict becomes `insufficient_evidence` instead of benign.
That is intentional; nothing is faked.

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
| Runs end as `engine_not_implemented` | dynamic mode: the dynamic engine is Phase 3 |
| Upload rejected as unsupported | only types listed in `STORAGE_ALLOWED_FILE_TYPES` (currently `pe`) are accepted |