# Sentinel

Interactive malware analysis platform (ECU graduation project).

```
backend/    FastAPI + MongoDB (app/ api, core, db, schemas, repositories, services, jobs, engines, utils; tests/)
frontend/   React + Vite + Tailwind (src/ app, api, features/*, components, lib)
```

See **SETUP.md** (install, env, external tools) and **STATUS.md** (what is done / next).

## Backend layout
```
backend/
  app/
    main.py            app factory and lifespan
    core/              settings (env), errors, logging, security
    db/                Mongo client, collection names, indexes
    schemas/           pydantic models: API, options, users, static results/findings
    repositories/      all database access
    services/          auth, upload/analysis orchestration, file identification, sample storage
    api/               routers and dependencies
    jobs/              runner interface, in-process runner, pipeline
    engines/           analysis engines (static today); each engine implements engines/base.py
      static/          engine.py, scoring.py, analyzers/ (base, pe, die, strings, yara_scan, capa), config/ (scoring policies)
    utils/             hashing, filenames, entropy, text
  tests/               unit/ and integration/
```

## Run

Backend (needs MongoDB):
```
cd backend
cp .env.example .env          # set AUTH_SECRET_KEY (>=32 chars) and MONGO_URI
pip install -r requirements.txt
uvicorn app.main:app --reload
pytest                         # uses mongomock, no Mongo required
```

Frontend:
```
cd frontend
cp .env.example .env
npm install && npm run dev     # proxies /api to VITE_DEV_API_TARGET
```

## Static engine (Phase 2, PE only so far)
`backend/app/engines/static/`: models, analyzers (pe, die, common), router, scoring (versioned JSON policy), assembler, engine.
External tools (DIE, capa, YARA rules) are configured by path in `backend/.env` (`STATIC_DIEC_PATH`, `STATIC_CAPA_PATH`, `STATIC_YARA_RULES_DIR`). A missing tool is skipped and listed in the startup log.

## Status
- Phase 1 (foundation): done.
- Phase 2 PE: structure, entropy, imports, strings/IOC, Authenticode, DIE, YARA, capa, scorer (placeholder-v0 weights, NOT calibrated) done.
- Not yet: ELF, PDF, Office (static); sample execution and telemetry (dynamic); reporting.
- Dynamic (Phase 3, first step): a run restores the clean VMware snapshot, starts the Windows VM and copies the sample into it. The sample is not executed yet. Setup: SETUP.md section 3b.