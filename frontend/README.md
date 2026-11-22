# Sentinel UI

React + Vite + Tailwind frontend. Setup and run instructions: see `../SETUP.md` (section 4).

```
src/
  app/          App shell, routing, auth guard
  api/          fetch wrapper and per-resource API modules
  features/     auth, home, new-analysis, analysis, static, dynamic, findings, report, history
  components/   shared UI (cards, tabs, badges, JSON viewer, graph)
  lib/          formatting helpers, hooks
```
Env vars: `VITE_API_BASE_URL`, `VITE_DEV_API_TARGET` (see `.env.example`).
