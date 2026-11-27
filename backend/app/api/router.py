"""Assembles all endpoint routers into one `api_router` mounted under the /api prefix.

Each resource lives in its own module in `app/api/endpoints/` (health, auth, analyses). To add
a new resource, create its router there and include it here. Imported by `app/main.py`.
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.endpoints import analyses, auth, health

api_router = APIRouter(prefix="/api")
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(analyses.router)
