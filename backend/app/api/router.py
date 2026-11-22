"""Assembles all endpoint routers under the /api prefix."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.endpoints import analyses, auth, health

api_router = APIRouter(prefix="/api")
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(analyses.router)
