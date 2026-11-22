"""Health check and /meta (the limits and capabilities the frontend adapts to)."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Request

from app.api.deps import SettingsDep

router = APIRouter(tags=["system"])


@router.get("/health")
async def health(request: Request) -> dict:
    try:
        await request.app.state.db.command("ping")
        mongo = "connected"
    except Exception:  # noqa: BLE001
        mongo = "disconnected"
    return {"status": "ok" if mongo == "connected" else "degraded", "mongo": mongo, "time": datetime.now(UTC).isoformat()}


@router.get("/meta")
async def meta(settings: SettingsDep) -> dict:
    """Public capability/limits description so the UI never hard-codes server policy."""
    dyn = settings.dynamic
    return {
        "modes": ["static", "dynamic"],
        "file_types": sorted(t.upper() for t in settings.storage.allowed_types),
        "max_upload_bytes": settings.storage.max_upload_bytes,
        "dynamic": {
            "profiles": dyn.profiles,
            "observation_seconds": {
                "default": dyn.observation_seconds_default,
                "min": dyn.observation_seconds_min,
                "max": dyn.observation_seconds_max,
            },
        },
        "auth": {
            "allow_registration": settings.auth.allow_registration,
            "min_password_length": settings.auth.min_password_length,
        },
    }
