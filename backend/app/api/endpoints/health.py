"""System endpoints: /health (is the server and database up) and /meta (server limits).

- GET /api/health: pings MongoDB. Returns status "ok" with mongo "connected", or status
  "degraded" with mongo "disconnected" when the ping fails. It reports only that, with no
  connection details, so it is safe to expose.
- GET /api/meta: public description of what the server allows (analysis modes, enabled file
  types, maximum upload size, dynamic profiles and observation time bounds, registration
  rules). The frontend reads it so it never hard-codes server policy. It contains no secrets.

Neither endpoint requires a sign-in.
"""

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
            "execution_enabled": settings.vmware.execution_enabled,
            "guest_privilege": settings.vmware.expected_guest_privilege,
            "uac_timeout_seconds": settings.vmware.uac_timeout_seconds,
            "inspection_seconds": settings.vmware.inspection_seconds,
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
        "reporting": {
            "llm_enabled": settings.llm.enabled,
            "provider": settings.llm.provider,
            "model": settings.llm.model if settings.llm.enabled else None,
        },
    }
