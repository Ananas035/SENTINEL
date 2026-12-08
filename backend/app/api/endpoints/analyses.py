"""Analysis endpoints: upload a sample and start a run, list runs, fetch a run or its report.

Routes (all under /api/analyses, all require a signed-in user):
- POST ""                  upload a file with `mode` (static or dynamic) and optional JSON
                           `options`; returns 202 with the new analysis id (the run continues
                           in the background).
- GET ""                   list the current user's runs, newest first (limit 1 to 200).
- GET "/{analysis_id}"     one run with its status, stage and results.
- GET "/{analysis_id}/report"  the generated report for that run.
- POST "/{analysis_id}/stop-vm"  stop the sandbox VM: during a manual inspection window it
                           ends the window and runs the same cleanup as expiry; for a
                           completed/failed dynamic run it powers the VM off and clears a
                           quarantine (force-stopping the VM when one is set).

These functions are thin: they pass the request to `AnalysisService`, which does the
validation, storage and ownership checks. A user can only see their own runs; the owner id
always comes from the authenticated user, never from the request.
"""

from __future__ import annotations

import contextlib
import logging
from typing import Annotated
from urllib.parse import urlparse

from fastapi import APIRouter, File, Form, Query, UploadFile, WebSocket

from app.api.deps import AnalysisServiceDep, CurrentUser, _token_from_request
from app.engines.dynamic.guacamole import (
    GuacamoleError,
    GuacamoleSessionManager,
    bridge_vnc_websocket,
    encode_instruction,
)
from app.repositories.analysis_repository import AnalysisRepository
from app.repositories.dynamic_vm_repository import DynamicVmRepository
from app.repositories.user_repository import UserRepository
from app.schemas.analysis import AnalysisCreated, AnalysisListItem, AnalysisOut
from app.schemas.common import AnalysisMode
from app.services.auth_service import AuthService

log = logging.getLogger(__name__)
router = APIRouter(prefix="/analyses", tags=["analyses"])


@router.post("", response_model=AnalysisCreated, status_code=202)
async def create_analysis(
    user: CurrentUser,
    service: AnalysisServiceDep,
    mode: Annotated[AnalysisMode, Query()],
    file: Annotated[UploadFile, File()],
    options: Annotated[str | None, Form()] = None,
):
    return await service.create(
        owner_id=user["user_id"], mode=mode, raw_options=options, upload=file
    )


@router.get("", response_model=dict)
async def list_analyses(
    user: CurrentUser,
    service: AnalysisServiceDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
):
    items = await service.list(user["user_id"], limit)
    return {
        "items": [AnalysisListItem(**i).model_dump(mode="json") for i in items],
        "limit": limit,
    }


@router.get("/{analysis_id}", response_model=AnalysisOut)
async def get_analysis(analysis_id: str, user: CurrentUser, service: AnalysisServiceDep):
    return await service.get(analysis_id, user["user_id"])


@router.get("/{analysis_id}/report")
async def get_report(analysis_id: str, user: CurrentUser, service: AnalysisServiceDep):
    return await service.get_report(analysis_id, user["user_id"])


@router.post("/{analysis_id}/report")
async def generate_report(analysis_id: str, user: CurrentUser, service: AnalysisServiceDep):
    return await service.generate_report(analysis_id, user["user_id"])


@router.post("/{analysis_id}/stop-vm")
async def stop_vm(analysis_id: str, user: CurrentUser, service: AnalysisServiceDep):
    return await service.stop_vm(analysis_id, user["user_id"])


@router.get("/{analysis_id}/vnc")
async def get_vnc_status(analysis_id: str, user: CurrentUser, service: AnalysisServiceDep):
    return await service.get_vnc_status(analysis_id, user["user_id"])


def _origin_allowed(websocket: WebSocket, cors_origins: list[str]) -> bool:
    origin = websocket.headers.get("origin")
    if not origin:
        return True
    if origin in cors_origins:
        return True
    host = websocket.headers.get("host", "")
    return bool(host and urlparse(origin).netloc == host)


@router.websocket("/{analysis_id}/vnc/tunnel")
async def vnc_tunnel(websocket: WebSocket, analysis_id: str):
    """Authenticated, session-scoped Guacamole VNC tunnel for an active inspection window."""
    state = websocket.app.state
    settings = state.settings
    if not settings.guacamole.enabled:
        await websocket.close(code=4404)
        return
    if not _origin_allowed(websocket, settings.app.cors_origin_list):
        await websocket.close(code=4403)
        return

    token = _token_from_request(websocket, settings.auth.cookie_name)
    user = await AuthService(UserRepository(state.db), settings.auth).user_from_token(token)
    if user is None:
        await websocket.close(code=4401)
        return

    analysis = await AnalysisRepository(state.db).get_for_owner(analysis_id, user["user_id"])
    if analysis is None or analysis.get("mode") != AnalysisMode.DYNAMIC.value:
        await websocket.close(code=4404)
        return

    vm_doc = await DynamicVmRepository(state.db).get()
    if not vm_doc or vm_doc.get("analysis_id") != analysis_id or vm_doc.get("state") != "inspecting":
        await websocket.close(code=4409)
        return

    offered = [p.strip().lower() for p in websocket.headers.get("sec-websocket-protocol", "").split(",") if p.strip()]
    subprotocol = "guacamole" if "guacamole" in offered else None
    await websocket.accept(subprotocol=subprotocol)

    sessions: GuacamoleSessionManager | None = getattr(state, "guacamole_sessions", None)
    if sessions is not None:
        sessions.register(analysis_id, websocket)
    try:
        await bridge_vnc_websocket(
            websocket,
            settings.guacamole,
            width=websocket.query_params.get("width"),
            height=websocket.query_params.get("height"),
            dpi=websocket.query_params.get("dpi"),
        )
    except GuacamoleError as exc:
        log.warning("guacamole_tunnel_error", extra={"analysis_id": analysis_id, "reason": str(exc)})
        with contextlib.suppress(Exception):
            await websocket.send_text(encode_instruction("error", str(exc), "512"))
            await websocket.close(code=1011)
    finally:
        if sessions is not None:
            sessions.unregister(analysis_id, websocket)
