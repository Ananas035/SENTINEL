"""Analysis endpoints: upload a sample and start a run, list runs, fetch a run or its report.

Routes (all under /api/analyses, all require a signed-in user):
- POST ""                  upload a file with `mode` (static or dynamic) and optional JSON
                           `options`; returns 202 with the new analysis id (the run continues
                           in the background).
- GET ""                   list the current user's runs, newest first (limit 1 to 200).
- GET "/{analysis_id}"     one run with its status, stage and results.
- GET "/{analysis_id}/report"  the generated report for that run.
- POST "/{analysis_id}/continue-vm"  legacy alias for finish-vm
- POST "/{analysis_id}/finish-vm"  end the post-execution manual inspection window and advance
                           to final telemetry and cleanup. It never executes a sample and
                           never resumes a stale window.
- POST "/{analysis_id}/stop-vm"  stop the sandbox VM: during a manual inspection window it
                           ends the window, optionally terminates the guest process, collects
                           safe telemetry, and cleans up immediately; for a completed/failed
                           dynamic run it powers the VM off and clears a quarantine.

These functions are thin: they pass the request to `AnalysisService`, which does the
validation, storage and ownership checks. A user can only see their own runs; the owner id
always comes from the authenticated user, never from the request.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, File, Form, Query, UploadFile

from app.api.deps import AnalysisServiceDep, CurrentUser
from app.schemas.analysis import AnalysisCreated, AnalysisListItem, AnalysisOut
from app.schemas.common import AnalysisMode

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


@router.post("/{analysis_id}/continue-vm")
async def continue_vm(analysis_id: str, user: CurrentUser, service: AnalysisServiceDep):
    return await service.continue_vm(analysis_id, user["user_id"])


@router.post("/{analysis_id}/finish-vm")
async def finish_vm(analysis_id: str, user: CurrentUser, service: AnalysisServiceDep):
    return await service.finish_inspection(analysis_id, user["user_id"])


@router.post("/{analysis_id}/stop-vm")
async def stop_vm(analysis_id: str, user: CurrentUser, service: AnalysisServiceDep):
    return await service.stop_vm(analysis_id, user["user_id"])
