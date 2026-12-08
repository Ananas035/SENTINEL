"""API response models for analysis runs.

- `AnalysisCreated`: the small answer to an upload (run id, status, mode, sample id).
- `AnalysisListItem`: the summary of a run used in lists: file name, size, type, hashes, the
  options used, status, stage, any error text and the created, started and completed times.
- `AnalysisOut`: the full view of one run. It adds the static result, the dynamic result and
  the report, which are stored in their own collections and attached when a run is fetched. It
  also exposes the live manual inspection window and whether the sandbox VM is quarantined.

Static and dynamic results are separate fields; the models never merge them or compute a
combined verdict. The models contain no owner id or file system path, so those cannot leak
through the API. Used by the analysis endpoints and the analysis service.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel

from app.schemas.common import AnalysisMode, AnalysisStatus


class AnalysisCreated(BaseModel):
    analysis_id: str
    status: AnalysisStatus
    mode: AnalysisMode
    sample_id: str


class AnalysisListItem(BaseModel):
    analysis_id: str
    sample_id: str
    mode: AnalysisMode
    original_filename: str
    size: int
    file_type: str
    hashes: dict[str, str]
    options: dict[str, Any]
    status: AnalysisStatus
    stage: str
    error: str | None = None
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None


class AnalysisOut(AnalysisListItem):
    """Full view. Results live in their own collections and are attached here."""

    static_result: dict[str, Any] | None = None
    dynamic_result: dict[str, Any] | None = None
    evidence_graph: dict[str, Any] | None = None
    report: dict[str, Any] | None = None
    # Present while this run owns an open manual inspection window. It is not part of the
    # stored result because the result is only written after cleanup.
    vm_inspection: dict[str, Any] | None = None
    # The sandbox VM is quarantined and will refuse new dynamic runs until the stop-VM action
    # recovers it. This is VM-wide, so it can be true on any analysis of any mode.
    vm_quarantined: bool = False
