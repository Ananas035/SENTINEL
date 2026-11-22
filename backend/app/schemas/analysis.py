"""Analysis run models: stored document, API response and per-mode result composition."""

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
    report: dict[str, Any] | None = None
