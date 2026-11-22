"""Shared enums: analysis mode, status and file type."""

from __future__ import annotations

from enum import StrEnum


class AnalysisMode(StrEnum):
    STATIC = "static"
    DYNAMIC = "dynamic"


class AnalysisStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class FileType(StrEnum):
    PE = "PE"
    ELF = "ELF"
    PDF = "PDF"
    OFFICE = "OFFICE"
