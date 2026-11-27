"""Shared enums used across the backend, so the same fixed values are never retyped as strings.

- `AnalysisMode`: `static` or `dynamic`. These are two independent modes; there is no "both".
- `AnalysisStatus`: where a run is in its life: `queued`, `running`, `completed` or `failed`.
- `FileType`: the kinds of file Sentinel can identify (`PE`, `ELF`, `PDF`, `OFFICE`). Which of
  them are accepted for upload is chosen by STORAGE_ALLOWED_FILE_TYPES, since only types with
  working analyzers should be enabled.

The values are stored in the database and returned by the API as plain strings.
"""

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
