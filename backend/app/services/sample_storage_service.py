"""Safe handling of uploaded files on disk: receive, hash, identify, store, and clean up.

Everything lives under STORAGE_DATA_DIR (default backend/data), in three folders that are
created on startup: `samples/` (kept samples), `tmp/` (uploads in progress) and `artifacts/`
(per-analysis output folders).

Upload flow, in `SampleStorage`:
- `receive`: streams the upload to a temporary file under a random name in chunks of 1 MiB,
  hashing it (MD5, SHA-1, SHA-256) as it goes. It stops with HTTP 413 as soon as the size passes
  STORAGE_MAX_UPLOAD_BYTES, and rejects an empty file. It then identifies the type from the
  file's contents. Any failure deletes the temporary file.
- `commit`: moves the file to `samples/<first two hex of sha256>/<sha256>`. The name is the
  hash, with no extension and no user-supplied text, so a file name cannot cause path tricks.
  Identical content is stored once, and the stored file is made read-only (mode 0400).
- `discard`: deletes a temporary file that will not be kept.
- `artifact_dir`: the folder for one analysis' output files.

Samples are only ever read as data. The host never executes them.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from app.core.config import StorageSettings
from app.core.errors import AppError
from app.services.file_identification import Identification, identify
from app.utils.hashing import MultiHasher

_CHUNK = 1024 * 1024


class _Readable(Protocol):
    async def read(self, size: int = -1) -> bytes: ...


@dataclass
class ReceivedSample:
    tmp_path: Path
    hashes: dict[str, str]
    size: int
    identification: Identification | None


class SampleStorage:
    def __init__(self, settings: StorageSettings) -> None:
        self._s = settings
        for directory in (settings.samples_dir, settings.tmp_dir, settings.artifacts_dir):
            directory.mkdir(parents=True, exist_ok=True)

    def sample_path(self, sha256: str) -> Path:
        return self._s.samples_dir / sha256[:2] / sha256

    async def receive(self, upload: _Readable) -> ReceivedSample:
        """Stream to a temp file, enforcing the size limit and hashing as we go."""
        tmp_path = self._s.tmp_dir / f"{uuid.uuid4().hex}.part"
        hasher = MultiHasher()
        size = 0
        try:
            with tmp_path.open("wb") as out:
                while chunk := await upload.read(_CHUNK):
                    size += len(chunk)
                    if size > self._s.max_upload_bytes:
                        raise AppError(
                            "LIMIT_FILE_SIZE",
                            413,
                            f"File exceeds the {self._s.max_upload_bytes} byte limit",
                        )
                    hasher.update(chunk)
                    out.write(chunk)
            if size == 0:
                raise AppError("file_required", 400, "The uploaded file is empty")
            identification = await asyncio.to_thread(identify, tmp_path)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        return ReceivedSample(tmp_path, hasher.hexdigests(), size, identification)

    def commit(self, received: ReceivedSample) -> Path:
        """Move the temp file into content-addressed storage (deduplicated)."""
        final = self.sample_path(received.hashes["sha256"])
        final.parent.mkdir(parents=True, exist_ok=True)
        if final.exists():
            received.tmp_path.unlink(missing_ok=True)
        else:
            os.replace(received.tmp_path, final)
            final.chmod(0o400)
        return final

    def discard(self, received: ReceivedSample) -> None:
        received.tmp_path.unlink(missing_ok=True)

    def artifact_dir(self, analysis_id: str) -> Path:
        path = self._s.artifacts_dir / analysis_id
        path.mkdir(parents=True, exist_ok=True)
        return path
