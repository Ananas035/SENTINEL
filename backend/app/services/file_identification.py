"""The single magic-byte file identifier shared by every engine.

Never trusts file names or extensions. Static and Dynamic must both call this
module so they cannot disagree about what a file is.
"""

from __future__ import annotations

import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path

from app.schemas.common import FileType

_OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")
_OOXML_ROOTS = ("word/", "xl/", "ppt/")


@dataclass(frozen=True)
class Identification:
    file_type: FileType
    detail: str  # e.g. "ooxml" / "ole" for Office containers


def _is_pe(handle) -> bool:
    header = handle.read(64)
    if len(header) < 64 or header[:2] != b"MZ":
        return False
    (pe_offset,) = struct.unpack_from("<I", header, 0x3C)
    if pe_offset < 0x40 or pe_offset > 0x10_0000:
        return False
    handle.seek(pe_offset)
    return handle.read(4) == b"PE\x00\x00"


def identify(path: Path) -> Identification | None:
    """Return the detected type, or None for anything unrecognized."""
    with path.open("rb") as handle:
        if _is_pe(handle):
            return Identification(FileType.PE, "pe")
        handle.seek(0)
        head = handle.read(1024)

    if head.startswith(b"\x7fELF"):
        return Identification(FileType.ELF, "elf")
    if b"%PDF-" in head[:1024]:
        return Identification(FileType.PDF, "pdf")
    if head.startswith(_OLE_MAGIC):
        return Identification(FileType.OFFICE, "ole")
    if head.startswith(b"PK") and zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path) as archive:  # reads the central directory only
                names = archive.namelist()
        except (zipfile.BadZipFile, OSError):
            return None
        if "[Content_Types].xml" in names and any(n.startswith(_OOXML_ROOTS) for n in names):
            return Identification(FileType.OFFICE, "ooxml")
    return None
