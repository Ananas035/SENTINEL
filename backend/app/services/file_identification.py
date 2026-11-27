"""The single file-type identifier, shared by every engine and the upload check.

`identify(path)` looks at the bytes of the file and returns an `Identification` (type plus a
short detail such as "ooxml" or "ole"), or None when the file is not recognised. It never
trusts the file name or extension, so a renamed file is judged by what it really is. Static and
dynamic analysis must both use this module so they can never disagree about a file.

What it recognises:
- PE: "MZ" header with a valid "PE\\0\\0" signature at the offset the header points to.
- ELF: starts with 0x7F "ELF".
- PDF: "%PDF-" within the first 1024 bytes.
- Office, old format (OLE): the OLE2 signature.
- Office, new format (OOXML): a zip with `[Content_Types].xml` and a word/, xl/ or ppt/ folder.
  Only the zip's file list is read, so nothing is unpacked.

Recognising a type does not mean it is allowed: which types are accepted for upload is set by
STORAGE_ALLOWED_FILE_TYPES. Only the first 1024 bytes (plus the zip file list) are read.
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
