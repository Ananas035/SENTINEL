"""Tests magic-byte file type identification (services/file_identification.py).

Each test writes bytes to a temporary file and checks the detected type: PE (needs the "MZ"
header and a valid PE signature, so "MZ" alone is not PE), ELF, PDF, OLE and OOXML Office
files (a zip counts as OOXML only if it has Office parts), and that a plain zip or text file is
not recognised. A file named .pdf that contains PE bytes is still identified as PE, so the file
name never decides the type. No external tools or database are used.
"""

from app.schemas.common import FileType
from app.services.file_identification import identify
from tests.conftest import make_ooxml, make_pe


def _write(tmp_path, data: bytes):
    p = tmp_path / "f.bin"
    p.write_bytes(data)
    return p


def test_pe(tmp_path):
    assert identify(_write(tmp_path, make_pe())).file_type is FileType.PE


def test_mz_without_pe_signature_is_not_pe(tmp_path):
    assert identify(_write(tmp_path, b"MZ" + b"\x00" * 200)) is None


def test_elf_pdf_ole(tmp_path):
    assert identify(_write(tmp_path, b"\x7fELF" + b"\x00" * 60)).file_type is FileType.ELF
    assert identify(_write(tmp_path, b"%PDF-1.7\n...")).file_type is FileType.PDF
    ole = identify(_write(tmp_path, bytes.fromhex("D0CF11E0A1B11AE1") + b"\x00" * 64))
    assert (ole.file_type, ole.detail) == (FileType.OFFICE, "ole")


def test_ooxml_needs_office_parts(tmp_path):
    ident = identify(_write(tmp_path, make_ooxml()))
    assert (ident.file_type, ident.detail) == (FileType.OFFICE, "ooxml")


def test_plain_zip_and_text_are_unrecognized(tmp_path):
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("readme.txt", "hi")
    assert identify(_write(tmp_path, buf.getvalue())) is None
    assert identify(_write(tmp_path, b"just text")) is None


def test_extension_is_ignored(tmp_path):
    p = tmp_path / "invoice.pdf"
    p.write_bytes(make_pe())
    assert identify(p).file_type is FileType.PE
