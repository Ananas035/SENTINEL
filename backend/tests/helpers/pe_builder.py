"""Builds tiny, valid, harmless 32-bit PE files for tests (never executed, no malicious code).

build_pe(imports, random_section_size, extra_text, timestamp) assembles a real PE image byte
by byte (DOS header, COFF header, optional header, section table, sections) that pefile can
parse. Options let a test shape the file:
  - imports: {"dll name": ["function", ...]} creates a real import table in an .idata section.
  - random_section_size: adds a section of random bytes, which gives high entropy.
  - extra_text: extra bytes placed in the code section, e.g. a URL or IP to test string/IOC
    extraction.
The code section holds only a `ret` instruction and NOPs, so the file does nothing if run.
These files are synthetic, so they test the analyzers' logic, not real-world malware. For a
real benign program the tests use the fixture benign_t32.exe instead.
"""

from __future__ import annotations

import os
import struct

ALIGN = 0x200
SECT_ALIGN = 0x1000


def _pad(data: bytes, align: int = ALIGN) -> bytes:
    return data + b"\x00" * (-len(data) % align)


def _imports_blob(base_rva: int, imports: dict[str, list[str]]) -> bytes:
    """Import directory + ILT/IAT + names laid out in one section starting at base_rva."""
    n = len(imports)
    desc_size = 20 * (n + 1)
    body = bytearray()
    cursor = base_rva + desc_size
    descriptors = bytearray()
    for dll, funcs in imports.items():
        ilt_rva = cursor
        cursor += 4 * (len(funcs) + 1)
        iat_rva = cursor
        cursor += 4 * (len(funcs) + 1)
        name_rva = cursor
        dll_bytes = dll.encode() + b"\x00"
        cursor += len(dll_bytes)
        hint_rvas = []
        hints = bytearray()
        for f in funcs:
            hint_rvas.append(cursor + len(hints))
            entry = struct.pack("<H", 0) + f.encode() + b"\x00"
            if len(entry) % 2:
                entry += b"\x00"
            hints += entry
        cursor += len(hints)
        thunks = b"".join(struct.pack("<I", r) for r in hint_rvas) + struct.pack("<I", 0)
        body += thunks + thunks + dll_bytes + hints
        descriptors += struct.pack("<IIIII", ilt_rva, 0, 0, name_rva, iat_rva)
    descriptors += b"\x00" * 20
    return bytes(descriptors) + bytes(body)


def build_pe(
    imports: dict[str, list[str]] | None = None,
    random_section_size: int = 0,
    extra_text: bytes = b"",
    timestamp: int = 1_700_000_000,
) -> bytes:
    imports = imports or {}
    sections: list[tuple[bytes, int, bytes, int]] = []  # name, rva, data, characteristics
    rva = SECT_ALIGN
    text = _pad(b"\xc3" + b"\x90" * 31 + extra_text)  # ret + nops
    sections.append((b".text", rva, text, 0x60000020))
    rva += SECT_ALIGN
    import_dir = (0, 0)
    if imports:
        blob = _imports_blob(rva, imports)
        sections.append((b".idata", rva, _pad(blob), 0xC0000040))
        import_dir = (rva, 20 * (len(imports) + 1))
        rva += _pad(blob, SECT_ALIGN).__len__()
    if random_section_size:
        sections.append((b".rand", rva, _pad(os.urandom(random_section_size)), 0xE0000020))
        rva += _pad(b"\x00" * random_section_size, SECT_ALIGN).__len__()

    size_of_headers = 0x200
    dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, len(sections), timestamp, 0, 0, 0xE0, 0x102)
    dirs = [(0, 0)] * 16
    dirs[1] = import_dir
    opt = (
        struct.pack("<HBB", 0x10B, 14, 0)
        + struct.pack("<III", len(text), 0, 0)
        + struct.pack("<III", 0x1000, 0x1000, 0x2000)  # entry, base of code, base of data
        + struct.pack("<I", 0x400000)
        + struct.pack("<II", SECT_ALIGN, ALIGN)
        + struct.pack("<HHHHHH", 6, 0, 0, 0, 6, 0)
        + struct.pack("<IIII", 0, rva, size_of_headers, 0)
        + struct.pack("<HH", 3, 0)
        + struct.pack("<IIII", 0x100000, 0x1000, 0x100000, 0x1000)
        + struct.pack("<II", 0, 16)
        + b"".join(struct.pack("<II", a, b) for a, b in dirs)
    )
    assert len(opt) == 0xE0, len(opt)
    table = bytearray()
    raw_ptr = size_of_headers
    for name, srva, data, chars in sections:
        table += struct.pack("<8sIIIIIIHHI", name, len(data), srva, len(data), raw_ptr, 0, 0, 0, 0, chars)
        raw_ptr += len(data)
    header = dos + b"\x00" * (0x40 - len(dos)) + b"PE\x00\x00" + coff + opt + bytes(table)
    out = _pad(header)
    for _, _, data, _ in sections:
        out += data
    return out
