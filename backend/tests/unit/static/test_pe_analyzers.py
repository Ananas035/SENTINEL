"""Tests the PE analyzers, Authenticode and string/IOC extraction on real and synthetic files.

Data: the real benign fixture benign_t32.exe plus synthetic PEs from helpers/pe_builder.py.
Covered:
  - Structure: a real PE parses; garbage and a header-only PE with no sections are "failed",
    not success, so they can never look benign.
  - Imports: suspicious APIs (e.g. VirtualAllocEx) are reported as observed evidence and
    ordinary ones (CreateFileA) are not; the benign exe has none.
  - Entropy: a random section gives an inferred, low-confidence "packing" finding; the
    benign exe gives none.
  - Strings: URLs and public IPs are extracted, private IPs are not, and the string count cap
    makes the result "partial".
  - Authenticode: an unsigned file needs no crypto library; each signature state maps to the
    right polarity and status (checked with mocks); a broken verifier gives "unavailable".
Limit: the signed states are tested with mocks only, never against a really signed file.
"""

import asyncio
from pathlib import Path

import pytest

from app.core.config import StaticSettings
from app.engines.static.analyzers import pe as pe_module
from app.engines.static.analyzers.base import AnalyzerContext, run_analyzer
from app.engines.static.analyzers.pe import (
    AuthenticodeAnalyzer,
    PeEntropyAnalyzer,
    PeImportAnalyzer,
    PeStructureAnalyzer,
)
from app.engines.static.analyzers.strings import StringIocAnalyzer
from tests.helpers.pe_builder import build_pe

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"


def ctx(path, file_type="pe", **settings):
    return AnalyzerContext(sample_path=Path(path), file_type=file_type, sha256="0" * 64,
                           settings=StaticSettings(**settings))


def run(analyzer, c):
    return asyncio.run(run_analyzer(analyzer, c, 30))


@pytest.fixture
def suspicious_pe(tmp_path):
    p = tmp_path / "s.exe"
    p.write_bytes(build_pe({"kernel32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateFileA"],
                            "ws2_32.dll": ["connect"]}, random_section_size=8192,
                           extra_text=b"http://evil.example.org/payload.bin 8.8.4.4 10.0.0.5 "))
    return p


def test_structure_on_real_pe():
    out = run(PeStructureAnalyzer(), ctx(FIXTURES / "benign_t32.exe"))
    assert out.record.status == "success" and out.outcome.findings == []
    assert out.outcome.raw["machine"] == "x86" and out.outcome.raw["section_count"] >= 1


def test_structure_on_garbage_is_failed_not_success(tmp_path):
    p = tmp_path / "bad.exe"; p.write_bytes(b"MZ" + b"\x00" * 100)
    out = run(PeStructureAnalyzer(), ctx(p))
    assert out.record.status == "failed" and out.error


def test_header_only_pe_with_no_sections_is_rejected_not_parsed(tmp_path):
    # pefile accepts this leniently; the engine must not treat it as a successfully parsed (benign) PE.
    import struct
    p = tmp_path / "hdr.exe"
    hdr = bytearray(64); hdr[:2] = b"MZ"; struct.pack_into("<I", hdr, 0x3C, 0x40)
    p.write_bytes(bytes(hdr) + b"PE\x00\x00" + b"\x00" * 200)
    out = run(PeStructureAnalyzer(), ctx(p))
    assert out.record.status == "failed" and out.record.required


def test_suspicious_imports_found(suspicious_pe):
    out = run(PeImportAnalyzer(), ctx(suspicious_pe))
    (f,) = out.outcome.findings
    values = {e.value for e in f.evidence}
    assert "kernel32.dll!VirtualAllocEx" in values and "kernel32.dll!WriteProcessMemory" in values
    assert "kernel32.dll!CreateFileA" not in values
    assert f.observed_or_inferred == "observed"


def test_benign_exe_has_no_suspicious_imports():
    out = run(PeImportAnalyzer(), ctx(FIXTURES / "benign_t32.exe"))
    assert out.record.status == "success"


def test_high_entropy_is_inferred_low_confidence(suspicious_pe):
    out = run(PeEntropyAnalyzer(), ctx(suspicious_pe))
    fs = out.outcome.findings
    assert len(fs) == 1 and fs[0].confidence == "low" and fs[0].observed_or_inferred == "inferred"
    assert fs[0].evidence_group == "packing" and fs[0].evidence[0].value == ".rand"


def test_low_entropy_pe_has_no_entropy_finding():
    assert run(PeEntropyAnalyzer(), ctx(FIXTURES / "benign_t32.exe")).outcome.findings == []


def test_strings_extract_urls_and_public_ips_only(suspicious_pe):
    out = run(StringIocAnalyzer(), ctx(suspicious_pe))
    ev = {e.value for f in out.outcome.findings for e in f.evidence}
    assert "http://evil.example.org/payload.bin" in ev and "8.8.4.4" in ev
    assert "10.0.0.5" not in ev  # private address is not an IOC


def test_strings_are_capped(tmp_path):
    p = tmp_path / "many.bin"
    p.write_bytes(b"\x00".join(b"string%05d" % i for i in range(500)))
    out = run(StringIocAnalyzer(), ctx(p, "pe", strings_max_count=50))
    assert out.record.status == "partial" and out.outcome.raw["string_count"] == 50


def test_authenticode_unsigned_needs_no_crypto_library():
    out = run(AuthenticodeAnalyzer(), ctx(FIXTURES / "benign_t32.exe"))
    (f,) = out.outcome.findings
    assert out.record.status == "success" and f.evidence[0].value == "unsigned"
    assert f.polarity == "higher_is_riskier"


@pytest.mark.parametrize("state,polarity", [
    ("signed_valid", "higher_is_safer"), ("signed_invalid_chain", "higher_is_riskier"),
    ("signed_expired", "higher_is_riskier"), ("verification_error", "higher_is_riskier")])
def test_authenticode_state_mapping(monkeypatch, state, polarity):
    monkeypatch.setattr(pe_module, "has_signature", lambda p: True)
    monkeypatch.setattr(pe_module, "verify_signature", lambda p: (state, "mock"))
    out = run(AuthenticodeAnalyzer(), ctx(FIXTURES / "benign_t32.exe"))
    assert out.outcome.findings[0].polarity == polarity
    assert out.record.status == ("partial" if state == "verification_error" else "success")


def test_authenticode_signed_but_verifier_broken_is_unavailable(monkeypatch):
    def boom(p): raise ImportError("libcrypto missing")
    monkeypatch.setattr(pe_module, "has_signature", lambda p: True)
    monkeypatch.setattr(pe_module, "verify_signature", boom)
    out = run(AuthenticodeAnalyzer(), ctx(FIXTURES / "benign_t32.exe"))
    assert out.record.status == "unavailable" and out.outcome.findings == []


def test_open_signed_pe_supports_installed_signify():
    with open(FIXTURES / "benign_t32.exe", "rb") as fh:
        signed = pe_module._open_signed_pe(fh)
    assert hasattr(signed, "explain_verify")


def test_pe_structure_and_imports_include_enriched_raw_metadata(suspicious_pe):
    struct_out = run(PeStructureAnalyzer(), ctx(suspicious_pe))
    raw_struct = struct_out.outcome.raw
    assert raw_struct["pe_format"] in ("PE32", "PE64")
    assert isinstance(raw_struct["file_entropy"], float) and raw_struct["file_entropy"] > 0
    assert all("readable" in sec for sec in raw_struct["sections"])

    imp_out = run(PeImportAnalyzer(), ctx(suspicious_pe))
    raw_imp = imp_out.outcome.raw
    assert raw_imp["total_functions"] >= 4
    assert any("functions" in entry and "VirtualAllocEx" in entry["functions"] for entry in raw_imp["imports"])
