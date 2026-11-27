"""PE analyzers: structure, per-section entropy, suspicious imports and Authenticode status.

All four analyzers open the sample with pefile (the shared open_pe() helper) and apply only to
the "pe" file type. They report observations as Finding objects with evidence; scoring is done
elsewhere.

  - PeStructureAnalyzer ("pe_structure", REQUIRED): reads machine, subsystem, compile timestamp,
    entry point, sections and parser warnings into the raw result. pefile is lenient, so
    validate_headers() rejects files that cannot be a loadable image (bad optional header magic,
    no sections, zero image size). Such a file is `failed`, which makes the whole result
    insufficient_evidence instead of a benign-looking empty parse.
  - PeEntropyAnalyzer ("entropy"): flags sections with high Shannon entropy (7.2 or more, and at
    least 512 bytes). This is inferred, low-confidence evidence in the "packing" group, because
    compressed or encrypted data is common in legitimate software.
  - PeImportAnalyzer ("import_analysis"): lists imported DLLs and matches a fixed table of APIs
    often used for injection, persistence, download or anti-analysis. It is an indicator, not
    proof, since legitimate programs use some of them too. DLL counts are stored as a list
    because DLL names contain dots, which are unsafe as MongoDB keys.
  - AuthenticodeAnalyzer ("authenticode"): reports one of five states (unsigned, signed_valid,
    signed_invalid_chain, signed_expired, verification_error). A valid signature is a small
    mitigating finding (higher_is_safer), never proof of safety. Presence of a signature is
    detected with pefile only; verification uses the `signify` library, imported lazily, so if it
    cannot load the analyzer is `unavailable` instead of crashing.

Hostile input: pefile can raise on malformed files and malformed signature blobs, so exceptions
are expected. The runner turns them into `failed` and the Authenticode analyzer into
verification_error.

Known gaps: the signed states are only tested with mocks (no real signed sample is bundled), and
signify's dependency oscrypto can fail to import on Linux with OpenSSL 3. The import table and
entropy thresholds are simple starting values, not calibrated.
"""

from __future__ import annotations

import datetime as dt
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import pefile

from app.engines.static.analyzers.base import Analyzer, AnalyzerContext, AnalyzerOutcome
from app.schemas.static import AnalyzerStatus, Evidence, Finding, Polarity
from app.utils.entropy import file_shannon_entropy, shannon_entropy
from app.utils.text import safe_decode


@contextmanager
def open_pe(path: Path, fast_load: bool = False) -> Iterator[pefile.PE]:
    pe = pefile.PE(str(path), fast_load=fast_load)  # raises pefile.PEFormatError on bad input
    try:
        yield pe
    finally:
        pe.close()


MACHINE_TYPES = {0x014C: "x86", 0x8664: "x64", 0x01C0: "ARM", 0xAA64: "ARM64", 0x0200: "IA64"}
SUBSYSTEMS = {
    1: "NATIVE",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    11: "EFI_BOOT_SERVICE_DRIVER",
    12: "EFI_RUNTIME_DRIVER",
}


def describe_sections(pe) -> list[dict]:
    """Per-section facts incl. entropy. Shared with the entropy analyzer."""
    sections = []
    for s in pe.sections:
        try:
            raw = s.get_data()
            read_error = None
        except Exception as exc:  # noqa: BLE001 - malformed section table
            raw, read_error = b"", str(exc)
        flags = s.Characteristics
        sections.append(
            {
                "name": safe_decode(s.Name).rstrip("\x00") or "<unnamed>",
                "virtual_address": f"0x{s.VirtualAddress:X}",
                "raw_size": int(s.SizeOfRawData),
                "virtual_size": int(s.Misc_VirtualSize),
                "entropy": round(shannon_entropy(raw), 4) if raw else 0.0,
                "data_len": len(raw),
                "readable": bool(flags & 0x40000000),
                "executable": bool(flags & 0x20000000),
                "writable": bool(flags & 0x80000000),
                "read_error": read_error,
            }
        )
    return sections


def _pe_resources(pe) -> list[dict]:
    """Summarize PE resource directory types and counts without reading full resource payloads."""
    directory = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if not directory or not getattr(directory, "entries", None):
        return []
    out: list[dict] = []
    for entry in directory.entries[:30]:
        if getattr(entry, "name", None):
            rtype = str(entry.name)
        else:
            rtype = pefile.RESOURCE_TYPE.get(entry.id, f"ID_{entry.id}")
        sub = getattr(entry, "directory", None)
        count = len(getattr(sub, "entries", []) or []) if sub else 1
        out.append({"type": rtype, "count": count})
    return out


def _pe_overlay(pe, path: Path) -> dict | None:
    """Return overlay offset, byte size and entropy when trailing data exists past PE sections."""
    try:
        offset = pe.get_overlay_data_start_offset()
    except Exception:  # noqa: BLE001
        return None
    if offset is None or offset < 0:
        return None
    size = path.stat().st_size - offset
    if size <= 0:
        return None
    return {
        "offset": f"0x{offset:X}",
        "size": int(size),
        "entropy": round(file_shannon_entropy(path, offset), 4),
    }


class InvalidPeError(ValueError):
    """pefile is lenient; headers that cannot describe a loadable image are not 'parsed'."""


def validate_headers(pe) -> None:
    if pe.OPTIONAL_HEADER.Magic not in (0x10B, 0x20B):
        raise InvalidPeError(f"invalid optional header magic 0x{pe.OPTIONAL_HEADER.Magic:X}")
    if pe.FILE_HEADER.NumberOfSections < 1 or not pe.sections:
        raise InvalidPeError("PE declares no sections")
    if pe.OPTIONAL_HEADER.SizeOfImage <= 0:
        raise InvalidPeError("PE declares a zero-size image")


class PeStructureAnalyzer(Analyzer):
    name = "pe_structure"
    applies_to = frozenset({"pe"})
    required_for = frozenset({"pe"})  # a PE that cannot be parsed cannot be judged benign

    def run(self, ctx: AnalyzerContext) -> AnalyzerOutcome:
        with open_pe(ctx.sample_path) as pe:
            validate_headers(pe)
            try:
                compiled = dt.datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, tz=dt.timezone.utc)
                compile_ts = compiled.isoformat().replace("+00:00", "Z")
            except (OverflowError, OSError, ValueError):
                compile_ts = None
            try:
                clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
                is_dotnet = bool(clr.VirtualAddress or clr.Size)
            except (IndexError, AttributeError):
                is_dotnet = False
            sections = describe_sections(pe)
            raw = {
                "pe_format": "PE64" if pe.OPTIONAL_HEADER.Magic == 0x20B else "PE32",
                "machine": MACHINE_TYPES.get(pe.FILE_HEADER.Machine, f"0x{pe.FILE_HEADER.Machine:04x}"),
                "subsystem": SUBSYSTEMS.get(pe.OPTIONAL_HEADER.Subsystem, str(pe.OPTIONAL_HEADER.Subsystem)),
                "compile_timestamp": compile_ts,
                "entrypoint_rva": f"0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:X}",
                "image_base": f"0x{pe.OPTIONAL_HEADER.ImageBase:X}",
                "is_dotnet": is_dotnet,
                "is_dll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
                "file_entropy": round(file_shannon_entropy(ctx.sample_path), 4),
                "section_count": len(sections),
                "sections": sections,
                "overlay": _pe_overlay(pe, ctx.sample_path),
                "resources": _pe_resources(pe),
                "parser_warnings": pe.get_warnings()[:20],
            }
        return AnalyzerOutcome(raw=raw, detections_count=0, versions={"pefile": _pefile_version()})


def _pefile_version() -> str:
    import pefile

    return getattr(pefile, "__version__", "unknown")


ENTROPY_THRESHOLD = 7.2
MIN_BYTES = 512  # tiny sections give meaningless entropy


class PeEntropyAnalyzer(Analyzer):
    name = "entropy"
    applies_to = frozenset({"pe"})

    def run(self, ctx: AnalyzerContext) -> AnalyzerOutcome:
        findings: list[Finding] = []
        read_errors: list[str] = []
        with open_pe(ctx.sample_path) as pe:
            sections = describe_sections(pe)
        for s in sections:
            if s["read_error"]:
                read_errors.append(f"{s['name']}: {s['read_error']}")
                continue
            if s["data_len"] >= MIN_BYTES and s["entropy"] >= ENTROPY_THRESHOLD:
                wx = s["executable"] and s["writable"]
                findings.append(
                    Finding(
                        file_type="pe",
                        module="entropy",
                        category="anomaly",
                        description=(
                            f"PE section '{s['name']}' has high entropy ({s['entropy']:.2f}/8.00). "
                            "This can indicate packing or encryption but also compressed or encrypted "
                            "resources in legitimate software."
                        ),
                        evidence=[
                            Evidence(
                                type="section_name",
                                value=s["name"],
                                detail=f"entropy={s['entropy']:.2f}, bytes={s['data_len']}",
                            )
                        ],
                        confidence="low",
                        observed_or_inferred="inferred",
                        severity_contribution=20 if wx else 15,
                        evidence_group="packing",
                    )
                )
        if read_errors:
            return AnalyzerOutcome(
                AnalyzerStatus.partial,
                findings,
                reason="some sections could not be read: " + "; ".join(read_errors[:5]),
            )
        return AnalyzerOutcome(findings=findings)


MAX_IMPORTS_PER_DLL = 512

SUSPICIOUS_IMPORTS: dict[str, frozenset[str]] = {
    "kernel32.dll": frozenset(
        {
            "VirtualAllocEx",
            "WriteProcessMemory",
            "ReadProcessMemory",
            "CreateRemoteThread",
            "CreateRemoteThreadEx",
            "OpenProcess",
            "SetThreadContext",
            "QueueUserAPC",
            "ResumeThread",
            "WinExec",
            "IsDebuggerPresent",
        }
    ),
    "ntdll.dll": frozenset(
        {"NtWriteVirtualMemory", "NtCreateThreadEx", "NtUnmapViewOfSection", "RtlCreateUserThread"}
    ),
    "advapi32.dll": frozenset(
        {
            "RegSetValueExA",
            "RegSetValueExW",
            "RegCreateKeyExA",
            "RegCreateKeyExW",
            "CreateServiceA",
            "CreateServiceW",
            "StartServiceA",
            "StartServiceW",
        }
    ),
    "wininet.dll": frozenset(
        {"InternetOpenUrlA", "InternetOpenUrlW", "InternetReadFile", "HttpSendRequestA", "HttpSendRequestW"}
    ),
    "urlmon.dll": frozenset({"URLDownloadToFileA", "URLDownloadToFileW"}),
    "ws2_32.dll": frozenset({"connect", "send", "recv", "WSAStartup"}),
    "user32.dll": frozenset({"SetWindowsHookExA", "SetWindowsHookExW"}),
}


class PeImportAnalyzer(Analyzer):
    name = "import_analysis"
    applies_to = frozenset({"pe"})

    def run(self, ctx: AnalyzerContext) -> AnalyzerOutcome:
        imports: dict[str, list[str]] = {}
        with open_pe(ctx.sample_path) as pe:
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                dll = safe_decode(entry.dll) or "unknown.dll"
                names = [
                    safe_decode(i.name) if i.name else f"ordinal_{i.ordinal}"
                    for i in list(entry.imports)[:MAX_IMPORTS_PER_DLL]
                ]
                imports.setdefault(dll, []).extend(names)

        matched = [
            f"{dll}!{fn}"
            for dll, fns in imports.items()
            for fn in sorted(set(fns) & SUSPICIOUS_IMPORTS.get(dll.lower(), frozenset()))
        ]
        raw = {
            "dll_count": len(imports),
            "total_functions": sum(len(f) for f in imports.values()),
            "imports": [
                {"dll": d, "count": len(f), "functions": f[:100]} for d, f in imports.items()
            ],  # list: DLL names contain dots (unsafe as Mongo keys)
            "suspicious_imports": matched[:100],
        }
        if not matched:
            return AnalyzerOutcome(raw=raw, detections_count=0)
        finding = Finding(
            file_type="pe",
            module="import_analysis",
            category="indicator",
            description=(
                "The PE imports APIs commonly used for process injection, persistence, "
                "download or anti-analysis. Legitimate software also imports some of these."
            ),
            evidence=[Evidence(type="import_name", value=m) for m in matched[:20]],
            confidence="medium",
            observed_or_inferred="observed",
            severity_contribution=min(25, 12 + 2 * (len(matched) - 1)),
        )
        return AnalyzerOutcome(findings=[finding], raw=raw, detections_count=len(matched))


# state -> (description, category, polarity, severity, confidence)
_STATE_FINDING = {
    "unsigned": (
        "The PE carries no Authenticode signature (common for both benign and malicious files).",
        "metadata",
        Polarity.higher_is_riskier,
        3,
        "high",
    ),
    "signed_valid": (
        "The PE has a valid Authenticode signature chaining to a trusted root. This shows "
        "the file is unaltered since signing; it does not prove the signer is benign.",
        "posture",
        Polarity.higher_is_safer,
        10,
        "medium",
    ),
    "signed_invalid_chain": (
        "The PE has an Authenticode signature whose certificate chain or digest does not verify.",
        "anomaly",
        Polarity.higher_is_riskier,
        12,
        "medium",
    ),
    "signed_expired": (
        "The PE has an Authenticode signature whose certificate has expired.",
        "anomaly",
        Polarity.higher_is_riskier,
        3,
        "medium",
    ),
    "verification_error": (
        "The Authenticode signature is present but could not be verified.",
        "metadata",
        Polarity.higher_is_riskier,
        0,
        "low",
    ),
}


def has_signature(path: Path) -> bool:
    with open_pe(path, fast_load=True) as pe:
        idx = 4  # IMAGE_DIRECTORY_ENTRY_SECURITY
        try:
            d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[idx]
        except IndexError:
            return False
        return bool(d.VirtualAddress and d.Size)


def _open_signed_pe(fh):
    """Open a PE stream with signify across both 0.9+ (AuthenticodeFile) and older SignedPEFile exports."""
    try:
        from signify.authenticode import AuthenticodeFile

        return AuthenticodeFile.from_stream(fh)
    except ImportError:
        try:
            from signify.authenticode.signed_file import SignedPEFile

            return SignedPEFile(fh)
        except ImportError:
            from signify.authenticode import SignedPEFile

            return SignedPEFile(fh)


def _signify_version() -> str:
    try:
        import signify

        return getattr(signify, "__version__", "unknown")
    except Exception:  # noqa: BLE001
        return "unknown"


def _extract_signer_info(path: Path) -> dict:
    """Best-effort extraction of signer certificate metadata from an Authenticode PE."""
    try:
        with open(path, "rb") as fh:
            signed = _open_signed_pe(fh)
            for sig in signed.iter_embedded_signatures():
                serial = sig.signer_info.serial_number
                issuer = getattr(sig.signer_info, "issuer", None)
                issuer_dn = getattr(issuer, "dn", str(issuer)) if issuer else None
                signer_cert = next(
                    (c for c in sig.certificates if c.serial_number == serial), None
                )
                subject_dn = signer_cert.subject.dn if signer_cert else None
                valid_from = (
                    signer_cert.valid_from.isoformat().replace("+00:00", "Z")
                    if signer_cert and getattr(signer_cert, "valid_from", None)
                    else None
                )
                valid_to = (
                    signer_cert.valid_to.isoformat().replace("+00:00", "Z")
                    if signer_cert and getattr(signer_cert, "valid_to", None)
                    else None
                )
                return {
                    "signer_subject": subject_dn,
                    "signer_issuer": issuer_dn,
                    "valid_from": valid_from,
                    "valid_to": valid_to,
                    "program_name": sig.signer_info.program_name,
                }
    except Exception:  # noqa: BLE001
        return {}
    return {}


def verify_signature(path: Path) -> tuple[str, str]:
    """Verify with signify. Returns (state, detail). Raises ImportError/OSError if signify is unusable."""
    with open(path, "rb") as fh:
        signed = _open_signed_pe(fh)
        result, exc = signed.explain_verify()
    name = getattr(result, "name", str(result)).upper()
    detail = f"{name}" + (f": {exc}" if exc else "")
    if name == "OK":
        return "signed_valid", detail
    text = detail.lower()
    if "expired" in text or "not valid after" in text or "validity" in text:
        return "signed_expired", detail
    if any(k in text for k in ("chain", "certificate", "untrusted", "digest", "trust")):
        return "signed_invalid_chain", detail
    return "verification_error", detail


class AuthenticodeAnalyzer(Analyzer):
    name = "authenticode"
    applies_to = frozenset({"pe"})

    def run(self, ctx: AnalyzerContext) -> AnalyzerOutcome:
        signer_info: dict = {}
        versions: dict[str, str] = {}
        if not has_signature(ctx.sample_path):
            state, detail = "unsigned", "no security directory"
        else:
            try:
                state, detail = verify_signature(ctx.sample_path)
                versions["signify"] = _signify_version()
                signer_info = _extract_signer_info(ctx.sample_path)
            except ImportError as exc:
                return AnalyzerOutcome(
                    AnalyzerStatus.unavailable,
                    reason=f"signature present but verifier unusable: {exc}",
                    raw={"state": None, "signature_present": True},
                )
            except Exception as exc:  # noqa: BLE001 - malformed signature blobs are hostile input
                state, detail = "verification_error", f"{exc.__class__.__name__}: {exc}"

        desc, category, polarity, severity, confidence = _STATE_FINDING[state]
        finding = Finding(
            file_type="pe",
            module="authenticode",
            category=category,
            description=desc,
            evidence=[Evidence(type="authenticode_state", value=state, detail=detail)],
            confidence=confidence,
            observed_or_inferred="observed",
            severity_contribution=severity,
            polarity=polarity,
        )
        status = AnalyzerStatus.partial if state == "verification_error" else AnalyzerStatus.success
        reason = detail if status == AnalyzerStatus.partial else None
        return AnalyzerOutcome(
            status,
            [finding],
            reason=reason,
            raw={"state": state, "detail": detail, "signature_present": state != "unsigned", **signer_info},
            versions=versions,
        )
