"""Bounded, streaming printable-string extraction with simple IOC (URL and IPv4) matching.

What it does:
  - Reads the sample in 1 MiB chunks (never the whole file in memory) and extracts printable
    ASCII and UTF-16LE strings. A small overlap between chunks keeps strings that cross a chunk
    boundary.
  - Looks for http/https URLs and public IPv4 addresses inside those strings. Well-known
    namespace and certificate-infrastructure hosts (for example schemas.microsoft.com, w3.org)
    and private or reserved IP ranges are ignored to reduce noise.
  - Reports at most one URL finding and one IP finding, each with up to 20 evidence entries and
    low confidence, because an embedded URL or IP is only an indicator.

Hard limits, from settings, so an adversarial file cannot force unbounded memory use:
STATIC_STRINGS_MIN_LENGTH, STATIC_STRINGS_MAX_LENGTH and STATIC_STRINGS_MAX_COUNT. If the count
cap is hit the analyzer returns `partial` with the reason, not a silent cut.

Strings are stored as data only. They are never interpreted, evaluated or executed.

Applies to every file type (it is not format specific). Known gap: the IPv4 pattern can match
version-like strings such as "1.1.0.14", so some IP findings are false positives.
"""

from __future__ import annotations

import re
from pathlib import Path

from app.engines.static.analyzers.base import Analyzer, AnalyzerContext, AnalyzerOutcome
from app.schemas.static import AnalyzerStatus, Evidence, Finding

CHUNK = 1024 * 1024
URL_RE = re.compile(r"https?://[^\s\"'<>\\^`{|}]{4,200}", re.I)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
PRIVATE_PREFIXES = ("10.", "127.", "192.168.", "169.254.", "0.", "255.")
IGNORED_URL_HOSTS = (
    "schemas.microsoft.com",
    "www.w3.org",
    "schemas.openxmlformats.org",
    "ns.adobe.com",
    "purl.org",
    "crl.microsoft.com",
    "ocsp.",
    "crl.",
)


def _is_private(ip: str) -> bool:
    if ip.startswith(PRIVATE_PREFIXES):
        return True
    if ip.startswith("172."):
        second = int(ip.split(".")[1])
        return 16 <= second <= 31
    return False


def extract_strings(path: Path, min_len: int, max_len: int, max_count: int) -> tuple[list[str], bool]:
    """Return (strings, truncated). ASCII and UTF-16LE, streamed in chunks."""
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,%d}" % (min_len, max_len))
    wide_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,%d}" % (min_len, max_len))
    out: list[str] = []
    seen: set[str] = set()
    truncated = False
    with open(path, "rb") as fh:
        tail = b""
        while True:
            block = fh.read(CHUNK)
            if not block:
                break
            data = tail + block
            # keep an overlap so strings crossing the chunk boundary are not lost
            tail = data[-(max_len * 2) :]
            for rx, wide in ((ascii_re, False), (wide_re, True)):
                for m in rx.finditer(data):
                    s = m.group().decode("utf-16le" if wide else "ascii", errors="ignore")
                    if s in seen:
                        continue
                    seen.add(s)
                    out.append(s)
                    if len(out) >= max_count:
                        return out, True
    return out, truncated


class StringIocAnalyzer(Analyzer):
    name = "strings"

    def run(self, ctx: AnalyzerContext) -> AnalyzerOutcome:
        s = ctx.settings
        strings, truncated = extract_strings(
            ctx.sample_path, s.strings_min_length, s.strings_max_length, s.strings_max_count
        )
        urls: list[str] = []
        ips: list[str] = []
        for text in strings:
            for u in URL_RE.findall(text):
                if not any(h in u.lower() for h in IGNORED_URL_HOSTS) and u not in urls:
                    urls.append(u)
            for ip in IPV4_RE.findall(text):
                if not _is_private(ip) and ip not in ips:
                    ips.append(ip)
        findings: list[Finding] = []
        file_type = ctx.file_type
        if urls:
            findings.append(
                Finding(
                    file_type=file_type,
                    module="strings",
                    category="indicator",
                    description=f"{len(urls)} URL(s) embedded in the file's strings",
                    evidence=[Evidence(type="url", value=u) for u in urls[:20]],
                    confidence="low",
                    observed_or_inferred="observed",
                    severity_contribution=5,
                )
            )
        if ips:
            findings.append(
                Finding(
                    file_type=file_type,
                    module="strings",
                    category="indicator",
                    description=f"{len(ips)} public IPv4 address(es) embedded in the file's strings",
                    evidence=[Evidence(type="string", value=ip) for ip in ips[:20]],
                    confidence="low",
                    observed_or_inferred="observed",
                    severity_contribution=5,
                )
            )
        raw = {
            "string_count": len(strings),
            "truncated": truncated,
            "url_count": len(urls),
            "ipv4_count": len(ips),
            "urls": urls[:100],
            "ipv4": ips[:100],
            "sample": strings[:50],
        }
        if truncated:
            return AnalyzerOutcome(
                AnalyzerStatus.partial,
                findings,
                raw=raw,
                reason=f"string extraction capped at {s.strings_max_count} strings",
            )
        return AnalyzerOutcome(findings=findings, raw=raw)
