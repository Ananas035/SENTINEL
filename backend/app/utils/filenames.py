"""Sanitizes untrusted upload filenames for display and storage metadata."""

from __future__ import annotations

import re
import unicodedata

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def safe_display_name(raw: str | None) -> str:
    """Untrusted upload name -> harmless display string (never used as a filesystem path)."""
    name = (raw or "sample.bin").replace("\\", "/").rsplit("/", 1)[-1]
    name = _CONTROL.sub("", unicodedata.normalize("NFC", name)).strip()
    return (name or "sample.bin")[:255]
