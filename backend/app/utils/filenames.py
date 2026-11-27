"""Turns an untrusted upload file name into a harmless string for display and metadata.

`safe_display_name(raw)` keeps only the last part of the name (drops any folders, for both
"/" and "\\" separators), removes control characters, normalises the Unicode form, trims
spaces, limits the length to 255 characters, and falls back to "sample.bin" when nothing is
left. The result is only ever shown or stored as text. It is never used to build a path on
disk (samples are stored under their hash), so a hostile name cannot reach the file system.
Used by the analysis service.
"""

from __future__ import annotations

import re
import unicodedata

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def safe_display_name(raw: str | None) -> str:
    """Untrusted upload name -> harmless display string (never used as a filesystem path)."""
    name = (raw or "sample.bin").replace("\\", "/").rsplit("/", 1)[-1]
    name = _CONTROL.sub("", unicodedata.normalize("NFC", name)).strip()
    return (name or "sample.bin")[:255]
