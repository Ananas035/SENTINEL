"""Small text helpers.

`safe_decode(value)` turns bytes, a string or None into a string without ever raising: None
becomes "", a string is returned as it is, and bytes are decoded as UTF-8 with any invalid
byte replaced. Useful for text taken from untrusted files and tool output.
"""

from __future__ import annotations


def safe_decode(value: bytes | str | None) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return value.decode("utf-8", errors="replace")
