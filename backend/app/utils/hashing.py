"""Streaming hashing: compute MD5, SHA-1 and SHA-256 of a file in one pass.

`MultiHasher` is fed the file chunk by chunk with `update()`, so a large upload is never held
in memory, then `hexdigests()` returns all three hashes. SHA-256 is the identity of a sample
throughout Sentinel. MD5 and SHA-1 are included only because analysts and threat-intelligence
sources still look samples up by them; they are marked as not used for security. Used by
`SampleStorage` while an upload is received.
"""

from __future__ import annotations

import hashlib


class MultiHasher:
    """Feed chunks once, get MD5/SHA-1/SHA-256 together."""

    def __init__(self) -> None:
        self._md5 = hashlib.md5(usedforsecurity=False)
        self._sha1 = hashlib.sha1(usedforsecurity=False)
        self._sha256 = hashlib.sha256()

    def update(self, chunk: bytes) -> None:
        self._md5.update(chunk)
        self._sha1.update(chunk)
        self._sha256.update(chunk)

    def hexdigests(self) -> dict[str, str]:
        return {
            "md5": self._md5.hexdigest(),
            "sha1": self._sha1.hexdigest(),
            "sha256": self._sha256.hexdigest(),
        }
