"""Streaming MD5/SHA-1/SHA-256 hashing."""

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
