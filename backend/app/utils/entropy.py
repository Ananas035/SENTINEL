"""Shannon entropy of a block of bytes, measured in bits per byte (0 to 8).

`shannon_entropy(data)` returns 0.0 for empty data, about 0 for very repetitive data and close
to 8 for data that looks random. Packed, compressed or encrypted content tends to score high,
but a high value alone is not proof of packing or malware (legitimate compressed resources
score high too). It is a pure function with no file or network access. Used by the PE
analyzers for per-section entropy.
"""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path

_CHUNK = 1024 * 1024


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    return -sum((n / total) * math.log2(n / total) for n in Counter(data).values())


def file_shannon_entropy(path: Path, offset: int = 0) -> float:
    """Stream-compute Shannon entropy (0-8 bits/byte) from `offset` to EOF in bounded memory."""
    counts: Counter[int] = Counter()
    total = 0
    with open(path, "rb") as fh:
        if offset > 0:
            fh.seek(offset)
        while chunk := fh.read(_CHUNK):
            counts.update(chunk)
            total += len(chunk)
    if total == 0:
        return 0.0
    return -sum((n / total) * math.log2(n / total) for n in counts.values())
