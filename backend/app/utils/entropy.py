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


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    return -sum((n / total) * math.log2(n / total) for n in Counter(data).values())
