"""Contract every analysis engine implements (static in phase 2, dynamic in phase 3)."""

from __future__ import annotations

from typing import Protocol


class AnalysisEngine(Protocol):
    async def run(self, analysis: dict) -> None:
        """Execute the analysis, persist its result, and raise on failure.

        ``analysis`` is the internal analysis document (includes the stored sample path).
        The pipeline owns status/stage transitions; engines may call ``set_stage``
        through whatever progress hook they are constructed with.
        """
