"""The contract every analysis engine follows (static now, dynamic in phase 3).

An engine has one method, `run(analysis)`. It receives the internal analysis document (which
includes the path of the stored sample), performs the analysis, saves its own result, and
raises an exception if it cannot finish. It never returns a made-up result on failure.

The engine does not set the run's final status. The pipeline (`app/jobs/pipeline.py`) does that
from whether `run` returned or raised. Static and dynamic engines are independent and never
combine their results.
"""

from __future__ import annotations

from typing import Protocol


class AnalysisEngine(Protocol):
    async def run(self, analysis: dict) -> None:
        """Execute the analysis, persist its result, and raise on failure.

        ``analysis`` is the internal analysis document (includes the stored sample path).
        The pipeline owns status/stage transitions; engines may call ``set_stage``
        through whatever progress hook they are constructed with.
        """
