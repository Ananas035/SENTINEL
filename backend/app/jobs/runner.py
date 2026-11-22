"""Job-runner interface. The in-process runner ships now; a Celery runner can replace it later."""

from __future__ import annotations

from typing import Protocol


class JobRunner(Protocol):
    def submit(self, analysis_id: str) -> None:
        """Schedule the analysis. Must return immediately."""

    async def shutdown(self) -> None:
        """Wait for / cancel outstanding work on application shutdown."""
