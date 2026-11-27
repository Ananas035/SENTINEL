"""The interface every job runner must follow, so the way jobs run can be swapped later.

A runner has two methods: `submit(analysis_id)`, which schedules the run and must return
immediately, and `shutdown()`, which waits for or cancels outstanding work when the app stops.

Today the only implementation is `InProcessRunner` (`inprocess_runner.py`). A Celery and Redis
runner with separate static-fast and static-heavy queues can replace it later, and only
`app/main.py` has to change. The upload service depends on this interface, not on a concrete
runner.
"""

from __future__ import annotations

from typing import Protocol


class JobRunner(Protocol):
    def submit(self, analysis_id: str) -> None:
        """Schedule the analysis. Must return immediately."""

    async def shutdown(self) -> None:
        """Wait for / cancel outstanding work on application shutdown."""
