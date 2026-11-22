"""Job runner that executes analyses as asyncio tasks inside the API process."""

from __future__ import annotations

import asyncio
import logging

from app.jobs.pipeline import AnalysisPipeline

log = logging.getLogger(__name__)


class InProcessRunner:
    """Runs pipelines as asyncio tasks in the API process.

    Limitation (by design for now): work is lost if the process dies. Startup
    recovery marks such analyses failed so they never hang in 'running'.
    """

    def __init__(self, pipeline: AnalysisPipeline) -> None:
        self._pipeline = pipeline
        self._tasks: set[asyncio.Task] = set()

    def submit(self, analysis_id: str) -> None:
        task = asyncio.create_task(self._pipeline.run(analysis_id), name=f"analysis-{analysis_id}")
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def wait_idle(self) -> None:
        """Test helper: wait for submitted work to finish."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    async def shutdown(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*list(self._tasks), return_exceptions=True)
