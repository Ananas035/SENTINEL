"""Application factory: builds the FastAPI app and wires every part together.

`create_app()` is the single entry point and is meant to be run as an app factory
(`uvicorn app.main:create_app --factory`). It contains wiring only; no business logic lives
here.

What it does:
- Loads the settings and configures logging.
- On startup (the lifespan): connects to MongoDB (or uses an injected test database), creates
  the indexes, marks runs that were interrupted by a restart as failed (when
  JOBS_RECOVER_STUCK_ON_STARTUP is on), then builds the sample storage, the analysis engines,
  the pipeline and the in-process job runner, and keeps them on `app.state`.
- On shutdown: stops the job runner and closes the MongoDB connection.
- Registers the JSON error handlers and mounts all routes under /api (docs at /api/docs).

Security: CORS is only enabled when APP_CORS_ORIGINS is set, and then only for the listed
origins, with credentials and only the GET and POST methods.

`db` and `engines` can be injected, which is how the tests run on a fake database and how
later phases plug in the dynamic engine.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.router import api_router
from app.core.config import Settings, get_settings
from app.core.errors import register_error_handlers
from app.core.logging import configure_logging
from app.db.indexes import ensure_indexes
from app.db.mongo import MongoManager
from app.engines.base import AnalysisEngine
from app.engines.dynamic.engine import DynamicEngine
from app.engines.dynamic.guacamole import GuacamoleSessionManager
from app.engines.registry import build_engines
from app.engines.reporting.engine import ReportingEngine
from app.jobs.inprocess_runner import InProcessRunner
from app.jobs.pipeline import AnalysisPipeline
from app.repositories.analysis_repository import AnalysisRepository
from app.repositories.result_repository import ResultRepository
from app.schemas.common import AnalysisMode
from app.services.sample_storage_service import SampleStorage

log = logging.getLogger(__name__)


def create_app(
    settings: Settings | None = None,
    *,
    db=None,
    engines: dict[AnalysisMode, AnalysisEngine] | None = None,
) -> FastAPI:
    """``db`` and ``engines`` are injection points for tests and for later phases."""
    settings = settings or get_settings()
    configure_logging(settings.app.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        manager: MongoManager | None = None
        database = db
        if database is None:
            manager = MongoManager(settings.mongo)
            database = await manager.connect()
        await ensure_indexes(database)

        analyses = AnalysisRepository(database)
        guac_sessions = GuacamoleSessionManager()
        active_engines = (
            engines
            if engines is not None
            else build_engines(settings, database, guacamole_sessions=guac_sessions)
        )
        # An inspection window or cleanup left open by a dead process is not trusted. Recover it
        # before generic stuck-run recovery, so the run gets the more specific error and the VM
        # is quarantined even when JOBS_RECOVER_STUCK_ON_STARTUP is off.
        dynamic_engine = active_engines.get(AnalysisMode.DYNAMIC)
        if isinstance(dynamic_engine, DynamicEngine):
            await dynamic_engine.recover_interrupted()
        if settings.jobs.recover_stuck_on_startup:
            recovered = await analyses.fail_unfinished("server_restarted: the run was interrupted")
            if recovered:
                log.warning("recovered_unfinished_analyses", extra={"count": recovered})

        app.state.settings = settings
        app.state.db = database
        app.state.storage = SampleStorage(settings.storage)
        app.state.guacamole_sessions = guac_sessions
        reporting = ReportingEngine(settings.llm, ResultRepository(database))
        app.state.engines = active_engines
        app.state.reporting = reporting
        app.state.runner = InProcessRunner(AnalysisPipeline(analyses, active_engines, reporting=reporting))
        log.info("sentinel_started", extra={"env": settings.app.env})
        try:
            yield
        finally:
            await guac_sessions.close_all()
            await app.state.runner.shutdown()
            if manager is not None:
                await manager.close()

    app = FastAPI(title=settings.app.name, lifespan=lifespan, docs_url="/api/docs", openapi_url="/api/openapi.json")
    if settings.app.cors_origin_list:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.app.cors_origin_list,
            allow_credentials=True,
            allow_methods=["GET", "POST"],
            allow_headers=["Content-Type", "Authorization"],
        )
    register_error_handlers(app)
    app.include_router(api_router)
    return app
