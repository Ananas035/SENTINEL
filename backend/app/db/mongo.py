"""MongoDB client lifecycle (PyMongo's native async client)."""

from __future__ import annotations

import logging

from pymongo import AsyncMongoClient
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import MongoSettings

log = logging.getLogger(__name__)


class MongoManager:
    def __init__(self, settings: MongoSettings) -> None:
        self._settings = settings
        self._client: AsyncMongoClient | None = None

    async def connect(self) -> AsyncDatabase:
        self._client = AsyncMongoClient(
            self._settings.uri,
            serverSelectionTimeoutMS=self._settings.server_selection_timeout_ms,
        )
        await self._client.admin.command("ping")  # fail loudly at boot, not on first request
        log.info("mongodb_connected", extra={"db": self._settings.db_name})
        return self._client[self._settings.db_name]

    async def close(self) -> None:
        if self._client is not None:
            await self._client.close()
            self._client = None
