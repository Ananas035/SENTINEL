"""Index definitions. Idempotent; run on every startup."""

from __future__ import annotations

from pymongo import ASCENDING, DESCENDING

from app.db import collections as c


async def ensure_indexes(db) -> None:
    await db[c.USERS].create_index([("email", ASCENDING)], unique=True, name="uniq_email")

    await db[c.SAMPLES].create_index([("sha256", ASCENDING)], unique=True, name="uniq_sha256")

    analyses = db[c.ANALYSES]
    await analyses.create_index([("analysis_id", ASCENDING)], unique=True, name="uniq_analysis_id")
    await analyses.create_index(
        [("owner_id", ASCENDING), ("created_at", DESCENDING)], name="owner_recent"
    )
    await analyses.create_index([("sample_id", ASCENDING)], name="by_sample")
    await analyses.create_index([("status", ASCENDING)], name="by_status")

    # One document per (analysis, revision): reprocessing adds a revision, never overwrites.
    for name in (c.STATIC_RESULTS, c.DYNAMIC_RESULTS):
        await db[name].create_index(
            [("analysis_id", ASCENDING), ("result_revision", DESCENDING)],
            unique=True,
            name="uniq_analysis_revision",
        )
    await db[c.REPORTS].create_index(
        [("analysis_id", ASCENDING), ("report_revision", DESCENDING)],
        unique=True,
        name="uniq_report_revision",
    )
