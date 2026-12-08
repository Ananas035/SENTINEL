"""MongoDB indexes. `ensure_indexes(db)` runs on every startup and is safe to repeat.

The indexes do two jobs: speed up the queries the repositories make, and enforce rules in the
database itself so they hold even if application code has a bug:
- users: unique email.
- samples: unique sha256, so the same file bytes are stored as one sample.
- analyses: unique analysis_id; lookups by owner (newest first), by sample and by status.
- static_results and dynamic_results: unique (analysis_id, result_revision). Reprocessing a run
  adds a new revision and never overwrites an old one.
- reports: unique (analysis_id, report_revision), same idea.
- dynamic_events: unique (analysis_id, event_key) so re-importing an export is a no-op, and an
  (analysis_id, category) index for filtering one run's telemetry by event type.

If you add a query that filters or sorts on a new field, add its index here.
"""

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
    await db[c.DYNAMIC_EVENTS].create_index(
        [("analysis_id", ASCENDING), ("event_key", ASCENDING)],
        unique=True,
        name="uniq_analysis_event",
    )
    await db[c.DYNAMIC_EVENTS].create_index(
        [("analysis_id", ASCENDING), ("category", ASCENDING)], name="by_analysis_category"
    )
