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

import logging

from pymongo import ASCENDING, DESCENDING
from pymongo.errors import OperationFailure

from app.db import collections as c

log = logging.getLogger(__name__)

# MongoDB error codes for conflicting index names, options, or key specs.
_INDEX_CONFLICT_CODES = (85, 86)


async def _ensure_index(
    collection,
    keys: list[tuple[str, int]],
    *,
    name: str,
    **options,
) -> None:
    """Create an index, replacing any conflicting legacy index on the same keys or name."""
    try:
        await collection.create_index(keys, name=name, **options)
    except OperationFailure as exc:
        if exc.code not in _INDEX_CONFLICT_CODES:
            raise
        existing = await collection.index_information()
        target_keys = list(keys)
        for existing_name, info in existing.items():
            if existing_name == "_id_":
                continue
            if existing_name == name or info.get("key") == target_keys:
                log.warning(
                    "replacing_conflicting_index",
                    extra={
                        "collection": collection.name,
                        "old_name": existing_name,
                        "new_name": name,
                    },
                )
                await collection.drop_index(existing_name)
        await collection.create_index(keys, name=name, **options)


async def ensure_indexes(db) -> None:
    await _ensure_index(db[c.USERS], [("email", ASCENDING)], unique=True, name="uniq_email")

    await _ensure_index(db[c.SAMPLES], [("sha256", ASCENDING)], unique=True, name="uniq_sha256")

    analyses = db[c.ANALYSES]
    await _ensure_index(analyses, [("analysis_id", ASCENDING)], unique=True, name="uniq_analysis_id")
    await _ensure_index(
        analyses, [("owner_id", ASCENDING), ("created_at", DESCENDING)], name="owner_recent"
    )
    await _ensure_index(analyses, [("sample_id", ASCENDING)], name="by_sample")
    await _ensure_index(analyses, [("status", ASCENDING)], name="by_status")

    # One document per (analysis, revision): reprocessing adds a revision, never overwrites.
    for name in (c.STATIC_RESULTS, c.DYNAMIC_RESULTS):
        await _ensure_index(
            db[name],
            [("analysis_id", ASCENDING), ("result_revision", DESCENDING)],
            unique=True,
            name="uniq_analysis_revision",
        )
    await _ensure_index(
        db[c.REPORTS],
        [("analysis_id", ASCENDING), ("report_revision", DESCENDING)],
        unique=True,
        name="uniq_report_revision",
    )
    await _ensure_index(
        db[c.DYNAMIC_EVENTS],
        [("analysis_id", ASCENDING), ("event_key", ASCENDING)],
        unique=True,
        name="uniq_analysis_event",
    )
    await _ensure_index(
        db[c.DYNAMIC_EVENTS], [("analysis_id", ASCENDING), ("category", ASCENDING)], name="by_analysis_category"
    )
