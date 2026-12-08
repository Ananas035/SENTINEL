"""Unit tests for normalized telemetry persistence (app/repositories/dynamic_event_repository.py).

Uses the in-memory mongomock database. Verifies that events are stored per run, that re-importing
the same export is a no-op (the stable event key is the deduplication point), that raw records
survive, and that lookups filter by category. No VMware or real telemetry is involved.
"""

from __future__ import annotations

from app.repositories.dynamic_event_repository import DynamicEventRepository


def _event(key: str, category: str, event_id: int = 1) -> dict:
    return {
        "event_key": key,
        "event_id": event_id,
        "category": category,
        "time": "2026-01-01 10:00:00.000",
        "image": "C:\\a.exe",
        "raw": {"EventID": event_id, "ProcessGuid": key},
    }


async def test_store_and_read_events_for_one_run(db):
    repo = DynamicEventRepository(db)
    events = [_event("a", "process"), _event("b", "network", event_id=3)]

    assert await repo.store("analysis-1", events) == 2
    stored = await repo.list_for_analysis("analysis-1")

    assert {row["event_key"] for row in stored} == {"a", "b"}
    assert all("_id" not in row for row in stored)
    assert all(row["analysis_id"] == "analysis-1" for row in stored)
    assert stored[0]["raw"]["EventID"] in (1, 3)  # the raw record is preserved
    assert await repo.count_for_analysis("analysis-1") == 2


async def test_reimporting_the_same_export_is_a_no_op(db):
    repo = DynamicEventRepository(db)
    events = [_event("a", "process"), _event("b", "network", event_id=3)]

    await repo.store("analysis-1", events)
    assert await repo.store("analysis-1", events) == 0
    assert await repo.count_for_analysis("analysis-1") == 2


async def test_events_are_scoped_per_run_and_filterable_by_category(db):
    repo = DynamicEventRepository(db)
    await repo.store("analysis-1", [_event("a", "process"), _event("b", "network", event_id=3)])
    await repo.store("analysis-2", [_event("a", "process")])

    assert await repo.count_for_analysis("analysis-1") == 2
    assert await repo.count_for_analysis("analysis-2") == 1
    network = await repo.list_for_analysis("analysis-1", category="network")
    assert [row["event_key"] for row in network] == ["b"]


async def test_events_without_a_key_are_skipped(db):
    repo = DynamicEventRepository(db)
    assert await repo.store("analysis-1", [{"category": "process"}]) == 0
    assert await repo.count_for_analysis("analysis-1") == 0
