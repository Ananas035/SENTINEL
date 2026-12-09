"""Unit tests for the persisted sandbox VM state (app/repositories/dynamic_vm_repository.py).

The state must survive a process restart, so these tests exercise the repository directly on
the in-memory database: an inspection window is written and cleared, and a quarantine is written
and cleared. mongomock is a stand-in for MongoDB; these tests do not touch VMware.
"""

from datetime import UTC, datetime, timedelta

from app.repositories.dynamic_vm_repository import DynamicVmRepository


async def test_inspection_state_round_trips_and_clears(db):
    repo = DynamicVmRepository(db)
    assert await repo.get() is None

    start = datetime.now(UTC)
    expires = start + timedelta(seconds=600)
    await repo.begin_inspection("analysis-1", "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe", start, expires)

    state = await repo.get()
    assert state["state"] == "inspecting"
    assert state["analysis_id"] == "analysis-1"
    assert state["guest_path"] == "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"
    assert state["inspection_started_at"] is not None
    assert state["inspection_expires_at"] is not None
    assert state["quarantine_reason"] is None

    await repo.mark_cleaning("analysis-1")
    assert (await repo.get())["state"] == "cleaning"

    await repo.finish_inspection()
    state = await repo.get()
    assert state["state"] == "idle"
    assert state["analysis_id"] is None and state["guest_path"] is None
    assert state["inspection_started_at"] is None and state["inspection_expires_at"] is None


async def test_post_execution_inspection_keeps_execution_evidence_and_cleanup_paths(db):
    repo = DynamicVmRepository(db)
    start = datetime.now(UTC)
    expires = start + timedelta(seconds=120)
    await repo.begin_execution(
        "analysis-3",
        "C:\\sample.exe",
        start,
        expires,
        cleanup_paths=["C:\\Sentinel\\run\\preflight.json"],
    )
    await repo.set_execution_process("analysis-3", 4242, "SENTINEL-sample")

    post = start + timedelta(seconds=121)
    await repo.begin_post_execution_inspection(
        "analysis-3",
        "C:\\sample.exe",
        post,
        post + timedelta(seconds=30),
        cleanup_paths=["C:\\Sentinel\\run\\preflight.json"],
    )

    state = await repo.get()
    assert state["state"] == "inspecting"
    assert state["execution_started_at"] is not None
    assert state["execution_pid"] == 4242
    assert state["execution_process_name"] == "SENTINEL-sample"
    assert state["cleanup_paths"] == ["C:\\Sentinel\\run\\preflight.json"]
    assert state["inspection_started_at"] is not None


async def test_quarantine_round_trips_and_clears(db):
    repo = DynamicVmRepository(db)
    await repo.quarantine("the staged sample could not be removed", "C:\\x", "analysis-2")

    state = await repo.get()
    assert state["state"] == "quarantined"
    assert state["quarantine_reason"] == "the staged sample could not be removed"
    assert state["analysis_id"] == "analysis-2" and state["guest_path"] == "C:\\x"

    await repo.clear_quarantine()
    state = await repo.get()
    assert state["state"] == "idle"
    assert state["quarantine_reason"] is None
