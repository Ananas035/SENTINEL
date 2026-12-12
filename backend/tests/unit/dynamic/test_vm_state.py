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
    assert state["inspection_phase"] == "post_execution"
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


async def test_observing_and_execution_result_round_trip(db):
    repo = DynamicVmRepository(db)
    start = datetime.now(UTC)
    await repo.begin_execution("analysis-4", "C:\\sample.exe", start, start + timedelta(seconds=30))
    await repo.set_execution_process("analysis-4", 4242, "SENTINEL-sample")
    await repo.mark_observing("analysis-4")

    state = await repo.get()
    assert state["state"] == "observing"
    assert state["execution_status"] == "running"
    assert state["execution_pid"] == 4242

    await repo.set_execution_result("analysis-4", "exited", process_running_at_end=False)
    state = await repo.get()
    assert state["execution_status"] == "exited"
    assert state["execution_process_running"] is False

    await repo.begin_post_execution_inspection(
        "analysis-4", "C:\\sample.exe", start, start + timedelta(seconds=30)
    )
    state = await repo.get()
    assert state["state"] == "inspecting"
    assert state["inspection_phase"] == "post_execution"


async def test_execution_window_state_round_trips_and_clears(db):
    """The window-readiness fact must be observable while the launch/wait phase is active."""
    repo = DynamicVmRepository(db)
    start = datetime.now(UTC)
    await repo.begin_execution("analysis-window", "C:\\sample.exe", start, start + timedelta(seconds=30))
    state = await repo.get()
    assert state["execution_window_state"] == "not_checked"

    checked = start + timedelta(seconds=2)
    await repo.set_execution_window_state(
        "analysis-window", "waiting", checked_at=checked
    )
    state = await repo.get()
    assert state["execution_window_state"] == "waiting"
    assert state["execution_window_checked_at"] is not None

    await repo.set_execution_window_state(
        "analysis-window", "ready", title="SENTINEL test window", checked_at=checked
    )
    state = await repo.get()
    assert state["execution_window_state"] == "ready"
    assert state["execution_window_title"] == "SENTINEL test window"

    await repo.finish_inspection()
    state = await repo.get()
    assert state["execution_window_state"] is None
    assert state["execution_window_title"] is None
    assert state["execution_window_checked_at"] is None


async def test_mark_collecting_persists_the_window_end_until_it_is_cleared(db):
    """The closed-window fact must survive restarts and be cleared only for a new window."""
    repo = DynamicVmRepository(db)
    start = datetime.now(UTC)
    await repo.begin_inspection(
        "analysis-5", "C:\\sample.exe", start, start + timedelta(seconds=60)
    )

    await repo.mark_collecting(
        "analysis-5", ended_at=start + timedelta(seconds=5), reason="manual_finish"
    )
    state = await repo.get()
    assert state["state"] == "collecting"
    assert state["analysis_id"] == "analysis-5"
    assert state["inspection_ended_at"] is not None
    assert state["inspection_end_reason"] == "manual_finish"
    # The original expiry is retained for history; it just no longer opens a countdown.
    assert state["inspection_expires_at"] is not None

    await repo.mark_cleaning("analysis-5")
    state = await repo.get()
    assert state["state"] == "cleaning"
    assert state["inspection_ended_at"] is not None
    assert state["inspection_end_reason"] == "manual_finish"

    await repo.begin_post_execution_inspection(
        "analysis-6", "C:\\sample.exe", start, start + timedelta(seconds=60)
    )
    state = await repo.get()
    assert state["state"] == "inspecting"
    assert state["inspection_ended_at"] is None
    assert state["inspection_end_reason"] is None

    await repo.finish_inspection()
    state = await repo.get()
    assert state["state"] == "idle"
    assert state["inspection_ended_at"] is None
    assert state["inspection_end_reason"] is None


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
