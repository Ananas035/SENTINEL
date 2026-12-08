"""Unit tests for the stop-VM guard in AnalysisService.

The manual inspection window is the only running state where the stop-VM action is allowed.
These tests pin that down without a database or VMware: the repositories and engine are tiny
fakes, and only the decision and the call through to the engine are checked.
"""

from __future__ import annotations

import pytest

from app.core.errors import AppError
from app.schemas.common import AnalysisMode, AnalysisStatus
from app.services.analysis_service import AnalysisService


class FakeAnalyses:
    def __init__(self, doc: dict | None) -> None:
        self.doc = doc

    async def get_for_owner(self, analysis_id: str, owner_id: str) -> dict | None:
        if self.doc and self.doc["analysis_id"] == analysis_id and self.doc["owner_id"] == owner_id:
            return self.doc
        return None


class FakeVmState:
    def __init__(self, state: dict | None) -> None:
        self.state = state

    async def get(self) -> dict | None:
        return self.state


class FakeEngine:
    def __init__(self) -> None:
        self.calls = 0

    async def stop_vm(self) -> bool:
        self.calls += 1
        return True


def make_service(analyses: FakeAnalyses, engine: FakeEngine, vm_state: FakeVmState | None = None):
    return AnalysisService(
        None,
        analyses,
        None,
        None,
        None,
        None,
        dynamic_engine=engine,
        vm_state=vm_state,
    )


def running_doc(analysis_id: str = "analysis-1") -> dict:
    return {
        "analysis_id": analysis_id,
        "owner_id": "owner-1",
        "mode": AnalysisMode.DYNAMIC.value,
        "status": AnalysisStatus.RUNNING.value,
    }


async def test_stop_vm_is_refused_while_the_run_is_still_preparing():
    engine = FakeEngine()
    service = make_service(FakeAnalyses(running_doc()), engine, FakeVmState(None))

    with pytest.raises(AppError) as excinfo:
        await service.stop_vm("analysis-1", "owner-1")

    assert excinfo.value.code == "analysis_in_progress"
    assert excinfo.value.status_code == 409
    assert engine.calls == 0


async def test_stop_vm_is_refused_when_another_run_owns_the_inspection_window():
    engine = FakeEngine()
    state = {"state": "inspecting", "analysis_id": "analysis-other"}
    service = make_service(FakeAnalyses(running_doc()), engine, FakeVmState(state))

    with pytest.raises(AppError) as excinfo:
        await service.stop_vm("analysis-1", "owner-1")

    assert excinfo.value.code == "analysis_in_progress"
    assert engine.calls == 0


async def test_stop_vm_is_allowed_during_this_runs_inspection_window():
    engine = FakeEngine()
    state = {"state": "inspecting", "analysis_id": "analysis-1"}
    service = make_service(FakeAnalyses(running_doc()), engine, FakeVmState(state))

    assert await service.stop_vm("analysis-1", "owner-1") == {"status": "stopped"}
    assert engine.calls == 1
