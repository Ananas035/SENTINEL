"""Builds the set of analysis engines the app starts with, one per mode.

`build_engines(settings, db)` returns a dict from analysis mode to engine. Only the static
engine exists today. The dynamic engine is simply absent until phase 3; the pipeline then fails
dynamic runs honestly with `engine_not_implemented` instead of pretending to analyze.

To add an engine, construct it here and add it to the dict. Called once at startup from
`app/main.py` (tests can pass their own engines instead).
"""

from __future__ import annotations

import logging

from app.core.config import Settings
from app.engines.base import AnalysisEngine
from app.engines.dynamic.engine import DynamicEngine
from app.engines.dynamic.guacamole import GuacamoleSessionManager, tool_report as guacamole_tool_report
from app.engines.dynamic.vmware import tool_report as vmware_tool_report
from app.engines.static.engine import StaticEngine, tool_report
from app.repositories.analysis_repository import AnalysisRepository
from app.repositories.dynamic_event_repository import DynamicEventRepository
from app.repositories.dynamic_vm_repository import DynamicVmRepository
from app.repositories.result_repository import ResultRepository
from app.schemas.common import AnalysisMode


log = logging.getLogger(__name__)


def _table(rows: list[tuple[str, str, str | None]]) -> tuple[str, bool]:
    """Formats (name, role, problem) rows as aligned lines; also says whether a required one is missing."""
    width = max(len(name) for name, _, _ in rows)
    role_width = max(len(role) for _, role, _ in rows)
    lines = [
        f"  {'[OK]     ' if problem is None else '[MISSING]'} {name:<{width}}  {role:<{role_width}}  "
        f"{'ready' if problem is None else problem}"
        for name, role, problem in rows
    ]
    required_missing = any(problem and role != "optional" for _, role, problem in rows)
    return "\n".join(lines), required_missing


def log_static_tools(settings: Settings) -> None:
    """Prints one line per static analyzer saying whether it can run, so missing tools are obvious.

    A missing required analyzer (DIE or YARA for PE) is a WARNING: the app still runs and those
    analyses still finish, but a PE cannot be rated benign until the tool is configured.
    """
    lines, required_missing = _table(tool_report(settings.static))
    summary = (
        "A PE cannot get a benign verdict until the required tools above are configured in .env."
        if required_missing
        else "All required static tools are ready."
    )
    log.log(
        logging.WARNING if required_missing else logging.INFO,
        "static analysis tool check\n" + lines + "\n  " + summary,
    )


def log_dynamic_tools(settings: Settings) -> None:
    """Same check for the dynamic engine: the VM, the clean snapshot and the guest login."""
    lines, required_missing = _table(vmware_tool_report(settings.vmware))
    summary = (
        "Dynamic runs will fail until the requirements above are fixed in .env."
        if required_missing
        else "The dynamic VM settings are complete (not yet verified against the real VM)."
    )
    log.log(
        logging.WARNING if required_missing else logging.INFO,
        "dynamic analysis requirements check\n" + lines + "\n  " + summary,
    )


def log_guacamole_tools(settings: Settings) -> None:
    """Reports Guacamole (`guacd`) and VMware `.vmx` VNC readiness when `GUAC_ENABLED=true`."""
    rows = guacamole_tool_report(settings.guacamole, settings.vmware.win_vmx_path)
    if not rows:
        if settings.vmware.start_mode == "nogui":
            log.info("guacamole VNC live console is disabled (GUAC_ENABLED=false) while VMWARE_START_MODE=nogui")
        return
    lines, required_missing = _table(rows)
    summary = (
        "Fix the Guacamole/VNC settings above (see guacamole/GUACAMOLE_VMWARE_SETUP.md in the repository) before opening live VNC."
        if required_missing
        else "Guacamole VNC live console is ready."
    )
    log.log(
        logging.WARNING if required_missing else logging.INFO,
        "guacamole VNC console check\n" + lines + "\n  " + summary,
    )


def build_engines(
    settings: Settings,
    db,
    *,
    guacamole_sessions: GuacamoleSessionManager | None = None,
) -> dict[AnalysisMode, AnalysisEngine]:
    log_static_tools(settings)
    log_dynamic_tools(settings)
    log_guacamole_tools(settings)
    return {
        AnalysisMode.STATIC: StaticEngine(settings.static, ResultRepository(db), AnalysisRepository(db)),
        AnalysisMode.DYNAMIC: DynamicEngine(
            settings.vmware, ResultRepository(db), AnalysisRepository(db), DynamicVmRepository(db),
            events=DynamicEventRepository(db),
            guacamole_sessions=guacamole_sessions,
        ),
    }
