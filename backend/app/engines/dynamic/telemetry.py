"""Host-side telemetry pipeline for a dynamic run: import, normalize, deduplicate, summarize.

This module does not talk to VMware and does not run anything. It turns the reviewed guest
collector's Sysmon JSONL export into plain data the engine can persist and the result page can
show. The collector itself and the controlled launch that would produce events are not
implemented yet, so in practice the export is usually absent; every status below says so
instead of inventing activity.

What it reads
-------------
One JSON object per line (JSON Lines), or a single JSON array. Field names are matched
case-insensitively and accept Sysmon's usual names (`EventID`, `UtcTime`, `ProcessGuid`,
`ProcessId`, `ParentProcessGuid`, `Image`, `CommandLine`, `TargetFilename`, ...). Unknown fields
are kept in the event's `raw` reference, so a later phase can re-read them without re-collecting.

Event categories by Sysmon EventID
----------------------------------
- 1  process create          -> "process"
- 5  process terminate       -> "process"
- 3  network connection      -> "network"
- 22 DNS query               -> "dns"
- 11 file create             -> "file"
- 12/13/14 registry changes  -> "registry"
Anything else is kept as "other" and counted, not dropped.

What it produces
----------------
- Normalized events, each with a stable `event_key` (a SHA-256 of the canonical raw object) so
  the same event exported twice is stored once.
- A process tree built only from what the events actually say. Parent links use
  `ParentProcessGuid` when present; a PID/PPID fallback is used only when no GUIDs exist and the
  PPID maps to exactly one process. A parent that cannot be resolved is counted as unknown and
  is never guessed. No process is labelled as sample lineage: the export does not say which PID
  was the sample.
- Network connections and DNS queries for the Network tab, and file/registry changes for the
  Artifacts tab. Nothing here decides a verdict.
- A coverage summary: collected categories are sources; missing categories, an empty or
  unreadable export, and an unconfigured export are gaps.

Limits: the contract was written from Sysmon's documented fields and tested only with fixtures;
it is not verified against a real Sysmon/EVTX export. The sample is not executed, so a run with
no export stays inconclusive.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

# Sysmon EventID -> normalized category. Unknown IDs are kept as "other".
CATEGORY_BY_EVENT_ID: dict[int, str] = {
    1: "process",   # process create
    5: "process",   # process terminate
    3: "network",   # network connection
    22: "dns",      # DNS query
    11: "file",     # file create
    12: "registry",  # registry object add/delete
    13: "registry",  # registry value set
    14: "registry",  # registry key and value rename
}

PROCESS_CREATE = 1
PROCESS_TERMINATE = 5
FILE_CREATE = 11

# Every category the declared coverage can observe, in display order.
DECLARED_CATEGORIES = ("process", "network", "dns", "file", "registry")

# Statuses used in the result. They are deliberately explicit so a missing export is never read
# as "nothing happened":
#   collected       at least one event was parsed
#   empty           the export was read but contained no valid events
#   unavailable     the export could not be read (or could not be stored)
#   not_configured  no guest export path is configured
STATUS_COLLECTED = "collected"
STATUS_EMPTY = "empty"
STATUS_UNAVAILABLE = "unavailable"
STATUS_NOT_CONFIGURED = "not_configured"

# Temporal attribution for events. This is deliberately phase-based, not sample-lineage based:
# the export does not say which process was the uploaded sample, so an event counted in the
# automated phase is only "observed while the automated execution was running", not proof that
# the sample caused it.
PHASE_AUTOMATED = "automated_execution"
PHASE_POST_INSPECTION = "post_execution_inspection"
PHASE_UNCLASSIFIED = "unclassified"


@dataclass
class TelemetryBundle:
    """Everything one export yields: the summary, the events to persist, and derived views."""

    summary: dict[str, Any]
    events: list[dict[str, Any]] = field(default_factory=list)
    process_tree: dict[str, Any] = field(default_factory=dict)
    network_analysis: dict[str, Any] = field(default_factory=dict)
    artifacts: dict[str, list[Any]] = field(default_factory=dict)


# ----------------------------------------------------------------------------- field helpers
def _get(raw: dict[str, Any], *names: str) -> Any:
    """First non-empty value among case-insensitive aliases, or None."""
    lowered = {str(key).lower(): value for key, value in raw.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value is not None and value != "":
            return value
    return None


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_text(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, default=str)
    return str(value)


def _basename(image: str | None) -> str | None:
    if not image:
        return None
    return image.replace("/", "\\").rsplit("\\", 1)[-1] or None


def _event_key(raw: dict[str, Any]) -> str:
    """Stable key for deduplication: the canonical JSON of the whole raw event."""
    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _category(event_id: int | None) -> str:
    if event_id is None:
        return "other"
    return CATEGORY_BY_EVENT_ID.get(event_id, "other")


def normalize_event(raw: dict[str, Any], *, phase: str | None = None) -> dict[str, Any]:
    """Turn one raw Sysmon record into the flat shape used everywhere else."""
    event_id = _as_int(_get(raw, "EventID", "EventId", "event_id", "eventid"))
    return {
        "event_key": _event_key(raw),
        "event_id": event_id,
        "category": _category(event_id),
        "phase": phase,
        "time": _as_text(_get(raw, "UtcTime", "utc_time", "TimeCreated", "timestamp", "@timestamp")),
        "process_guid": _as_text(_get(raw, "ProcessGuid", "ProcessGUID", "process_guid")),
        "pid": _as_int(_get(raw, "ProcessId", "ProcessID", "pid")),
        "ppid": _as_int(_get(raw, "ParentProcessId", "ParentProcessID", "ppid")),
        "image": _as_text(_get(raw, "Image", "NewProcessName", "ProcessImage", "image")),
        "command_line": _as_text(_get(raw, "CommandLine", "Commandline", "command_line")),
        "user": _as_text(_get(raw, "User", "UserName", "user")),
        "parent_image": _as_text(_get(raw, "ParentImage", "parent_image")),
        "parent_process_guid": _as_text(
            _get(raw, "ParentProcessGuid", "ParentProcessGUID", "parent_process_guid")
        ),
        "protocol": _as_text(_get(raw, "Protocol", "protocol")),
        "source_ip": _as_text(_get(raw, "SourceIp", "SourceIP", "SourceAddress", "source_ip")),
        "source_port": _as_int(_get(raw, "SourcePort", "SourcePortNumber", "source_port")),
        "destination_ip": _as_text(
            _get(raw, "DestinationIp", "DestinationIP", "DestinationAddress", "destination_ip")
        ),
        "destination_port": _as_int(
            _get(raw, "DestinationPort", "DestinationPortNumber", "destination_port")
        ),
        "destination_hostname": _as_text(
            _get(raw, "DestinationHostname", "DestinationHostName", "destination_hostname")
        ),
        "target_filename": _as_text(
            _get(raw, "TargetFilename", "TargetFileName", "target_filename")
        ),
        "target_object": _as_text(
            _get(raw, "TargetObject", "TargetObjectName", "target_object")
        ),
        "details": _as_text(_get(raw, "Details", "details")),
        "query_name": _as_text(_get(raw, "QueryName", "query_name")),
        "query_results": _as_text(_get(raw, "QueryResults", "query_results")),
        "raw": raw,
    }


# ------------------------------------------------------------------------------- parsing
@dataclass
class ParsedExport:
    events: list[dict[str, Any]]
    malformed_lines: int = 0
    truncated: bool = False


def _raw_records(text: str) -> tuple[list[dict[str, Any]], int]:
    """The raw records in the export and the number of malformed entries.

    Supports JSON Lines (the declared format) and, defensively, one top-level JSON array.
    """
    stripped = text.lstrip("\ufeff").strip()
    if not stripped:
        return [], 0
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            return [], 1
        if not isinstance(data, list):
            return [], 1
        records = [item for item in data if isinstance(item, dict)]
        return records, len(data) - len(records)
    records: list[dict[str, Any]] = []
    malformed = 0
    for line in stripped.splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if isinstance(item, dict):
            records.append(item)
        else:
            malformed += 1
    return records, malformed


def parse_export(
    text: str | None,
    *,
    max_events: int,
    phase: str | None = None,
    automated_keys: set[str] | None = None,
) -> ParsedExport:
    """Parse and normalize an export, capping the number of events read.

    Events whose stable key is in `automated_keys` are attributed to the automated-execution
    phase even when they appear again in a later export; everything else gets `phase`.
    """
    if not text:
        return ParsedExport(events=[])
    records, malformed = _raw_records(text)
    truncated = len(records) > max_events
    records = records[:max_events]
    automated = automated_keys or set()
    events: list[dict[str, Any]] = []
    for record in records:
        key = _event_key(record)
        event_phase = PHASE_AUTOMATED if key in automated else phase
        events.append(normalize_event(record, phase=event_phase))
    return ParsedExport(
        events=events,
        malformed_lines=malformed,
        truncated=truncated,
    )


def deduplicate(events: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Keep the first occurrence of each event key. Returns (events, duplicates_removed)."""
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for event in events:
        key = event.get("event_key")
        if key in seen:
            continue
        seen.add(key)
        unique.append(event)
    return unique, len(events) - len(unique)


# --------------------------------------------------------------------------- process lineage
def build_process_tree(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Build process nodes and parent edges from process create/terminate events.

    Parent links use `ParentProcessGuid` when present. A PID fallback is used only when no GUIDs
    are available and the PPID maps to exactly one process, because PIDs are reused. A parent
    that cannot be resolved is counted as unknown; it is never guessed or attached to a root.
    """
    nodes: list[dict[str, Any]] = []
    by_instance: dict[str, dict[str, Any]] = {}
    pid_seen: dict[str, int] = {}
    guid_links_available = any(event.get("process_guid") for event in events)

    def base_instance(event: dict[str, Any]) -> str:
        guid = event.get("process_guid")
        if guid:
            return str(guid)
        pid = event.get("pid")
        if pid is not None:
            return f"pid:{pid}"
        return f"event:{str(event.get('event_key'))[:16]}"

    for event in events:
        if event.get("category") != "process":
            continue
        event_id = event.get("event_id")
        instance = base_instance(event)
        if event_id == PROCESS_CREATE and not event.get("process_guid") and event.get("pid") is not None:
            # No GUID: PIDs can be reused, so a second process with the same PID is a new node.
            seen = pid_seen.get(instance, 0)
            pid_seen[instance] = seen + 1
            if seen:
                instance = f"{instance}#{seen + 1}"
        if event_id == PROCESS_CREATE:
            existing = by_instance.get(instance)
            if existing is not None:
                # Two create records for the same process (for example a duplicate export that
                # differs in an unrelated field): keep the first, fill in anything missing.
                for key in ("image", "command_line", "pid", "ppid", "parent_image"):
                    if existing.get(key) is None and event.get(key) is not None:
                        existing[key] = event.get(key)
                    if key == "image":
                        existing["name"] = _basename(existing.get("image")) or "unknown"
                continue
            node = {
                "process_instance_id": instance,
                "name": _basename(event.get("image")) or "unknown",
                "image": event.get("image"),
                "command_line": event.get("command_line"),
                "pid": event.get("pid"),
                "ppid": event.get("ppid"),
                "parent_image": event.get("parent_image"),
                "parent_instance_id": None,
                "state": "observed_running",
                "attribution": "unattributed",
                "first_seen": event.get("time"),
                "_parent_guid": event.get("parent_process_guid"),
            }
            nodes.append(node)
            by_instance[instance] = node
        elif event_id == PROCESS_TERMINATE:
            node = by_instance.get(instance)
            if node is not None:
                node["state"] = "terminated"
                node["terminated_at"] = event.get("time")

    # Resolve parent edges: GUID first, then a unique-PID fallback when no GUIDs exist at all.
    pid_to_instances: dict[int, list[str]] = {}
    for instance, node in by_instance.items():
        if node.get("pid") is not None:
            pid_to_instances.setdefault(node["pid"], []).append(instance)

    edges: list[dict[str, Any]] = []
    orphan_parent_count = 0
    for node in nodes:
        parent_guid = node.pop("_parent_guid", None)
        parent_instance: str | None = None
        basis: str | None = None
        if parent_guid and str(parent_guid) in by_instance:
            parent_instance = str(parent_guid)
            basis = "guid"
        elif not guid_links_available and node.get("ppid") is not None:
            candidates = pid_to_instances.get(node["ppid"], [])
            siblings = [c for c in candidates if c != node["process_instance_id"]]
            if len(siblings) == 1:
                parent_instance = siblings[0]
                basis = "pid"
        if parent_instance is not None:
            node["parent_instance_id"] = parent_instance
            node["attribution"] = "observed_lineage"
            edges.append(
                {
                    "from": parent_instance,
                    "to": node["process_instance_id"],
                    "relationship": "parent_of",
                    "basis": basis,
                }
            )
        elif parent_guid or node.get("ppid") is not None:
            orphan_parent_count += 1

    root_instance_id = next(
        (node["process_instance_id"] for node in nodes if node.get("parent_instance_id") is None),
        nodes[0]["process_instance_id"] if nodes else None,
    )
    return {
        "nodes": nodes,
        "edges": edges,
        "root_instance_id": root_instance_id,
        "orphan_parent_count": orphan_parent_count,
    }


# --------------------------------------------------------------- network / artifacts views
def build_network_analysis(
    events: list[dict[str, Any]], status: str
) -> dict[str, Any]:
    """Connections and DNS queries, or an explicit not-collected status."""
    connections: list[dict[str, Any]] = []
    dns_queries: list[dict[str, Any]] = []
    for event in events:
        if event.get("category") == "network":
            connections.append(
                {
                    "process": _basename(event.get("image")),
                    "image": event.get("image"),
                    "pid": event.get("pid"),
                    "protocol": event.get("protocol"),
                    "source_ip": event.get("source_ip"),
                    "source_port": event.get("source_port"),
                    "destination_ip": event.get("destination_ip"),
                    "destination_port": event.get("destination_port"),
                    "destination_hostname": event.get("destination_hostname"),
                    "time": event.get("time"),
                }
            )
        elif event.get("category") == "dns":
            dns_queries.append(
                {
                    "process": _basename(event.get("image")),
                    "query_name": event.get("query_name"),
                    "query_results": event.get("query_results"),
                    "time": event.get("time"),
                }
            )
    if status != STATUS_COLLECTED:
        return {"status": "not_collected", "connections": [], "dns_queries": []}
    return {"status": "collected", "connections": connections, "dns_queries": dns_queries}


def build_artifacts(events: list[dict[str, Any]]) -> dict[str, list[Any]]:
    """File creates and registry changes grouped for the Artifacts tab. Empty groups are omitted."""
    files_created: list[dict[str, Any]] = []
    registry_changes: list[dict[str, Any]] = []
    for event in events:
        category = event.get("category")
        if category == "file" and event.get("event_id") == FILE_CREATE:
            files_created.append(
                {
                    "path": event.get("target_filename"),
                    "process": _basename(event.get("image")),
                    "time": event.get("time"),
                }
            )
        elif category == "registry":
            registry_changes.append(
                {
                    "key": event.get("target_object"),
                    "name": event.get("details"),
                    "event_id": event.get("event_id"),
                    "process": _basename(event.get("image")),
                    "time": event.get("time"),
                }
            )
    artifacts: dict[str, list[Any]] = {}
    if files_created:
        artifacts["files_created"] = files_created
    if registry_changes:
        artifacts["registry_changes"] = registry_changes
    return artifacts


# ------------------------------------------------------------------------------- summary
def _summary(
    *,
    status: str,
    source: str | None,
    events: list[dict[str, Any]],
    malformed_lines: int = 0,
    truncated: bool = False,
    note: str | None = None,
) -> dict[str, Any]:
    categories: dict[str, int] = {}
    phases: dict[str, int] = {}
    times: list[str] = []
    for event in events:
        category = event.get("category") or "other"
        categories[category] = categories.get(category, 0) + 1
        phase = event.get("phase") or PHASE_UNCLASSIFIED
        phases[phase] = phases.get(phase, 0) + 1
        if event.get("time"):
            times.append(str(event["time"]))
    return {
        "status": status,
        "source": source,
        "event_count": len(events),
        "malformed_lines": malformed_lines,
        "truncated": truncated,
        "categories": categories,
        "phases": phases,
        "phase_note": (
            "phases are temporal import windows, not proof that the sample caused an event"
            if phase_counts_include_execution(phases)
            else None
        ),
        "first_event_at": min(times) if times else None,
        "last_event_at": max(times) if times else None,
        "note": note,
    }


def phase_counts_include_execution(phases: dict[str, int]) -> bool:
    return any(name != PHASE_UNCLASSIFIED for name in phases)


def empty_bundle(
    status: str,
    *,
    source: str | None = None,
    note: str | None = None,
) -> TelemetryBundle:
    """A bundle for a run with no usable export, so every derived view is explicitly empty."""
    summary = _summary(status=status, source=source, events=[], note=note)
    return TelemetryBundle(
        summary=summary,
        events=[],
        process_tree={
            "nodes": [],
            "edges": [],
            "root_instance_id": None,
            "orphan_parent_count": 0,
        },
        network_analysis=build_network_analysis([], status),
        artifacts={},
    )


def process_telemetry(
    text: str | None,
    *,
    source: str | None,
    max_events: int,
    phase: str | None = None,
    automated_keys: set[str] | None = None,
) -> TelemetryBundle:
    """Parse one export into a bundle. `text=None` means no export path was configured."""
    if text is None:
        return empty_bundle(STATUS_NOT_CONFIGURED, source=None, note="no guest telemetry export path is configured")
    parsed = parse_export(
        text,
        max_events=max_events,
        phase=phase,
        automated_keys=automated_keys,
    )
    events, duplicates = deduplicate(parsed.events)
    if not events:
        note = "the guest telemetry export was read but contained no valid events"
        if parsed.malformed_lines:
            note += f" ({parsed.malformed_lines} malformed line(s))"
        bundle = empty_bundle(STATUS_EMPTY, source=source, note=note)
        bundle.summary["malformed_lines"] = parsed.malformed_lines
        bundle.summary["truncated"] = parsed.truncated
        return bundle
    note = f"{duplicates} duplicate event(s) removed" if duplicates else None
    summary = _summary(
        status=STATUS_COLLECTED,
        source=source,
        events=events,
        malformed_lines=parsed.malformed_lines,
        truncated=parsed.truncated,
        note=note,
    )
    return TelemetryBundle(
        summary=summary,
        events=events,
        process_tree=build_process_tree(events),
        network_analysis=build_network_analysis(events, STATUS_COLLECTED),
        artifacts=build_artifacts(events),
    )


# ------------------------------------------------------------------------------- coverage
def coverage_entries(
    summary: dict[str, Any], *, sample_executed: bool
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Coverage sources and gaps for the result. Existing gaps are never removed silently."""
    sources: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    if not sample_executed:
        gaps.append({"name": "sample_execution", "status": "not implemented yet"})

    status = summary.get("status")
    categories = summary.get("categories") or {}
    if status == STATUS_COLLECTED:
        sources.append(
            {
                "name": "sysmon_telemetry",
                "status": "collected",
                "event_count": summary.get("event_count", 0),
                "categories": categories,
                "phases": summary.get("phases", {}),
            }
        )
        for category in DECLARED_CATEGORIES:
            if category not in categories:
                gaps.append(
                    {
                        "name": f"{category}_events",
                        "status": "not present in the guest export",
                    }
                )
        if summary.get("truncated"):
            gaps.append(
                {
                    "name": "telemetry_truncated",
                    "status": "the guest export exceeded the configured event limit",
                }
            )
        if summary.get("malformed_lines"):
            gaps.append(
                {
                    "name": "telemetry_malformed_lines",
                    "status": f"{summary['malformed_lines']} line(s) could not be parsed",
                }
            )
    elif status == STATUS_EMPTY:
        gaps.append(
            {
                "name": "sysmon_telemetry",
                "status": "the guest export was read but contained no valid events",
            }
        )
    elif status == STATUS_UNAVAILABLE:
        gaps.append(
            {
                "name": "sysmon_telemetry",
                "status": summary.get("note") or "the guest export could not be read",
            }
        )
    else:
        gaps.append({"name": "sysmon_telemetry", "status": "not configured"})

    # Packet capture is a separate milestone; it is always a gap today.
    gaps.append({"name": "network_capture", "status": "not collected"})
    return sources, gaps
