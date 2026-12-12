"""Unit tests for the host-side telemetry pipeline (app/engines/dynamic/telemetry.py).

These use hand-written Sysmon-style JSONL fixtures; no VMware, no Sysmon and no sample are run.
They check the event contract, deduplication, process lineage (including unknown parents and the
no-GUID PID fallback), the network/artifact views, and the coverage statuses. The fixtures are
not a verified Sysmon export; STATUS.md says so.
"""

from __future__ import annotations

import json

from app.engines.dynamic import telemetry


def _line(**fields) -> str:
    return json.dumps(fields)


def _process_create(guid, pid, image, parent_guid=None, ppid=None, command=None):
    record = {
        "EventID": 1,
        "UtcTime": "2026-01-01 10:00:00.000",
        "ProcessGuid": guid,
        "ProcessId": pid,
        "Image": image,
    }
    if parent_guid is not None:
        record["ParentProcessGuid"] = parent_guid
    if ppid is not None:
        record["ParentProcessId"] = ppid
    if command is not None:
        record["CommandLine"] = command
    return _line(**record)


def _sample_export() -> str:
    """A parent sample and a child, a terminate, a network connection, DNS, file and registry."""
    return "\n".join(
        [
            _process_create(
                "{SAMPLE}", 100, "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe",
                parent_guid="{EXPLORER}", ppid=50, command="SENTINEL-sample.exe",
            ),
            _process_create(
                "{CMD}", 101, "C:\\Windows\\System32\\cmd.exe",
                parent_guid="{SAMPLE}", ppid=100, command="cmd.exe /c whoami",
            ),
            _line(
                EventID=5, UtcTime="2026-01-01 10:00:05.000",
                ProcessGuid="{CMD}", ProcessId=101,
                Image="C:\\Windows\\System32\\cmd.exe",
            ),
            _line(
                EventID=3, UtcTime="2026-01-01 10:00:02.000",
                ProcessGuid="{CMD}", ProcessId=101, Image="C:\\Windows\\System32\\cmd.exe",
                Protocol="tcp", DestinationIp="10.0.0.5", DestinationPort=443,
                DestinationHostname="example.test", SourceIp="10.0.0.2", SourcePort=50000,
            ),
            _line(
                EventID=22, UtcTime="2026-01-01 10:00:01.500",
                ProcessGuid="{CMD}", Image="C:\\Windows\\System32\\cmd.exe",
                QueryName="example.test", QueryResults="10.0.0.5",
            ),
            _line(
                EventID=11, UtcTime="2026-01-01 10:00:03.000",
                ProcessGuid="{CMD}", Image="C:\\Windows\\System32\\cmd.exe",
                TargetFilename="C:\\Users\\analyst\\AppData\\Local\\Temp\\dropped.bin",
            ),
            _line(
                EventID=13, UtcTime="2026-01-01 10:00:04.000",
                ProcessGuid="{CMD}", Image="C:\\Windows\\System32\\cmd.exe",
                TargetObject="HKLM\\Software\\Microsoft\\Run", Details="dropped.bin",
            ),
        ]
    )


# ------------------------------------------------------------------------------- parsing
def test_normalizes_known_event_categories():
    bundle = telemetry.process_telemetry(_sample_export(), source="C:\\t\\sysmon.jsonl", max_events=100)

    assert bundle.summary["status"] == telemetry.STATUS_COLLECTED
    assert bundle.summary["event_count"] == 7
    assert bundle.summary["source"] == "C:\\t\\sysmon.jsonl"
    assert bundle.summary["categories"] == {
        "process": 3,
        "network": 1,
        "dns": 1,
        "file": 1,
        "registry": 1,
    }
    assert bundle.summary["first_event_at"] == "2026-01-01 10:00:00.000"
    assert bundle.summary["last_event_at"] == "2026-01-01 10:00:05.000"


def test_unknown_event_ids_are_kept_as_other():
    bundle = telemetry.process_telemetry(_line(EventID=99, UtcTime="t"), source="s", max_events=10)
    assert bundle.summary["categories"] == {"other": 1}


def test_identical_events_are_deduplicated():
    line = _process_create("{A}", 1, "C:\\a.exe", parent_guid="{ROOT}")
    bundle = telemetry.process_telemetry("\n".join([line, line, line]), source="s", max_events=10)
    assert bundle.summary["event_count"] == 1
    assert "2 duplicate" in (bundle.summary["note"] or "")


def test_malformed_lines_are_counted_not_fatal():
    text = "\n".join([_line(EventID=1, ProcessGuid="{A}", ProcessId=1, Image="C:\\a.exe"), "{not json"])
    bundle = telemetry.process_telemetry(text, source="s", max_events=10)
    assert bundle.summary["status"] == telemetry.STATUS_COLLECTED
    assert bundle.summary["event_count"] == 1
    assert bundle.summary["malformed_lines"] == 1


def test_export_is_truncated_at_the_event_limit():
    lines = [_line(EventID=1, ProcessGuid=f"{{P{i}}}", ProcessId=i, Image=f"C:\\p{i}.exe") for i in range(5)]
    bundle = telemetry.process_telemetry("\n".join(lines), source="s", max_events=2)
    assert bundle.summary["event_count"] == 2
    assert bundle.summary["truncated"] is True


def test_empty_export_is_reported_as_empty_not_as_nothing_happened():
    bundle = telemetry.process_telemetry("", source="s", max_events=10)
    assert bundle.summary["status"] == telemetry.STATUS_EMPTY
    assert "no valid events" in (bundle.summary["note"] or "")


def test_json_array_export_is_supported():
    text = json.dumps([{"EventID": 3, "ProcessId": 7, "Image": "C:\\n.exe", "DestinationIp": "1.1.1.1"}])
    bundle = telemetry.process_telemetry(text, source="s", max_events=10)
    assert bundle.summary["event_count"] == 1
    assert bundle.network_analysis["connections"][0]["destination_ip"] == "1.1.1.1"


# ------------------------------------------------------------------------- process lineage
def test_builds_lineage_from_guids_without_claiming_sample_lineage():
    bundle = telemetry.process_telemetry(_sample_export(), source="s", max_events=100)
    tree = bundle.process_tree

    assert [node["process_instance_id"] for node in tree["nodes"]] == ["{SAMPLE}", "{CMD}"]
    sample, child = tree["nodes"]
    assert sample["name"] == "SENTINEL-sample.exe"
    assert sample["parent_instance_id"] is None
    assert sample["attribution"] == "unattributed"  # its parent {EXPLORER} was not observed
    assert child["name"] == "cmd.exe" and child["pid"] == 101 and child["ppid"] == 100
    assert child["parent_instance_id"] == "{SAMPLE}"
    assert child["attribution"] == "observed_lineage"
    assert child["state"] == "terminated"
    assert tree["edges"] == [
        {"from": "{SAMPLE}", "to": "{CMD}", "relationship": "parent_of", "basis": "guid"}
    ]
    assert tree["root_instance_id"] == "{SAMPLE}"
    assert tree["orphan_parent_count"] == 1  # {EXPLORER} is not in the export
    assert all(node["attribution"] != "sample_lineage" for node in tree["nodes"])


def test_pid_fallback_links_only_a_unique_parent_without_guids():
    text = "\n".join(
        [
            _line(EventID=1, ProcessId=10, Image="C:\\parent.exe"),
            _line(EventID=1, ProcessId=11, ParentProcessId=10, Image="C:\\child.exe"),
        ]
    )
    tree = telemetry.process_telemetry(text, source="s", max_events=10).process_tree
    assert tree["edges"] == [
        {"from": "pid:10", "to": "pid:11", "relationship": "parent_of", "basis": "pid"}
    ]
    assert tree["orphan_parent_count"] == 0


def test_ambiguous_pid_fallback_does_not_invent_a_parent():
    text = "\n".join(
        [
            _line(EventID=1, ProcessId=10, Image="C:\\a.exe"),
            _line(EventID=1, ProcessId=10, Image="C:\\b.exe"),
            _line(EventID=1, ProcessId=11, ParentProcessId=10, Image="C:\\child.exe"),
        ]
    )
    tree = telemetry.process_telemetry(text, source="s", max_events=10).process_tree
    assert tree["edges"] == []  # two processes share PID 10, so the parent is unknown
    assert tree["orphan_parent_count"] == 1


# ------------------------------------------------------------------- network and artifacts
def test_network_dns_and_artifacts_are_derived_from_events():
    bundle = telemetry.process_telemetry(_sample_export(), source="s", max_events=100)

    network = bundle.network_analysis
    assert network["status"] == "collected"
    assert network["connections"] == [
        {
            "process": "cmd.exe",
            "image": "C:\\Windows\\System32\\cmd.exe",
            "pid": 101,
            "protocol": "tcp",
            "source_ip": "10.0.0.2",
            "source_port": 50000,
            "destination_ip": "10.0.0.5",
            "destination_port": 443,
            "destination_hostname": "example.test",
            "time": "2026-01-01 10:00:02.000",
        }
    ]
    assert network["dns_queries"][0]["query_name"] == "example.test"
    assert bundle.artifacts["files_created"][0]["path"].endswith("dropped.bin")
    assert bundle.artifacts["registry_changes"][0]["key"] == "HKLM\\Software\\Microsoft\\Run"


# ------------------------------------------------------------------------------- coverage
def test_unconfigured_export_is_a_gap_not_nothing_happened():
    bundle = telemetry.process_telemetry(None, source=None, max_events=10)
    assert bundle.summary["status"] == telemetry.STATUS_NOT_CONFIGURED
    assert bundle.network_analysis["status"] == "not_collected"

    sources, gaps = telemetry.coverage_entries(bundle.summary, sample_executed=False)
    assert sources == []
    names = {gap["name"] for gap in gaps}
    assert {"sample_execution", "sysmon_telemetry", "network_capture"} <= names


def test_collected_export_is_a_source_and_missing_categories_are_gaps():
    bundle = telemetry.process_telemetry(_sample_export(), source="s", max_events=100)
    sources, gaps = telemetry.coverage_entries(bundle.summary, sample_executed=False)

    assert sources[0]["name"] == "sysmon_telemetry" and sources[0]["event_count"] == 7
    names = {gap["name"] for gap in gaps}
    assert "sample_execution" in names and "network_capture" in names
    assert not {"process_events", "network_events", "dns_events", "file_events", "registry_events"} & names


def test_absent_categories_are_reported_as_gaps():
    text = _process_create("{A}", 1, "C:\\a.exe", parent_guid="{ROOT}")
    bundle = telemetry.process_telemetry(text, source="s", max_events=10)
    _, gaps = telemetry.coverage_entries(bundle.summary, sample_executed=False)
    names = {gap["name"] for gap in gaps}
    assert {"network_events", "dns_events", "file_events", "registry_events"} <= names


# ----------------------------------------------------------------------- phase attribution
def test_events_are_attributed_to_the_import_phase_not_all_to_the_sample():
    bundle = telemetry.process_telemetry(
        _sample_export(), source="s", max_events=100, phase=telemetry.PHASE_AUTOMATED
    )
    assert bundle.summary["phases"] == {telemetry.PHASE_AUTOMATED: 7}
    assert "temporal import windows" in (bundle.summary["phase_note"] or "")


def test_final_export_keeps_previously_imported_events_in_the_automated_phase():
    initial = telemetry.parse_export(
        _sample_export(), max_events=100, phase=telemetry.PHASE_AUTOMATED
    )
    automated_keys = {event["event_key"] for event in initial.events}
    # The final (cumulative) export contains the same events plus new post-inspection activity.
    extra = _line(EventID=1, UtcTime="2026-01-01 10:01:00.000", ProcessGuid="{MANUAL}", ProcessId=200, Image="C:\\manual.exe")
    final = telemetry.process_telemetry(
        _sample_export() + "\n" + extra,
        source="s",
        max_events=200,
        phase=telemetry.PHASE_POST_INSPECTION,
        automated_keys=automated_keys,
    )
    assert final.summary["phases"] == {
        telemetry.PHASE_AUTOMATED: 7,
        telemetry.PHASE_POST_INSPECTION: 1,
    }


def test_events_without_a_phase_are_reported_as_unclassified():
    bundle = telemetry.process_telemetry(_sample_export(), source="s", max_events=100)
    assert bundle.summary["phases"] == {telemetry.PHASE_UNCLASSIFIED: 7}
    assert bundle.summary["phase_note"] is None
