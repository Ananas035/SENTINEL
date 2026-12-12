"""Regression test for the reviewed Windows Sysmon exporter (guest/windows/collector/export-sysmon.ps1).

The exporter used to read ``[string]$field.'#text'`` under
``Set-StrictMode -Version Latest``. A normal Sysmon ``<Data>`` element with an empty value
(for example ``RuleName``) has no ``#text`` property, so Export threw
``PropertyNotFoundException`` and the backend imported no telemetry.

This test loads the exporter's conversion function without touching the live event log, feeds it a
fixture that contains empty ``Data`` elements, and verifies the emitted lines are valid JSONL that
the host-side telemetry importer accepts.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from app.engines.dynamic import telemetry

REPO_ROOT = Path(__file__).resolve().parents[4]
EXPORTER = REPO_ROOT / "guest" / "windows" / "collector" / "export-sysmon.ps1"
FIXTURE = Path(__file__).with_name("fixtures") / "sysmon-event-empty-data.xml"


@pytest.mark.skipif(sys.platform != "win32", reason="the reviewed guest exporter is PowerShell")
def test_exporter_handles_empty_data_and_emits_valid_jsonl(tmp_path: Path) -> None:
    powershell = shutil.which("powershell")
    assert powershell, "powershell.exe is required to exercise the reviewed exporter"

    harness = tmp_path / "run-exporter-regression.ps1"
    harness.write_text(
        "\n".join(
            [
                "$ErrorActionPreference = 'Stop'",
                f". '{EXPORTER}' -Mode Check -StatePath '{tmp_path / 'state.json'}' "
                f"-OutputPath '{tmp_path / 'out.jsonl'}'",
                f"[xml]$document = Get-Content -LiteralPath '{FIXTURE}' -Raw",
                "$events = $document.DocumentElement.SelectNodes(\"*[local-name()='Event']\")",
                "foreach ($event in $events) {",
                "    $idNode = $event.SelectSingleNode(\"*[local-name()='System']/*[local-name()='EventID']\")",
                "    $record = ConvertTo-SysmonRecord -Event $event -EventId ([int]$idNode.InnerText) -TimeCreated $null",
                "    $record | ConvertTo-Json -Compress -Depth 4",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    result = subprocess.run(
        [
            powershell,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(harness),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr

    lines = [line for line in result.stdout.splitlines() if line.strip()]
    assert len(lines) == 2
    records = [json.loads(line) for line in lines]

    # Both records must survive the empty Data element and keep a real field from the same event.
    assert records[0]["RuleName"] == ""
    assert records[0]["Image"] == "C:\\Sentinel\\run\\SentinelTelemetryTest.exe"
    assert records[1]["RuleName"] == ""
    assert records[1]["CommandLine"].startswith("cmd.exe /c echo SENTINEL_CHILD_")

    # The host importer must accept the same bytes as valid telemetry and resolve the child edge.
    bundle = telemetry.process_telemetry("\n".join(lines), source="fixture", max_events=10)
    assert bundle.summary["status"] == telemetry.STATUS_COLLECTED
    assert bundle.summary["event_count"] == 2
    assert bundle.summary["malformed_lines"] == 0
    assert bundle.summary["categories"] == {"process": 2}
    assert bundle.process_tree["edges"] == [
        {
            "from": "{11111111-1111-1111-1111-111111111111}",
            "to": "{22222222-2222-2222-2222-222222222222}",
            "relationship": "parent_of",
            "basis": "guid",
        }
    ]
