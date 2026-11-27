"""Unit tests for app.engines.reporting.graph (deterministic evidence graph builder)."""

from __future__ import annotations

import pytest

from app.engines.reporting.graph import build_evidence_graph
from app.schemas.report import EvidenceGraph, GraphNode, GraphEdge


SAMPLE_ID = "abc123deadbeef"
FILENAME = "malware_sample.exe"

STATIC_FINDING = {
    "finding_id": "f-s1",
    "description": "Packed section",
    "module": "entropy",
    "severity_contribution": 20,
    "verdict_effect": "suspicious",
    "mitre_technique": "T1027",
    "evidence": [{"type": "url", "value": "http://c2.evil.com"}],
}

STATIC_RESULT = {
    "static_verdict": "suspicious",
    "findings": [STATIC_FINDING],
}

DYNAMIC_RESULT = {
    "analysis_id": "a1",
    "dynamic_verdict": "suspicious",
    "stop_reason": "timeout",
    "findings": [
        {
            "finding_id": "f-d1",
            "description": "DNS request to known bad domain",
            "module": "network",
            "severity_contribution": 30,
            "verdict_effect": "malicious",
            "mitre_technique": None,
            "evidence": [],
            "attribution": {"process_instance_id": "proc-1"},
        }
    ],
    "process_tree": {
        "nodes": [
            {"process_instance_id": "proc-1", "name": "malware.exe", "pid": 1234, "parent_instance_id": None}
        ],
        "edges": [],
    },
    "environment": {"vm_name": "win10"},
    "network_analysis": {},
}


# ---------------------------------------------------------------------------
# Return type
# ---------------------------------------------------------------------------


def test_returns_evidence_graph():
    graph = build_evidence_graph(sample_id=SAMPLE_ID, static_result=STATIC_RESULT)
    assert isinstance(graph, EvidenceGraph)
    assert isinstance(graph.nodes, list)
    assert isinstance(graph.edges, list)


# ---------------------------------------------------------------------------
# Sample node is always present
# ---------------------------------------------------------------------------


def test_sample_node_always_present():
    graph = build_evidence_graph(sample_id=SAMPLE_ID)
    sample_nodes = [n for n in graph.nodes if n.type == "sample"]
    assert len(sample_nodes) == 1
    assert SAMPLE_ID in sample_nodes[0].id


def test_sample_node_uses_filename_as_label():
    graph = build_evidence_graph(sample_id=SAMPLE_ID, original_filename=FILENAME)
    sample_node = next(n for n in graph.nodes if n.type == "sample")
    assert sample_node.label == FILENAME


def test_sample_node_uses_truncated_id_when_no_filename():
    graph = build_evidence_graph(sample_id=SAMPLE_ID)
    sample_node = next(n for n in graph.nodes if n.type == "sample")
    assert len(sample_node.label) <= 12  # first 12 chars


# ---------------------------------------------------------------------------
# Static findings → finding nodes
# ---------------------------------------------------------------------------


def test_static_findings_produce_finding_nodes():
    graph = build_evidence_graph(sample_id=SAMPLE_ID, static_result=STATIC_RESULT)
    finding_nodes = [n for n in graph.nodes if n.type == "finding"]
    assert len(finding_nodes) >= 1


def test_static_finding_edge_from_sample():
    graph = build_evidence_graph(sample_id=SAMPLE_ID, static_result=STATIC_RESULT)
    sample_id_node = f"sample:{SAMPLE_ID}"
    finding_id = "finding:static-f-s1"
    edge_exists = any(
        e.source == sample_id_node and e.target == finding_id
        for e in graph.edges
    )
    assert edge_exists


def test_mitre_technique_node_created():
    graph = build_evidence_graph(sample_id=SAMPLE_ID, static_result=STATIC_RESULT)
    technique_nodes = [n for n in graph.nodes if n.type == "technique"]
    assert len(technique_nodes) == 1
    assert technique_nodes[0].label == "T1027"


def test_ioc_node_created_from_url_evidence():
    graph = build_evidence_graph(sample_id=SAMPLE_ID, static_result=STATIC_RESULT)
    ioc_nodes = [n for n in graph.nodes if n.type == "ioc"]
    assert any("http://c2.evil.com" in n.label for n in ioc_nodes)


# ---------------------------------------------------------------------------
# Dynamic result → session, process, finding nodes
# ---------------------------------------------------------------------------


def test_dynamic_result_adds_session_node():
    graph = build_evidence_graph(sample_id=SAMPLE_ID, dynamic_result=DYNAMIC_RESULT)
    session_nodes = [n for n in graph.nodes if n.type == "session"]
    assert len(session_nodes) == 1


def test_dynamic_result_adds_process_node():
    graph = build_evidence_graph(sample_id=SAMPLE_ID, dynamic_result=DYNAMIC_RESULT)
    process_nodes = [n for n in graph.nodes if n.type == "process"]
    assert any("malware.exe" in n.label for n in process_nodes)


def test_dynamic_finding_attaches_to_process():
    graph = build_evidence_graph(sample_id=SAMPLE_ID, dynamic_result=DYNAMIC_RESULT)
    # The finding's attribution.process_instance_id == "proc-1"
    finding_id = "finding:dynamic-f-d1"
    process_id = "process:proc-1"
    edge_to_finding = any(e.source == process_id and e.target == finding_id for e in graph.edges)
    assert edge_to_finding


def test_sample_staged_in_session_edge():
    graph = build_evidence_graph(sample_id=SAMPLE_ID, dynamic_result=DYNAMIC_RESULT)
    sample_node_id = f"sample:{SAMPLE_ID}"
    session_node_id = "session:a1"
    edge = any(e.source == sample_node_id and e.target == session_node_id for e in graph.edges)
    assert edge


# ---------------------------------------------------------------------------
# Combined
# ---------------------------------------------------------------------------


def test_combined_contains_all_node_types():
    graph = build_evidence_graph(
        sample_id=SAMPLE_ID,
        static_result=STATIC_RESULT,
        dynamic_result=DYNAMIC_RESULT,
    )
    types = {n.type for n in graph.nodes}
    assert "sample" in types
    assert "finding" in types
    assert "technique" in types
    assert "session" in types
    assert "process" in types


# ---------------------------------------------------------------------------
# No duplicate nodes
# ---------------------------------------------------------------------------


def test_no_duplicate_node_ids():
    graph = build_evidence_graph(
        sample_id=SAMPLE_ID,
        static_result=STATIC_RESULT,
        dynamic_result=DYNAMIC_RESULT,
    )
    ids = [n.id for n in graph.nodes]
    assert len(ids) == len(set(ids))


# ---------------------------------------------------------------------------
# No duplicate edges
# ---------------------------------------------------------------------------


def test_no_duplicate_edges():
    graph = build_evidence_graph(
        sample_id=SAMPLE_ID,
        static_result=STATIC_RESULT,
        dynamic_result=DYNAMIC_RESULT,
    )
    keys = [(e.source, e.target, e.relationship) for e in graph.edges]
    assert len(keys) == len(set(keys))


# ---------------------------------------------------------------------------
# Empty result (sample node only)
# ---------------------------------------------------------------------------


def test_no_results_only_sample_node():
    graph = build_evidence_graph(sample_id=SAMPLE_ID)
    assert len(graph.nodes) == 1
    assert graph.nodes[0].type == "sample"
    assert graph.edges == []
