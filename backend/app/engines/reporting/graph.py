"""Deterministic evidence/relational graph builder.

Constructs a reproducible Graph ({nodes, edges}) directly from StaticResult and/or
DynamicResult evidence with zero LLM involvement. Same inputs always produce the same graph.
"""

from __future__ import annotations

from typing import Any

from app.schemas.report import EvidenceGraph, GraphEdge, GraphNode

MAX_FINDING_NODES = 25
MAX_IOC_NODES = 20


def _finding_sort_key(finding: dict[str, Any]) -> tuple:
    sev = int(finding.get("severity_contribution") or 0)
    effect = 1 if finding.get("verdict_effect") in ("malicious", "suspicious") else 0
    has_mitre = 1 if finding.get("mitre_technique") else 0
    return (-effect, -sev, -has_mitre, str(finding.get("module", "")), str(finding.get("finding_id", "")))


def _ioc_values(finding: dict[str, Any]) -> list[str]:
    values: list[str] = []
    module = finding.get("module")
    for ev in finding.get("evidence") or []:
        etype = str(ev.get("type", "")).lower()
        val = str(ev.get("value", "")).strip()
        if not val:
            continue
        if etype in ("url", "domain", "ip", "ipv4") or (module == "strings" and etype == "string"):
            values.append(val)
    return values


def build_evidence_graph(
    *,
    sample_id: str,
    original_filename: str | None = None,
    static_result: dict[str, Any] | None = None,
    dynamic_result: dict[str, Any] | None = None,
) -> EvidenceGraph:
    """Build a deterministic relational graph of the sample, findings, techniques, IOCs and processes."""
    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_node(node: GraphNode) -> None:
        if node.id not in nodes:
            nodes[node.id] = node

    def add_edge(src: str, dst: str, rel: str) -> None:
        key = (src, dst, rel)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append(GraphEdge(**{"from": src, "to": dst, "relationship": rel}))

    sample_node_id = f"sample:{sample_id}"
    sample_state = None
    if bool(static_result) != bool(dynamic_result):
        # A sample node cannot carry a fused verdict when both independent engines exist.
        sample_state = (
            static_result.get("static_verdict")
            if static_result
            else (dynamic_result or {}).get("dynamic_verdict")
        )
    add_node(
        GraphNode(
            id=sample_node_id,
            type="sample",
            label=original_filename or sample_id[:12],
            state=sample_state,
        )
    )

    ioc_count = 0

    def attach_finding(parent_id: str, rel: str, source: str, finding: dict[str, Any]) -> None:
        nonlocal ioc_count
        fid = str(finding.get("finding_id", "")).strip()
        if not fid:
            return
        node_id = f"finding:{source}-{fid}"
        sev = finding.get("severity_contribution")
        state = finding.get("severity") or (f"+{sev}" if isinstance(sev, int) and sev > 0 else finding.get("category"))
        add_node(
            GraphNode(
                id=node_id,
                type="finding",
                label=str(finding.get("description") or fid),
                module=str(finding.get("module") or source),
                state=str(state) if state else None,
            )
        )
        add_edge(parent_id, node_id, rel)

        mitre = finding.get("mitre_technique")
        if mitre:
            tech_id = f"technique:{mitre}"
            add_node(GraphNode(id=tech_id, type="technique", label=str(mitre)))
            add_edge(node_id, tech_id, "exhibits")

        for ioc in _ioc_values(finding):
            if ioc_count >= MAX_IOC_NODES:
                break
            ioc_id = f"ioc:{ioc}"
            if ioc_id not in nodes:
                ioc_count += 1
            add_node(GraphNode(id=ioc_id, type="ioc", label=ioc))
            add_edge(node_id, ioc_id, "references")

    if static_result:
        static_findings = sorted(static_result.get("findings") or [], key=_finding_sort_key)
        for finding in static_findings[:MAX_FINDING_NODES]:
            attach_finding(sample_node_id, "exhibits_static", "static", finding)

    if dynamic_result:
        analysis_id = str(dynamic_result.get("analysis_id", "session"))
        session_node_id = f"session:{analysis_id}"
        tree = dynamic_result.get("process_tree") or {}
        proc_nodes = tree.get("nodes") or []
        proc_edges = tree.get("edges") or []
        env = dynamic_result.get("environment") or {}

        add_node(
            GraphNode(
                id=session_node_id,
                type="session",
                label=f"{env.get('vm_name', 'Sandbox')} ({dynamic_result.get('stop_reason', 'session')})",
                state=str(dynamic_result.get("dynamic_verdict") or "inconclusive"),
            )
        )
        add_edge(sample_node_id, session_node_id, "staged_in")

        known_procs: set[str] = set()
        for proc in proc_nodes:
            pid = str(proc.get("process_instance_id", "")).strip()
            if not pid:
                continue
            pnode_id = f"process:{pid}"
            known_procs.add(pnode_id)
            add_node(
                GraphNode(
                    id=pnode_id,
                    type="process",
                    label=str(proc.get("name") or f"PID {proc.get('pid', '?')}"),
                    state=f"PID {proc.get('pid')}" if proc.get("pid") else None,
                )
            )
            parent = proc.get("parent_instance_id")
            if not parent:
                add_edge(session_node_id, pnode_id, "ran_process")
        for pedge in proc_edges:
            src = pedge.get("from")
            dst = pedge.get("to")
            if src and dst and f"process:{src}" in known_procs and f"process:{dst}" in known_procs:
                add_edge(f"process:{src}", f"process:{dst}", str(pedge.get("relationship") or "spawned"))

        dyn_findings = sorted(dynamic_result.get("findings") or [], key=_finding_sort_key)
        for finding in dyn_findings[:MAX_FINDING_NODES]:
            proc_inst = (finding.get("attribution") or {}).get("process_instance_id")
            parent_id = f"process:{proc_inst}" if proc_inst and f"process:{proc_inst}" in known_procs else session_node_id
            attach_finding(parent_id, "observed_in", "dynamic", finding)

    return EvidenceGraph(nodes=list(nodes.values()), edges=edges)
