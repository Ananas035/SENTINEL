/**
 * Process tree of the dynamic result: which processes the sample started, and how they relate.
 *
 * Props: result (the dynamic result), selectedId (the highlighted process) and onSelect
 * (called when a process is clicked). The tree is built from the result's process nodes and
 * parent-child edges with buildProcessForest. Each row shows the process name, a "sample" badge
 * on the root, a "flagged" badge, and the PID. Clicking a row shows its image path, command
 * line, PID and PPID, and attribution in the panel underneath.
 *
 * "Flagged" means a finding of category "process" with a verdict effect names that process, and
 * the match is by process name only. Missing values are shown as "not recorded" or a dash, and
 * a process with no attribution is labelled "unattributed". All values come from the run and
 * are untrusted, so they are shown as text only. With no processes it says none were attributed.
 */
import { GitBranch } from 'lucide-react';
import { Badge, Card, CardHeader, EmptyState } from '../../../components/ui.jsx';
import { buildProcessForest } from '../dynamicMeta.js';

function Row({ id, forest, depth, selectedId, onSelect, flagged, rootId }) {
  const node = forest.byId.get(id);
  const kids = forest.children.get(id) || [];
  const active = id === selectedId;
  const inLineage = node.attribution === 'sample_lineage';
  const exited = node.state && node.state !== 'observed_running' && node.state !== 'running';

  return (
    <li>
      <button
        type="button"
        onClick={() => onSelect(id)}
        style={{ paddingLeft: 12 + depth * 20 }}
        className={`flex w-full items-center gap-2 border-l-2 py-2 pr-3 text-left transition ${
          active ? 'border-sky-300 bg-sky-400/10' : 'border-transparent hover:bg-white/[0.05]'
        }`}
      >
        <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${flagged.has(node.name) ? 'bg-amber-400' : inLineage ? 'bg-sky-400' : 'bg-slate-500'}`} />
        <span className={`truncate font-mono text-[13px] ${exited ? 'text-slate-400' : 'text-slate-100'}`}>{node.name}</span>
        {id === rootId ? <Badge tone="info">sample</Badge> : null}
        {flagged.has(node.name) ? <Badge tone="warn">flagged</Badge> : null}
        <span className="ml-auto shrink-0 font-mono text-[11px] text-slate-500">PID {node.pid ?? '—'}</span>
      </button>
      {kids.length ? (
        <ul>
          {kids.map((k) => (
            <Row key={k} id={k} forest={forest} depth={depth + 1} selectedId={selectedId} onSelect={onSelect} flagged={flagged} rootId={rootId} />
          ))}
        </ul>
      ) : null}
    </li>
  );
}

export default function ProcessTree({ result, selectedId, onSelect }) {
  const tree = result.process_tree;
  const forest = buildProcessForest(tree);
  const flagged = new Set(
    (result.findings || [])
      .filter((f) => f.category === 'process' && f.verdict_effect && f.verdict_effect !== 'none')
      .flatMap((f) => (f.evidence || []).filter((e) => e.type === 'process_name').map((e) => e.value)),
  );
  const selected = selectedId ? forest.byId.get(selectedId) : null;

  return (
    <Card className="flex h-full flex-col">
      <CardHeader
        title="Process tree"
        subtitle={`${tree?.nodes?.length || 0} process(es)${tree?.orphan_parent_count ? ` · ${tree.orphan_parent_count} unknown parent(s)` : ''}`}
        icon={GitBranch}
      />
      {forest.roots.length ? (
        <>
          <ul className="max-h-[340px] flex-1 divide-y divide-white/[0.05] overflow-y-auto">
            {forest.roots.map((r) => (
              <Row key={r.process_instance_id} id={r.process_instance_id} forest={forest} depth={0} selectedId={selectedId} onSelect={onSelect} flagged={flagged} rootId={tree?.root_instance_id} />
            ))}
          </ul>
          <div className="border-t border-white/[0.08] bg-slate-950/30 p-4 text-xs">
            {selected ? (
              <dl className="space-y-1.5">
                <div className="flex gap-2"><dt className="w-20 shrink-0 text-slate-500">Image</dt><dd className="break-all font-mono text-slate-200">{selected.image || '—'}</dd></div>
                <div className="flex gap-2"><dt className="w-20 shrink-0 text-slate-500">Command</dt><dd className="break-all font-mono text-slate-200">{selected.command_line || 'not recorded'}</dd></div>
                <div className="flex gap-2"><dt className="w-20 shrink-0 text-slate-500">PID / PPID</dt><dd className="font-mono text-slate-200">{selected.pid ?? '—'} / {selected.ppid ?? '—'}</dd></div>
                <div className="flex gap-2"><dt className="w-20 shrink-0 text-slate-500">Attribution</dt><dd className="text-slate-200">{String(selected.attribution || 'unattributed').replace(/_/g, ' ')}</dd></div>
              </dl>
            ) : (
              <p className="text-slate-400">Select a process to see its command line and attribution.</p>
            )}
          </div>
        </>
      ) : (
        <EmptyState icon={GitBranch} title="No process telemetry" description="No process events were imported for this run. The sample was not executed and no process telemetry was available, so this tree says nothing about the sample's behaviour." />
      )}
    </Card>
  );
}
