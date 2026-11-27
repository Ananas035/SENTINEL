/**
 * MITRE ATT&CK tab of the dynamic result: the techniques referenced by the findings.
 *
 * Prop: findings, the same list the Behavior tab shows. It collects each distinct technique ID
 * once, with its name and tactic when the backend supplied them, and lists the titles of the
 * findings that cite it.
 *
 * The mapping is written by the backend rules, not by this tab, and nothing is inferred here.
 * If no finding carries a technique, it says "No ATT&CK techniques mapped".
 */
import { Crosshair } from 'lucide-react';
import { Badge, Card, CardHeader, EmptyState } from '../../../components/ui.jsx';

export default function MitreTab({ findings = [] }) {
  const map = new Map();
  for (const f of findings) {
    for (const m of f.mitre || []) {
      const id = m.technique_id || m;
      if (!map.has(id)) map.set(id, { id, name: m.name, tactic: m.tactic, titles: [] });
      map.get(id).titles.push(f.title || f.rule_id);
    }
  }
  const rows = [...map.values()];
  if (!rows.length) {
    return <EmptyState icon={Crosshair} title="No ATT&CK techniques mapped" description="No finding carried a MITRE technique mapping." />;
  }
  return (
    <Card>
      <CardHeader title="MITRE ATT&CK" subtitle={`${rows.length} technique(s) from findings`} icon={Crosshair} />
      <ul className="divide-y divide-white/[0.06]">
        {rows.map((r) => (
          <li key={r.id} className="flex flex-wrap items-center gap-2 px-4 py-3">
            <Badge tone="info">{r.id}</Badge>
            <span className="text-sm text-slate-100">{r.name || ''}</span>
            {r.tactic ? <span className="text-xs text-slate-400">{r.tactic}</span> : null}
            <span className="ml-auto text-xs text-slate-400">{r.titles.join(', ')}</span>
          </li>
        ))}
      </ul>
    </Card>
  );
}
