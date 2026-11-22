// Dynamic result tab showing telemetry sources, gaps and limitations.
import { Radar } from 'lucide-react';
import { Badge, Card, CardHeader } from '../../../components/ui.jsx';

function List({ title, items, tone }) {
  return (
    <div>
      <p className="label">{title}</p>
      {items?.length ? (
        <ul className="space-y-1.5">
          {items.map((it, i) => (
            <li key={i} className="text-sm text-slate-200">
              <Badge tone={tone} className="mr-2">{it.name || it.source || it.code || 'item'}</Badge>
              <span className="text-slate-400">{it.status || it.text || it.detail || (typeof it === 'string' ? it : '')}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-sm text-slate-500">None reported.</p>
      )}
    </div>
  );
}

export default function CoverageTab({ coverage }) {
  const c = coverage || {};
  return (
    <Card>
      <CardHeader
        title="Telemetry coverage"
        subtitle={`profile ${c.profile_version || 'unknown'} · required gate ${c.required_gate_passed ? 'passed' : 'NOT passed'}`}
        icon={Radar}
      />
      <div className="grid gap-6 p-5 md:grid-cols-3">
        <List title="Sources" items={c.sources} tone="safe" />
        <List title="Gaps" items={c.gaps} tone="warn" />
        <List title="Limitations" items={c.limitations} tone="muted" />
      </div>
    </Card>
  );
}
