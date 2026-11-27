/**
 * Behavior tab of the dynamic result: the findings that the backend's rules raised.
 *
 * Prop: findings, a list from the backend. They are sorted from most to least severe (unknown
 * severities go last). Each one shows its severity, title (or rule ID), MITRE technique IDs,
 * description and evidence list (type and value).
 *
 * With no findings it shows "No behavioural findings" and says plainly that this is not proof
 * that the sample is harmless, pointing to the Coverage tab. Evidence values come from the
 * sample's run and are untrusted, so they are rendered as text only.
 */
import { ListChecks } from 'lucide-react';
import { Badge, Card, CardHeader, EmptyState } from '../../../components/ui.jsx';
import { SEVERITY_ORDER, SEVERITY_TONE } from '../dynamicMeta.js';

export default function BehaviorTab({ findings = [] }) {
  const sorted = [...findings].sort(
    (a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9),
  );
  if (!sorted.length) {
    return (
      <EmptyState
        icon={ListChecks}
        title="No behavioural findings"
        description="No rule matched the observed telemetry. This is not proof the sample is harmless; see the Coverage tab for what was and was not observed."
      />
    );
  }
  return (
    <Card>
      <CardHeader title="Behavioural findings" subtitle={`${sorted.length} finding(s)`} icon={ListChecks} />
      <ul className="divide-y divide-white/[0.06]">
        {sorted.map((f) => (
          <li key={f.finding_id || f.rule_id} className="p-4">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={SEVERITY_TONE[f.severity] || 'muted'} dot>{f.severity || 'info'}</Badge>
              <span className="text-sm font-medium text-slate-100">{f.title || f.rule_id}</span>
              {(f.mitre || []).map((m) => (
                <Badge key={m.technique_id || m} tone="info">{m.technique_id || m}</Badge>
              ))}
            </div>
            {f.description ? <p className="mt-1.5 text-sm text-slate-300">{f.description}</p> : null}
            {f.evidence?.length ? (
              <ul className="mt-2 space-y-1">
                {f.evidence.map((e, i) => (
                  <li key={i} className="break-all rounded-lg bg-slate-950/40 px-3 py-1.5 font-mono text-[12px] text-slate-300">
                    <span className="text-slate-500">{e.type}: </span>{String(e.value)}
                  </li>
                ))}
              </ul>
            ) : null}
          </li>
        ))}
      </ul>
    </Card>
  );
}
