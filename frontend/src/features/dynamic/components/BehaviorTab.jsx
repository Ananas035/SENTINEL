/**
 * Behavior tab of the dynamic result: the findings that the backend's rules raised.
 *
 * Prop: findings, a list from the backend. They are sorted from most to least severe (unknown
 * severities go last). Each one shows its severity, title (or rule ID), MITRE technique IDs,
 * description and evidence list (type and value).
 *
 * With no findings it explains that the sample was not executed and no behaviour was observed.
 * Evidence values come from the backend and are untrusted, so they are rendered as text only.
 */
import { ListChecks } from 'lucide-react';
import { Badge, Card, CardHeader, EmptyState } from '../../../components/ui.jsx';
import { SEVERITY_ORDER, SEVERITY_TONE } from '../dynamicMeta.js';

export default function BehaviorTab({ findings = [], execution = null }) {
  const sorted = [...findings].sort(
    (a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9),
  );
  if (!sorted.length) {
    const executed = execution && execution.status !== 'not_executed';
    return (
      <EmptyState
        icon={ListChecks}
        title={executed ? 'No behavioral findings recorded' : 'No behaviour observed'}
        description={
          executed
            ? 'Controlled execution completed, but behavioral rule scoring and network verdict gates are not implemented yet. Review the Process Tree, Network, Artifacts, and Coverage tabs; absence of findings is not evidence that the sample is harmless.'
            : 'The sample was staged and verified in the VM but not executed, and it was removed during cleanup, so no behavioural telemetry was collected. This is not evidence that the sample is harmless.'
        }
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
