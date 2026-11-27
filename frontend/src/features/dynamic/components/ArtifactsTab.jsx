/**
 * Artifacts tab of the dynamic result: things the run produced, grouped by kind.
 *
 * Prop: artifacts, an object from the backend where each key is a kind (for example dropped
 * files or registry changes) and each value is a list of items. Empty groups are skipped. If
 * nothing was recorded, an explicit "No artifacts recorded" message is shown.
 *
 * Every item is untrusted data from the sandbox, so it is shown as plain text (strings as they
 * are, objects as JSON) and never as HTML.
 */
import { Files } from 'lucide-react';
import { Card, CardHeader, EmptyState } from '../../../components/ui.jsx';

export default function ArtifactsTab({ artifacts }) {
  const groups = Object.entries(artifacts || {}).filter(([, v]) => Array.isArray(v) && v.length);
  if (!groups.length) {
    return <EmptyState icon={Files} title="No artifacts recorded" description="No dropped files, registry changes or similar artifacts were extracted." />;
  }
  return (
    <div className="space-y-4">
      {groups.map(([name, items]) => (
        <Card key={name}>
          <CardHeader title={name.replace(/_/g, ' ')} subtitle={`${items.length} item(s)`} icon={Files} />
          <ul className="divide-y divide-white/[0.06]">
            {items.map((it, i) => (
              <li key={i} className="break-all px-4 py-2 font-mono text-[12px] text-slate-200">
                {typeof it === 'string' ? it : JSON.stringify(it)}
              </li>
            ))}
          </ul>
        </Card>
      ))}
    </div>
  );
}
