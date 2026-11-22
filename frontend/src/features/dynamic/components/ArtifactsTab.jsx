// Dynamic result tab listing collected artifacts, grouped by kind.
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
