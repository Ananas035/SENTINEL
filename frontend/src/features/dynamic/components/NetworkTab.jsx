// Dynamic result tab for network activity; states plainly when no capture exists.
import { Network } from 'lucide-react';
import { Card, CardHeader, EmptyState } from '../../../components/ui.jsx';

export default function NetworkTab({ network }) {
  const status = network?.status;
  if (!network || status === 'not_collected' || status === 'unavailable') {
    return (
      <EmptyState
        icon={Network}
        title="Network traffic not collected"
        description="No packet capture was analysed for this run, so absence of network findings means nothing."
      />
    );
  }
  const rows = network.connections || [];
  return (
    <Card>
      <CardHeader title="Network" subtitle={`status: ${status || 'unknown'}`} icon={Network} />
      {rows.length ? (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400">
              <tr><th className="px-4 py-2">Process</th><th className="px-4 py-2">Protocol</th><th className="px-4 py-2">Destination</th></tr>
            </thead>
            <tbody className="font-mono text-slate-200">
              {rows.map((c, i) => (
                <tr key={i} className="border-t border-white/[0.06]">
                  <td className="px-4 py-2">{c.process || '—'}</td>
                  <td className="px-4 py-2">{c.protocol || '—'}</td>
                  <td className="px-4 py-2">{c.destination_ip}:{c.destination_port}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="p-5 text-sm text-slate-400">Capture analysed; no connections recorded.</p>
      )}
    </Card>
  );
}
