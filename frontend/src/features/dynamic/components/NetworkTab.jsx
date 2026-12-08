/**
 * Network tab of the dynamic result: connections seen during the run.
 *
 * Prop: network, the network-analysis object from the backend. If it is missing, or its status
 * is "not_collected" or "unavailable", the tab says no packet capture was analysed and that the
 * absence of network findings means nothing. Otherwise it shows the reported status and a table
 * of connections (process, protocol, destination address and port). A capture that was analysed
 * with no connections says exactly that.
 *
 * Destination values come from the sample's behaviour and are untrusted, so they are shown as
 * text only.
 */
import { Network } from 'lucide-react';
import { Card, CardHeader, EmptyState } from '../../../components/ui.jsx';

export default function NetworkTab({ network }) {
  const status = network?.status;
  if (!network || status === 'not_collected' || status === 'unavailable') {
    return (
      <EmptyState
        icon={Network}
        title="Network traffic not collected"
        description="No network telemetry was available for this run, so no connections are shown. An empty list is not evidence that the sample made no connections."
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
