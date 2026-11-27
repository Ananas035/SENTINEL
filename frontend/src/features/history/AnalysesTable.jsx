/**
 * Table of analysis runs, one row per run.
 *
 * Prop: items, a list of analysis summaries from the backend. Columns: sample (file name and a
 * shortened sample ID, linking to /analyses/:analysisId), mode (static or dynamic), status
 * (badge from STATUS_META), size and how long ago it was submitted. It does not show a verdict;
 * the verdict is on the analysis page itself.
 *
 * Used by HistoryPage and by HomePage (recent runs). File names are untrusted input, so they
 * are shown as truncated plain text. An unknown status is displayed as "queued" by default.
 */
import { Link } from 'react-router-dom';
import { Activity, FileSearch } from 'lucide-react';
import { Badge } from '../../components/ui.jsx';
import { formatBytes, relativeTime, STATUS_META, truncateMiddle } from '../../lib/format.js';

const MODE_ICON = { static: FileSearch, dynamic: Activity };

export default function AnalysesTable({ items }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[640px] text-left text-sm">
        <thead>
          <tr className="border-b border-white/[0.08] text-[11px] uppercase tracking-wide text-slate-400">
            <th className="px-5 py-3 font-medium">Sample</th>
            <th className="px-3 py-3 font-medium">Mode</th>
            <th className="px-3 py-3 font-medium">Status</th>
            <th className="px-3 py-3 font-medium">Size</th>
            <th className="px-5 py-3 text-right font-medium">Submitted</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-white/[0.06]">
          {items.map((a) => {
            const Icon = MODE_ICON[a.mode] || FileSearch;
            const status = STATUS_META[a.status] || STATUS_META.queued;
            return (
              <tr key={a.analysis_id} className="transition hover:bg-white/[0.04]">
                <td className="px-5 py-3">
                  <Link to={`/analyses/${a.analysis_id}`} className="block">
                    <span className="block max-w-[320px] truncate font-medium text-slate-100">{a.original_filename}</span>
                    <span className="font-mono text-[11px] text-slate-500">{truncateMiddle(a.sample_id, 10, 6)}</span>
                  </Link>
                </td>
                <td className="px-3 py-3">
                  <span className="inline-flex items-center gap-1.5 capitalize text-slate-200">
                    <Icon className="h-3.5 w-3.5 text-sky-300" />
                    {a.mode}
                  </span>
                </td>
                <td className="px-3 py-3">
                  <Badge tone={status.tone} dot>
                    {status.label}
                  </Badge>
                </td>
                <td className="px-3 py-3 text-slate-300">{formatBytes(a.size)}</td>
                <td className="px-5 py-3 text-right text-slate-400">{relativeTime(a.created_at)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
