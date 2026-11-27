/**
 * History page (route /analyses): every analysis the signed-in user has submitted.
 *
 * It loads up to 200 analyses through useAnalysesList and shows them in AnalysesTable. Tabs
 * filter the list by mode (All, Static, Dynamic) in the browser, and a Refresh button reloads
 * it. A spinner shows while loading, a load failure shows an error banner, and an empty list
 * shows a message with a link to start a new static analysis.
 *
 * The list only contains the user's own runs, because the backend enforces ownership. This
 * page only displays what the backend returns.
 */
import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { History, RefreshCw } from 'lucide-react';
import AnalysesTable from './AnalysesTable.jsx';
import { useAnalysesList } from './useAnalysesList.js';
import { Card, EmptyState, ErrorBanner, Spinner, Tabs } from '../../components/ui.jsx';

export default function HistoryPage() {
  const { items, error, reload } = useAnalysesList(200);
  const [filter, setFilter] = useState('all');

  const shown = useMemo(
    () => (items || []).filter((a) => filter === 'all' || a.mode === filter),
    [items, filter],
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">History</h1>
          <p className="text-sm text-slate-400">Every analysis you have submitted.</p>
        </div>
        <button type="button" className="btn-ghost" onClick={reload}>
          <RefreshCw className="h-3.5 w-3.5" /> Refresh
        </button>
      </div>

      <Tabs
        value={filter}
        onChange={setFilter}
        tabs={[
          { id: 'all', label: 'All' },
          { id: 'static', label: 'Static' },
          { id: 'dynamic', label: 'Dynamic' },
        ]}
      />

      {error ? <ErrorBanner title="Could not load history" message={error} /> : null}
      <Card>
        {items === null && !error ? (
          <div className="flex justify-center p-10">
            <Spinner className="h-5 w-5 text-sky-300" />
          </div>
        ) : shown.length ? (
          <AnalysesTable items={shown} />
        ) : (
          <EmptyState icon={History} title="Nothing here yet" description="Start a static or dynamic analysis to see it listed.">
            <Link to="/analyze/static" className="btn-primary mt-4">
              New static analysis
            </Link>
          </EmptyState>
        )}
      </Card>
    </div>
  );
}
