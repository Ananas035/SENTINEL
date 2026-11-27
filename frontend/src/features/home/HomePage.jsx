/**
 * Home page (route /): where the user lands after signing in.
 *
 * It greets the user by first name and shows two cards, one for each analysis mode: static
 * analysis (links to /analyze/static) and dynamic analysis (links to /analyze/dynamic). The page
 * says plainly that the two modes are independent. Under the cards, the six most recent
 * analyses are listed with AnalysesTable, with a link to the full history.
 *
 * The bullet points on the mode cards are fixed descriptive text written in this file, not
 * data from the backend, and they must be kept in step with what each mode really does. The
 * live console for interactive dynamic runs is marked "(planned)".
 */
import { Link } from 'react-router-dom';
import { Activity, ArrowRight, Check, FileSearch } from 'lucide-react';
import AnalysesTable from '../history/AnalysesTable.jsx';
import { useAnalysesList } from '../history/useAnalysesList.js';
import { useAuth } from '../auth/AuthProvider.jsx';
import { Card, CardHeader } from '../../components/ui.jsx';

const MODES = [
  {
    to: '/analyze/static',
    icon: FileSearch,
    title: 'Static analysis',
    tagline: 'Inspect without running',
    points: ['Structure, imports and entropy', 'Packer and compiler signatures', 'Deterministic 0–100 threat score'],
  },
  {
    to: '/analyze/dynamic',
    icon: Activity,
    title: 'Dynamic analysis',
    tagline: 'Stage it in an isolated VM',
    points: ['Restore snapshot and boot the VM', 'Copy the sample to the guest desktop', 'Execution, telemetry and live console not set up yet'],
  },
];

export default function HomePage() {
  const { user } = useAuth();
  const { items } = useAnalysesList(6);

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">Welcome back, {user?.name?.split(' ')[0]}</h1>
        <p className="mt-1 text-sm text-slate-400">Pick how you want to analyze a sample. The two modes are independent.</p>
      </div>

      <div className="grid gap-5 md:grid-cols-2">
        {MODES.map(({ to, icon: Icon, title, tagline, points }) => (
          <Link
            key={to}
            to={to}
            className="card group relative overflow-hidden p-6 transition hover:border-sky-300/50 hover:bg-slate-900/90"
          >
            <div className="absolute -right-10 -top-10 h-40 w-40 rounded-full bg-sky-400/10 blur-2xl transition group-hover:bg-sky-400/20" />
            <span className="relative flex h-12 w-12 items-center justify-center rounded-2xl bg-sky-400/15 text-sky-200 ring-1 ring-sky-300/30">
              <Icon className="h-6 w-6" />
            </span>
            <h2 className="relative mt-4 text-xl font-semibold text-white">{title}</h2>
            <p className="relative text-sm text-sky-200/90">{tagline}</p>
            <ul className="relative mt-4 space-y-2">
              {points.map((p) => (
                <li key={p} className="flex items-start gap-2 text-sm text-slate-300">
                  <Check className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" />
                  {p}
                </li>
              ))}
            </ul>
            <span className="relative mt-6 inline-flex items-center gap-2 text-sm font-medium text-sky-200 group-hover:text-white">
              Start <ArrowRight className="h-4 w-4 transition group-hover:translate-x-1" />
            </span>
          </Link>
        ))}
      </div>

      <Card>
        <CardHeader
          title="Recent analyses"
          actions={
            <Link to="/analyses" className="text-xs text-sky-200 hover:text-white">
              View all
            </Link>
          }
        />
        {items && items.length ? (
          <AnalysesTable items={items} />
        ) : (
          <p className="p-6 text-sm text-slate-400">{items ? 'No analyses yet.' : 'Loading…'}</p>
        )}
      </Card>
    </div>
  );
}
