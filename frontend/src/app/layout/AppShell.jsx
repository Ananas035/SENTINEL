/**
 * Layout shared by every signed-in page: sidebar navigation, API status and user menu.
 *
 * Desktop: a fixed 250px sidebar. Mobile: a top bar whose menu button opens the same sidebar
 * as a slide-in drawer (it closes when a link is chosen). The current page is drawn in the main
 * area through <Outlet />.
 * Sidebar content: the Sentinel crest and name, links (Home, Static analysis, Dynamic analysis,
 * History), an API status line, and the signed-in user's name and email with a sign-out button
 * (it logs out through the auth context, then goes to /login).
 * API status: polls GET /api/health every 30 seconds and shows one of four states: online,
 * API up with database down, unreachable, or checking. It shows what the API reported and
 * never assumes the backend is fine.
 */
import { useEffect, useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { Activity, FileSearch, History, LayoutDashboard, LogOut, Menu, X } from 'lucide-react';
import RadarShield from '../../features/auth/RadarShield.jsx';
import { useAuth } from '../../features/auth/AuthProvider.jsx';
import { metaApi } from '../../api/meta.js';

const NAV = [
  { to: '/', label: 'Home', icon: LayoutDashboard, end: true },
  { to: '/analyze/static', label: 'Static analysis', icon: FileSearch },
  { to: '/analyze/dynamic', label: 'Dynamic analysis', icon: Activity },
  { to: '/analyses', label: 'History', icon: History },
];

function useApiHealth() {
  const [state, setState] = useState('checking');
  useEffect(() => {
    let alive = true;
    const check = () =>
      metaApi
        .health()
        .then((h) => alive && setState(h.status === 'ok' ? 'ok' : 'degraded'))
        .catch(() => alive && setState('down'));
    check();
    const t = setInterval(check, 30_000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);
  return state;
}

const HEALTH = {
  ok: ['bg-emerald-400', 'API online'],
  degraded: ['bg-amber-400', 'API up · database down'],
  down: ['bg-rose-400', 'API unreachable'],
  checking: ['bg-slate-500', 'Checking API…'],
};

function SidebarBody({ onNavigate }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const health = useApiHealth();
  const [dot, label] = HEALTH[health];

  return (
    <div className="flex h-full flex-col">
      <div className="flex items-center gap-3 px-5 py-5">
        <RadarShield size={34} />
        <div>
          <p className="text-base font-semibold leading-tight text-white">Sentinel</p>
          <p className="text-[11px] text-slate-400">Malware analysis</p>
        </div>
      </div>

      <nav className="flex-1 space-y-1 px-3 py-2">
        {NAV.map(({ to, label: text, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            onClick={onNavigate}
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition ${
                isActive
                  ? 'bg-sky-400/15 text-sky-200 ring-1 ring-inset ring-sky-300/30'
                  : 'text-slate-300 hover:bg-white/[0.06] hover:text-white'
              }`
            }
          >
            <Icon className="h-4 w-4" />
            {text}
          </NavLink>
        ))}
      </nav>

      <div className="space-y-3 border-t border-white/[0.08] p-4">
        <div className="flex items-center gap-2 text-[11px] text-slate-400">
          <span className={`h-2 w-2 rounded-full ${dot}`} />
          {label}
        </div>
        <div className="flex items-center gap-3">
          <span className="flex h-9 w-9 items-center justify-center rounded-full bg-sky-400/20 text-sm font-semibold uppercase text-sky-200">
            {(user?.name || '?').slice(0, 1)}
          </span>
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm font-medium text-slate-100">{user?.name}</p>
            <p className="truncate text-[11px] text-slate-400">{user?.email}</p>
          </div>
          <button
            type="button"
            className="icon-btn"
            title="Sign out"
            aria-label="Sign out"
            onClick={async () => {
              await logout();
              navigate('/login', { replace: true });
            }}
          >
            <LogOut className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </div>
  );
}

export default function AppShell() {
  const [open, setOpen] = useState(false);
  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[250px_minmax(0,1fr)]">
      <aside className="sticky top-0 hidden h-screen border-r border-white/[0.08] bg-slate-950/40 lg:block">
        <SidebarBody />
      </aside>

      <header className="sticky top-0 z-30 flex items-center justify-between border-b border-white/[0.08] bg-ink-950/90 px-4 py-3 backdrop-blur lg:hidden">
        <div className="flex items-center gap-2.5">
          <RadarShield size={28} />
          <span className="font-semibold text-white">Sentinel</span>
        </div>
        <button type="button" className="icon-btn" aria-label="Menu" onClick={() => setOpen(true)}>
          <Menu className="h-4 w-4" />
        </button>
      </header>

      {open ? (
        <div className="fixed inset-0 z-40 lg:hidden">
          <button type="button" aria-label="Close menu" className="absolute inset-0 bg-black/50" onClick={() => setOpen(false)} />
          <div className="absolute inset-y-0 left-0 w-[260px] border-r border-white/10 bg-ink-900">
            <button type="button" className="icon-btn absolute right-3 top-3" aria-label="Close" onClick={() => setOpen(false)}>
              <X className="h-4 w-4" />
            </button>
            <SidebarBody onNavigate={() => setOpen(false)} />
          </div>
        </div>
      ) : null}

      <main className="min-w-0 px-4 py-6 sm:px-6 lg:px-8">
        <div className="mx-auto w-full max-w-[1400px]">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
