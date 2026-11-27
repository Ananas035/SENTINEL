/**
 * Shared presentational building blocks used across the app. No data fetching, no business logic.
 *
 * Exports:
 *  - Card and CardHeader: a panel, and its header with title, subtitle, icon and action buttons.
 *  - Badge: a small coloured label. Stat: a label and value tile. InfoRow: a label and value line.
 *  - EmptyState and EmptyHint: messages for "nothing here yet".
 *  - ErrorBanner: a dismissible error box; it renders nothing when there is no message.
 *  - Spinner, and ProgressBar (the value is clamped to 0 to 100).
 *  - ScoreGauge: a circular 0 to 100 gauge. With no score it shows a dash and no arc, instead of
 *    pretending the score is 0.
 *  - Tabs: a tab bar with optional icon, count and disabled state.
 *  - CopyButton: copies text (copyText in lib/format.js) and briefly shows "Copied".
 * Colours come from the TONE table in lib/format.js (danger, warn, safe, info, violet, muted),
 * so the same meaning always looks the same. Text passed in is drawn as text, never as HTML.
 * The gauge colour bands (40 and 70) are visual only. They are not the backend's verdict
 * thresholds; the verdict always comes from the backend.
 */
import { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Check, Copy, Loader2, X } from 'lucide-react';
import { copyText, TONE } from '../lib/format.js';

export function Card({ className = '', children }) {
  return <section className={`card ${className}`}>{children}</section>;
}

export function CardHeader({ title, subtitle, icon: Icon, actions, className = '' }) {
  return (
    <div className={`card-header ${className}`}>
      <div className="flex min-w-0 items-center gap-3">
        {Icon ? (
          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-white/10 bg-white/[0.03] text-cyan-300">
            <Icon className="h-4 w-4" />
          </span>
        ) : null}
        <div className="min-w-0">
          <h3 className="truncate text-sm font-semibold text-slate-100">{title}</h3>
          {subtitle ? (
            <p className="truncate text-xs text-slate-500">{subtitle}</p>
          ) : null}
        </div>
      </div>
      {actions ? <div className="flex shrink-0 items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function Badge({ tone = 'muted', children, dot = false, className = '' }) {
  const palette = TONE[tone] || TONE.muted;
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${palette.bg} ${palette.border} ${palette.text} ${className}`}
    >
      {dot ? <span className={`h-1.5 w-1.5 rounded-full ${palette.dot}`} /> : null}
      {children}
    </span>
  );
}

export function Stat({ label, value, hint, icon: Icon, tone = 'info' }) {
  const palette = TONE[tone] || TONE.info;
  return (
    <div className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
          {label}
        </span>
        {Icon ? <Icon className={`h-3.5 w-3.5 ${palette.text}`} /> : null}
      </div>
      <div className={`mt-2 truncate text-lg font-semibold ${tone === 'muted' ? 'text-slate-200' : palette.softText}`}>
        {value}
      </div>
      {hint ? <p className="mt-0.5 truncate text-[11px] text-slate-500">{hint}</p> : null}
    </div>
  );
}

export function EmptyState({ icon: Icon, title, description, children }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-white/10 bg-white/[0.01] px-6 py-16 text-center">
      {Icon ? (
        <span className="mb-4 flex h-12 w-12 items-center justify-center rounded-2xl border border-white/10 bg-white/[0.03] text-slate-500">
          <Icon className="h-5 w-5" />
        </span>
      ) : null}
      <h3 className="text-base font-semibold text-slate-200">{title}</h3>
      {description ? (
        <p className="mt-1 max-w-sm text-sm text-slate-500">{description}</p>
      ) : null}
      {children ? <div className="mt-5">{children}</div> : null}
    </div>
  );
}

export function CopyButton({ value, label = 'Copy', className = '' }) {
  const [copied, setCopied] = useState(false);
  const timer = useRef(null);

  useEffect(() => () => clearTimeout(timer.current), []);

  const handleCopy = async () => {
    try {
      await copyText(value);
      setCopied(true);
      clearTimeout(timer.current);
      timer.current = setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      title={copied ? 'Copied' : label}
      aria-label={copied ? 'Copied' : label}
      className={`icon-btn !h-7 !w-7 ${copied ? '!border-emerald-500/40 !text-emerald-300' : ''} ${className}`}
    >
      {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
    </button>
  );
}

export function ProgressBar({ value = 0, tone = 'info', className = '' }) {
  const palette = TONE[tone] || TONE.info;
  const safe = Math.max(0, Math.min(100, Number(value) || 0));
  return (
    <div className={`h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06] ${className}`}>
      <div
        className={`h-full rounded-full ${palette.solid} transition-[width] duration-500`}
        style={{ width: `${safe}%` }}
      />
    </div>
  );
}

export function ScoreGauge({ score, status, size = 136 }) {
  const numeric = Number(score);
  const hasScore = Number.isFinite(numeric);
  const safe = hasScore ? Math.max(0, Math.min(100, numeric)) : 0;
  const tone =
    !hasScore ? 'muted' : safe >= 70 ? 'danger' : safe >= 40 ? 'warn' : 'safe';
  const color = TONE[tone].ring;
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference * (1 - safe / 100);

  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <svg viewBox="0 0 132 132" className="h-full w-full -rotate-90">
        <circle
          cx="66"
          cy="66"
          r={radius}
          fill="none"
          stroke="rgba(148, 163, 184, 0.16)"
          strokeWidth="9"
        />
        {hasScore ? (
          <circle
            cx="66"
            cy="66"
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth="9"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            style={{ transition: 'stroke-dashoffset 700ms ease' }}
          />
        ) : null}
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className={`font-mono text-3xl font-semibold ${hasScore ? 'text-slate-100' : 'text-slate-500'}`}>
          {hasScore ? Math.round(safe) : '—'}
        </span>
        <span className="text-[10px] uppercase tracking-[0.18em] text-slate-500">
          / 100
        </span>
        {status ? (
          <span className={`mt-1 text-[10px] ${TONE[tone].text}`}>{status}</span>
        ) : null}
      </div>
    </div>
  );
}

export function Tabs({ tabs, value, onChange, className = '' }) {
  return (
    <div
      role="tablist"
      className={`flex flex-wrap items-center gap-1 rounded-2xl border border-white/[0.06] bg-slate-900/50 p-1.5 backdrop-blur-sm ${className}`}
    >
      {tabs.map((tab) => {
        const active = tab.id === value;
        const Icon = tab.icon;
        return (
          <button
            key={tab.id}
            role="tab"
            aria-selected={active}
            type="button"
            disabled={tab.disabled}
            onClick={() => onChange(tab.id)}
            className={`inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-xs font-medium transition ${
              active
                ? 'bg-cyan-400/10 text-cyan-200 shadow-[inset_0_0_0_1px_rgba(34,211,238,0.25)]'
                : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'
            } ${tab.disabled ? 'cursor-not-allowed opacity-40' : ''}`}
          >
            {Icon ? <Icon className="h-3.5 w-3.5" /> : null}
            {tab.label}
            {typeof tab.count === 'number' ? (
              <span
                className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] ${
                  active ? 'bg-cyan-400/15 text-cyan-200' : 'bg-white/[0.06] text-slate-500'
                }`}
              >
                {tab.count}
              </span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

export function ErrorBanner({ title = 'Something went wrong', message, onDismiss }) {
  if (!message) return null;
  return (
    <div className="flex items-start gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" />
      <div className="min-w-0 flex-1">
        <p className="font-medium">{title}</p>
        <p className="mt-0.5 break-words text-xs text-rose-200/80">{message}</p>
      </div>
      {onDismiss ? (
        <button
          type="button"
          onClick={onDismiss}
          className="rounded-lg p-1 text-rose-300 transition hover:bg-rose-500/10"
          aria-label="Dismiss error"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      ) : null}
    </div>
  );
}

export function InfoRow({ label, children, mono = false, className = '' }) {
  return (
    <div className={`flex items-start justify-between gap-4 py-2 ${className}`}>
      <span className="shrink-0 text-xs text-slate-500">{label}</span>
      <span
        className={`min-w-0 break-all text-right text-xs text-slate-200 ${
          mono ? 'font-mono text-[11px]' : ''
        }`}
      >
        {children ?? '—'}
      </span>
    </div>
  );
}

export function Spinner({ className = 'h-4 w-4' }) {
  return <Loader2 className={`animate-spin ${className}`} />;
}

export function EmptyHint({ children }) {
  return (
    <p className="rounded-xl border border-white/[0.06] bg-white/[0.015] px-4 py-6 text-center text-xs text-slate-500">
      {children}
    </p>
  );
}
