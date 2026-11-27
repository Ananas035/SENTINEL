/**
 * Findings list: shows the normalized findings from an analysis, with search and filters.
 *
 * Props: staticResult and/or dynamicResult (the backend result objects whose "findings" lists
 * are shown), compact (a plain list with no header, search or filter) and limit (the maximum
 * number of cards in compact mode). Findings from the two sources can be listed together, but
 * every card is labelled "static" or "dynamic" and there is a source filter. No scores or
 * verdicts are combined here.
 *
 * Findings are sorted most severe first (then newest first). Each card shows the module and
 * category, severity, confidence, the description, up to six evidence items ("+N more" for the
 * rest), the MITRE technique, the verdict effect, the attribution and whether the finding was
 * observed or inferred. The search box matches descriptions, modules, categories, MITRE IDs
 * and evidence text.
 *
 * Honesty rules: when the result says a required analyzer did not complete (static
 * required_analyzers_complete is false, or dynamic required_gate_passed is false), a coverage
 * warning is shown and an empty list is explained as not proof of safety. Severity and
 * confidence come from the backend. All finding text and evidence is untrusted and shown as
 * plain text, never as HTML.
 */
import { useMemo, useState } from 'react';
import {
  Binary,
  Bug,
  Cpu,
  File,
  Globe,
  KeyRound,
  Network,
  ScanSearch,
  Search,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { Badge, Card, CardHeader, EmptyState, ErrorBanner } from '../../components/ui.jsx';
import {
  severityLabel,
  severityTone,
  titleCase,
  TONE,
  truncate,
} from '../../lib/format.js';

const MODULE_ICONS = {
  die: ScanSearch,
  entropy: Binary,
  import_analysis: Terminal,
  host_rules: Bug,
  sysmon: Cpu,
};

const CATEGORY_ICONS = {
  network: Network,
  dns: Globe,
  registry: KeyRound,
  file: File,
  process: Cpu,
  execution: Terminal,
};

function iconFor(finding) {
  return (
    CATEGORY_ICONS[finding.category] ||
    MODULE_ICONS[finding.module] ||
    Bug
  );
}

function FindingCard({ finding }) {
  const tone = severityTone(finding);
  const palette = TONE[tone];
  const Icon = iconFor(finding);
  const evidence = finding.evidence || [];
  const attribution = finding.attribution;

  return (
    <article className="rounded-xl border border-white/[0.06] bg-white/[0.015] p-4 transition hover:border-white/[0.12]">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <span
            className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border ${palette.bg} ${palette.border} ${palette.text}`}
          >
            <Icon className="h-3.5 w-3.5" />
          </span>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone={finding.source === 'static' ? 'info' : 'violet'}>
                {finding.source}
              </Badge>
              <span className="font-mono text-[10px] text-slate-400">
                {finding.module}
              </span>
              <span className="text-[10px] text-slate-700">/</span>
              <span className="text-[10px] text-slate-400">
                {titleCase(finding.category)}
              </span>
            </div>
          </div>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          <Badge tone={tone}>{severityLabel(finding)}</Badge>
          {finding.confidence ? (
            <Badge tone="muted">{titleCase(finding.confidence)} confidence</Badge>
          ) : null}
        </div>
      </div>

      <p className="mt-3 text-xs leading-relaxed text-slate-200">
        {finding.description}
      </p>

      {evidence.length ? (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {evidence.slice(0, 6).map((item, index) => (
            <span
              key={`${item.type}-${index}`}
              title={[item.value, item.detail].filter(Boolean).join(' — ')}
              className="max-w-full truncate rounded-md border border-white/[0.07] bg-slate-950/40 px-2 py-1 font-mono text-[10px] text-slate-400"
            >
              <span className="text-slate-600">{item.type}:</span>{' '}
              {truncate(item.value, 64)}
            </span>
          ))}
          {evidence.length > 6 ? (
            <span className="rounded-md border border-white/[0.07] bg-slate-950/40 px-2 py-1 text-[10px] text-slate-500">
              +{evidence.length - 6} more
            </span>
          ) : null}
        </div>
      ) : null}

      <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[10px] text-slate-500">
        {finding.mitre_technique ? (
          <span className="rounded border border-violet-500/25 bg-violet-500/10 px-1.5 py-0.5 font-mono text-violet-300">
            {finding.mitre_technique}
          </span>
        ) : null}
        {finding.verdict_effect && finding.verdict_effect !== 'none' ? (
          <span>verdict effect: {finding.verdict_effect}</span>
        ) : null}
        {attribution?.scope ? <span>scope: {attribution.scope}</span> : null}
        {attribution?.process_instance_id ? (
          <span className="font-mono">{truncate(attribution.process_instance_id, 42)}</span>
        ) : null}
        {finding.observed_or_inferred ? (
          <span>{finding.observed_or_inferred}</span>
        ) : null}
        {finding.timestamp ? (
          <span className="ml-auto font-mono">
            {new Date(finding.timestamp).toLocaleTimeString()}
          </span>
        ) : null}
      </div>
    </article>
  );
}

function SourceFilter({ value, onChange, counts, total }) {
  const options = [
    { id: 'all', label: 'All', count: total },
    { id: 'static', label: 'Static', count: counts.static },
    { id: 'dynamic', label: 'Dynamic', count: counts.dynamic },
  ];
  return (
    <div className="flex flex-wrap items-center gap-1 rounded-xl border border-white/[0.06] bg-white/[0.02] p-1">
      {options.map((option) => (
        <button
          key={option.id}
          type="button"
          onClick={() => onChange(option.id)}
          className={`rounded-lg px-2.5 py-1.5 text-[11px] font-medium transition ${
            value === option.id
              ? 'bg-cyan-400/10 text-cyan-200 shadow-[inset_0_0_0_1px_rgba(34,211,238,0.22)]'
              : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'
          }`}
        >
          {option.label}
          <span className="ml-1.5 font-mono text-[10px] text-slate-500">
            {option.count}
          </span>
        </button>
      ))}
    </div>
  );
}

export default function FindingsPanel({
  staticResult,
  dynamicResult,
  compact = false,
  limit,
}) {
  const [source, setSource] = useState('all');
  const [query, setQuery] = useState('');

  const findings = useMemo(() => {
    const merged = [
      ...(staticResult?.findings || []).map((finding) => ({
        ...finding,
        source: 'static',
      })),
      ...(dynamicResult?.findings || []).map((finding) => ({
        ...finding,
        source: 'dynamic',
      })),
    ];

    const rank = { danger: 4, warn: 3, info: 2, muted: 1 };
    return merged.sort((a, b) => {
      const diff = (rank[severityTone(b)] || 0) - (rank[severityTone(a)] || 0);
      if (diff !== 0) return diff;
      return new Date(b.timestamp || 0) - new Date(a.timestamp || 0);
    });
  }, [staticResult, dynamicResult]);

  const counts = useMemo(
    () => ({
      static: findings.filter((finding) => finding.source === 'static').length,
      dynamic: findings.filter((finding) => finding.source === 'dynamic').length,
    }),
    [findings],
  );

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return findings.filter((finding) => {
      if (source !== 'all' && finding.source !== source) return false;
      if (!needle) return true;
      const haystack = [
        finding.description,
        finding.module,
        finding.category,
        finding.mitre_technique,
        ...(finding.evidence || []).map((item) => `${item.type} ${item.value} ${item.detail || ''}`),
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return haystack.includes(needle);
    });
  }, [findings, source, query]);

  const visible = compact && limit ? filtered.slice(0, limit) : filtered;
  const coverageIncomplete =
    staticResult?.coverage?.required_analyzers_complete === false ||
    dynamicResult?.coverage?.required_gate_passed === false;

  if (compact) {
    return (
      <div className="space-y-3">
        {visible.length ? (
          visible.map((finding) => <FindingCard key={finding.finding_id} finding={finding} />)
        ) : (
          <EmptyState
            icon={ShieldCheck}
            title="No normalized findings"
            description={
              coverageIncomplete
                ? 'An empty finding list is not proof of safety because coverage was incomplete.'
                : 'No findings were recorded for this analysis.'
            }
          />
        )}
      </div>
    );
  }

  return (
    <Card>
      <CardHeader
        title="Findings"
        subtitle={`${findings.length} normalized static and dynamic finding(s)`}
        icon={Bug}
        actions={<SourceFilter value={source} onChange={setSource} counts={counts} total={findings.length} />}
      />

      <div className="space-y-4 p-5">
        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search descriptions, modules, evidence, MITRE IDs…"
            className="w-full rounded-xl border border-white/[0.08] bg-slate-950/40 py-2.5 pl-9 pr-3 text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-400/40 focus:outline-none focus:ring-2 focus:ring-cyan-400/20"
          />
        </div>

        {coverageIncomplete ? (
          <ErrorBanner
            title="Coverage warning"
            message="At least one required source did not complete. The absence of findings should not be treated as a clean result."
          />
        ) : null}

        {visible.length ? (
          <div className="space-y-3">
            {visible.map((finding) => (
              <FindingCard key={finding.finding_id} finding={finding} />
            ))}
          </div>
        ) : (
          <EmptyHintBlock query={query} hasFindings={findings.length > 0} />
        )}
      </div>
    </Card>
  );
}

function EmptyHintBlock({ query, hasFindings }) {
  return (
    <div className="rounded-xl border border-dashed border-white/10 px-4 py-12 text-center">
      <ShieldCheck className="mx-auto mb-3 h-6 w-6 text-slate-600" />
      <p className="text-sm font-medium text-slate-300">
        {hasFindings ? 'No findings match the current filter' : 'No normalized findings'}
      </p>
      <p className="mt-1 text-xs text-slate-500">
        {hasFindings
          ? query
            ? `Nothing matched "${query}".`
            : 'Try a different source filter.'
          : 'The analysis completed without recording normalized findings.'}
      </p>
    </div>
  );
}
