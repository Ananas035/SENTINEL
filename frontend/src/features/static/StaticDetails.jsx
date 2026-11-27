/**
 * Details tab of the static result page: the facts behind the verdict, as a set of cards.
 *
 * Takes the backend's StaticResult (prop: result) and shows, in order: coverage (status, whether
 * the required analyzers finished, and the gaps), the score breakdown (counted vs capped points
 * per group, thresholds from the policy), the PE structure (header facts and a sections table
 * with entropy), imports (per DLL and the suspicious ones), the Detect It Easy output, and the
 * analyzer ledger listing every analyzer with its status, whether it was required and the
 * reason when it did not succeed.
 *
 * Data comes from result.raw.<analyzer> and result.analyzers, result.coverage, result.scoring and
 * result.tool_versions. peParser() rebuilds the PE view from raw.pe_structure and
 * raw.import_analysis.
 *
 * Rules: nothing is computed or guessed here. An analyzer that is missing, failed or partial is
 * shown with its real status and reason, and a card with no data says so. All text from the
 * sample (section names, DLL names) is rendered as plain text, never as HTML.
 *
 * Known limit: YARA and capa results appear through the Findings tab and the analyzer ledger;
 * they have no dedicated card yet.
 */
import {
  Binary,
  Braces,
  FileSearch,
  Gauge,
  Layers3,
  ListChecks,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { Badge, Card, CardHeader, EmptyState } from '../../components/ui.jsx';
import {
  entropyTone,
  formatBytes,
  formatDateTime,
  titleCase,
  TONE,
} from '../../lib/format.js';

const ANALYZER_TONE = {
  success: 'safe',
  failed: 'danger',
  unavailable: 'muted',
  timeout: 'warn',
  partial: 'warn',
  skipped: 'muted',
};

// The backend stores raw analyzer output under result.raw.<analyzer>; this rebuilds the PE view model.
function peParser(result) {
  const record = result.analyzers?.find((a) => a.name === 'pe_structure');
  const structure = result.raw?.pe_structure;
  if (!structure) return { status: record?.status || 'unavailable', reason: record?.reason };
  const imp = result.raw?.import_analysis;
  return {
    status: 'success',
    ...structure,
    imports: Object.fromEntries((imp?.imports || []).map((i) => [i.dll, i.count])),
    suspicious_imports: imp?.suspicious_imports || [],
  };
}

const COVERAGE_TONE = {
  complete: 'safe',
  partial: 'warn',
  insufficient: 'danger',
};

function Field({ label, value, mono = false, className = '' }) {
  return (
    <div className={`rounded-lg border border-white/[0.05] bg-white/[0.015] px-3 py-2 ${className}`}>
      <p className="text-[10px] uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-0.5 break-all text-[11px] text-slate-200 ${mono ? 'font-mono' : ''}`}>
        {value ?? '—'}
      </p>
    </div>
  );
}

function CoverageCard({ result }) {
  const coverage = result.coverage || {};
  const tone = COVERAGE_TONE[coverage.status] || 'muted';
  const palette = TONE[tone];
  const gaps = coverage.gaps || [];

  return (
    <Card>
      <CardHeader
        title="Coverage"
        subtitle="Required analyzers must complete before a clean verdict is allowed"
        icon={ListChecks}
        actions={<Badge tone={tone} dot>{titleCase(coverage.status || 'unknown')}</Badge>}
      />
      <div className="space-y-3 p-5">
        <div className="flex items-start gap-3">
          <span
            className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${palette.bg} ${palette.border} ${palette.text}`}
          >
            {coverage.required_analyzers_complete ? (
              <ShieldCheck className="h-4 w-4" />
            ) : (
              <ShieldAlert className="h-4 w-4" />
            )}
          </span>
          <div>
            <p className="text-xs font-medium text-slate-200">
              {coverage.required_analyzers_complete
                ? 'All required analyzers completed'
                : 'Required analyzers incomplete'}
            </p>
            <p className="mt-0.5 text-[11px] text-slate-500">
              {coverage.required_analyzers_complete
                ? 'The static verdict can be treated as final.'
                : 'The engine downgrades the verdict instead of returning a false benign result.'}
            </p>
          </div>
        </div>

        {gaps.length ? (
          <div>
            <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
              Recorded gaps
            </p>
            <ul className="space-y-1">
              {gaps.map((gap) => (
                <li
                  key={gap}
                  className="break-all rounded-md border border-amber-500/20 bg-amber-500/[0.06] px-2.5 py-1.5 font-mono text-[10px] text-amber-200/90"
                >
                  {gap}
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <p className="rounded-lg border border-emerald-500/20 bg-emerald-500/[0.06] px-3 py-2 text-[11px] text-emerald-200/80">
            No coverage gaps were declared.
          </p>
        )}
      </div>
    </Card>
  );
}

function ScoringCard({ result }) {
  const scoring = result.scoring || {};
  const grouped = (() => {
    const map = new Map();
    for (const entry of scoring.breakdown || []) {
      if (entry.group === 'note') continue;
      const current = map.get(entry.group) || 0;
      map.set(entry.group, current + Number(entry.counted || 0));
    }
    return [...map.entries()].sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]));
  })();
  const max = Math.max(1, ...grouped.map(([, value]) => Math.abs(value)));
  const score = Number(scoring.static_threat_score);
  const notes = (scoring.breakdown || []).filter((e) => e.group === 'note');
  const limits = scoring.thresholds || {};
  const tone = !Number.isFinite(score)
    ? 'muted'
    : score >= (limits.malicious_leaning ?? Infinity)
      ? 'danger'
      : score >= (limits.suspicious ?? Infinity)
        ? 'warn'
        : 'safe';

  return (
    <Card>
      <CardHeader
        title="Deterministic scoring"
        subtitle={`Config ${scoring.config_version || 'unknown'}`}
        icon={Gauge}
        actions={
          <Badge tone={scoring.score_status === 'final' ? 'safe' : 'warn'}>
            {titleCase(scoring.score_status || 'unknown')}
          </Badge>
        }
      />
      <div className="p-5">
        <div className="flex items-end gap-3">
          <span className={`font-mono text-4xl font-semibold ${TONE[tone].text}`}>
            {Number.isFinite(score) ? score : '—'}
          </span>
          <span className="pb-1 text-xs text-slate-500">
            / 100
          </span>
          <div className="ml-auto text-right text-[10px] text-slate-500">
            <p>Malicious ≥ {limits.malicious_leaning ?? '—'}</p>
            <p>Suspicious ≥ {limits.suspicious ?? '—'}</p>
          </div>
        </div>

        <div className="mt-4 space-y-2">
          {grouped.length ? (
            grouped.map(([group, value]) => (
              <div key={group}>
                <div className="flex items-center justify-between text-[10px]">
                  <span className="font-mono text-slate-400">{group}</span>
                  <span className={value < 0 ? 'text-emerald-300' : 'text-slate-300'}>
                    {value > 0 ? '+' : ''}
                    {value.toFixed(1)}
                  </span>
                </div>
                <div className="mt-1 h-1 w-full overflow-hidden rounded-full bg-white/[0.06]">
                  <div
                    className={`h-full rounded-full ${value < 0 ? 'bg-emerald-400' : 'bg-amber-400'}`}
                    style={{ width: `${(Math.abs(value) / max) * 100}%` }}
                  />
                </div>
              </div>
            ))
          ) : (
            <p className="text-[11px] text-slate-500">
              No scoring contributions were recorded.
            </p>
          )}
        </div>
        {notes.map((n) => (
          <p key={n.text} className="mt-3 rounded-lg border border-amber-400/25 bg-amber-400/5 px-3 py-2 text-[11px] text-amber-200">
            {n.text}
          </p>
        ))}
        <p className="mt-4 text-[10px] leading-relaxed text-slate-600">
          Score = Σ severity × confidence with polarity applied. Packing evidence
          (DIE + entropy) is capped as a single group.
        </p>
      </div>
    </Card>
  );
}

function SectionsTable({ sections }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[640px] text-left text-[11px]">
        <thead>
          <tr className="border-b border-white/[0.06] text-[10px] uppercase tracking-wide text-slate-500">
            <th className="px-3 py-2 font-medium">Section</th>
            <th className="px-3 py-2 font-medium">Virtual address</th>
            <th className="px-3 py-2 text-right font-medium">Raw size</th>
            <th className="px-3 py-2 text-right font-medium">Virtual size</th>
            <th className="px-3 py-2 font-medium">Entropy</th>
            <th className="px-3 py-2 font-medium">Flags</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-white/[0.04]">
          {sections.map((section, index) => {
            const tone = entropyTone(section.entropy);
            return (
              <tr key={`${section.name}-${index}`} className="text-slate-300">
                <td className="max-w-[180px] truncate px-3 py-2 font-mono text-slate-200">
                  {section.name}
                </td>
                <td className="px-3 py-2 font-mono text-slate-400">
                  {section.virtual_address}
                </td>
                <td className="px-3 py-2 text-right font-mono text-slate-400">
                  {formatBytes(section.raw_size)}
                </td>
                <td className="px-3 py-2 text-right font-mono text-slate-400">
                  {formatBytes(section.virtual_size)}
                </td>
                <td className="px-3 py-2">
                  <div className="flex items-center gap-2">
                    <div className="h-1 w-20 overflow-hidden rounded-full bg-white/[0.06]">
                      <div
                        className={`h-full rounded-full ${TONE[tone].solid}`}
                        style={{
                          width: `${Math.min(100, (Number(section.entropy) / 8) * 100)}%`,
                        }}
                      />
                    </div>
                    <span className="font-mono text-[10px] text-slate-400">
                      {Number(section.entropy).toFixed(2)}
                    </span>
                  </div>
                </td>
                <td className="px-3 py-2">
                  <div className="flex gap-1">
                    {section.executable ? <Badge tone="muted">X</Badge> : null}
                    {section.writable ? <Badge tone="warn">W</Badge> : null}
                    {!section.executable && !section.writable ? (
                      <span className="text-slate-600">—</span>
                    ) : null}
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function ParserCard({ result }) {
  const parser = peParser(result);

  if (!parser || parser.status !== 'success') {
    return (
      <Card>
        <CardHeader title="PE structure" icon={Binary} />
        <div className="p-5">
          <EmptyState
            icon={Binary}
            title="PE parsing did not complete"
            description={parser?.reason || 'No parser metadata is available for this result.'}
          />
        </div>
      </Card>
    );
  }

  const imports = Object.entries(parser.imports || {});
  const sections = parser.sections || [];

  return (
    <Card>
      <CardHeader
        title="PE structure"
        subtitle={`${parser.section_count ?? sections.length} section(s) · ${imports.length} imported librar${imports.length === 1 ? 'y' : 'ies'}`}
        icon={Binary}
      />
      <div className="space-y-4 p-5">
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          <Field label="Machine" value={parser.machine} />
          <Field label="Subsystem" value={parser.subsystem} />
          <Field label="Compile timestamp" value={formatDateTime(parser.compile_timestamp)} />
          <Field label=".NET assembly" value={parser.is_dotnet ? 'yes' : 'no'} />
          <Field label="Entry point RVA" value={parser.entrypoint_rva} mono />
          <Field label="Image base" value={parser.image_base} mono />
          <Field label="Section count" value={parser.section_count ?? sections.length} />
          <Field label="Parser" value={result.parser_versions?.pefile ? `pefile ${result.parser_versions.pefile}` : 'pefile'} />
        </div>

        {sections.length ? (
          <div className="rounded-xl border border-white/[0.06]">
            <div className="flex items-center justify-between border-b border-white/[0.06] px-3 py-2">
              <span className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
                Sections & entropy
              </span>
              <span className="text-[10px] text-slate-600">X = executable · W = writable</span>
            </div>
            <SectionsTable sections={sections} />
          </div>
        ) : null}
      </div>
    </Card>
  );
}

function ImportsCard({ result }) {
  const parser = peParser(result);
  const imports = Object.entries(parser?.imports || {}).sort((a, b) => b[1] - a[1]);
  const suspicious = parser?.suspicious_imports || [];

  if (!imports.length && !suspicious.length) {
    return null;
  }

  return (
    <Card>
      <CardHeader
        title="Imported libraries & watchlist hits"
        subtitle="Static import table only — dynamic resolution is covered by the sandbox run"
        icon={Braces}
        actions={
          <Badge tone={suspicious.length ? 'warn' : 'safe'}>
            {suspicious.length} watchlist hit{suspicious.length === 1 ? '' : 's'}
          </Badge>
        }
      />
      <div className="space-y-4 p-5">
        {suspicious.length ? (
          <div>
            <p className="mb-2 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
              Suspicious imports
            </p>
            <div className="flex flex-wrap gap-1.5">
              {suspicious.map((name) => (
                <span
                  key={name}
                  className="rounded-md border border-rose-500/25 bg-rose-500/[0.08] px-2 py-1 font-mono text-[10px] text-rose-200"
                >
                  {name}
                </span>
              ))}
            </div>
          </div>
        ) : (
          <p className="rounded-lg border border-emerald-500/20 bg-emerald-500/[0.06] px-3 py-2 text-[11px] text-emerald-200/80">
            No imports matched the MVP high-signal watchlist.
          </p>
        )}

        {imports.length ? (
          <div className="grid gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
            {imports.map(([dll, count]) => (
              <div
                key={dll}
                className="flex items-center justify-between gap-2 rounded-lg border border-white/[0.05] bg-white/[0.015] px-2.5 py-1.5"
              >
                <span className="truncate font-mono text-[10px] text-slate-300">{dll}</span>
                <span className="shrink-0 font-mono text-[10px] text-slate-500">
                  {count} fn
                </span>
              </div>
            ))}
          </div>
        ) : null}
      </div>
    </Card>
  );
}

function DieCard({ result }) {
  const analyzer = (result.analyzers || []).find((entry) => entry.name === 'die');
  const dieFindings = (result.findings || []).filter((finding) => finding.module === 'die');
  const tone = ANALYZER_TONE[analyzer?.status] || 'muted';

  return (
    <Card>
      <CardHeader
        title="Detect It Easy"
        subtitle="Compiler, linker, packer and protector signatures"
        icon={ScanSearch}
        actions={<Badge tone={tone} dot>{titleCase(analyzer?.status || 'unknown')}</Badge>}
      />
      <div className="space-y-4 p-5">
        <div className="grid gap-2 sm:grid-cols-3">
          <Field label="Backend" value={result.tool_versions?.die_backend || 'diec'} mono />
          <Field label="Version" value={result.tool_versions?.die_engine || 'not reported'} />
          <Field
            label="Signature database"
            value={result.signature_database_versions?.die || 'not reported'}
          />
        </div>

        {analyzer?.reason ? (
          <p className="rounded-lg border border-amber-500/20 bg-amber-500/[0.06] px-3 py-2 text-[11px] text-amber-200/80">
            {analyzer.reason}
          </p>
        ) : null}

        {dieFindings.length ? (
          <div className="space-y-2">
            {dieFindings.map((finding) => (
              <div
                key={finding.finding_id}
                className="rounded-lg border border-white/[0.06] bg-white/[0.015] px-3 py-2.5"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={finding.category === 'metadata' ? 'info' : 'warn'}>
                    {titleCase(finding.category)}
                  </Badge>
                  <span className="text-[10px] text-slate-500">
                    {finding.confidence} confidence
                  </span>
                </div>
                <p className="mt-1.5 text-[11px] text-slate-200">{finding.description}</p>
              </div>
            ))}
          </div>
        ) : (
          <p className="rounded-lg border border-white/[0.06] bg-white/[0.015] px-3 py-2 text-[11px] text-slate-500">
            {analyzer?.status === 'success'
              ? 'DIE completed without returning signature or metadata detections.'
              : 'DIE detections are unavailable for this run.'}
          </p>
        )}
      </div>
    </Card>
  );
}

export default function StaticDetails({ result }) {
  if (!result) {
    return (
      <Card>
        <CardHeader title="Static analysis" icon={FileSearch} />
        <div className="p-5">
          <EmptyState
            icon={FileSearch}
            title="Static analysis was not performed"
            description="Re-run the analysis with mode=static or mode=both to collect PE metadata, entropy and DIE signatures."
          />
        </div>
      </Card>
    );
  }

  return (
    <div className="space-y-5">
      <div className="grid gap-5 lg:grid-cols-2">
        <CoverageCard result={result} />
        <ScoringCard result={result} />
      </div>

      <ParserCard result={result} />
      <ImportsCard result={result} />
      <DieCard result={result} />

      <Card>
        <CardHeader
          title="Analyzer ledger"
          subtitle={`Engine ${result.engine_version || 'unknown'} · schema ${result.schema_version || 'unknown'}`}
          icon={Layers3}
        />
        <div className="divide-y divide-white/[0.05]">
          {(result.analyzers || []).map((analyzer) => (
            <div
              key={analyzer.name}
              className="flex flex-wrap items-center justify-between gap-2 px-5 py-3"
            >
              <div className="flex items-center gap-2.5">
                <span className="font-mono text-[11px] text-slate-200">{analyzer.name}</span>
                {analyzer.required ? <Badge tone="muted">required</Badge> : null}
              </div>
              <div className="flex items-center gap-2">
                {analyzer.reason ? (
                  <span className="max-w-md truncate text-[10px] text-slate-500" title={analyzer.reason}>
                    {analyzer.reason}
                  </span>
                ) : null}
                <Badge tone={ANALYZER_TONE[analyzer.status] || 'muted'}>
                  {analyzer.status}
                </Badge>
              </div>
            </div>
          ))}
          {!result.analyzers?.length ? (
            <p className="px-5 py-6 text-center text-xs text-slate-500">
              No analyzer ledger was recorded.
            </p>
          ) : null}
        </div>
      </Card>

      {result.errors?.length ? (
        <Card>
          <CardHeader title="Static errors" icon={ShieldAlert} />
          <ul className="divide-y divide-white/[0.05]">
            {result.errors.map((error, index) => (
              <li key={index} className="px-5 py-3 text-[11px] text-slate-400">
                <span className="mr-2 font-mono text-[10px] text-rose-300">{error.module}</span>
                {error.message}
              </li>
            ))}
          </ul>
        </Card>
      ) : null}
    </div>
  );
}
