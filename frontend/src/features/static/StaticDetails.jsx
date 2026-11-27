/**
 * Structured Overview tab for a static analysis result.
 *
 * Renders the StaticResult (prop: result) and parent analysis record (prop: analysis) as a set
 * of clear, collapsible sections grouped by domain:
 *   1. File Information & Cryptographic Hashes
 *   2. Deterministic Scoring & Coverage
 *   3. Detections & Toolchain (DIE, YARA, capa)
 *   4. Digital Signature (Authenticode)
 *   5. File & Section Entropy
 *   6. PE Structure, Sections, Overlay & Resources
 *   7. Imported Libraries & Watchlist APIs (expandable per DLL)
 *   8. Strings & Network Indicators
 *   9. Analyzer Execution Ledger & Diagnostics
 *
 * Rules: nothing is computed or guessed here. Every verdict, score, finding, status and raw
 * field comes directly from the backend. All sample-derived strings (filenames, section names,
 * DLLs, APIs, URLs, strings) are rendered as plain text, never as HTML.
 */
import { useState } from 'react';
import {
  Activity,
  Binary,
  Braces,
  ChevronDown,
  ChevronRight,
  FileCode2,
  Fingerprint,
  Gauge,
  KeyRound,
  Layers3,
  Package,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Type,
} from 'lucide-react';
import { Badge, CopyButton, EmptyState } from '../../components/ui.jsx';
import {
  entropyTone,
  formatBytes,
  formatDateTime,
  formatDuration,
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

const COVERAGE_TONE = {
  complete: 'safe',
  partial: 'warn',
  insufficient: 'danger',
};

const AUTH_META = {
  signed_valid: { label: 'Signed & Valid', tone: 'safe' },
  signed_invalid_chain: { label: 'Invalid Chain / Digest', tone: 'danger' },
  signed_expired: { label: 'Expired Certificate', tone: 'warn' },
  verification_error: { label: 'Verification Error', tone: 'warn' },
  unsigned: { label: 'Unsigned Binary', tone: 'muted' },
};

function AccordionSection({
  title,
  subtitle,
  icon: Icon,
  badge,
  open,
  onToggle,
  children,
}) {
  return (
    <section className="card overflow-hidden">
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        className="flex w-full items-center justify-between gap-3 px-5 py-4 text-left transition hover:bg-white/[0.025]"
      >
        <div className="flex min-w-0 items-center gap-3">
          {Icon ? (
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-white/10 bg-white/[0.03] text-cyan-300">
              <Icon className="h-4 w-4" />
            </span>
          ) : null}
          <div className="min-w-0">
            <h3 className="truncate text-sm font-semibold text-slate-100">{title}</h3>
            {subtitle ? <p className="truncate text-xs text-slate-500">{subtitle}</p> : null}
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-2.5">
          {badge}
          <span className="flex h-7 w-7 items-center justify-center rounded-lg border border-white/[0.07] bg-white/[0.02] text-slate-400">
            {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
          </span>
        </div>
      </button>
      {open ? <div className="border-t border-white/[0.07] p-5">{children}</div> : null}
    </section>
  );
}

function Field({ label, value, mono = false, className = '' }) {
  return (
    <div className={`rounded-xl border border-white/[0.06] bg-white/[0.015] px-3.5 py-2.5 ${className}`}>
      <p className="text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-500">{label}</p>
      <p className={`mt-1 break-all text-xs text-slate-200 ${mono ? 'font-mono text-[11px]' : ''}`}>
        {value ?? '—'}
      </p>
    </div>
  );
}

function HashRow({ label, value }) {
  return (
    <div className="flex items-center gap-3 py-2">
      <span className="w-16 shrink-0 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
        {label}
      </span>
      <code className="min-w-0 flex-1 break-all font-mono text-[11px] text-slate-300">
        {value || '—'}
      </code>
      {value ? <CopyButton value={value} label={`Copy ${label}`} /> : null}
    </div>
  );
}

function FileAndHashesBody({ analysis, result }) {
  const hashes = result.hashes || analysis?.hashes || {};
  const pe = result.raw?.pe_structure;

  return (
    <div className="space-y-4">
      <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
        <Field label="File Name" value={analysis?.original_filename || '—'} mono />
        <Field
          label="File Size"
          value={
            analysis?.size != null
              ? `${formatBytes(analysis.size)} (${Number(analysis.size).toLocaleString()} bytes)`
              : '—'
          }
        />
        <Field
          label="Detected Type"
          value={
            pe
              ? `${pe.pe_format || result.file_type} · ${pe.is_dll ? 'Dynamic Library (DLL)' : 'Executable (EXE)'}`
              : result.file_type
          }
        />
        <Field label="Analysis ID" value={result.analysis_id} mono />
        <Field label="Uploaded" value={formatDateTime(analysis?.created_at)} />
        <Field label="Started" value={formatDateTime(result.started_at)} />
        <Field label="Completed" value={formatDateTime(result.completed_at)} />
        <Field label="Schema / Engine" value={`${result.engine_version || '—'} (v${result.schema_version || '—'})`} mono />
      </div>

      <div className="rounded-xl border border-white/[0.06] bg-slate-950/35 px-4 py-2">
        <p className="border-b border-white/[0.05] pb-2 pt-1 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
          Cryptographic Hashes
        </p>
        <div className="divide-y divide-white/[0.04]">
          <HashRow label="MD5" value={hashes.md5} />
          <HashRow label="SHA-1" value={hashes.sha1} />
          <HashRow label="SHA-256" value={hashes.sha256 || result.sample_id} />
        </div>
      </div>
    </div>
  );
}

function ScoringAndCoverageBody({ result }) {
  const coverage = result.coverage || {};
  const gaps = coverage.gaps || [];
  const scoring = result.scoring || {};
  const limits = scoring.thresholds || {};
  const score = Number(scoring.static_threat_score);

  const grouped = (() => {
    const map = new Map();
    for (const entry of scoring.breakdown || []) {
      if (entry.group === 'note') continue;
      map.set(entry.group, (map.get(entry.group) || 0) + Number(entry.counted || 0));
    }
    return [...map.entries()].sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]));
  })();
  const max = Math.max(1, ...grouped.map(([, value]) => Math.abs(value)));
  const notes = (scoring.breakdown || []).filter((e) => e.group === 'note');
  const covTone = COVERAGE_TONE[coverage.status] || 'muted';
  const covPalette = TONE[covTone];

  const scoreTone = !Number.isFinite(score)
    ? 'muted'
    : score >= (limits.malicious_leaning ?? Infinity)
      ? 'danger'
      : score >= (limits.suspicious ?? Infinity)
        ? 'warn'
        : 'safe';

  return (
    <div className="grid gap-5 lg:grid-cols-2">
      <div className="space-y-3 rounded-xl border border-white/[0.06] bg-white/[0.015] p-4">
        <div className="flex items-center justify-between gap-2">
          <p className="text-xs font-semibold text-slate-200">Deterministic Score</p>
          <Badge tone={scoring.score_status === 'final' ? 'safe' : 'warn'}>
            {titleCase(scoring.score_status || 'unknown')}
          </Badge>
        </div>

        <div className="flex items-end gap-3">
          <span className={`font-mono text-4xl font-semibold ${TONE[scoreTone].text}`}>
            {Number.isFinite(score) ? score : '—'}
          </span>
          <span className="pb-1 text-xs text-slate-500">/ 100</span>
          <div className="ml-auto text-right text-[10px] text-slate-500">
            <p>Malicious ≥ {limits.malicious_leaning ?? '—'}</p>
            <p>Suspicious ≥ {limits.suspicious ?? '—'}</p>
            <p>Policy: {scoring.config_version || 'unknown'}</p>
          </div>
        </div>

        <div className="space-y-2 pt-1">
          {grouped.length ? (
            grouped.map(([group, value]) => (
              <div key={group}>
                <div className="flex items-center justify-between text-[11px]">
                  <span className="font-mono text-slate-400">{group}</span>
                  <span className={`font-mono ${value < 0 ? 'text-emerald-300' : 'text-slate-300'}`}>
                    {value > 0 ? '+' : ''}
                    {value.toFixed(1)}
                  </span>
                </div>
                <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
                  <div
                    className={`h-full rounded-full ${value < 0 ? 'bg-emerald-400' : 'bg-amber-400'}`}
                    style={{ width: `${(Math.abs(value) / max) * 100}%` }}
                  />
                </div>
              </div>
            ))
          ) : (
            <p className="text-[11px] text-slate-500">No scoring contributions were recorded.</p>
          )}
        </div>

        {notes.map((n) => (
          <p key={n.text} className="rounded-lg border border-amber-400/25 bg-amber-400/5 px-3 py-2 text-[11px] text-amber-200">
            {n.text}
          </p>
        ))}
      </div>

      <div className="space-y-3 rounded-xl border border-white/[0.06] bg-white/[0.015] p-4">
        <div className="flex items-center justify-between gap-2">
          <p className="text-xs font-semibold text-slate-200">Analysis Coverage Gate</p>
          <Badge tone={covTone} dot>{titleCase(coverage.status || 'unknown')}</Badge>
        </div>

        <div className="flex items-start gap-3">
          <span className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${covPalette.bg} ${covPalette.border} ${covPalette.text}`}>
            {coverage.required_analyzers_complete ? <ShieldCheck className="h-4 w-4" /> : <ShieldAlert className="h-4 w-4" />}
          </span>
          <div>
            <p className="text-xs font-medium text-slate-200">
              {coverage.required_analyzers_complete ? 'All required analyzers completed' : 'Required analyzers incomplete'}
            </p>
            <p className="mt-0.5 text-[11px] text-slate-500">
              {coverage.required_analyzers_complete
                ? 'Required parsers and signature checks finished normally.'
                : 'A benign-leaning verdict is blocked whenever required coverage is incomplete.'}
            </p>
          </div>
        </div>

        {gaps.length ? (
          <div>
            <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
              Recorded gaps ({gaps.length})
            </p>
            <ul className="space-y-1.5">
              {gaps.map((gap) => (
                <li
                  key={gap}
                  className="break-words rounded-lg border border-amber-500/20 bg-amber-500/[0.06] px-3 py-2 font-mono text-[11px] text-amber-200/90"
                >
                  {gap}
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <p className="rounded-lg border border-emerald-500/20 bg-emerald-500/[0.06] px-3 py-2 text-[11px] text-emerald-200/80">
            No coverage gaps were recorded.
          </p>
        )}
      </div>
    </div>
  );
}

function DetectionsBody({ result }) {
  const analyzerMap = Object.fromEntries((result.analyzers || []).map((a) => [a.name, a]));
  const dieDetections = result.raw?.die?.detections || [];
  const dieFindings = (result.findings || []).filter((f) => f.module === 'die');
  const yaraFindings = (result.findings || []).filter((f) => f.module === 'yara');
  const capaFindings = (result.findings || []).filter((f) => f.module === 'capa');
  const dieRecord = analyzerMap.die;
  const yaraRecord = analyzerMap.yara;
  const capaRecord = analyzerMap.capa;

  return (
    <div className="space-y-5">
      {/* Detect It Easy */}
      <div className="rounded-xl border border-white/[0.06] bg-white/[0.015] p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h4 className="text-xs font-semibold text-slate-100">Detect It Easy (DIE)</h4>
            <p className="text-[11px] text-slate-500">
              Compiler, linker, toolchain, packer and protector identification
              {result.tool_versions?.die_engine ? ` · ${result.tool_versions.die_engine}` : ''}
            </p>
          </div>
          <Badge tone={ANALYZER_TONE[dieRecord?.status] || 'muted'} dot>
            {titleCase(dieRecord?.status || 'unknown')}
          </Badge>
        </div>

        {dieRecord?.reason ? (
          <p className="mt-3 rounded-lg border border-amber-500/20 bg-amber-500/[0.06] px-3 py-2 text-[11px] text-amber-200/90">
            {dieRecord.reason}
          </p>
        ) : null}

        {dieDetections.length ? (
          <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {dieDetections.map((det, idx) => {
              const isPacker = ['packer', 'protector', 'sfx', 'cryptor', 'joiner'].some((t) =>
                String(det.type || '').toLowerCase().includes(t),
              );
              return (
                <div
                  key={`${det.type}-${det.name}-${idx}`}
                  className={`rounded-lg border px-3 py-2.5 ${
                    isPacker
                      ? 'border-amber-500/25 bg-amber-500/[0.05]'
                      : 'border-white/[0.06] bg-slate-950/35'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <Badge tone={isPacker ? 'warn' : 'info'}>{titleCase(det.type || 'detection')}</Badge>
                    <span className="font-mono text-[10px] text-slate-500">{det.method || 'signature'}</span>
                  </div>
                  <p className="mt-1.5 text-xs font-medium text-slate-200">
                    {det.name} {det.version ? <span className="text-slate-400">({det.version})</span> : null}
                  </p>
                  {det.info || det.options ? (
                    <p className="mt-0.5 text-[10px] text-slate-500">
                      {[det.info, det.options].filter(Boolean).join(' · ')}
                    </p>
                  ) : null}
                </div>
              );
            })}
          </div>
        ) : dieFindings.length ? (
          <div className="mt-3 space-y-2">
            {dieFindings.map((f) => (
              <p key={f.finding_id} className="rounded-lg border border-white/[0.06] bg-slate-950/35 px-3 py-2 text-xs text-slate-300">
                {f.description}
              </p>
            ))}
          </div>
        ) : (
          <p className="mt-3 text-[11px] text-slate-500">
            {dieRecord?.status === 'success' ? 'No compiler or packer signatures matched.' : 'DIE detections are unavailable.'}
          </p>
        )}
      </div>

      {/* YARA */}
      <div className="rounded-xl border border-white/[0.06] bg-white/[0.015] p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h4 className="text-xs font-semibold text-slate-100">YARA Signatures</h4>
            <p className="text-[11px] text-slate-500">
              {result.raw?.yara?.rule_files != null
                ? `Scanned against ${result.raw.yara.rule_files} rule file(s)`
                : 'Pattern signature scan'}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Badge tone={yaraFindings.length ? 'danger' : 'muted'}>{yaraFindings.length} match(es)</Badge>
            <Badge tone={ANALYZER_TONE[yaraRecord?.status] || 'muted'} dot>
              {titleCase(yaraRecord?.status || 'unknown')}
            </Badge>
          </div>
        </div>

        {yaraRecord?.reason ? (
          <p className="mt-3 rounded-lg border border-amber-500/20 bg-amber-500/[0.06] px-3 py-2 text-[11px] text-amber-200/90">
            {yaraRecord.reason}
          </p>
        ) : null}

        {yaraFindings.length ? (
          <div className="mt-3 space-y-2">
            {yaraFindings.map((f) => (
              <div key={f.finding_id} className="rounded-lg border border-rose-500/20 bg-rose-500/[0.04] px-3 py-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs font-medium text-slate-100">{f.description}</p>
                  {f.mitre_technique ? <Badge tone="violet">{f.mitre_technique}</Badge> : null}
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {(f.evidence || []).map((ev, i) => (
                    <span key={i} className="rounded border border-white/[0.08] bg-slate-950/50 px-2 py-0.5 font-mono text-[10px] text-slate-400">
                      {ev.type}: {ev.value}{ev.detail ? ` (${ev.detail})` : ''}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <p className="mt-3 rounded-lg border border-emerald-500/20 bg-emerald-500/[0.05] px-3 py-2 text-[11px] text-emerald-200/80">
            {yaraRecord?.status === 'success' ? 'No YARA rules matched this sample.' : 'YARA results unavailable.'}
          </p>
        )}
      </div>

      {/* capa */}
      <div className="rounded-xl border border-white/[0.06] bg-white/[0.015] p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h4 className="text-xs font-semibold text-slate-100">capa Capabilities</h4>
            <p className="text-[11px] text-slate-500">
              Behavioral capability extraction{result.tool_versions?.capa_engine ? ` · ${result.tool_versions.capa_engine}` : ''}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Badge tone={capaFindings.length ? 'info' : 'muted'}>{capaFindings.length} capability(ies)</Badge>
            <Badge tone={ANALYZER_TONE[capaRecord?.status] || 'muted'} dot>
              {titleCase(capaRecord?.status || 'unknown')}
            </Badge>
          </div>
        </div>

        {capaRecord?.reason ? (
          <p className="mt-3 rounded-lg border border-amber-500/20 bg-amber-500/[0.06] px-3 py-2 text-[11px] text-amber-200/90">
            {capaRecord.reason}
          </p>
        ) : null}

        {capaFindings.length ? (
          <div className="mt-3 grid gap-2 sm:grid-cols-2">
            {capaFindings.map((f) => {
              const ns = f.evidence?.find((e) => e.type === 'rule_name')?.detail;
              const mbc = f.evidence?.filter((e) => e.type === 'mbc_id').map((e) => e.value) || [];
              return (
                <div key={f.finding_id} className="rounded-lg border border-white/[0.06] bg-slate-950/35 px-3 py-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <p className="text-xs font-medium text-slate-200">{f.description.replace(/^capa:\s*/, '')}</p>
                    {f.mitre_technique ? <Badge tone="violet">{f.mitre_technique}</Badge> : null}
                  </div>
                  <div className="mt-1 flex flex-wrap gap-2 text-[10px] text-slate-500">
                    {ns ? <span className="font-mono">{ns}</span> : null}
                    {mbc.length ? <span className="font-mono text-cyan-300/80">MBC: {mbc.join(', ')}</span> : null}
                  </div>
                </div>
              );
            })}
          </div>
        ) : !capaRecord?.reason ? (
          <p className="mt-3 text-[11px] text-slate-500">No capabilities reported.</p>
        ) : null}
      </div>
    </div>
  );
}

function AuthenticodeBody({ result }) {
  const auth = result.raw?.authenticode;
  const record = (result.analyzers || []).find((a) => a.name === 'authenticode');
  const meta = AUTH_META[auth?.state] || { label: titleCase(auth?.state || record?.status || 'unknown'), tone: ANALYZER_TONE[record?.status] || 'muted' };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/[0.06] bg-white/[0.015] p-4">
        <div>
          <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">Verification Result</p>
          <p className={`mt-1 text-base font-semibold ${TONE[meta.tone].text}`}>{meta.label}</p>
          <p className="mt-0.5 text-[11px] text-slate-400">
            {auth?.detail || record?.reason || 'No signature verification details recorded.'}
          </p>
        </div>
        <Badge tone={meta.tone} dot>{meta.label}</Badge>
      </div>

      {auth?.signer_subject || auth?.signer_issuer || auth?.valid_to ? (
        <div className="grid gap-2.5 sm:grid-cols-2">
          <Field label="Signer Subject" value={auth.signer_subject} mono className="sm:col-span-2" />
          <Field label="Issuer" value={auth.signer_issuer} mono className="sm:col-span-2" />
          <Field label="Valid From" value={formatDateTime(auth.valid_from)} />
          <Field label="Valid Until" value={formatDateTime(auth.valid_to)} />
        </div>
      ) : null}

      <p className="text-[11px] text-slate-500">
        Note: A valid Authenticode signature verifies file integrity since signing and certificate trust chaining; it is a mitigating signal, not proof that the publisher or software is benign.
      </p>
    </div>
  );
}

function EntropyBody({ result }) {
  const pe = result.raw?.pe_structure;
  const sections = pe?.sections || [];
  const fileEntropy = typeof pe?.file_entropy === 'number' ? pe.file_entropy : null;
  const overlay = pe?.overlay;

  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="rounded-xl border border-white/[0.06] bg-white/[0.015] p-4">
          <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">Overall File Entropy</p>
          <div className="mt-2 flex items-baseline gap-2">
            <span className={`font-mono text-3xl font-semibold ${fileEntropy !== null ? TONE[entropyTone(fileEntropy)].text : 'text-slate-400'}`}>
              {fileEntropy !== null ? fileEntropy.toFixed(4) : '—'}
            </span>
            <span className="text-xs text-slate-500">/ 8.0000</span>
          </div>
          {fileEntropy !== null ? (
            <div className="mt-3 h-2 w-full overflow-hidden rounded-full bg-white/[0.06]">
              <div
                className={`h-full rounded-full ${TONE[entropyTone(fileEntropy)].solid}`}
                style={{ width: `${Math.min(100, (fileEntropy / 8) * 100)}%` }}
              />
            </div>
          ) : null}
          <p className="mt-2 text-[11px] text-slate-500">
            0–6.0: plain text/code · 6.0–7.2: compressed/structured · 7.2–8.0: likely encrypted or packed (including compressed resources/installers).
          </p>
        </div>

        <div className="rounded-xl border border-white/[0.06] bg-white/[0.015] p-4">
          <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">Overlay Entropy</p>
          {overlay ? (
            <>
              <div className="mt-2 flex items-baseline gap-2">
                <span className={`font-mono text-3xl font-semibold ${TONE[entropyTone(overlay.entropy)].text}`}>
                  {Number(overlay.entropy).toFixed(4)}
                </span>
                <span className="text-xs text-slate-500">/ 8.0000</span>
              </div>
              <p className="mt-2 text-xs text-slate-300">
                {formatBytes(overlay.size)} ({Number(overlay.size).toLocaleString()} bytes) appended at offset <code className="font-mono">{overlay.offset}</code>
              </p>
            </>
          ) : (
            <p className="mt-3 text-xs text-slate-500">No trailing overlay data detected past PE sections.</p>
          )}
        </div>
      </div>

      {sections.length ? (
        <div className="rounded-xl border border-white/[0.06] bg-white/[0.015] p-4">
          <p className="mb-3 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
            Per-Section Shannon Entropy
          </p>
          <div className="space-y-2.5">
            {sections.map((sec, idx) => {
              const tone = entropyTone(sec.entropy);
              return (
                <div key={`${sec.name}-${idx}`} className="flex items-center gap-3">
                  <span className="w-24 shrink-0 truncate font-mono text-xs text-slate-200">{sec.name}</span>
                  <div className="h-2 flex-1 overflow-hidden rounded-full bg-white/[0.06]">
                    <div
                      className={`h-full rounded-full ${TONE[tone].solid}`}
                      style={{ width: `${Math.min(100, (Number(sec.entropy) / 8) * 100)}%` }}
                    />
                  </div>
                  <span className={`w-14 shrink-0 text-right font-mono text-xs ${TONE[tone].text}`}>
                    {Number(sec.entropy).toFixed(2)}
                  </span>
                  <span className="w-20 shrink-0 text-right font-mono text-[10px] text-slate-500">
                    {formatBytes(sec.raw_size)}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      ) : null}
    </div>
  );
}

function PeStructureBody({ result }) {
  const pe = result.raw?.pe_structure;
  const record = (result.analyzers || []).find((a) => a.name === 'pe_structure');
  if (!pe) {
    return (
      <EmptyState
        icon={Binary}
        title="PE parsing did not complete"
        description={record?.reason || 'No PE header metadata is available for this result.'}
      />
    );
  }

  const sections = pe.sections || [];
  const resources = pe.resources || [];
  const overlay = pe.overlay;
  const warnings = pe.parser_warnings || [];

  return (
    <div className="space-y-4">
      <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
        <Field label="PE Format" value={pe.pe_format || 'PE'} />
        <Field label="Image Kind" value={pe.is_dll ? 'DLL' : 'EXE'} />
        <Field label="Machine" value={pe.machine} />
        <Field label="Subsystem" value={pe.subsystem} />
        <Field label="Compile Timestamp" value={formatDateTime(pe.compile_timestamp)} />
        <Field label="Entry Point RVA" value={pe.entrypoint_rva} mono />
        <Field label="Image Base" value={pe.image_base} mono />
        <Field label=".NET Assembly" value={pe.is_dotnet ? 'Yes' : 'No'} />
      </div>

      {sections.length ? (
        <div className="overflow-hidden rounded-xl border border-white/[0.06]">
          <div className="flex items-center justify-between border-b border-white/[0.06] bg-white/[0.02] px-3.5 py-2">
            <span className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
              Sections ({sections.length})
            </span>
            <span className="text-[10px] text-slate-500">R = Read · W = Write · X = Execute</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-xs">
              <thead>
                <tr className="border-b border-white/[0.06] text-[10px] uppercase tracking-wide text-slate-500">
                  <th className="px-3.5 py-2 font-medium">Section</th>
                  <th className="px-3.5 py-2 font-medium">Virtual Addr</th>
                  <th className="px-3.5 py-2 text-right font-medium">Virtual Size</th>
                  <th className="px-3.5 py-2 text-right font-medium">Raw Size</th>
                  <th className="px-3.5 py-2 font-medium">Entropy</th>
                  <th className="px-3.5 py-2 font-medium">Permissions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.04]">
                {sections.map((section, idx) => {
                  const tone = entropyTone(section.entropy);
                  const rwx = section.writable && section.executable;
                  return (
                    <tr key={`${section.name}-${idx}`} className="text-slate-300">
                      <td className="max-w-[180px] truncate px-3.5 py-2 font-mono text-slate-100">{section.name}</td>
                      <td className="px-3.5 py-2 font-mono text-slate-400">{section.virtual_address}</td>
                      <td className="px-3.5 py-2 text-right font-mono text-slate-400">{formatBytes(section.virtual_size)}</td>
                      <td className="px-3.5 py-2 text-right font-mono text-slate-400">{formatBytes(section.raw_size)}</td>
                      <td className="px-3.5 py-2">
                        <span className={`font-mono ${TONE[tone].text}`}>{Number(section.entropy).toFixed(2)}</span>
                      </td>
                      <td className="px-3.5 py-2">
                        <div className="flex flex-wrap gap-1">
                          {section.readable ? <Badge tone="muted">R</Badge> : null}
                          {section.writable ? <Badge tone={rwx ? 'danger' : 'warn'}>W</Badge> : null}
                          {section.executable ? <Badge tone={rwx ? 'danger' : 'info'}>X</Badge> : null}
                          {!section.readable && !section.writable && !section.executable ? <span className="text-slate-600">—</span> : null}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {resources.length || overlay ? (
        <div className="grid gap-3 lg:grid-cols-2">
          <div className="rounded-xl border border-white/[0.06] bg-white/[0.015] p-4">
            <p className="mb-2 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
              PE Resources
            </p>
            {resources.length ? (
              <div className="flex flex-wrap gap-1.5">
                {resources.map((res, i) => (
                  <span key={`${res.type}-${i}`} className="rounded-lg border border-white/[0.07] bg-slate-950/40 px-2.5 py-1 font-mono text-[11px] text-slate-300">
                    {res.type}: <span className="text-cyan-300">{res.count}</span>
                  </span>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-500">No resource directory entries.</p>
            )}
          </div>

          <div className="rounded-xl border border-white/[0.06] bg-white/[0.015] p-4">
            <p className="mb-2 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
              Overlay Data
            </p>
            {overlay ? (
              <p className="text-xs text-slate-300">
                <span className="font-mono text-amber-300">{formatBytes(overlay.size)}</span> ({Number(overlay.size).toLocaleString()} bytes) at <code className="font-mono">{overlay.offset}</code> · entropy <span className="font-mono">{Number(overlay.entropy).toFixed(2)}</span>
              </p>
            ) : (
              <p className="text-xs text-slate-500">No overlay data appended after PE sections.</p>
            )}
          </div>
        </div>
      ) : null}

      {warnings.length ? (
        <div className="rounded-xl border border-amber-500/20 bg-amber-500/[0.05] p-3.5">
          <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-amber-300">
            PE Parser Warnings ({warnings.length})
          </p>
          <ul className="space-y-1 font-mono text-[11px] text-amber-200/80">
            {warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

function ImportsBody({ result }) {
  const imp = result.raw?.import_analysis;
  const [expandedDll, setExpandedDll] = useState(null);
  if (!imp) {
    return <p className="text-xs text-slate-500">No import table data recorded.</p>;
  }

  const dlls = [...(imp.imports || [])].sort((a, b) => (b.count || 0) - (a.count || 0));
  const suspicious = imp.suspicious_imports || [];

  return (
    <div className="space-y-4">
      {suspicious.length ? (
        <div className="rounded-xl border border-rose-500/25 bg-rose-500/[0.06] p-4">
          <p className="mb-2 text-[10px] font-semibold uppercase tracking-[0.16em] text-rose-300">
            Watchlist / High-Signal APIs ({suspicious.length})
          </p>
          <div className="flex flex-wrap gap-1.5">
            {suspicious.map((name) => (
              <span key={name} className="rounded-md border border-rose-500/30 bg-slate-950/60 px-2 py-1 font-mono text-[11px] text-rose-200">
                {name}
              </span>
            ))}
          </div>
        </div>
      ) : (
        <p className="rounded-lg border border-emerald-500/20 bg-emerald-500/[0.06] px-3.5 py-2.5 text-xs text-emerald-200/80">
          No static imports matched the high-signal API watchlist.
        </p>
      )}

      {dlls.length ? (
        <div className="space-y-2">
          <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
            Imported Libraries ({dlls.length})
          </p>
          <div className="space-y-1.5">
            {dlls.map((entry) => {
              const isOpen = expandedDll === entry.dll;
              const funcs = entry.functions || [];
              return (
                <div key={entry.dll} className="overflow-hidden rounded-xl border border-white/[0.06] bg-white/[0.015]">
                  <button
                    type="button"
                    onClick={() => setExpandedDll(isOpen ? null : entry.dll)}
                    className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left transition hover:bg-white/[0.03]"
                  >
                    <span className="truncate font-mono text-xs text-slate-200">{entry.dll}</span>
                    <div className="flex items-center gap-2">
                      <Badge tone="muted">{entry.count} fn</Badge>
                      {funcs.length ? (
                        isOpen ? <ChevronDown className="h-3.5 w-3.5 text-slate-500" /> : <ChevronRight className="h-3.5 w-3.5 text-slate-500" />
                      ) : null}
                    </div>
                  </button>
                  {isOpen && funcs.length ? (
                    <div className="border-t border-white/[0.05] bg-slate-950/40 px-3.5 py-2.5">
                      <div className="flex flex-wrap gap-1.5">
                        {funcs.map((fn, idx) => (
                          <span key={`${fn}-${idx}`} className="rounded border border-white/[0.07] bg-white/[0.02] px-2 py-0.5 font-mono text-[10px] text-slate-300">
                            {fn}
                          </span>
                        ))}
                        {entry.count > funcs.length ? (
                          <span className="px-1.5 py-0.5 text-[10px] text-slate-500">
                            +{entry.count - funcs.length} more
                          </span>
                        ) : null}
                      </div>
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        </div>
      ) : null}
    </div>
  );
}

function StringsBody({ result }) {
  const str = result.raw?.strings;
  const record = (result.analyzers || []).find((a) => a.name === 'strings');
  if (!str) {
    return <p className="text-xs text-slate-500">No string extraction data recorded.</p>;
  }

  const urls = str.urls || [];
  const ips = str.ipv4 || [];
  const sample = str.sample || [];

  return (
    <div className="space-y-4">
      <div className="grid gap-2.5 sm:grid-cols-4">
        <Field label="Unique Strings" value={Number(str.string_count || 0).toLocaleString()} />
        <Field label="Extraction Status" value={str.truncated ? 'Capped (partial)' : 'Complete'} />
        <Field label="Embedded URLs" value={str.url_count ?? urls.length} />
        <Field label="Public IPv4s" value={str.ipv4_count ?? ips.length} />
      </div>

      {record?.reason ? (
        <p className="rounded-lg border border-amber-500/20 bg-amber-500/[0.06] px-3 py-2 text-[11px] text-amber-200/90">
          {record.reason}
        </p>
      ) : null}

      {urls.length ? (
        <div>
          <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
            Extracted URLs ({urls.length})
          </p>
          <div className="max-h-44 space-y-1 overflow-y-auto rounded-xl border border-white/[0.06] bg-slate-950/40 p-3 font-mono text-[11px] text-cyan-200">
            {urls.map((u, idx) => (
              <div key={idx} className="break-all">{u}</div>
            ))}
          </div>
        </div>
      ) : null}

      {ips.length ? (
        <div>
          <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
            Public IPv4 Addresses ({ips.length})
          </p>
          <div className="flex flex-wrap gap-1.5">
            {ips.map((ip) => (
              <span key={ip} className="rounded-md border border-amber-500/25 bg-amber-500/[0.07] px-2 py-1 font-mono text-[11px] text-amber-200">
                {ip}
              </span>
            ))}
          </div>
        </div>
      ) : null}

      {sample.length ? (
        <div>
          <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
            Sample Extracted Strings (first {sample.length})
          </p>
          <div className="max-h-52 overflow-y-auto rounded-xl border border-white/[0.06] bg-slate-950/40 p-3 font-mono text-[11px] leading-relaxed text-slate-400">
            {sample.map((s, idx) => (
              <div key={idx} className="truncate">{s}</div>
            ))}
          </div>
        </div>
      ) : null}
    </div>
  );
}

function LedgerBody({ result }) {
  const analyzers = result.analyzers || [];
  const errors = result.errors || [];

  return (
    <div className="space-y-4">
      {analyzers.length ? (
        <div className="overflow-hidden rounded-xl border border-white/[0.06]">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-xs">
              <thead>
                <tr className="border-b border-white/[0.06] bg-white/[0.02] text-[10px] uppercase tracking-wide text-slate-500">
                  <th className="px-3.5 py-2.5 font-medium">Analyzer</th>
                  <th className="px-3.5 py-2 font-medium">Status</th>
                  <th className="px-3.5 py-2 text-right font-medium">Duration</th>
                  <th className="px-3.5 py-2 text-right font-medium">Detections</th>
                  <th className="px-3.5 py-2 font-medium">Notes / Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.05]">
                {analyzers.map((a) => (
                  <tr key={a.name} className="align-top">
                    <td className="whitespace-nowrap px-3.5 py-2.5">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-slate-200">{a.name}</span>
                        {a.required ? <Badge tone="muted">required</Badge> : null}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3.5 py-2.5">
                      <Badge tone={ANALYZER_TONE[a.status] || 'muted'} dot>{a.status}</Badge>
                    </td>
                    <td className="whitespace-nowrap px-3.5 py-2.5 text-right font-mono text-slate-400">
                      {a.duration_ms != null ? formatDuration(a.duration_ms) : '—'}
                    </td>
                    <td className="whitespace-nowrap px-3.5 py-2.5 text-right font-mono text-slate-400">
                      {a.detections_count ?? '—'}
                    </td>
                    <td className="px-3.5 py-2.5 text-[11px] text-slate-400">
                      {a.reason || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <p className="text-xs text-slate-500">No analyzer ledger was recorded.</p>
      )}

      {errors.length ? (
        <div className="rounded-xl border border-rose-500/25 bg-rose-500/[0.06] p-4">
          <p className="mb-2 text-[10px] font-semibold uppercase tracking-[0.16em] text-rose-300">
            Recorded Diagnostics ({errors.length})
          </p>
          <ul className="space-y-1.5 text-xs text-slate-300">
            {errors.map((err, i) => (
              <li key={i} className="break-words">
                <span className="mr-2 font-mono text-[11px] text-rose-300">{err.module}:</span>
                {err.message}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

const SECTION_KEYS = [
  'file',
  'scoring',
  'detections',
  'authenticode',
  'entropy',
  'structure',
  'imports',
  'strings',
  'ledger',
];

export default function StaticDetails({ analysis, result }) {
  const analyzers = result?.analyzers || [];
  const hasDiagnostics = analyzers.some((a) => a.status !== 'success' && a.status !== 'skipped') || (result?.errors?.length ?? 0) > 0;
  const hasSuspiciousImports = (result?.raw?.import_analysis?.suspicious_imports?.length ?? 0) > 0;
  const hasStringIocs = (result?.raw?.strings?.urls?.length ?? 0) > 0 || (result?.raw?.strings?.ipv4?.length ?? 0) > 0;

  const [openMap, setOpenMap] = useState({
    file: true,
    scoring: true,
    detections: true,
    authenticode: true,
    entropy: true,
    structure: true,
    imports: hasSuspiciousImports,
    strings: hasStringIocs,
    ledger: hasDiagnostics,
  });

  if (!result) {
    return (
      <div className="card p-5">
        <EmptyState
          icon={FileCode2}
          title="Static analysis was not performed"
          description="Re-run the analysis with mode=static to collect PE metadata, entropy, Authenticode and signatures."
        />
      </div>
    );
  }

  const toggle = (key) => setOpenMap((prev) => ({ ...prev, [key]: !prev[key] }));
  const setAll = (val) => setOpenMap(Object.fromEntries(SECTION_KEYS.map((k) => [k, val])));

  const pe = result.raw?.pe_structure;
  const imp = result.raw?.import_analysis;
  const str = result.raw?.strings;
  const auth = result.raw?.authenticode;
  const coverage = result.coverage || {};
  const authMeta = AUTH_META[auth?.state] || { label: 'Unknown', tone: 'muted' };
  const detCount = (result.findings || []).filter((f) => ['yara', 'capa', 'die'].includes(f.module)).length;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-slate-400">
          Structured breakdown of deterministic static analyzers. Expand or collapse any section below.
        </p>
        <div className="flex items-center gap-2">
          <button type="button" onClick={() => setAll(true)} className="btn-ghost !px-3 !py-1.5 text-xs">
            Expand all
          </button>
          <button type="button" onClick={() => setAll(false)} className="btn-ghost !px-3 !py-1.5 text-xs">
            Collapse all
          </button>
        </div>
      </div>

      <AccordionSection
        title="File Information & Hash Values"
        subtitle={analysis?.original_filename || result.sample_id}
        icon={Fingerprint}
        badge={<Badge tone="info">{pe?.pe_format || result.file_type}</Badge>}
        open={openMap.file}
        onToggle={() => toggle('file')}
      >
        <FileAndHashesBody analysis={analysis} result={result} />
      </AccordionSection>

      <AccordionSection
        title="Deterministic Scoring & Coverage"
        subtitle={`Score ${result.scoring?.static_threat_score ?? '—'}/100 · Coverage ${coverage.status || 'unknown'}`}
        icon={Gauge}
        badge={
          <Badge tone={COVERAGE_TONE[coverage.status] || 'muted'} dot>
            {titleCase(coverage.status || 'unknown')}
          </Badge>
        }
        open={openMap.scoring}
        onToggle={() => toggle('scoring')}
      >
        <ScoringAndCoverageBody result={result} />
      </AccordionSection>

      <AccordionSection
        title="Detections & Toolchain (DIE · YARA · capa)"
        subtitle="Compiler/packer identification, YARA signatures and capability analysis"
        icon={ScanSearch}
        badge={<Badge tone={detCount ? 'info' : 'muted'}>{detCount} finding(s)</Badge>}
        open={openMap.detections}
        onToggle={() => toggle('detections')}
      >
        <DetectionsBody result={result} />
      </AccordionSection>

      <AccordionSection
        title="Digital Signature (Authenticode)"
        subtitle={auth?.signer_subject || auth?.detail || 'PE Authenticode verification'}
        icon={KeyRound}
        badge={<Badge tone={authMeta.tone} dot>{authMeta.label}</Badge>}
        open={openMap.authenticode}
        onToggle={() => toggle('authenticode')}
      >
        <AuthenticodeBody result={result} />
      </AccordionSection>

      <AccordionSection
        title="File & Section Entropy"
        subtitle="Shannon entropy across the full file, overlay and PE sections (0–8 scale)"
        icon={Activity}
        badge={
          typeof pe?.file_entropy === 'number' ? (
            <Badge tone={entropyTone(pe.file_entropy)}>{pe.file_entropy.toFixed(2)} / 8.00</Badge>
          ) : null
        }
        open={openMap.entropy}
        onToggle={() => toggle('entropy')}
      >
        <EntropyBody result={result} />
      </AccordionSection>

      <AccordionSection
        title="PE Header, Sections, Overlay & Resources"
        subtitle={pe ? `${pe.section_count ?? 0} sections · ${pe.machine || ''} · ${pe.subsystem || ''}` : 'PE structural metadata'}
        icon={Package}
        badge={pe?.overlay ? <Badge tone="warn">Overlay {formatBytes(pe.overlay.size)}</Badge> : null}
        open={openMap.structure}
        onToggle={() => toggle('structure')}
      >
        <PeStructureBody result={result} />
      </AccordionSection>

      <AccordionSection
        title="Imports & API Analysis"
        subtitle={imp ? `${imp.dll_count ?? 0} DLLs · ${imp.total_functions ?? '—'} functions` : 'Static import table'}
        icon={Braces}
        badge={
          <Badge tone={imp?.suspicious_imports?.length ? 'warn' : 'safe'}>
            {imp?.suspicious_imports?.length ?? 0} watchlist hit(s)
          </Badge>
        }
        open={openMap.imports}
        onToggle={() => toggle('imports')}
      >
        <ImportsBody result={result} />
      </AccordionSection>

      <AccordionSection
        title="Strings & Network Indicators"
        subtitle={str ? `${Number(str.string_count || 0).toLocaleString()} unique printable strings` : 'ASCII & UTF-16LE strings'}
        icon={Type}
        badge={
          str ? (
            <Badge tone={(str.urls?.length || str.ipv4?.length) ? 'warn' : 'muted'}>
              {(str.urls?.length || 0) + (str.ipv4?.length || 0)} IOC(s)
            </Badge>
          ) : null
        }
        open={openMap.strings}
        onToggle={() => toggle('strings')}
      >
        <StringsBody result={result} />
      </AccordionSection>

      <AccordionSection
        title="Analyzer Execution Ledger"
        subtitle={`Engine ${result.engine_version || 'unknown'} · ${analyzers.length} analyzer(s)`}
        icon={Layers3}
        badge={
          <Badge tone={hasDiagnostics ? 'warn' : 'safe'} dot>
            {hasDiagnostics ? 'Attention needed' : 'All healthy'}
          </Badge>
        }
        open={openMap.ledger}
        onToggle={() => toggle('ledger')}
      >
        <LedgerBody result={result} />
      </AccordionSection>
    </div>
  );
}
