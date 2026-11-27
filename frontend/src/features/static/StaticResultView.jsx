/**
 * Result page for a finished static analysis (the sample was inspected without being run).
 *
 * Opened by AnalysisResultView with the analysis object (prop: analysis), whose static_result
 * field holds the backend's StaticResult. Top: a verdict banner with the score gauge, quick
 * sample metrics (format, size, overall entropy, signature state, coverage), and status badges.
 * Below: tabs for Overview (the structured collapsible breakdown in StaticDetails, default),
 * Findings (the searchable normalized findings list next to SampleMetadata), Report (narrative,
 * evidence graph and recommendations), and Raw (full JSON download).
 *
 * Rules: the verdict, score and coverage come from the backend exactly as returned. No
 * detection or scoring logic runs in the browser, and this page never shows or mixes in any
 * dynamic result. A provisional score or partial coverage is shown as such, never hidden.
 */
import { useState } from 'react';
import { Braces, FileText, LayoutList, ListChecks } from 'lucide-react';
import { Badge, Card, EmptyState, ScoreGauge, Tabs } from '../../components/ui.jsx';
import FindingsPanel from '../findings/FindingsPanel.jsx';
import StaticDetails from './StaticDetails.jsx';
import ReportPanel from '../report/ReportPanel.jsx';
import SampleMetadata from '../analysis/components/SampleMetadata.jsx';
import JsonViewer from '../../components/JsonViewer.jsx';
import { entropyTone, formatBytes, resolveVerdict, titleCase, TONE } from '../../lib/format.js';

const AUTH_LABEL = {
  signed_valid: { label: 'Signed (Valid)', tone: 'safe' },
  signed_invalid_chain: { label: 'Invalid Signature', tone: 'danger' },
  signed_expired: { label: 'Expired Signature', tone: 'warn' },
  verification_error: { label: 'Verification Error', tone: 'warn' },
  unsigned: { label: 'Unsigned', tone: 'muted' },
};

function QuickStat({ label, value, tone = 'muted', sub }) {
  const palette = TONE[tone] || TONE.muted;
  return (
    <div className="rounded-xl border border-white/[0.06] bg-slate-950/40 px-3.5 py-2.5">
      <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">{label}</p>
      <p className={`mt-1 truncate text-sm font-semibold ${tone === 'muted' ? 'text-slate-200' : palette.softText}`}>
        {value}
      </p>
      {sub ? <p className="mt-0.5 truncate text-[10px] text-slate-500">{sub}</p> : null}
    </div>
  );
}

export default function StaticResultView({ analysis }) {
  const [tab, setTab] = useState('overview');
  const result = analysis.static_result;
  const verdict = resolveVerdict(analysis);
  const tone = TONE[verdict?.tone || 'muted'];
  const coverage = result.coverage || {};
  const peRaw = result.raw?.pe_structure;
  const authRaw = result.raw?.authenticode;
  const impRaw = result.raw?.import_analysis;
  const strRaw = result.raw?.strings;

  const fileEntropy = typeof peRaw?.file_entropy === 'number' ? peRaw.file_entropy : null;
  const authMeta = AUTH_LABEL[authRaw?.state] || { label: authRaw?.state ? titleCase(authRaw.state) : 'Unknown', tone: 'muted' };
  const analyzers = result.analyzers || [];
  const okCount = analyzers.filter((a) => a.status === 'success').length;
  const gapCount = (coverage.gaps || []).length;

  return (
    <div className="space-y-6">
      <Card className={`overflow-hidden border ${tone.border}`}>
        <div className={`bg-gradient-to-r ${tone.gradient} p-6`}>
          <div className="flex flex-wrap items-center gap-6">
            <ScoreGauge score={verdict?.score} status={verdict?.key} />
            <div className="min-w-0 flex-1">
              <p className="text-[11px] font-semibold uppercase tracking-[0.16em] text-slate-400">Static verdict</p>
              <h1 className={`mt-1 text-3xl font-semibold tracking-tight ${tone.text}`}>{verdict?.label}</h1>
              <p className="mt-1 max-w-2xl text-sm text-slate-300">{verdict?.description}</p>
              <div className="mt-3 flex flex-wrap gap-2">
                <Badge tone="info">{peRaw?.pe_format || analysis.file_type}</Badge>
                <Badge tone={coverage.status === 'complete' ? 'safe' : 'warn'} dot>
                  coverage {coverage.status || 'unknown'}
                </Badge>
                {result.scoring?.score_status ? <Badge tone="muted">score {result.scoring.score_status}</Badge> : null}
                <Badge tone="muted">{analysis.original_filename}</Badge>
              </div>
            </div>
          </div>

          <div className="mt-5 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
            <QuickStat
              label="File & Format"
              value={formatBytes(analysis.size)}
              sub={peRaw ? `${peRaw.pe_format || analysis.file_type} · ${peRaw.is_dll ? 'DLL' : 'EXE'} · ${peRaw.machine || ''}` : analysis.file_type}
              tone="info"
            />
            <QuickStat
              label="File Entropy"
              value={fileEntropy !== null ? `${fileEntropy.toFixed(2)} / 8.00` : '—'}
              sub={
                fileEntropy === null
                  ? 'Not recorded'
                  : fileEntropy >= 7.2
                    ? 'High (packed / compressed)'
                    : fileEntropy >= 6.0
                      ? 'Moderate'
                      : 'Low / normal'
              }
              tone={fileEntropy !== null ? entropyTone(fileEntropy) : 'muted'}
            />
            <QuickStat
              label="Authenticode"
              value={authMeta.label}
              sub={authRaw?.signer_subject || authRaw?.detail || 'PE signature check'}
              tone={authMeta.tone}
            />
            <QuickStat
              label="Imports & Strings"
              value={impRaw ? `${impRaw.dll_count ?? 0} DLLs · ${impRaw.suspicious_imports?.length ?? 0} hits` : '—'}
              sub={strRaw ? `${Number(strRaw.string_count || 0).toLocaleString()} strings extracted` : 'No string stats'}
              tone={impRaw?.suspicious_imports?.length ? 'warn' : 'muted'}
            />
            <QuickStat
              label="Analyzers"
              value={`${okCount} / ${analyzers.length} ok`}
              sub={gapCount ? `${gapCount} coverage gap${gapCount === 1 ? '' : 's'}` : 'No gaps recorded'}
              tone={gapCount ? 'warn' : 'safe'}
            />
          </div>
        </div>
      </Card>

      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { id: 'overview', label: 'Overview', icon: LayoutList },
          { id: 'findings', label: 'Findings', icon: ListChecks, count: result.findings?.length ?? 0 },
          { id: 'report', label: 'Report', icon: FileText },
          { id: 'raw', label: 'Raw', icon: Braces },
        ]}
      />

      {tab === 'overview' ? <StaticDetails analysis={analysis} result={result} /> : null}
      {tab === 'findings' ? (
        <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_420px]">
          <FindingsPanel staticResult={result} />
          <SampleMetadata analysis={analysis} />
        </div>
      ) : null}
      {tab === 'report' ? (
        analysis.report ? (
          <ReportPanel report={analysis.report} />
        ) : (
          <EmptyState icon={FileText} title="No report" description="No report was generated for this analysis." />
        )
      ) : null}
      {tab === 'raw' ? <JsonViewer title="Static result" data={result} filename={`static-${analysis.analysis_id}.json`} /> : null}
    </div>
  );
}
