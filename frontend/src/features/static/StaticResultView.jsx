/**
 * Result page for a finished static analysis (the sample was inspected without being run).
 *
 * Opened by AnalysisResultView with the analysis object (prop: analysis), whose static_result
 * field holds the backend's StaticResult. Top: a verdict banner with the score gauge, file type,
 * coverage status, score status (final or provisional) and file name. Below: tabs for Findings
 * (FindingsPanel next to SampleMetadata), Details (StaticDetails), Report (ReportPanel, or "No
 * report" when none exists) and Raw (the full result as downloadable JSON).
 *
 * Rules: the verdict, score and coverage come from the backend exactly as returned. No
 * detection or scoring logic runs in the browser, and this page never shows or mixes in any
 * dynamic result. A provisional score or partial coverage is shown as such, never hidden.
 */
import { useState } from 'react';
import { Braces, FileText, ListChecks, ScanSearch } from 'lucide-react';
import { Badge, Card, EmptyState, ScoreGauge, Tabs } from '../../components/ui.jsx';
import FindingsPanel from '../findings/FindingsPanel.jsx';
import StaticDetails from './StaticDetails.jsx';
import ReportPanel from '../report/ReportPanel.jsx';
import SampleMetadata from '../analysis/components/SampleMetadata.jsx';
import JsonViewer from '../../components/JsonViewer.jsx';
import { resolveVerdict, TONE } from '../../lib/format.js';

export default function StaticResultView({ analysis }) {
  const [tab, setTab] = useState('findings');
  const result = analysis.static_result;
  const verdict = resolveVerdict(analysis);
  const tone = TONE[verdict?.tone || 'muted'];
  const coverage = result.coverage || {};

  return (
    <div className="space-y-6">
      <Card className={`overflow-hidden border ${tone.border}`}>
        <div className={`flex flex-wrap items-center gap-6 bg-gradient-to-r ${tone.gradient} p-6`}>
          <ScoreGauge score={verdict?.score} status={verdict?.key} />
          <div className="min-w-0 flex-1">
            <p className="text-[11px] font-semibold uppercase tracking-[0.16em] text-slate-400">Static verdict</p>
            <h1 className={`mt-1 text-3xl font-semibold tracking-tight ${tone.text}`}>{verdict?.label}</h1>
            <p className="mt-1 max-w-2xl text-sm text-slate-300">{verdict?.description}</p>
            <div className="mt-3 flex flex-wrap gap-2">
              <Badge tone="info">{analysis.file_type}</Badge>
              <Badge tone={coverage.status === 'complete' ? 'safe' : 'warn'} dot>
                coverage {coverage.status || 'unknown'}
              </Badge>
              {result.scoring?.score_status ? <Badge tone="muted">score {result.scoring.score_status}</Badge> : null}
              <Badge tone="muted">{analysis.original_filename}</Badge>
            </div>
          </div>
        </div>
      </Card>

      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { id: 'findings', label: 'Findings', icon: ListChecks, count: result.findings?.length ?? 0 },
          { id: 'details', label: 'Details', icon: ScanSearch },
          { id: 'report', label: 'Report', icon: FileText },
          { id: 'raw', label: 'Raw', icon: Braces },
        ]}
      />

      {tab === 'findings' ? (
        <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_420px]">
          <FindingsPanel staticResult={result} />
          <SampleMetadata analysis={analysis} />
        </div>
      ) : null}
      {tab === 'details' ? <StaticDetails result={result} /> : null}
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
