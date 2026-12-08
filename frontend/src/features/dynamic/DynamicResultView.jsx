/**
 * Result page for VM preparation: the clean snapshot is restored, the guest is booted, the
 * sample is staged and verified, left running for a manual inspection window, optionally imports
 * a reviewed Sysmon JSONL export the guest collector wrote, then removes the sample and powers
 * the VM off. The sample is never executed by Sentinel. Live desktop access is not implemented.
 *
 * Opened by AnalysisResultView with the analysis object (prop: analysis), whose
 * dynamic_result field holds the backend's result. Layout, top to bottom: VerdictHeader, the
 * SandboxScreen and ProcessTree side by side, then tabs: Behavior (with SampleMetadata),
 * Network, Artifacts, MITRE ATT&CK, Coverage, Report and Raw (the full result as JSON).
 * Selecting a process in the tree or on the timeline is shared between the two panes.
 *
 * Rules: the result and coverage come from the backend exactly as returned, and no detection
 * logic runs in the browser. Telemetry tabs are empty unless the backend imported an export; a
 * missing import is shown as a coverage gap, not as "nothing happened". This mode never shows or
 * mixes in any static verdict. The Report tab shows "No report" when the backend generated none.
 *
 * Known limit: controlled execution and Guacamole/VNC access are not implemented.
 */
import { useState, useCallback } from 'react';
import { Braces, Crosshair, FileText, Files, GitBranch, ListChecks, Network, Radar, Sparkles } from 'lucide-react';
import { EmptyState, Tabs } from '../../components/ui.jsx';
import JsonViewer from '../../components/JsonViewer.jsx';
import ReportPanel from '../report/ReportPanel.jsx';
import EvidenceGraphCard from '../report/EvidenceGraphCard.jsx';
import SampleMetadata from '../analysis/components/SampleMetadata.jsx';
import { analysesApi } from '../../api/analyses.js';
import { formatDateTime } from '../../lib/format.js';
import { useMeta } from '../../lib/useMeta.js';
import VerdictHeader from './components/VerdictHeader.jsx';
import SandboxScreen from './components/SandboxScreen.jsx';
import ProcessTree from './components/ProcessTree.jsx';
import BehaviorTab from './components/BehaviorTab.jsx';
import NetworkTab from './components/NetworkTab.jsx';
import ArtifactsTab from './components/ArtifactsTab.jsx';
import MitreTab from './components/MitreTab.jsx';
import CoverageTab from './components/CoverageTab.jsx';

export default function DynamicResultView({ analysis, onRefresh }) {
  const result = analysis.dynamic_result;
  const { meta } = useMeta();
  const guacamoleEnabled = Boolean(meta?.guacamole?.enabled);
  const [tab, setTab] = useState('behavior');
  const [selected, setSelected] = useState(result.process_tree?.root_instance_id || null);
  const [generatingReport, setGeneratingReport] = useState(false);
  const [reportError, setReportError] = useState(null);
  const findings = result.findings || [];

  const handleGenerateReport = useCallback(async () => {
    setGeneratingReport(true);
    setReportError(null);
    try {
      await analysesApi.generateReport(analysis.analysis_id);
      if (onRefresh) onRefresh();
    } catch (err) {
      setReportError(err?.message || 'Failed to generate report');
    } finally {
      setGeneratingReport(false);
    }
  }, [analysis.analysis_id, onRefresh]);

  return (
    <div className="space-y-6">
      <VerdictHeader analysis={analysis} />

      {result.inspection ? (
        <div className="rounded-xl border border-white/[0.06] bg-white/[0.015] px-5 py-4">
          <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
            Manual inspection window
          </p>
          <p className="mt-1 text-sm text-slate-300">
            The sample was staged and verified, then left available from{' '}
            {formatDateTime(result.inspection.started_at)} until{' '}
            {formatDateTime(result.inspection.expires_at)}
            {result.inspection.ended_early ? ' (stopped early)' : ' (ended at expiry)'}. It was not
            executed.
          </p>
        </div>
      ) : null}

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
        <SandboxScreen result={result} guacamoleEnabled={guacamoleEnabled} />
        <ProcessTree result={result} selectedId={selected} onSelect={setSelected} />
      </div>

      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { id: 'behavior', label: 'Behavior', icon: ListChecks, count: findings.length },
          { id: 'network', label: 'Network', icon: Network },
          { id: 'artifacts', label: 'Artifacts', icon: Files },
          { id: 'mitre', label: 'MITRE ATT&CK', icon: Crosshair },
          { id: 'coverage', label: 'Coverage', icon: Radar },
          { id: 'graph', label: 'Evidence Graph', icon: GitBranch, count: analysis.evidence_graph?.nodes?.length ?? 0 },
          { id: 'report', label: 'Report', icon: FileText },
          { id: 'raw', label: 'Raw', icon: Braces },
        ]}
      />

      {tab === 'behavior' ? (
        <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_420px]">
          <BehaviorTab findings={findings} />
          <SampleMetadata analysis={analysis} />
        </div>
      ) : null}
      {tab === 'network' ? <NetworkTab network={result.network_analysis} /> : null}
      {tab === 'artifacts' ? <ArtifactsTab artifacts={result.artifacts} /> : null}
      {tab === 'mitre' ? <MitreTab findings={findings} /> : null}
      {tab === 'coverage' ? <CoverageTab coverage={result.coverage} /> : null}
      {tab === 'graph' ? <EvidenceGraphCard analysis={analysis} /> : null}
      {tab === 'report' ? (
        analysis.report ? (
          <ReportPanel report={analysis.report} />
        ) : (
          <div className="space-y-4">
            {analysis.status === 'completed' && !analysis.report && (
              <div className="flex items-center justify-between rounded-xl border border-white/[0.06] bg-white/[0.015] px-5 py-4">
                <div>
                  <p className="text-sm font-medium text-slate-200">Generate analysis report</p>
                  <p className="mt-0.5 text-[11px] text-slate-500">
                    Build a structured report with behavioral findings, recommendations and evidence graph.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleGenerateReport}
                  disabled={generatingReport}
                  className="flex shrink-0 items-center gap-2 rounded-lg border border-violet-500/30 bg-violet-500/10 px-4 py-2 text-xs font-semibold text-violet-200 transition hover:bg-violet-500/20 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  {generatingReport ? 'Generating…' : 'Generate Report'}
                </button>
              </div>
            )}
            {reportError && (
              <p className="rounded-lg border border-rose-500/20 bg-rose-500/[0.06] px-4 py-2 text-xs text-rose-300">
                {reportError}
              </p>
            )}
            <EmptyState
              icon={FileText}
              title="No report yet"
              description={
                analysis.status === 'completed'
                  ? 'Click "Generate Report" above to create a structured report for this analysis.'
                  : 'Reports are generated once the analysis is complete.'
              }
            />
          </div>
        )
      ) : null}
      {tab === 'raw' ? <JsonViewer title="Dynamic result" data={result} filename={`dynamic-${analysis.analysis_id}.json`} /> : null}
    </div>
  );
}
