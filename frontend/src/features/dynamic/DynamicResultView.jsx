/**
 * Result page for a dynamic run: the clean snapshot is restored, the guest is booted, the sample
 * is staged and verified, fail-closed preflight runs, and the sample is automatically launched
 * inside the isolated guest. A UAC prompt, if Windows raises one, stays visible in the guest
 * console for the operator. Only after the sample process and its interactive application window
 * are confirmed does the single manual inspection window open, and it stays open for the
 * configured period (or until the operator finishes or stops) while bounded process monitoring
 * and Sysmon collection remain active. Sysmon JSONL
 * telemetry is imported in two phases (automated-launch and post-inspection), then the sample and
 * artifacts are removed and the VM is powered off. Live desktop access is not implemented.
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
 * Known limit: live desktop access (Guacamole/VNC) is not implemented.
 */
import { useState, useCallback } from 'react';
import { Braces, Crosshair, FileText, Files, GitBranch, ListChecks, Network, Radar, ShieldAlert, Sparkles } from 'lucide-react';
import { Badge, Card, EmptyState, Tabs } from '../../components/ui.jsx';
import JsonViewer from '../../components/JsonViewer.jsx';
import ReportPanel from '../report/ReportPanel.jsx';
import EvidenceGraphCard from '../report/EvidenceGraphCard.jsx';
import SampleMetadata from '../analysis/components/SampleMetadata.jsx';
import { analysesApi } from '../../api/analyses.js';
import { formatDateTime, titleCase } from '../../lib/format.js';
import VerdictHeader from './components/VerdictHeader.jsx';
import SandboxScreen from './components/SandboxScreen.jsx';
import ProcessTree from './components/ProcessTree.jsx';
import BehaviorTab from './components/BehaviorTab.jsx';
import NetworkTab from './components/NetworkTab.jsx';
import ArtifactsTab from './components/ArtifactsTab.jsx';
import MitreTab from './components/MitreTab.jsx';
import CoverageTab from './components/CoverageTab.jsx';

const OBSERVATION_END_LABELS = {
  process_exited: 'the process exited during monitoring',
  timeout: 'the bounded monitoring period was reached',
  manual_stop: 'stopped by the operator',
  manual_finish: 'the manual inspection window was finished by the operator',
  launch_failed: 'the launch failed',
  uac_denied: 'the guest UAC elevation request was denied',
  uac_timeout: 'the guest UAC elevation prompt timed out',
};

function observationEndLabel(reason) {
  return OBSERVATION_END_LABELS[reason] || 'observation ended';
}

const INSPECTION_END_LABELS = {
  expired: 'ended at expiry',
  manual_stop: 'stopped by the operator',
  manual_finish: 'finished by the operator and cleaned up',
  manual_continue: 'continued by the operator (older result)',
  auto_continue: 'expired with automatic execution (older result)',
};

function inspectionEndLabel(reason) {
  return INSPECTION_END_LABELS[reason] || 'closed';
}

function statusTone(status) {
  if (status === 'passed' || status === 'clean' || status === 'collected' || status === 'completed' || status === 'exited') {
    return 'safe';
  }
  if (status === 'blocked' || status === 'failed' || status === 'cleanup_failed') {
    return 'danger';
  }
  if (status === 'timed_out' || status === 'stopped' || status === 'empty' || status === 'unavailable') {
    return 'warn';
  }
  return 'muted';
}

export default function DynamicResultView({ analysis, onRefresh }) {
  const result = analysis.dynamic_result;
  const [tab, setTab] = useState('behavior');
  const [selected, setSelected] = useState(result.process_tree?.root_instance_id || null);
  const [generatingReport, setGeneratingReport] = useState(false);
  const [reportError, setReportError] = useState(null);
  const findings = result.findings || [];
  const preflight = result.preflight;
  const execution = result.execution;
  const executed = Boolean(execution && execution.status !== 'not_executed');
  const telemetry = result.telemetry;
  const cleanup = result.cleanup;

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

      {analysis.vm_quarantined ? (
        <div className="flex items-start gap-3 rounded-xl border border-rose-500/30 bg-rose-500/[0.08] px-5 py-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" />
          <div>
            <p className="font-semibold">Sandbox VM is quarantined</p>
            <p className="mt-0.5 text-xs text-rose-200/80">
              Later dynamic runs are blocked until you use “Stop VM” above to force-stop the guest and clear the quarantine.
            </p>
          </div>
        </div>
      ) : null}

      {result.environment?.privilege_mode === 'administrator' || preflight?.privilege_mode === 'administrator' ? (
        <div className="flex items-start gap-3 rounded-xl border border-amber-400/30 bg-amber-500/[0.08] px-5 py-4 text-sm text-amber-100">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
          <div>
            <p className="font-semibold">Administrator guest mode</p>
            <p className="mt-0.5 text-xs text-amber-200/80">
              The dedicated guest account is a local Administrator, so a sample that requests
              elevation can make system-wide changes inside the guest. UAC stays enabled and the
              guest still asks for consent; the VM is treated as disposable and is restored from
              the clean snapshot before each run.
            </p>
          </div>
        </div>
      ) : null}

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <Card className="p-4">
          <div className="flex items-center justify-between gap-2">
            <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">Safety preflight</p>
            <Badge tone={statusTone(preflight?.status || 'not_run')}>{titleCase(preflight?.status || 'not_run')}</Badge>
          </div>
          <p className="mt-2 text-xs text-slate-300">
            {preflight?.isolation_verified
              ? 'Guest isolation, VM identity, powered-off snapshot, and tooling verified.'
              : preflight?.blocked_reason || 'Execution preflight did not run.'}
          </p>
          {preflight?.privilege_mode ? (
            <p className="mt-1.5 text-xs text-slate-400">
              Verified guest role:{' '}
              <span className="font-mono text-slate-200">{preflight.privilege_mode}</span>
            </p>
          ) : null}
          {preflight?.checks?.length ? (
            <div className="mt-2.5 flex flex-wrap gap-1.5">
              {preflight.checks.map((chk) => (
                <Badge key={chk.name} tone={statusTone(chk.status)}>{chk.name}</Badge>
              ))}
            </div>
          ) : null}
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between gap-2">
            <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">Sample execution</p>
            <Badge tone={statusTone(execution?.status || 'not_executed')}>
              {titleCase(execution?.status || 'not_executed')}
            </Badge>
          </div>
          <dl className="mt-2 space-y-1 text-xs text-slate-300">
            <div>
              <span className="text-slate-500">Stop reason: </span>
              <span className="font-mono text-slate-200">{result.stop_reason || 'not_executed'}</span>
            </div>
            {execution?.pid ? (
              <div>
                <span className="text-slate-500">Process: </span>
                <span className="font-mono text-slate-200">
                  PID {execution.pid} ({execution.process_name || 'unknown'})
                </span>
              </div>
            ) : null}
            {execution?.launched_at ? (
              <div>
                <span className="text-slate-500">Launched: </span>
                <span>{formatDateTime(execution.launched_at)}</span>
              </div>
            ) : null}
            {execution?.privilege_mode ? (
              <div>
                <span className="text-slate-500">Guest role: </span>
                <span className="font-mono text-slate-200">{execution.privilege_mode}</span>
              </div>
            ) : null}
            {execution?.uac_status && execution.uac_status !== 'unknown' ? (
              <div>
                <span className="text-slate-500">UAC: </span>
                <span
                  className={
                    execution.uac_status === 'denied' || execution.uac_status === 'timed_out'
                      ? 'text-rose-300'
                      : execution.uac_status === 'awaiting_approval'
                        ? 'text-amber-300'
                        : 'text-slate-200'
                  }
                >
                  {execution.uac_status.replace(/_/g, ' ')}
                </span>
              </div>
            ) : null}
            {execution?.termination_attempted || execution?.termination_confirmed !== null && execution?.termination_confirmed !== undefined ? (
              <div>
                <span className="text-slate-500">Termination confirmed: </span>
                <span>{execution.termination_confirmed ? 'Yes' : 'No'}</span>
              </div>
            ) : null}
          </dl>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between gap-2">
            <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">Telemetry import</p>
            <Badge tone={statusTone(telemetry?.status || 'not_configured')}>
              {titleCase(telemetry?.status || 'not_configured')}
            </Badge>
          </div>
          <dl className="mt-2 space-y-1 text-xs text-slate-300">
            <div>
              <span className="text-slate-500">Events: </span>
              <span className="font-mono text-slate-200">{telemetry?.event_count ?? 0}</span>
              {telemetry?.truncated ? <span className="ml-1 text-amber-300">(truncated)</span> : null}
            </div>
            {telemetry?.note ? <p className="text-slate-400">{telemetry.note}</p> : null}
          </dl>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between gap-2">
            <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">Cleanup &amp; quarantine</p>
            <Badge tone={statusTone(result.cleanup_status)}>{titleCase(result.cleanup_status)}</Badge>
          </div>
          <dl className="mt-2 space-y-1 text-xs text-slate-300">
            <div>
              <span className="text-slate-500">VM state: </span>
              <span className="font-mono text-slate-200">{result.environment?.vm_state || 'unknown'}</span>
            </div>
            {cleanup ? (
              <div>
                <span className="text-slate-500">Sample / artifacts removed: </span>
                <span>
                  {cleanup.sample_removed ? 'Yes' : 'No'} / {cleanup.artifacts_removed === false ? 'No' : 'Yes'}
                </span>
              </div>
            ) : null}
            {cleanup?.detail ? <p className="text-slate-400">{cleanup.detail}</p> : null}
          </dl>
        </Card>
      </div>

      {result.inspection ? (
        <div className="rounded-xl border border-white/[0.06] bg-white/[0.015] px-5 py-4">
          <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
            {result.inspection.phase === 'pre_execution' ? 'Pre-execution manual inspection window' : 'Post-execution manual inspection window'}
          </p>
          <p className="mt-1 text-sm text-slate-300">
            The VM was kept running from{' '}
            {formatDateTime(result.inspection.started_at)} until{' '}
            {formatDateTime(result.inspection.expires_at)} (
            {inspectionEndLabel(result.inspection.ended_reason)}).
            {result.inspection.process_state
              ? ` The sample process was ${result.inspection.process_state}.`
              : ''}
            {executed ? '' : ' The sample was not executed.'}
          </p>
        </div>
      ) : null}

      {result.post_execution_inspection ? (
        <div className="rounded-xl border border-white/[0.06] bg-white/[0.015] px-5 py-4">
          <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
            Post-execution manual inspection window (legacy)
          </p>
          <p className="mt-1 text-sm text-slate-300">
            The guest was left running from{' '}
            {formatDateTime(result.post_execution_inspection.started_at)} until{' '}
            {formatDateTime(result.post_execution_inspection.expires_at)} (
            {inspectionEndLabel(result.post_execution_inspection.ended_reason)}), then the sample
            and artifacts were removed and the VM powered off.
          </p>
        </div>
      ) : null}

      {result.observation ? (
        <div className="rounded-xl border border-white/[0.06] bg-white/[0.015] px-5 py-4">
          <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
            Post-launch process monitoring
          </p>
          <p className="mt-1 text-sm text-slate-300">
            The sample was launched and monitored for up to {result.observation.planned_seconds}s
            ({observationEndLabel(result.observation.ended_reason)}) while the manual inspection
            window was open.
            {result.observation.process_running_after === true
              ? ' The process was still visible when monitoring ended and remained available for manual inspection.'
              : result.observation.process_running_after === false
                ? ' The process had exited; the VM stayed available for inspection.'
                : ''}
          </p>
        </div>
      ) : null}

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
        <SandboxScreen result={result} />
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
          <BehaviorTab findings={findings} execution={execution} />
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
