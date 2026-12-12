/**
 * Progress card for an analysis that is still queued or running.
 *
 * Shown by AnalysisPage next to SampleMetadata. It receives the analysis object (props:
 * analysis) and shows the current stage, an elapsed-time clock that ticks every second, a
 * progress bar, and the full list of stages for the run's mode (from stepsForMode in
 * lib/format.js) marked done, active or pending. A short hint is shown for the active stage.
 *
 * The full Dynamic timeline is shown from the first render with future stages visible as
 * pending; the layout is stable regardless of whether execution is enabled or not.
 *
 * During automated launch the panel shows the launch/UAC state and a "Stop analysis and clean
 * up now" button. After a confirmed launch the host waits, with a bound, for the sample's
 * interactive application window; while Windows is at UAC or the window is not ready yet, no
 * manual countdown is shown. Only when the window exists does the post-launch manual inspection
 * window open: the panel shows the remaining time, the process state (running, exited, or
 * terminated), the PID/name and guest role, and two distinct actions: "Finish manual inspection
 * and clean up" (collects final telemetry and cleans up) and "Stop analysis and clean up now"
 * (terminates the guest process if still running, collects safe telemetry, then cleans up
 * immediately). Sysmon collection stays active throughout.
 *
 * The percentage is only an estimate based on the stage position, and it is capped at 95% so
 * the bar never claims completion before the backend reports it. This panel does not poll;
 * fresh data comes from the useAnalysis hook. The stage hints are fixed text.
 */
import { useEffect, useMemo, useState } from 'react';
import { Check, Clock3, Loader2, Radio, Timer } from 'lucide-react';
import { Badge, Card, CardHeader, CopyButton, ProgressBar } from '../../../components/ui.jsx';
import FinishInspectionButton from './FinishInspectionButton.jsx';
import StopVmButton from './StopVmButton.jsx';
import { useMeta } from '../../../lib/useMeta.js';
import {
  formatDateTime,
  formatDuration,
  MODE_META,
  parseDateTime,
  stageLabel,
  stepsForMode,
  truncateMiddle,
} from '../../../lib/format.js';

const STEP_HINTS = {
  queued: 'Waiting for the in-process pipeline slot.',
  starting: 'Initialising the analysis pipeline.',
  static_analysis: 'pefile headers, section entropy, imports and Detect It Easy signatures.',
  static_complete: 'Static findings normalised and scored deterministically.',
  dynamic_analysis: 'Acquiring the single global sandbox lock.',
  vm_prepare: 'Preparing the VM and checking its network adapter.',
  reverting_snapshot: 'Restoring the clean snapshot.',
  starting_vm: 'Booting the isolated Windows guest.',
  waiting_for_tools: 'Waiting for the VMware Tools handshake.',
  staging_sample: 'Copying the uploaded sample to the guest desktop.',
  verifying_hash: 'Re-reading the guest copy and comparing its SHA-256 with the uploaded sample.',
  execution_preflight:
    'Running fail-closed checks: VM identity, powered-off snapshot, tooling/collector readiness, guest hash, and active network isolation.',
  starting_collector: 'Starting/confirming the reviewed Sysmon collector baseline inside the guest.',
  executing_sample:
    'Launching the verified sample inside the isolated guest. The manual inspection window opens only after the sample process and its application window are confirmed.',
  awaiting_app_window:
    'Waiting for the launched sample to present its interactive application window. No countdown starts until that window exists.',
  observing_execution:
    'Bounded process monitoring. It runs while the manual inspection window is open and never delays or closes the window.',
  inspection_window:
    'Post-launch manual inspection: the sample has been launched and the VM is available for interactive analysis while Sysmon collection stays active.',
  collecting_telemetry: 'Exporting guest Sysmon JSONL telemetry and importing it on the host.',
  cleaning_up: 'Removing the staged sample and temporary collector output, and powering the VM off.',
  dynamic_complete: 'Cleanup completed and the VM is powered off.',
  reporting: 'Building the deterministic report, graph and recommendations.',
  completed: 'Results stored and available.',
};

export default function ProgressPanel({ analysis }) {
  const [now, setNow] = useState(() => Date.now());
  const { meta } = useMeta();
  // Unknown meta means "assume the normal execution flow" so the full timeline is stable from
  // the first render; only an explicit execution_enabled=false switches to the staging-only list.
  const executionEnabled = meta?.dynamic?.execution_enabled !== false;

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  const steps = useMemo(
    () => stepsForMode(analysis.mode, { executionEnabled }),
    [analysis.mode, executionEnabled],
  );
  const currentIndex = Math.max(0, steps.indexOf(analysis.stage));
  const stageKnown = steps.includes(analysis.stage);
  const percent = Math.min(
    95,
    ((currentIndex + (stageKnown ? 0.5 : 0)) / steps.length) * 100,
  );

  const start =
    parseDateTime(analysis.started_at || analysis.created_at) || new Date(now);
  const end = parseDateTime(analysis.completed_at) || new Date(now);
  const elapsed = end.getTime() - start.getTime();

  const modeMeta = MODE_META[analysis.mode] || { label: analysis.mode };
  const isQueued = analysis.status === 'queued';

  const inspection = analysis.vm_inspection;
  const inspectionState = inspection?.state;
  // The window is only open while the backend says so. After finish/stop/expiry the engine
  // publishes state=collecting (or cleaning) and window_open=false; the countdown must stop
  // immediately even though the VM is still doing the final export/import.
  const inspectionWindowOpen =
    Boolean(inspection) &&
    inspection.window_open !== false &&
    !inspection.ended_at &&
    !['collecting', 'cleaning'].includes(inspectionState);
  const inspectionCollecting = inspectionState === 'collecting';
  const inspectionStart = parseDateTime(inspection?.started_at);
  const inspectionExpires = parseDateTime(inspection?.expires_at);
  const inspectionRemaining =
    inspectionWindowOpen && inspectionExpires
      ? Math.max(0, inspectionExpires.getTime() - now)
      : 0;
  const inspectionTotal =
    inspectionStart && inspectionExpires
      ? inspectionExpires.getTime() - inspectionStart.getTime()
      : 0;
  const inspectionElapsed = inspectionStart
    ? Math.max(0, now - inspectionStart.getTime())
    : 0;
  const inspectionPercent = !inspection
    ? 0
    : inspectionWindowOpen && inspectionTotal > 0
      ? Math.min(100, Math.max(0, (inspectionElapsed / inspectionTotal) * 100))
      : 100;
  const inspectionCleaning = inspectionState === 'cleaning';
  const inspectionPhase = inspection?.phase || 'post_execution';
  const processState =
    inspection?.process_state ?? inspection?.process_running ?? inspection?.execution_status ?? 'unknown';
  const processLabel =
    processState === true || processState === 'running'
      ? 'Sample process is running'
      : processState === false || processState === 'exited'
        ? 'Sample process exited'
        : ['stopped', 'timed_out', 'terminated'].includes(processState)
          ? 'Sample process was terminated'
          : processState === 'launching'
            ? 'Sample process is launching'
            : 'Sample process state unknown';

  const execution = analysis.vm_execution;
  const executionStart = parseDateTime(execution?.started_at);
  const executionExpires = parseDateTime(execution?.expires_at);
  const executionRemaining = executionExpires
    ? Math.max(0, executionExpires.getTime() - now)
    : 0;
  const executionTotal =
    executionStart && executionExpires
      ? executionExpires.getTime() - executionStart.getTime()
      : 0;
  const executionElapsed = executionStart
    ? Math.max(0, now - executionStart.getTime())
    : 0;
  const executionPercent =
    executionTotal > 0
      ? Math.min(100, Math.max(0, (executionElapsed / executionTotal) * 100))
      : 0;
  const executionCleaning = execution?.state === 'cleaning';
  const isObserving =
    execution?.state === 'observing' || analysis.stage === 'observing_execution';
  const awaitingUac = execution?.uac_status === 'awaiting_approval';
  const privilegeMode = execution?.privilege_mode;
  // The host only opens the manual window after the fixed guest probe confirms the launched
  // sample's interactive window. These states are distinct from "manual inspection started".
  const executionWindowState = execution?.window_state || 'not_checked';
  const awaitingAppWindow = executionWindowState === 'waiting';
  const appWindowReady = executionWindowState === 'ready';
  const appWindowFailed = ['timeout', 'exited', 'manual_stop'].includes(executionWindowState);
  const executionHeadline = executionCleaning
    ? 'Cleaning up'
    : awaitingUac
      ? 'Waiting for guest UAC approval'
      : awaitingAppWindow
        ? 'Waiting for the application window'
        : appWindowReady
          ? 'Application window ready'
          : appWindowFailed
            ? executionWindowState === 'exited'
              ? 'Sample exited before a window appeared'
              : executionWindowState === 'manual_stop'
                ? 'Stopped while waiting for the window'
                : 'Application window did not appear'
            : isObserving
              ? 'Manual inspection in progress'
              : 'Launching the staged sample';
  const executionDetail = executionCleaning
    ? 'terminating and cleaning up'
    : awaitingUac
      ? 'approve or deny the prompt in the VM console; nothing is launched until it is approved'
      : awaitingAppWindow
        ? 'the sample process is running; the manual inspection window opens only when its application window appears'
        : appWindowReady
          ? 'opening the manual inspection window'
          : appWindowFailed
            ? 'no manual inspection window will open; telemetry is collected and the VM is cleaned up'
            : isObserving
              ? 'bounded process monitor is running during the inspection window'
              : 'confirming the automatic launch';

  return (
    <Card>
      <CardHeader
        title={isQueued ? 'Queued for analysis' : 'Analysis in progress'}
        subtitle={`${modeMeta.label} · ${truncateMiddle(analysis.analysis_id, 12, 6)}`}
        icon={isQueued ? Clock3 : Radio}
        actions={
          <>
            <Badge tone={isQueued ? 'muted' : 'info'} dot>
              {isQueued ? 'Queued' : 'Running'}
            </Badge>
            <CopyButton value={analysis.analysis_id} label="Copy analysis ID" />
          </>
        }
      />

      <div className="space-y-5 p-5">
        <div className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
                Current stage
              </p>
              <p className="mt-1 truncate text-sm font-semibold text-slate-100">
                {stageLabel(analysis.stage)}
              </p>
            </div>
            <div className="flex items-center gap-2 text-right">
              <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-white/10 bg-white/[0.03] text-slate-400">
                <Timer className="h-4 w-4" />
              </span>
              <div>
                <p className="text-[10px] uppercase tracking-[0.16em] text-slate-500">
                  Elapsed
                </p>
                <p className="font-mono text-sm text-cyan-200">
                  {formatDuration(Math.max(0, elapsed))}
                </p>
              </div>
            </div>
          </div>
          <div className="mt-3 flex items-center gap-3">
            <ProgressBar value={percent} tone="info" className="flex-1" />
            <span className="w-9 shrink-0 text-right font-mono text-[11px] text-slate-500">
              {Math.round(percent)}%
            </span>
          </div>
        </div>

        {execution ? (
          <div className="rounded-xl border border-amber-400/30 bg-amber-500/[0.07] p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-amber-300/80">
                  Automated sample execution
                </p>
                <p className="mt-1 font-mono text-2xl font-semibold text-amber-100">
                  {isObserving || executionCleaning
                    ? formatDuration(executionRemaining)
                    : executionHeadline}
                </p>
                <p className="mt-0.5 text-[11px] text-slate-400">{executionDetail}</p>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  {execution.pid ? `PID ${execution.pid}` : 'Launching process'}
                  {execution.process_name ? ` · ${execution.process_name}` : ''} · VM {execution.vm_state || 'running'}
                  {privilegeMode ? ` · ${privilegeMode === 'administrator' ? 'administrator' : 'standard'} guest` : ''}
                  {execution.window_title ? ` · window "${execution.window_title}"` : ''}
                </p>
              </div>
              <Badge
                tone={
                  executionCleaning || appWindowFailed
                    ? 'warn'
                    : awaitingUac || awaitingAppWindow
                      ? 'warn'
                      : appWindowReady
                        ? 'safe'
                        : 'info'
                }
                dot
              >
                {executionCleaning
                  ? 'Cleaning up'
                  : awaitingUac
                    ? 'Awaiting guest UAC approval'
                    : awaitingAppWindow
                      ? 'Awaiting application window'
                      : appWindowReady
                        ? 'Window ready'
                        : appWindowFailed
                          ? 'No application window'
                          : isObserving
                            ? 'Observing'
                            : 'Executing'}
              </Badge>
            </div>
            <ProgressBar
              value={executionCleaning ? 100 : executionPercent}
              tone={executionCleaning ? 'warn' : 'info'}
              className="mt-3"
            />
            <div className="mt-3 flex justify-end">
              {executionCleaning ? (
                <span className="inline-flex items-center gap-2 text-xs text-amber-200">
                  <Loader2 className="h-3.5 w-3.5 animate-spin" /> Terminating & cleaning up…
                </span>
              ) : (
                <StopVmButton
                  analysisId={analysis.analysis_id}
                  label="Stop analysis and clean up now"
                  busyLabel="Stopping…"
                  acceptedLabel="Cleaning up…"
                  successText="Execution stopped; telemetry collected and VM powered off."
                  title="Terminate the guest process, export telemetry, remove artifacts, and power the VM off"
                />
              )}
            </div>
          </div>
        ) : null}

        {inspection ? (
          <div className="rounded-xl border border-cyan-400/30 bg-cyan-500/[0.07] p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-cyan-300/80">
                  {inspectionCleaning
                    ? 'Cleanup in progress'
                    : inspectionCollecting
                      ? 'Final telemetry collection'
                      : 'Manual inspection window'}
                </p>
                <p className="mt-1 font-mono text-2xl font-semibold text-cyan-100">
                  {inspectionWindowOpen ? formatDuration(inspectionRemaining) : '0:00'}
                </p>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  {inspectionCleaning
                    ? 'inspection ended; cleanup is running'
                    : inspectionCollecting
                      ? 'inspection ended; collecting the final cumulative telemetry'
                      : 'remaining before automatic cleanup'}
                </p>
                <p className="mt-0.5 text-[11px] text-slate-500">
                  VM {inspection.vm_state || 'running'} · {processLabel} · cleanup{' '}
                  {inspection.cleanup_status || 'pending'}
                </p>
                <p className="mt-0.5 text-[11px] text-slate-500">
                  {inspection.execution_pid
                    ? `PID ${inspection.execution_pid}`
                    : 'PID pending'}
                  {inspection.execution_process_name
                    ? ` · ${inspection.execution_process_name}`
                    : ''}
                  {inspection.privilege_mode
                    ? ` · ${inspection.privilege_mode === 'administrator' ? 'administrator' : 'standard'} guest`
                    : ''}
                  {inspection.uac_status && inspection.uac_status !== 'unknown'
                    ? ` · UAC ${inspection.uac_status.replace(/_/g, ' ')}`
                    : ''}
                  {' · Sysmon collection active'}
                </p>
              </div>
              <Badge tone={inspectionWindowOpen ? 'info' : 'warn'} dot>
                {inspectionCleaning
                  ? 'Cleaning up'
                  : inspectionCollecting
                    ? 'Finalizing'
                    : 'Inspecting'}
              </Badge>
            </div>
            <ProgressBar
              value={inspectionPercent}
              tone={inspectionWindowOpen ? 'info' : 'warn'}
              className="mt-3"
            />
            <p className="mt-3 text-[11px] leading-relaxed text-slate-300">
              {inspectionWindowOpen ? (
                <>
                  The sample was automatically launched, its application window became available,
                  and this inspection window then opened. The VM stays running so you can interact
                  with it, and Sysmon telemetry collection remains active throughout.{' '}
                  {inspectionPhase === 'post_execution'
                    ? 'Finish the inspection to collect remaining telemetry and clean up, or stop the analysis immediately.'
                    : 'Expiry or "finish" will advance to telemetry collection and cleanup.'}
                </>
              ) : (
                <>
                  The inspection window has ended. Finish and stop actions are disabled while the
                  sample is terminated and the final telemetry is collected and imported. Cleanup
                  follows and is reported only after it is verified.
                </>
              )}
            </p>
            <p className="mt-1 text-[11px] text-slate-500">
              {inspectionWindowOpen && inspectionExpires
                ? `Automatic cleanup at ${formatDateTime(inspection.expires_at)}: the staged sample and artifacts are removed and the VM is powered off.`
                : inspectionCollecting
                  ? 'Final Sysmon export and import are running before cleanup.'
                  : inspectionCleaning
                    ? 'Removing the staged sample and artifacts, then powering the VM off.'
                    : 'Automatic cleanup removes the sample and powers the VM off.'}
            </p>
            <div className="mt-3 flex flex-wrap items-start justify-end gap-2">
              {inspectionWindowOpen ? (
                <>
                  <FinishInspectionButton analysisId={analysis.analysis_id} />
                  <StopVmButton
                    analysisId={analysis.analysis_id}
                    label="Stop analysis and clean up now"
                    busyLabel="Cleaning up…"
                    acceptedLabel="Cleaning up…"
                    successText="Analysis stopped; telemetry collected and VM powered off."
                    title="Terminate the guest process if still running, collect safe telemetry, remove the staged sample, and power the VM off"
                  />
                </>
              ) : (
                <span className="inline-flex items-center gap-2 text-xs text-amber-200">
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  {inspectionCleaning
                    ? 'Cleanup is running…'
                    : inspectionCollecting
                      ? 'Collecting final telemetry…'
                      : 'Inspection ended; cleanup is starting…'}
                </span>
              )}
            </div>
          </div>
        ) : null}

        <ol className="relative">
          {steps.map((step, index) => {
            const state =
              index < currentIndex
                ? 'done'
                : index === currentIndex && stageKnown
                  ? 'active'
                  : 'pending';
            return (
              <li key={step} className="relative flex gap-3 pb-4 last:pb-0">
                {index < steps.length - 1 ? (
                  <span
                    className={`absolute left-[10px] top-6 h-[calc(100%-0.5rem)] w-px ${
                      state === 'done' ? 'bg-emerald-500/30' : 'bg-white/[0.08]'
                    }`}
                  />
                ) : null}
                <span
                  className={`relative z-10 mt-0.5 flex h-[21px] w-[21px] shrink-0 items-center justify-center rounded-full border ${
                    state === 'done'
                      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                      : state === 'active'
                        ? 'border-cyan-400/50 bg-cyan-400/10 text-cyan-300'
                        : 'border-white/10 bg-slate-900 text-slate-600'
                  }`}
                >
                  {state === 'done' ? (
                    <Check className="h-3 w-3" strokeWidth={3} />
                  ) : state === 'active' ? (
                    <Loader2 className="h-3 w-3 animate-spin" />
                  ) : (
                    <span className="h-1 w-1 rounded-full bg-current" />
                  )}
                </span>
                <div className="min-w-0 flex-1 pb-0.5">
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`text-xs font-medium ${
                        state === 'pending' ? 'text-slate-500' : 'text-slate-200'
                      }`}
                    >
                      {stageLabel(step)}
                    </span>
                    {state === 'active' ? (
                      <span className="shrink-0 text-[10px] font-medium text-cyan-300">
                        In progress
                      </span>
                    ) : null}
                  </div>
                  {state === 'active' && STEP_HINTS[step] ? (
                    <p className="mt-0.5 text-[11px] leading-relaxed text-slate-500">
                      {STEP_HINTS[step]}
                    </p>
                  ) : null}
                </div>
              </li>
            );
          })}
        </ol>

        {analysis.mode !== 'static' && !execution && !inspection ? (
          <p className="rounded-xl border border-amber-500/20 bg-amber-500/[0.06] px-3.5 py-2.5 text-[11px] leading-relaxed text-amber-200/80">
            This run restores and boots the VM, stages and verifies the sample, automatically
            executes it, waits with a bound for its application window, and only then opens the
            post-launch manual inspection window while the bounded process monitor and Sysmon
            collection stay active (when execution is enabled server-side).
          </p>
        ) : null}

        <div className="grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-3">
          <div className="rounded-lg border border-white/[0.06] bg-white/[0.015] px-3 py-2">
            <p className="text-slate-500">Mode</p>
            <p className="mt-0.5 font-medium text-slate-200">{modeMeta.label}</p>
          </div>
          <div className="rounded-lg border border-white/[0.06] bg-white/[0.015] px-3 py-2">
            <p className="text-slate-500">Submitted</p>
            <p className="mt-0.5 font-mono text-[10px] text-slate-300">
              {parseDateTime(analysis.created_at || Date.now())?.toLocaleTimeString() || '—'}
            </p>
          </div>
          <div className="col-span-2 rounded-lg border border-white/[0.06] bg-white/[0.015] px-3 py-2 sm:col-span-1">
            <p className="text-slate-500">Sample</p>
            <p className="mt-0.5 truncate font-mono text-[10px] text-slate-300">
              {truncateMiddle(analysis.sample_id, 10, 8)}
            </p>
          </div>
        </div>
      </div>
    </Card>
  );
}
