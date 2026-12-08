/**
 * Progress card for an analysis that is still queued or running.
 *
 * Shown by AnalysisPage next to SampleMetadata. It receives the analysis object (props:
 * analysis) and shows the current stage, an elapsed-time clock that ticks every second, a
 * progress bar, and the full list of stages for the run's mode (from stepsForMode in
 * lib/format.js) marked done, active or pending. A short hint is shown for the active stage.
 *
 * While the manual inspection window is open (analysis.vm_inspection), a prominent countdown
 * shows the time left before automatic cleanup, explains that the sample is staged but not
 * executed, and offers "Stop inspection and clean up now". The countdown is computed locally
 * from the window's expiry time and ticks every second; the stage and state still come from the
 * backend.
 *
 * The percentage is only an estimate based on the stage position, and it is capped at 95% so
 * the bar never claims completion before the backend reports it. This panel does not poll;
 * fresh data comes from the useAnalysis hook. The stage hints are fixed text.
 */
import { useEffect, useMemo, useState } from 'react';
import { Check, Clock3, Loader2, Radio, Timer } from 'lucide-react';
import { Badge, Card, CardHeader, CopyButton, ProgressBar } from '../../../components/ui.jsx';
import StopVmButton from './StopVmButton.jsx';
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
  staging_sample: 'Copying the uploaded sample to the guest desktop and verifying its hash.',
  inspection_window:
    'The sample is staged and verified; the VM stays running for manual inspection. It is not executed.',
  cleaning_up: 'Removing the staged sample and powering the VM off.',
  dynamic_complete: 'The VM is powered off and the staged sample was removed. The sample was not executed.',
  reporting: 'Building the deterministic report, graph and recommendations.',
  completed: 'Results stored and available.',
};

export default function ProgressPanel({ analysis, guacamoleEnabled = false }) {
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  const steps = useMemo(() => stepsForMode(analysis.mode), [analysis.mode]);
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
  const inspectionStart = parseDateTime(inspection?.started_at);
  const inspectionExpires = parseDateTime(inspection?.expires_at);
  const inspectionRemaining = inspectionExpires
    ? Math.max(0, inspectionExpires.getTime() - now)
    : 0;
  const inspectionTotal =
    inspectionStart && inspectionExpires
      ? inspectionExpires.getTime() - inspectionStart.getTime()
      : 0;
  const inspectionElapsed = inspectionStart
    ? Math.max(0, now - inspectionStart.getTime())
    : 0;
  const inspectionPercent =
    inspectionTotal > 0
      ? Math.min(100, Math.max(0, (inspectionElapsed / inspectionTotal) * 100))
      : 0;
  const inspectionCleaning = inspection?.state === 'cleaning';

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

        {inspection ? (
          <div className="rounded-xl border border-cyan-400/30 bg-cyan-500/[0.07] p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-cyan-300/80">
                  Manual inspection window
                </p>
                <p className="mt-1 font-mono text-2xl font-semibold text-cyan-100">
                  {formatDuration(inspectionRemaining)}
                </p>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  {inspectionCleaning ? 'left when cleanup started' : 'remaining before automatic cleanup'}
                </p>
                <p className="mt-0.5 text-[11px] text-slate-500">
                  VM {inspection.vm_state || 'running'} · cleanup{' '}
                  {inspection.cleanup_status || 'pending'}
                </p>
              </div>
              <Badge tone={inspectionCleaning ? 'warn' : 'info'} dot>
                {inspectionCleaning ? 'Cleaning up' : 'Sample staged'}
              </Badge>
            </div>
            <ProgressBar
              value={inspectionCleaning ? 100 : inspectionPercent}
              tone={inspectionCleaning ? 'warn' : 'info'}
              className="mt-3"
            />
            <p className="mt-3 text-[11px] leading-relaxed text-slate-300">
              The sample is staged on the guest desktop and its SHA-256 was verified. It has{' '}
              <span className="font-semibold text-cyan-200">not been executed</span> and will not run
              automatically.
            </p>
            <p className="mt-1 text-[11px] text-slate-500">
              {inspectionExpires
                ? `Automatic cleanup at ${formatDateTime(inspection.expires_at)}: the sample is removed and the VM is powered off.`
                : 'Automatic cleanup removes the sample and powers the VM off.'}
            </p>
            <div className="mt-3 flex justify-end">
              {inspectionCleaning ? (
                <span className="inline-flex items-center gap-2 text-xs text-amber-200">
                  <Loader2 className="h-3.5 w-3.5 animate-spin" /> Cleanup is running…
                </span>
              ) : (
                <StopVmButton
                  analysisId={analysis.analysis_id}
                  label="Stop inspection and clean up now"
                  busyLabel="Cleaning up…"
                  successText="Inspection ended; the sample was removed and the VM stopped."
                  title="Remove the staged sample and power the VM off now"
                />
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

        {analysis.mode !== 'static' ? (
          <p className="rounded-xl border border-amber-500/20 bg-amber-500/[0.06] px-3.5 py-2.5 text-[11px] leading-relaxed text-amber-200/80">
            {guacamoleEnabled
              ? 'This run restores and boots the headless VM, stages and verifies the sample, and exposes the live Guacamole VNC console during the inspection window before removing the sample and powering the VM off.'
              : 'This run restores and boots the VM, stages and verifies the sample, then leaves it running for a manual inspection window before removing it and powering the VM off. It does not launch the sample, collect telemetry, or provide a live browser console.'}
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
