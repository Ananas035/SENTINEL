/**
 * Progress card for an analysis that is still queued or running.
 *
 * Shown by AnalysisPage next to SampleMetadata. It receives the analysis object (props:
 * analysis) and shows the current stage, an elapsed-time clock that ticks every second, a
 * progress bar, and the full list of stages for the run's mode (from stepsForMode in
 * lib/format.js) marked done, active or pending. A short hint is shown for the active stage.
 *
 * The percentage is only an estimate based on the stage position, and it is capped at 95% so
 * the bar never claims completion before the backend reports it. This panel does not poll;
 * fresh data comes from the useAnalysis hook. The stage hints are fixed text. Dynamic runs
 * also show a note that they use a fixed observation window and can take a few minutes.
 */
import { useEffect, useMemo, useState } from 'react';
import { Check, Clock3, Loader2, Radio, Timer } from 'lucide-react';
import { Badge, Card, CardHeader, CopyButton, ProgressBar } from '../../../components/ui.jsx';
import {
  formatDuration,
  MODE_META,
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
  vm_prepare: 'Stopping any running guest before the snapshot revert.',
  reverting_snapshot: 'Restoring the clean Sysmon snapshot.',
  starting_vm: 'Booting the isolated Windows guest.',
  waiting_for_tools: 'Waiting for the VMware Tools handshake.',
  staging_sample: 'Copying the sample from host to guest (copyFileFromHostToGuest).',
  launching_sample: 'Launching the sample in the interactive guest session.',
  observing:
    'Fixed observation window. Sysmon is recording process, network, file and registry activity.',
  exporting_telemetry:
    'Exporting the Sysmon Operational channel and copying the EVTX back to the host.',
  dynamic_complete: 'Parsing Sysmon telemetry and evaluating host rules and the coverage gate.',
  reporting: 'Building the deterministic report, graph and recommendations.',
  completed: 'Results stored and available.',
};

export default function ProgressPanel({ analysis }) {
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

  const start = new Date(analysis.started_at || analysis.created_at || Date.now());
  const end = analysis.completed_at ? new Date(analysis.completed_at) : new Date(now);
  const elapsed = end.getTime() - start.getTime();

  const modeMeta = MODE_META[analysis.mode] || { label: analysis.mode };
  const isQueued = analysis.status === 'queued';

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
            Dynamic runs use a fixed observation window and can take a few minutes.
            Keep the VMware console visible if you want to watch the sample execute.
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
              {new Date(analysis.created_at || Date.now()).toLocaleTimeString()}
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
