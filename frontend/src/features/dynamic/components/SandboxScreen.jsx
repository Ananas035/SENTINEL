/**
 * Sandbox pane of the dynamic result: a placeholder for the VM screen plus a process timeline.
 *
 * Props: result (the dynamic result), selectedId and onSelect (shared with ProcessTree).
 * There is no screen capture yet. The pane says so plainly ("No screen capture for this run")
 * and labels the screen "not recorded", because the browser console (Guacamole) is a later
 * phase and is not installed. Nothing here pretends to be a live desktop.
 *
 * The timeline under it is real data: it places a dot for every process creation at the time
 * it was first seen during the run (from the run's start and end times) and lets you click a
 * dot to select that process. With no usable times or events it says there is nothing to plot.
 */
import { MonitorPlay } from 'lucide-react';
import { formatDuration } from '../../../lib/format.js';
import { runSeconds } from '../dynamicMeta.js';

/**
 * Stand-in for the live VM console. The real interactive console (Guacamole -> VMware VNC)
 * is a later phase, so this states plainly that no screen was captured.
 * The timeline underneath is real: it plots observed process creations over the run.
 */
export default function SandboxScreen({ result, selectedId, onSelect }) {
  const nodes = result.process_tree?.nodes || [];
  const start = result.started_at ? new Date(result.started_at).getTime() : null;
  const total = (runSeconds(result) || 0) * 1000;

  const marks = start && total
    ? nodes
        .map((n) => ({ n, at: new Date(n.first_seen_at).getTime() - start }))
        .filter(({ at }) => at >= 0 && at <= total)
    : [];

  return (
    <section className="card overflow-hidden">
      <div className="flex items-center justify-between border-b border-white/[0.08] bg-slate-950/40 px-4 py-2.5">
        <div className="flex items-center gap-2">
          <span className="h-2.5 w-2.5 rounded-full bg-rose-400/80" />
          <span className="h-2.5 w-2.5 rounded-full bg-amber-400/80" />
          <span className="h-2.5 w-2.5 rounded-full bg-emerald-400/80" />
          <span className="ml-3 text-xs text-slate-300">Sandbox · {result.environment?.guest_os || 'windows'} guest</span>
        </div>
        <span className="rounded-md bg-white/[0.06] px-2 py-0.5 text-[10px] uppercase tracking-wider text-slate-400">
          not recorded
        </span>
      </div>

      <div className="relative flex aspect-[16/9] items-center justify-center overflow-hidden bg-gradient-to-br from-slate-800 via-slate-900 to-slate-950">
        <div className="grid-bg absolute inset-0 opacity-60" />
        <div className="relative max-w-sm px-6 text-center">
          <MonitorPlay className="mx-auto h-10 w-10 text-slate-500" />
          <p className="mt-3 text-sm font-medium text-slate-200">No screen capture for this run</p>
          <p className="mt-1 text-xs leading-relaxed text-slate-400">
            The live desktop and screenshots arrive with the browser console (Guacamole), which is not installed yet.
            Behaviour below comes from Sysmon telemetry.
          </p>
        </div>
      </div>

      <div className="border-t border-white/[0.08] px-4 py-3">
        <div className="mb-2 flex items-center justify-between text-[11px] text-slate-400">
          <span>Process timeline</span>
          <span className="font-mono">{total ? formatDuration(total) : '—'}</span>
        </div>
        <div className="relative h-8 rounded-lg bg-slate-950/50">
          <div className="absolute inset-x-2 top-1/2 h-px bg-white/15" />
          {marks.map(({ n, at }) => {
            const active = n.process_instance_id === selectedId;
            return (
              <button
                key={n.process_instance_id}
                type="button"
                title={`${n.name} · +${formatDuration(at)}`}
                onClick={() => onSelect(n.process_instance_id)}
                style={{ left: `calc(${(at / total) * 100}% * 0.96 + 2%)` }}
                className={`absolute top-1/2 h-3.5 w-3.5 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 transition ${
                  active ? 'border-white bg-sky-300' : 'border-slate-900 bg-sky-400/80 hover:bg-sky-300'
                }`}
              />
            );
          })}
          {!marks.length ? (
            <span className="absolute inset-0 flex items-center justify-center text-[11px] text-slate-500">
              No process events to plot
            </span>
          ) : null}
        </div>
      </div>
    </section>
  );
}
