/**
 * Placeholder for the VM desktop. Browser console access and telemetry are not implemented.
 */
import { MonitorPlay } from 'lucide-react';

export default function SandboxScreen({ result }) {
  const executed = result.execution && result.execution.status !== 'not_executed';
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
          not connected
        </span>
      </div>

      <div className="relative flex aspect-[16/9] items-center justify-center overflow-hidden bg-gradient-to-br from-slate-800 via-slate-900 to-slate-950">
        <div className="grid-bg absolute inset-0 opacity-60" />
        <div className="relative max-w-sm px-6 text-center">
          <MonitorPlay className="mx-auto h-10 w-10 text-slate-500" />
          <p className="mt-3 text-sm font-medium text-slate-200">VM desktop unavailable in browser</p>
          <p className="mt-1 text-xs leading-relaxed text-slate-400">
            {executed
              ? 'This run verified safety preflight, executed the sample inside the guest under a bounded timeout, imported any Sysmon telemetry, and cleaned up. Live Guacamole/VNC streaming is not configured yet.'
              : 'This run restores and boots the VM, stages and verifies the sample, then removes it and powers the VM off without launching it. Guacamole/VNC access is not configured yet.'}
          </p>
          {result.environment?.guest_sample_path ? (
            <p className="mt-3 break-all rounded-lg bg-slate-950/60 px-3 py-2 text-left font-mono text-[11px] text-slate-300">
              Guest sample: {result.environment.guest_sample_path}
            </p>
          ) : null}
        </div>
      </div>
    </section>
  );
}
