/**
 * Page to start a dynamic analysis (route /analyze/dynamic): upload a sample and choose how it
 * will be run inside the isolated Windows VM.
 *
 * It fills the shared NewAnalysisLayout with the dynamic-only settings: the execution profile
 * (automatic launch or interactive/manual), the observation window in seconds (a slider whose
 * limits and default come from /api/meta through useMeta, falling back to 30 to 600 seconds),
 * and whether to generate a report. Submitting goes through useSubmitAnalysis('dynamic').
 *
 * Profiles are enabled only if the server lists them in /api/meta. The interactive profile
 * needs the browser console (Guacamole), which is not installed yet, so it shows as
 * unavailable. If no profile is enabled, submitting is blocked with a message. The side panel
 * states that the sample really executes in the VM, that only one dynamic run can use the
 * sandbox at a time, and that the verdict has no numeric score.
 *
 * Limit: the dynamic engine is not implemented on the backend yet, so a run started here is
 * expected to fail with an honest error rather than produce a result.
 */
import { useEffect, useState } from 'react';
import { Activity, AlertTriangle, Monitor, Timer } from 'lucide-react';
import NewAnalysisLayout from './components/NewAnalysisLayout.jsx';
import { useSubmitAnalysis } from './useSubmitAnalysis.js';
import Toggle from '../../components/Toggle.jsx';
import { Badge, Card, CardHeader } from '../../components/ui.jsx';
import { useMeta } from '../../lib/useMeta.js';

const PROFILES = [
  {
    id: 'windows-auto',
    title: 'Automatic launch',
    body: 'The controller starts the sample for you after telemetry is ready.',
  },
  {
    id: 'windows-manual',
    title: 'Interactive (manual)',
    body: 'You control the VM desktop in the browser and launch the sample yourself.',
    needs: 'Needs the browser console (Guacamole), which is not installed yet.',
  },
];

export default function DynamicNewPage() {
  const { meta } = useMeta();
  const { submit, uploading, progress, error, clearError } = useSubmitAnalysis('dynamic');
  const [file, setFile] = useState(null);
  const [profile, setProfile] = useState('windows-auto');
  const [seconds, setSeconds] = useState(120);
  const [generateReport, setGenerateReport] = useState(true);

  const bounds = meta?.dynamic?.observation_seconds;
  useEffect(() => {
    if (bounds) setSeconds(bounds.default);
  }, [bounds?.default]); // eslint-disable-line react-hooks/exhaustive-deps

  const enabled = new Set(meta?.dynamic?.profiles || []);

  return (
    <NewAnalysisLayout
      icon={Activity}
      title="Dynamic analysis"
      subtitle="Run the sample in an isolated Windows VM and observe its behaviour."
      file={file}
      onFile={setFile}
      uploading={uploading}
      progress={progress}
      error={error}
      onDismissError={clearError}
      submitLabel="Start dynamic analysis"
      extraBlockers={meta && enabled.size === 0 ? ['No dynamic execution profile is enabled on the server.'] : []}
      submit={() =>
        submit(file, { execution_profile: profile, observation_seconds: seconds, generate_report: generateReport })
      }
      settings={
        <>
          <div>
            <span className="label">Execution profile</span>
            <div className="grid gap-3 sm:grid-cols-2">
              {PROFILES.map((p) => {
                const available = enabled.has(p.id);
                const active = profile === p.id;
                return (
                  <button
                    key={p.id}
                    type="button"
                    disabled={!available}
                    onClick={() => setProfile(p.id)}
                    className={`rounded-xl border p-4 text-left transition ${
                      active
                        ? 'border-sky-300/70 bg-sky-400/10 ring-1 ring-sky-300/40'
                        : 'border-white/15 bg-white/[0.03] hover:border-white/30'
                    } disabled:cursor-not-allowed disabled:opacity-55`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-semibold text-white">{p.title}</span>
                      {!available ? <Badge tone="muted">unavailable</Badge> : null}
                    </div>
                    <p className="mt-1 text-xs text-slate-400">{available ? p.body : p.needs}</p>
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between">
              <label htmlFor="obs" className="label !mb-0">
                Observation window
              </label>
              <span className="font-mono text-sm text-sky-200">{seconds}s</span>
            </div>
            <input
              id="obs"
              type="range"
              min={bounds?.min ?? 30}
              max={bounds?.max ?? 600}
              step={10}
              value={seconds}
              onChange={(e) => setSeconds(Number(e.target.value))}
              className="mt-3 w-full accent-sky-400"
            />
            <div className="mt-1 flex justify-between text-[11px] text-slate-500">
              <span>{bounds?.min ?? 30}s</span>
              <span>{bounds?.max ?? 600}s</span>
            </div>
            <p className="mt-2 text-xs text-slate-400">
              A longer window catches delayed behaviour but occupies the single sandbox for longer. A quiet run is not proof of safety.
            </p>
          </div>

          <div className="flex items-center gap-3 rounded-xl border border-white/10 bg-white/[0.03] px-4 py-3">
            <Monitor className="h-4 w-4 text-slate-400" />
            <div className="text-xs text-slate-300">
              Guest: <strong className="text-white">Windows 10 · PE samples</strong>
              <span className="ml-2 text-slate-500">Linux (ELF) support is planned.</span>
            </div>
          </div>

          <Toggle checked={generateReport} onChange={setGenerateReport} label="Generate report" hint="Built from the stored result after the run." />
        </>
      }
      side={
        <>
          <Card>
            <CardHeader title="What happens" icon={Timer} />
            <ol className="space-y-3 p-5 text-sm text-slate-300">
              {[
                'Restore a clean VM snapshot and boot it',
                'Stage the sample and confirm telemetry is ready',
                'Launch and observe for the chosen window',
                'Export Sysmon events, then reset the VM',
                'Apply the verdict policy and coverage gate',
              ].map((s, i) => (
                <li key={s} className="flex gap-3">
                  <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-sky-400/20 text-[11px] font-semibold text-sky-200">
                    {i + 1}
                  </span>
                  {s}
                </li>
              ))}
            </ol>
          </Card>
          <Card className="border-amber-300/30 p-5">
            <div className="flex items-center gap-2 text-amber-200">
              <AlertTriangle className="h-4 w-4" />
              <span className="text-sm font-semibold">Real execution</span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">
              The sample runs for real inside the isolated VM. Only one dynamic analysis can use the sandbox at a time.
              The verdict is one of malicious, suspicious, no threats detected or inconclusive; there is no numeric score.
            </p>
          </Card>
        </>
      }
    />
  );
}
