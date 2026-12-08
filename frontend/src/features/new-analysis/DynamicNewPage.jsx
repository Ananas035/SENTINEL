/**
 * Page to upload a sample for VM preparation. The backend restores and boots the isolated
 * Windows VM, copies the sample into the guest, verifies it, then removes it and powers the
 * VM off without launching it.
 */
import { useState } from 'react';
import { Activity, AlertTriangle, Monitor, Timer } from 'lucide-react';
import NewAnalysisLayout from './components/NewAnalysisLayout.jsx';
import { useSubmitAnalysis } from './useSubmitAnalysis.js';
import { useMeta } from '../../lib/useMeta.js';
import { Card, CardHeader } from '../../components/ui.jsx';

export default function DynamicNewPage() {
  const { submit, uploading, progress, error, clearError } = useSubmitAnalysis('dynamic');
  const { meta } = useMeta();
  const [file, setFile] = useState(null);
  const profiles = meta?.dynamic?.profiles || ['windows-auto'];
  const [profile, setProfile] = useState('windows-auto');
  const activeProfile = profiles.includes(profile) ? profile : profiles[0];
  const guacamoleEnabled = Boolean(meta?.guacamole?.enabled);

  return (
    <NewAnalysisLayout
      icon={Activity}
      title="Dynamic analysis"
      subtitle={
        guacamoleEnabled
          ? 'Restore and boot the isolated headless Windows VM, stage and verify the sample, and inspect it live via Guacamole VNC.'
          : 'Restore and boot the isolated Windows VM, stage and verify the sample, then power the VM off. The sample is not executed.'
      }
      file={file}
      onFile={setFile}
      uploading={uploading}
      progress={progress}
      error={error}
      onDismissError={clearError}
      submitLabel="Prepare VM and stage sample"
      submit={() => submit(file, { execution_profile: activeProfile })}
      settings={
        <div className="space-y-3">
          <div className="flex items-center gap-3 rounded-xl border border-white/10 bg-white/[0.03] px-4 py-3">
            <Monitor className="h-4 w-4 text-slate-400" />
            <div className="text-xs text-slate-300">
              Guest: <strong className="text-white">Windows 10 · PE samples</strong>
              <span className="ml-2 text-slate-500">Linux (ELF) support is planned.</span>
            </div>
          </div>
          {profiles.length > 1 ? (
            <div className="flex flex-wrap gap-2">
              {profiles.map((p) => (
                <button
                  key={p}
                  type="button"
                  onClick={() => setProfile(p)}
                  className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                    activeProfile === p
                      ? 'border-cyan-400/50 bg-cyan-500/15 text-cyan-200'
                      : 'border-white/10 bg-white/[0.03] text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {p === 'windows-manual' ? 'Manual (Guacamole VNC)' : 'Automated staging'}
                </button>
              ))}
            </div>
          ) : null}
        </div>
      }
      side={
        <>
          <Card>
            <CardHeader title="What happens" icon={Timer} />
            <ol className="space-y-3 p-5 text-sm text-slate-300">
              {[
                'Restore the clean VM snapshot',
                'Check the VM network and boot it',
                'Wait for VMware Tools',
                'Copy the uploaded sample to the guest desktop',
                guacamoleEnabled
                  ? 'Verify the hash, open the live Guacamole VNC console, then clean up'
                  : 'Verify the sample hash, then remove it and power the VM off',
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
              <span className="text-sm font-semibold">Current scope</span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">
              {guacamoleEnabled
                ? 'Live Guacamole VNC console is active during the inspection window. Sentinel stages the sample without launching it automatically; cleanup removes the sample and powers the VM off.'
                : 'The sample is not launched. Browser access through Guacamole/VNC and telemetry collection are not configured yet. This run only prepares the VM, stages and verifies the sample, then cleans up.'}
            </p>
          </Card>
        </>
      }
    />
  );
}
