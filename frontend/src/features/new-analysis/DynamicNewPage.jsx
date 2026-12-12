/**
 * Page to upload a sample for VM preparation. The backend restores and boots the isolated
 * Windows VM, copies the sample into the guest, verifies it, then removes it and powers the
 * VM off without launching it.
 */
import { useState } from 'react';
import { Activity, AlertTriangle, Monitor, ShieldAlert, Timer } from 'lucide-react';
import NewAnalysisLayout from './components/NewAnalysisLayout.jsx';
import { useSubmitAnalysis } from './useSubmitAnalysis.js';
import { useMeta } from '../../lib/useMeta.js';
import { Badge, Card, CardHeader } from '../../components/ui.jsx';

export default function DynamicNewPage() {
  const { submit, uploading, progress, error, clearError } = useSubmitAnalysis('dynamic');
  const { meta } = useMeta();
  const [file, setFile] = useState(null);
  const execEnabled = Boolean(meta?.dynamic?.execution_enabled);
  const obsBounds = meta?.dynamic?.observation_seconds;
  const guestPrivilege = meta?.dynamic?.guest_privilege || 'standard';
  const adminGuest = execEnabled && guestPrivilege === 'administrator';
  const [observationSeconds, setObservationSeconds] = useState(null);

  const effectiveSeconds = observationSeconds ?? obsBounds?.default ?? 120;

  return (
    <NewAnalysisLayout
      icon={Activity}
      title="Dynamic analysis"
      subtitle={
        execEnabled
          ? 'Restore and boot the isolated Windows VM, run fail-closed safety preflight, launch the sample automatically, open the post-launch manual inspection window immediately, collect Sysmon telemetry, and clean up.'
          : 'Restore and boot the isolated Windows VM, stage and verify the sample, then remove it and power the VM off without executing it.'
      }
      file={file}
      onFile={setFile}
      uploading={uploading}
      progress={progress}
      error={error}
      onDismissError={clearError}
      submitLabel={execEnabled ? 'Start controlled dynamic run' : 'Prepare VM and stage sample'}
      submit={() =>
        submit(
          file,
          execEnabled && effectiveSeconds ? { observation_seconds: Number(effectiveSeconds) } : undefined,
        )
      }
      settings={
        <div className="space-y-3">
          <div className="flex items-center justify-between gap-3 rounded-xl border border-white/10 bg-white/[0.03] px-4 py-3">
            <div className="flex items-center gap-3">
              <Monitor className="h-4 w-4 text-slate-400" />
              <div className="text-xs text-slate-300">
                Guest: <strong className="text-white">Windows 10 · PE samples</strong>
                <span className="ml-2 text-slate-500">Linux (ELF) support is planned.</span>
              </div>
            </div>
            <Badge tone={execEnabled ? 'info' : 'muted'}>
              {execEnabled ? 'Execution enabled' : 'Execution disabled'}
            </Badge>
          </div>
          {execEnabled && obsBounds ? (
            <div className="rounded-xl border border-white/10 bg-white/[0.03] px-4 py-3">
              <label className="flex items-center justify-between text-xs text-slate-300">
                <span>Execution timeout (seconds)</span>
                <span className="font-mono text-slate-400">
                  {obsBounds.min}s – {obsBounds.max}s (default {obsBounds.default}s)
                </span>
              </label>
              <input
                type="number"
                min={obsBounds.min}
                max={obsBounds.max}
                value={effectiveSeconds}
                onChange={(e) => setObservationSeconds(e.target.value)}
                className="mt-2 w-full rounded-lg border border-white/10 bg-slate-950/60 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-400/50 focus:outline-none"
              />
            </div>
          ) : null}
        </div>
      }
      side={
        <>
          <Card>
            <CardHeader title="What happens" icon={Timer} />
            <ol className="space-y-3 p-5 text-sm text-slate-300">
              {(execEnabled
                ? [
                    'Restore the clean powered-off snapshot and verify VM identity',
                    'Check .vmx network settings, boot the VM, and wait for VMware Tools',
                    'Copy and verify the sample SHA-256, then run fail-closed preflight & isolation probes',
                    'Start the Sysmon collector, launch the sample automatically, and open the post-launch manual inspection window immediately',
                    'Inspect the running VM while the bounded process monitor and Sysmon collection stay active',
                    'Finish or stop the inspection, collect remaining telemetry, delete sample/artifacts, and power the VM off',
                  ]
                : [
                    'Restore the clean VM snapshot',
                    'Check the VM network and boot it',
                    'Wait for VMware Tools',
                    'Copy the uploaded sample to the guest desktop and verify its SHA-256',
                    'Import telemetry, then clean up',
                  ]
              ).map((s, i) => (
                <li key={s} className="flex gap-3">
                  <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-sky-400/20 text-[11px] font-semibold text-sky-200">
                    {i + 1}
                  </span>
                  {s}
                </li>
              ))}
            </ol>
          </Card>
          {execEnabled ? (
            <Card className={adminGuest ? 'border-amber-300/30 p-5' : 'p-5'}>
              <div className={`flex items-center gap-2 ${adminGuest ? 'text-amber-200' : 'text-slate-300'}`}>
                <ShieldAlert className="h-4 w-4" />
                <span className="text-sm font-semibold">
                  Guest privilege: {guestPrivilege}
                </span>
                <Badge tone={adminGuest ? 'warn' : 'muted'}>
                  {adminGuest ? 'Administrator' : 'Standard'}
                </Badge>
              </div>
              <p className="mt-2 text-xs leading-relaxed text-slate-300">
                {adminGuest
                  ? 'The dedicated guest account is a local Administrator. A sample that requests elevation can make system-wide changes inside the guest. UAC stays enabled, so Windows still asks for consent; the VM is disposable and is restored from the clean snapshot before every run.'
                  : 'The dedicated guest account is a standard user. A sample that requests administrator elevation cannot obtain it unless a guest operator explicitly approves a UAC prompt.'}
              </p>
            </Card>
          ) : null}
          <Card className="border-amber-300/30 p-5">
            <div className="flex items-center gap-2 text-amber-200">
              <AlertTriangle className="h-4 w-4" />
              <span className="text-sm font-semibold">Current limitations</span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">
              {execEnabled
                ? 'Controlled execution requires all fail-closed preflight and isolation checks to pass. The sample launches automatically; if Windows shows a UAC prompt it stays visible in the guest console for you, and the manual inspection window opens only after the process and its application window are confirmed. The VM stays available while the bounded process monitor and Sysmon collection remain active. Browser console access (Guacamole/VNC), REMnux packet capture, and behavioral verdict rules are not configured yet, so verdicts remain inconclusive.'
                : 'Automatic sample execution is disabled server-side (VMWARE_EXECUTION_ENABLED=false). Browser access through Guacamole/VNC is not configured yet. This run stages and verifies the sample, then cleans up.'}
            </p>
          </Card>
        </>
      }
    />
  );
}
