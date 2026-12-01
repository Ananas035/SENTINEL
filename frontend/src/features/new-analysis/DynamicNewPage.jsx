/**
 * Page to upload a sample for VM preparation. The backend restores and boots the isolated
 * Windows VM, copies the sample into the guest, verifies it, then removes it and powers the
 * VM off without launching it.
 */
import { useState } from 'react';
import { Activity, AlertTriangle, Monitor, Timer } from 'lucide-react';
import NewAnalysisLayout from './components/NewAnalysisLayout.jsx';
import { useSubmitAnalysis } from './useSubmitAnalysis.js';
import { Card, CardHeader } from '../../components/ui.jsx';

export default function DynamicNewPage() {
  const { submit, uploading, progress, error, clearError } = useSubmitAnalysis('dynamic');
  const [file, setFile] = useState(null);

  return (
    <NewAnalysisLayout
      icon={Activity}
      title="Dynamic analysis"
      subtitle="Restore and boot the isolated Windows VM, stage and verify the sample, then power the VM off. The sample is not executed."
      file={file}
      onFile={setFile}
      uploading={uploading}
      progress={progress}
      error={error}
      onDismissError={clearError}
      submitLabel="Prepare VM and stage sample"
      submit={() => submit(file)}
      settings={
        <div className="flex items-center gap-3 rounded-xl border border-white/10 bg-white/[0.03] px-4 py-3">
          <Monitor className="h-4 w-4 text-slate-400" />
          <div className="text-xs text-slate-300">
            Guest: <strong className="text-white">Windows 10 · PE samples</strong>
            <span className="ml-2 text-slate-500">Linux (ELF) support is planned.</span>
          </div>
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
                'Verify the sample hash, then remove it and power the VM off',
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
              <span className="text-sm font-semibold">Current limitations</span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">
              The sample is not launched. Browser access through Guacamole/VNC and telemetry collection are not configured yet.
              This run only prepares the VM, stages and verifies the sample, then cleans up.
            </p>
          </Card>
        </>
      }
    />
  );
}
