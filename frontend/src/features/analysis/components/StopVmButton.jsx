/**
 * The one VM control button, used in two places:
 *   - on a finished dynamic run (or a quarantined VM): "Stop VM", which powers the VM off and
 *     also clears a quarantine;
 *   - during the manual inspection window: "Stop inspection and clean up now", which asks the
 *     running analysis to remove the staged sample and power the VM off early.
 *
 * It calls the backend and shows its answer as text; it never assumes the VM stopped on its own.
 * The labels can be overridden so each place describes what will actually happen.
 */
import { useState } from 'react';
import { Loader2, Power } from 'lucide-react';
import { analysesApi } from '../../../api/analyses.js';

export default function StopVmButton({
  analysisId,
  label = 'Stop VM',
  busyLabel = 'Stopping VM…',
  acceptedLabel = 'Stop requested',
  successText = 'VM stopped.',
  title = 'Power off the analysis VM (also clears a quarantine)',
}) {
  const [stopping, setStopping] = useState(false);
  const [accepted, setAccepted] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const [failed, setFailed] = useState(false);

  const stopVm = async () => {
    if (stopping || accepted) return;
    setStopping(true);
    setFeedback(null);
    setFailed(false);
    try {
      const result = await analysesApi.stopVm(analysisId);
      setAccepted(true);
      setFeedback(result.status === 'stopped' ? successText : 'VM was already stopped.');
    } catch (error) {
      setAccepted(false);
      setFailed(true);
      setFeedback(error.message || 'Could not stop the VM.');
    } finally {
      setStopping(false);
    }
  };

  return (
    <div className="flex flex-wrap items-center justify-end gap-2">
      <button
        type="button"
        onClick={stopVm}
        disabled={stopping || accepted}
        title={title}
        className="inline-flex items-center gap-2 rounded-lg border border-rose-400/30 bg-rose-500/10 px-3 py-2 text-xs font-medium text-rose-200 transition hover:bg-rose-500/20 disabled:cursor-wait disabled:opacity-60"
      >
        {stopping || accepted ? (
          <Loader2 className="h-3.5 w-3.5 animate-spin" />
        ) : (
          <Power className="h-3.5 w-3.5" />
        )}
        {stopping ? busyLabel : accepted ? acceptedLabel : label}
      </button>
      {feedback ? (
        <span role={failed ? 'alert' : 'status'} className={`text-xs ${failed ? 'text-rose-300' : 'text-emerald-300'}`}>
          {feedback}
        </span>
      ) : null}
    </div>
  );
}


