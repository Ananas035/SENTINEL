/**
 * "Finish manual inspection and clean up" for an open post-execution manual window.
 *
 * This is the explicit action that ends the manual window, collects the remaining guest
 * telemetry, and advances to verified cleanup. It never executes a sample.
 *
 * The button is idempotent: repeated clicks are safe and a 409 from the backend is
 * reported as "already finished", not an error. It only reports what the API answered;
 * the page keeps polling for the real stage.
 */
import { useState } from 'react';
import { Loader2, SquareCheckBig } from 'lucide-react';
import { analysesApi } from '../../../api/analyses.js';

export default function FinishInspectionButton({ analysisId }) {
  const [busy, setBusy] = useState(false);
  const [accepted, setAccepted] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const [failed, setFailed] = useState(false);

  const finishInspection = async () => {
    if (busy || accepted) return;
    setBusy(true);
    setFeedback(null);
    setFailed(false);
    try {
      const result = await analysesApi.finishVm(analysisId);
      setAccepted(true);
      setFeedback(
        result.status === 'finishing'
          ? 'Inspection ended; collecting remaining telemetry and cleaning up.'
          : 'The inspection window has already ended.',
      );
    } catch (error) {
      setAccepted(false);
      setFailed(true);
      if (error?.code === 'not_inspecting') {
        setFeedback('The inspection window has already closed.');
      } else {
        setFeedback(error.message || 'Could not finish the inspection.');
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-wrap items-center justify-end gap-2">
      <button
        type="button"
        onClick={finishInspection}
        disabled={busy || accepted}
        title="End the post-execution inspection, collect remaining telemetry, and clean up the VM"
        className="inline-flex items-center gap-2 rounded-lg border border-emerald-400/30 bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-200 transition hover:bg-emerald-500/20 disabled:cursor-wait disabled:opacity-60"
      >
        {busy || accepted ? (
          <Loader2 className="h-3.5 w-3.5 animate-spin" />
        ) : (
          <SquareCheckBig className="h-3.5 w-3.5" />
        )}
        {busy || accepted ? 'Finishing inspection…' : 'Finish manual inspection and clean up'}
      </button>
      {feedback ? (
        <span
          role={failed ? 'alert' : 'status'}
          className={`text-xs ${failed ? 'text-rose-300' : 'text-emerald-300'}`}
        >
          {feedback}
        </span>
      ) : null}
    </div>
  );
}
