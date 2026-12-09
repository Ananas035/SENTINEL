/**
 * "Finish inspection and continue" for an open manual inspection window.
 *
 * This is deliberately separate from StopVmButton: continuing can advance to controlled
 * sample execution, while stopping only cleans up. When execution would follow, the label and
 * a confirmation dialog say so explicitly before anything is sent to the backend. The backend
 * still runs its fail-closed preflight first and never executes when execution is disabled.
 *
 * The button only reports what the API answered; the page keeps polling for the real stage.
 */
import { useState } from 'react';
import { FastForward, Loader2 } from 'lucide-react';
import { analysesApi } from '../../../api/analyses.js';

export default function ContinueInspectionButton({
  analysisId,
  willExecute = false,
  postExecution = false,
}) {
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const [failed, setFailed] = useState(false);

  const label = willExecute
    ? 'Finish inspection & execute sample'
    : postExecution
      ? 'Finish inspection & clean up'
      : 'Finish inspection & continue';
  const busyLabel = willExecute ? 'Continuing to execution…' : 'Continuing to cleanup…';
  const title = willExecute
    ? 'End the inspection window, run the fail-closed safety preflight, and execute the verified sample if it passes'
    : 'End the inspection window and continue to the next stage';

  const continueInspection = async () => {
    if (
      willExecute &&
      !window.confirm(
        'Finish the inspection and continue?\n\nSentinel will run its fail-closed safety preflight ' +
          'and, only if every check passes, execute the verified sample inside the isolated VM.',
      )
    ) {
      return;
    }
    setBusy(true);
    setFeedback(null);
    setFailed(false);
    try {
      const result = await analysesApi.continueVm(analysisId);
      setFeedback(
        result.status === 'continuing'
          ? willExecute
            ? 'Inspection ended; preflight and execution are continuing.'
            : 'Inspection ended; continuing to cleanup.'
          : 'The inspection window has already ended.',
      );
    } catch (error) {
      setBusy(false);
      setFailed(true);
      setFeedback(error.message || 'Could not continue the inspection.');
    }
  };

  return (
    <div className="flex flex-wrap items-center justify-end gap-2">
      <button
        type="button"
        onClick={continueInspection}
        disabled={busy}
        title={title}
        className="inline-flex items-center gap-2 rounded-lg border border-emerald-400/30 bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-200 transition hover:bg-emerald-500/20 disabled:cursor-wait disabled:opacity-60"
      >
        {busy ? (
          <Loader2 className="h-3.5 w-3.5 animate-spin" />
        ) : (
          <FastForward className="h-3.5 w-3.5" />
        )}
        {busy ? busyLabel : label}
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
