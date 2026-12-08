/**
 * Page for one analysis (route /analyses/:analysisId): shows whichever state the run is in.
 *
 * It loads the analysis through the useAnalysis hook, which keeps polling while the run is
 * queued or running, and renders exactly one of these:
 *   - an error banner (a 404 is reported as "Analysis not found", anything else as a load error)
 *   - a spinner while the first response is pending
 *   - ProgressPanel plus SampleMetadata while the run is queued or running
 *   - FailedPanel plus SampleMetadata when the run failed
 *   - AnalysisResultView once the run finished
 *
 * FailedPanel shows the stage where the run stopped and the backend's error code and message
 * as plain text. It always says that a failed run has no verdict and is never reported as clean.
 * This page decides nothing about the sample; it only displays what the backend returned.
 */
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, XOctagon } from 'lucide-react';
import { useAnalysis } from './useAnalysis.js';
import { useMeta } from '../../lib/useMeta.js';
import AnalysisResultView from './AnalysisResultView.jsx';
import ProgressPanel from './components/ProgressPanel.jsx';
import SampleMetadata from './components/SampleMetadata.jsx';
import StopVmButton from './components/StopVmButton.jsx';
import SandboxScreen from '../dynamic/components/SandboxScreen.jsx';
import { Card, CardHeader, ErrorBanner, Spinner } from '../../components/ui.jsx';
import { stageLabel } from '../../lib/format.js';

function FailedPanel({ analysis }) {
  const [code, ...rest] = String(analysis.error || 'unknown_error').split(':');
  const message = rest.join(':').trim();
  return (
    <Card className="border-rose-400/30">
      <CardHeader
        title="Analysis did not complete"
        subtitle={`Stopped at: ${stageLabel(analysis.stage)}`}
        icon={XOctagon}
      />
      <div className="space-y-3 p-5">
        <p className="font-mono text-sm text-rose-200">{code}</p>
        {message ? <p className="text-sm text-slate-300">{message}</p> : null}
        <p className="text-xs text-slate-400">
          No result was produced, so there is no verdict. A failed run is never reported as clean.
        </p>
        {analysis.vm_quarantined ? (
          <p className="rounded-lg border border-amber-500/20 bg-amber-500/[0.06] px-3.5 py-2.5 text-[11px] leading-relaxed text-amber-200/80">
            The sandbox VM is quarantined. Use “Stop VM” to force it off and clear the quarantine before
            another dynamic run.
          </p>
        ) : null}
      </div>
    </Card>
  );
}

export default function AnalysisPage() {
  const { analysisId } = useParams();
  const { analysis, error } = useAnalysis(analysisId);
  const { meta } = useMeta();
  const guacamoleEnabled = Boolean(meta?.guacamole?.enabled);
  const liveInspection =
    analysis?.mode === 'dynamic' &&
    analysis?.status === 'running' &&
    analysis?.vm_inspection?.state === 'inspecting';

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link to="/analyses" className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-white">
          <ArrowLeft className="h-3.5 w-3.5" /> History
        </Link>
        {analysis?.mode === 'dynamic' && ['completed', 'failed'].includes(analysis.status) ? (
          <StopVmButton analysisId={analysis.analysis_id} />
        ) : null}
      </div>

      {error ? (
        <ErrorBanner title={error.status === 404 ? 'Analysis not found' : 'Could not load analysis'} message={error.message} />
      ) : !analysis ? (
        <div className="flex justify-center p-16">
          <Spinner className="h-6 w-6 text-sky-300" />
        </div>
      ) : analysis.status === 'queued' || analysis.status === 'running' ? (
        <div className="space-y-6">
          {liveInspection ? (
            <SandboxScreen
              analysisId={analysis.analysis_id}
              live
              guacamoleEnabled={guacamoleEnabled}
            />
          ) : null}
          <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_420px]">
            <ProgressPanel analysis={analysis} guacamoleEnabled={guacamoleEnabled} />
            <SampleMetadata analysis={analysis} />
          </div>
        </div>
      ) : analysis.status === 'failed' ? (
        <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_420px]">
          <FailedPanel analysis={analysis} />
          <SampleMetadata analysis={analysis} />
        </div>
      ) : (
        <AnalysisResultView analysis={analysis} />
      )}
    </div>
  );
}
