/**
 * Chooses which result view to show for a finished analysis.
 *
 * Used by AnalysisPage once a run has completed. A static run with a stored static_result
 * opens StaticResultView, and a dynamic run with a stored dynamic_result opens
 * DynamicResultView. The two modes are independent, so there is no combined view and no
 * combined verdict anywhere.
 *
 * If a run is marked finished but has no stored result for its mode, an explicit "completed
 * without a stored result" message is shown instead of an empty or default-looking page.
 */
import { EmptyState } from '../../components/ui.jsx';
import StaticResultView from '../static/StaticResultView.jsx';
import DynamicResultView from '../dynamic/DynamicResultView.jsx';

/** Picks the view for the analysis mode. There is no combined view: modes are independent. */
export default function AnalysisResultView({ analysis }) {
  if (analysis.mode === 'static' && analysis.static_result) return <StaticResultView analysis={analysis} />;
  if (analysis.mode === 'dynamic' && analysis.dynamic_result) return <DynamicResultView analysis={analysis} />;
  return (
    <EmptyState
      title="Completed without a stored result"
      description="The run finished but no result document was found. This should not happen; check the backend logs."
    />
  );
}
