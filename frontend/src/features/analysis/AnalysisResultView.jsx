// Chooses the static or dynamic result view for a finished analysis.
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
