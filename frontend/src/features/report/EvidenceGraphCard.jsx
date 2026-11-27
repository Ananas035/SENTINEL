/**
 * EvidenceGraphCard — renders the relational evidence graph for an analysis.
 *
 * Shows the deterministic graph (nodes + edges) built by the backend reporting engine.
 * This card appears in the "Evidence Graph" tab on both StaticResultView and
 * DynamicResultView, using `analysis.evidence_graph` which the API always returns
 * once the analysis reaches `completed`.
 *
 * When no graph data is available yet (analysis still running, or graph not built),
 * an empty-state prompt is shown instead.
 *
 * Rules: displays only what the backend provides; adds no labels, verdicts or edges
 * of its own.
 */
import { GitBranch } from 'lucide-react';
import { Badge, Card, CardHeader, EmptyState } from '../../components/ui.jsx';
import GraphView from '../../components/GraphView.jsx';

export default function EvidenceGraphCard({ analysis }) {
  const graph = analysis?.evidence_graph;
  const nodes = graph?.nodes || [];
  const edges = graph?.edges || [];
  const hasGraph = nodes.length > 0;

  return (
    <Card>
      <CardHeader
        title="Evidence graph"
        subtitle={
          hasGraph
            ? `${nodes.length} node${nodes.length === 1 ? '' : 's'} · ${edges.length} relationship${edges.length === 1 ? '' : 's'}`
            : 'Relational map of the sample and its findings'
        }
        icon={GitBranch}
        actions={
          hasGraph ? (
            <div className="flex items-center gap-1.5">
              <Badge tone="info" dot>
                {nodes.filter((n) => n.type === 'finding').length} finding
                {nodes.filter((n) => n.type === 'finding').length === 1 ? '' : 's'}
              </Badge>
              {nodes.some((n) => n.type === 'technique') && (
                <Badge tone="violet">
                  {nodes.filter((n) => n.type === 'technique').length} technique
                  {nodes.filter((n) => n.type === 'technique').length === 1 ? '' : 's'}
                </Badge>
              )}
              {nodes.some((n) => n.type === 'ioc') && (
                <Badge tone="danger">
                  {nodes.filter((n) => n.type === 'ioc').length} IOC
                  {nodes.filter((n) => n.type === 'ioc').length === 1 ? '' : 's'}
                </Badge>
              )}
            </div>
          ) : null
        }
      />
      <div className="p-5">
        {hasGraph ? (
          <GraphView nodes={nodes} edges={edges} />
        ) : (
          <EmptyState
            icon={GitBranch}
            title="No graph yet"
            description={
              analysis?.status === 'completed'
                ? 'No graphable findings or process relationships were recorded for this analysis.'
                : 'The evidence graph is built once analysis completes.'
            }
          />
        )}
      </div>
    </Card>
  );
}
