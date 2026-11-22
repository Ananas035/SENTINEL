// Presentation helpers for the dynamic result. No detection logic lives in the UI.
export const DYNAMIC_VERDICT_UI = {
  malicious: { headline: 'Malicious activity', tone: 'danger' },
  suspicious: { headline: 'Suspicious activity', tone: 'warn' },
  no_threats_detected: { headline: 'No threats detected', tone: 'safe' },
  inconclusive: { headline: 'Inconclusive', tone: 'muted' },
};

export const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export const SEVERITY_TONE = {
  critical: 'danger',
  high: 'danger',
  medium: 'warn',
  low: 'info',
  info: 'muted',
};

export function runSeconds(result) {
  if (!result?.started_at || !result?.completed_at) return null;
  return Math.max(0, (new Date(result.completed_at) - new Date(result.started_at)) / 1000);
}

/** Build a parent -> children map and an ordered root list from nodes + edges. */
export function buildProcessForest(tree) {
  const nodes = tree?.nodes || [];
  const byId = new Map(nodes.map((n) => [n.process_instance_id, n]));
  const children = new Map();
  const hasParent = new Set();
  for (const edge of tree?.edges || []) {
    if (!byId.has(edge.from) || !byId.has(edge.to)) continue;
    if (!children.has(edge.from)) children.set(edge.from, []);
    children.get(edge.from).push(edge.to);
    hasParent.add(edge.to);
  }
  const roots = nodes.filter((n) => !hasParent.has(n.process_instance_id));
  roots.sort((a, b) => (b.process_instance_id === tree?.root_instance_id) - (a.process_instance_id === tree?.root_instance_id));
  return { byId, children, roots };
}
