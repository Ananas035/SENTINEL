/**
 * Display helpers shared by the dynamic result components. Presentation only.
 *
 * Contents:
 *   - DYNAMIC_VERDICT_UI: headline text and colour tone for each of the four dynamic verdicts
 *     (malicious, suspicious, no_threats_detected, inconclusive).
 *   - SEVERITY_ORDER and SEVERITY_TONE: how finding severities are sorted and coloured.
 *   - buildProcessForest(tree): turns the flat process nodes and parent-to-child edges into a
 *     lookup map, a children map and a list of root processes (the sample's root comes first).
 *     Edges that point to unknown processes are ignored.
 *
 * Nothing here decides whether a sample is malicious. The verdict is computed by the backend,
 * and the UI only chooses how to show it.
 */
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
