/**
 * Draws a relationship graph (nodes and arrows) as inline SVG, with zoom buttons.
 *
 * Props: nodes ({ id, label, type, state, module }), edges ({ from, to, relationship }) and an
 * optional emptyMessage.
 * Layout is computed here, in columns: nodes with no incoming edge go in the first column, and
 * every other node goes one column to the right of the node that first reaches it (breadth
 * first). Nodes that cannot be reached from a start node fall back to the first column. Each
 * column is centered vertically. Edges that point to a missing node are skipped.
 * Node colour depends on `type` (sample, process, finding, technique, ioc, session, or a
 * default), and a legend lists the types that are present. Zoom goes from 50% to 200%, and the
 * graph scrolls inside its box when it is larger.
 * The graph only displays the nodes and edges it is given; it never invents any, and with no
 * nodes it says so. Labels are SVG text drawn by React, never HTML, so text coming from a
 * sample cannot inject markup.
 * Used by features/report/ReportPanel.jsx.
 */
import { useId, useMemo, useState } from 'react';
import { Maximize2, Network, ZoomIn, ZoomOut } from 'lucide-react';
import { truncate, titleCase } from '../lib/format.js';

const NODE_W = 178;
const NODE_H = 62;
const GAP_X = 92;
const GAP_Y = 22;
const PAD = 30;

const TYPE_STYLE = {
  sample: { fill: 'rgba(8,145,178,0.22)', stroke: '#22d3ee', text: '#cffafe' },
  process: { fill: 'rgba(37,99,235,0.20)', stroke: '#60a5fa', text: '#dbeafe' },
  finding: { fill: 'rgba(217,119,6,0.18)', stroke: '#fbbf24', text: '#fef3c7' },
  technique: { fill: 'rgba(124,58,237,0.20)', stroke: '#a78bfa', text: '#ede9fe' },
  ioc: { fill: 'rgba(225,29,72,0.18)', stroke: '#fb7185', text: '#ffe4e6' },
  session: { fill: 'rgba(5,150,105,0.20)', stroke: '#34d399', text: '#d1fae5' },
  default: { fill: 'rgba(51,65,85,0.35)', stroke: '#94a3b8', text: '#e2e8f0' },
};

function styleFor(type) {
  return TYPE_STYLE[type] || TYPE_STYLE.default;
}

function computeLayout(nodes, edges) {
  const byId = new Map(nodes.map((node) => [node.id, node]));
  const adjacency = new Map(nodes.map((node) => [node.id, []]));
  const indegree = new Map(nodes.map((node) => [node.id, 0]));

  const validEdges = edges.filter((edge) => byId.has(edge.from) && byId.has(edge.to));
  for (const edge of validEdges) {
    adjacency.get(edge.from).push(edge.to);
    indegree.set(edge.to, (indegree.get(edge.to) || 0) + 1);
  }

  const depth = new Map();
  const queue = [];
  for (const node of nodes) {
    if ((indegree.get(node.id) || 0) === 0) {
      depth.set(node.id, 0);
      queue.push(node.id);
    }
  }
  if (!queue.length && nodes.length) {
    depth.set(nodes[0].id, 0);
    queue.push(nodes[0].id);
  }

  while (queue.length) {
    const id = queue.shift();
    const currentDepth = depth.get(id);
    for (const next of adjacency.get(id) || []) {
      if (!depth.has(next)) {
        depth.set(next, currentDepth + 1);
        queue.push(next);
      }
    }
  }
  for (const node of nodes) {
    if (!depth.has(node.id)) depth.set(node.id, 0);
  }

  const maxDepth = Math.max(0, ...depth.values());
  const groups = new Map();
  for (const node of nodes) {
    const level = depth.get(node.id);
    if (!groups.has(level)) groups.set(level, []);
    groups.get(level).push(node);
  }

  const maxRows = Math.max(1, ...[...groups.values()].map((group) => group.length));
  const width = PAD * 2 + (maxDepth + 1) * NODE_W + maxDepth * GAP_X;
  const height = PAD * 2 + maxRows * NODE_H + Math.max(0, maxRows - 1) * GAP_Y;

  const positions = new Map();
  for (const [level, group] of groups) {
    const groupHeight = group.length * NODE_H + Math.max(0, group.length - 1) * GAP_Y;
    const startY = PAD + (height - PAD * 2 - groupHeight) / 2;
    const x = PAD + level * (NODE_W + GAP_X);
    group.forEach((node, index) => {
      positions.set(node.id, {
        node,
        x,
        y: startY + index * (NODE_H + GAP_Y),
      });
    });
  }

  return { width, height, positions, validEdges };
}

function edgePath(from, to) {
  const sx = from.x + NODE_W;
  const sy = from.y + NODE_H / 2;
  const tx = to.x;
  const ty = to.y + NODE_H / 2;

  if (tx <= sx) {
    const lift = Math.min(from.y, to.y) - 28;
    return `M ${sx} ${sy} C ${sx + 56} ${lift}, ${tx - 56} ${lift}, ${tx} ${ty}`;
  }

  const offset = Math.max(36, (tx - sx) / 2);
  return `M ${sx} ${sy} C ${sx + offset} ${sy}, ${tx - offset} ${ty}, ${tx} ${ty}`;
}

export default function GraphView({ nodes = [], edges = [], emptyMessage }) {
  const [scale, setScale] = useState(1);
  const markerId = useId().replace(/[^a-zA-Z0-9_-]/g, '');

  const layout = useMemo(() => computeLayout(nodes, edges), [nodes, edges]);

  if (!nodes.length) {
    return (
      <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-white/10 px-4 py-14 text-center">
        <Network className="mb-3 h-6 w-6 text-slate-600" />
        <p className="text-sm font-medium text-slate-300">No graph data</p>
        <p className="mt-1 max-w-sm text-xs text-slate-500">
          {emptyMessage || 'The report did not produce graph nodes for this analysis.'}
        </p>
      </div>
    );
  }

  const types = [...new Set(nodes.map((node) => node.type || 'default'))];

  return (
    <div className="overflow-hidden rounded-xl border border-white/[0.06] bg-slate-950/40">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.06] px-3 py-2">
        <div className="flex items-center gap-2 text-[10px] text-slate-500">
          <Network className="h-3.5 w-3.5" />
          <span className="font-mono">{nodes.length}</span> nodes
          <span className="text-slate-700">·</span>
          <span className="font-mono">{edges.length}</span> edges
        </div>
        <div className="flex items-center gap-1">
          <button
            type="button"
            className="icon-btn !h-7 !w-7"
            onClick={() => setScale((value) => Math.max(0.5, Number((value - 0.15).toFixed(2))))}
            aria-label="Zoom out"
            title="Zoom out"
          >
            <ZoomOut className="h-3.5 w-3.5" />
          </button>
          <span className="w-10 text-center font-mono text-[10px] text-slate-500">
            {Math.round(scale * 100)}%
          </span>
          <button
            type="button"
            className="icon-btn !h-7 !w-7"
            onClick={() => setScale((value) => Math.min(2, Number((value + 0.15).toFixed(2))))}
            aria-label="Zoom in"
            title="Zoom in"
          >
            <ZoomIn className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            className="icon-btn !h-7 !w-7"
            onClick={() => setScale(1)}
            aria-label="Reset zoom"
            title="Reset zoom"
          >
            <Maximize2 className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      <div className="max-h-[560px] overflow-auto p-2">
        <svg
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          width={layout.width * scale}
          height={layout.height * scale}
          className="max-w-none"
          role="img"
          aria-label={`Relationship graph with ${nodes.length} nodes and ${edges.length} edges`}
        >
          <defs>
            <marker
              id={`arrow-${markerId}`}
              viewBox="0 0 10 10"
              refX="9"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 0 L 10 5 L 0 10 z" fill="rgba(148,163,184,0.55)" />
            </marker>
          </defs>

          {layout.validEdges.map((edge, index) => {
            const from = layout.positions.get(edge.from);
            const to = layout.positions.get(edge.to);
            if (!from || !to) return null;
            return (
              <path
                key={`${edge.from}-${edge.to}-${index}`}
                d={edgePath(from, to)}
                fill="none"
                stroke="rgba(148,163,184,0.32)"
                strokeWidth="1.2"
                markerEnd={`url(#arrow-${markerId})`}
              >
                <title>{`${from.node.label || from.node.id} → ${to.node.label || to.node.id} (${edge.relationship || 'related'})`}</title>
              </path>
            );
          })}

          {[...layout.positions.values()].map(({ node, x, y }) => {
            const style = styleFor(node.type || 'default');
            const label = truncate(node.label || node.id, 25);
            const sub = truncate(node.id, 24);
            return (
              <g key={node.id} transform={`translate(${x}, ${y})`}>
                <title>
                  {`${node.label || node.id}\ntype: ${node.type || 'unknown'}${node.module ? `\nmodule: ${node.module}` : ''}`}
                </title>
                <rect
                  width={NODE_W}
                  height={NODE_H}
                  rx="11"
                  fill={style.fill}
                  stroke={style.stroke}
                  strokeWidth="1"
                />
                <rect width="3.5" height={NODE_H - 12} x="0.75" y="6" rx="2" fill={style.stroke} />
                <text
                  x="13"
                  y="20"
                  fill={style.stroke}
                  fontSize="8.5"
                  fontWeight="700"
                  letterSpacing="1.2"
                  style={{ textTransform: 'uppercase' }}
                >
                  {(node.type || 'node').toUpperCase()}
                </text>
                <text x="13" y="37" fill={style.text} fontSize="11.5" fontWeight="600">
                  {label}
                </text>
                <text x="13" y="51" fill="rgba(148,163,184,0.75)" fontSize="9" fontFamily="ui-monospace, monospace">
                  {node.state ? `${node.state} · ${sub}` : sub}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-white/[0.06] px-3 py-2">
        {types.map((type) => {
          const style = styleFor(type);
          return (
            <span key={type} className="inline-flex items-center gap-1.5 text-[10px] text-slate-500">
              <span
                className="h-2 w-2 rounded-sm"
                style={{ background: style.stroke, opacity: 0.85 }}
              />
              {titleCase(type)}
            </span>
          );
        })}
      </div>
    </div>
  );
}
