/**
 * Viewer for the raw JSON of a result, with line numbers, a filter, copy and download.
 *
 * Props: title, data (any JSON-serializable value) and filename for the download.
 * Shows the pretty-printed JSON (2-space indent) one line per row. The filter box keeps only
 * the lines that contain the typed text (case-insensitive) and keeps their original line
 * numbers. Also shows the line count and size, a Copy button (copies the full JSON) and a
 * Download button (downloadJson in lib/format.js).
 * It shows exactly what the backend returned: nothing is edited, hidden or summarized. The
 * content is drawn as text by React, never as HTML, so a string taken from a sample cannot
 * inject markup.
 * Used by the Raw tab of the static and dynamic result pages.
 */
import { useMemo, useState } from 'react';
import { Braces, Copy, Download, Search } from 'lucide-react';
import { Badge, Card, CardHeader, CopyButton } from './ui.jsx';
import { downloadJson } from '../lib/format.js';

export default function JsonViewer({ title = 'Raw response', data, filename = 'sentinel-analysis.json' }) {
  const [query, setQuery] = useState('');

  const text = useMemo(() => JSON.stringify(data ?? null, null, 2), [data]);
  const lines = useMemo(() => text.split('\n'), [text]);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return lines;
    return lines
      .map((line, index) => ({ line, index }))
      .filter(({ line }) => line.toLowerCase().includes(needle));
  }, [lines, query]);

  const bytes = useMemo(() => new Blob([text]).size, [text]);

  return (
    <Card>
      <CardHeader
        title={title}
        subtitle={`${lines.length.toLocaleString()} lines · ${(bytes / 1024).toFixed(1)} KB`}
        icon={Braces}
        actions={
          <>
            <Badge tone="muted">application/json</Badge>
            <CopyButton value={text} label="Copy JSON" />
            <button
              type="button"
              className="icon-btn !h-7 !w-7"
              onClick={() => downloadJson(filename, data)}
              aria-label="Download JSON"
              title="Download JSON"
            >
              <Download className="h-3.5 w-3.5" />
            </button>
          </>
        }
      />
      <div className="space-y-3 p-5">
        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Filter lines (case-insensitive)…"
            className="w-full rounded-xl border border-white/[0.08] bg-slate-950/40 py-2.5 pl-9 pr-3 text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-400/40 focus:outline-none focus:ring-2 focus:ring-cyan-400/20"
          />
        </div>

        <div className="max-h-[640px] overflow-auto rounded-xl border border-white/[0.06] bg-[#04070d]">
          <pre className="min-w-full p-4 font-mono text-[11px] leading-relaxed text-slate-300">
            {query.trim()
              ? filtered.map(({ line, index }) => (
                  <div key={index} className="flex gap-4 hover:bg-white/[0.03]">
                    <span className="w-10 shrink-0 select-none text-right text-slate-700">
                      {index + 1}
                    </span>
                    <code className="whitespace-pre-wrap break-all">{line || ' '}</code>
                  </div>
                ))
              : lines.map((line, index) => (
                  <div key={index} className="flex gap-4 hover:bg-white/[0.03]">
                    <span className="w-10 shrink-0 select-none text-right text-slate-700">
                      {index + 1}
                    </span>
                    <code className="whitespace-pre-wrap break-all">{line || ' '}</code>
                  </div>
                ))}
          </pre>
        </div>
        {query.trim() && filtered.length === 0 ? (
          <p className="text-center text-[11px] text-slate-500">No lines match the filter.</p>
        ) : null}
        <p className="flex items-center gap-1.5 text-[10px] text-slate-600">
          <Copy className="h-3 w-3" />
          Use the copy button to paste the full analysis document into another tool.
        </p>
      </div>
    </Card>
  );
}
