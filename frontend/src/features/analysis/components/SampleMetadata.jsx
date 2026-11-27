/**
 * Card with the facts about the analyzed sample (default export: MetadataPanel).
 *
 * Shown by AnalysisPage while a run is in progress or after it failed. Props: analysis, the
 * object returned by the backend. It lists the file name, status, mode, analysis ID, size,
 * file type, upload/start/completion times, sample ID and the MD5, SHA1 and SHA256 hashes,
 * each with a copy button.
 *
 * All values come from the backend. The file name is user-supplied and untrusted, so it is
 * rendered as text only. If the backend sends no file name or file type, the card falls back
 * to the placeholders "sample.bin" and "PE", so treat those two as display defaults, not facts.
 */
import { CalendarClock, FileCode2, Fingerprint, HardDrive } from 'lucide-react';
import {
  Badge,
  Card,
  CardHeader,
  CopyButton,
  InfoRow,
} from '../../../components/ui.jsx';
import {
  formatBytes,
  formatDateTime,
  MODE_META,
  STATUS_META,
} from '../../../lib/format.js';

function HashRow({ label, value }) {
  return (
    <div className="flex items-center gap-2 py-2">
      <span className="w-14 shrink-0 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
        {label}
      </span>
      <code className="min-w-0 flex-1 break-all font-mono text-[11px] text-slate-300">
        {value || '—'}
      </code>
      {value ? <CopyButton value={value} label={`Copy ${label}`} /> : null}
    </div>
  );
}

export default function MetadataPanel({ analysis }) {
  const statusMeta = STATUS_META[analysis.status] || STATUS_META.queued;
  const modeMeta = MODE_META[analysis.mode] || { label: analysis.mode };
  const hashes = analysis.hashes || {};

  return (
    <Card>
      <CardHeader
        title="Sample metadata"
        subtitle="Hashes are computed on the host before any execution"
        icon={Fingerprint}
        actions={<Badge tone={statusMeta.tone} dot>{statusMeta.label}</Badge>}
      />

      <div className="p-5">
        <div className="flex flex-wrap items-start gap-3">
          <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-cyan-400/20 bg-cyan-400/10 text-cyan-300">
            <FileCode2 className="h-5 w-5" />
          </span>
          <div className="min-w-0 flex-1">
            <h2 className="break-all text-sm font-semibold text-slate-100">
              {analysis.original_filename || 'sample.bin'}
            </h2>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <Badge tone="info">{analysis.file_type || 'PE'}</Badge>
              <Badge tone="violet">{modeMeta.label}</Badge>
              <span className="font-mono text-[10px] text-slate-500">
                {analysis.analysis_id}
              </span>
              <CopyButton value={analysis.analysis_id} label="Copy analysis ID" />
            </div>
          </div>
        </div>

        <div className="mt-5 grid gap-x-6 gap-y-1 sm:grid-cols-2">
          <InfoRow label="File size">
            <span className="inline-flex items-center gap-1.5">
              <HardDrive className="h-3 w-3 text-slate-500" />
              {formatBytes(analysis.size)}
              <span className="text-slate-500">
                ({Number(analysis.size || 0).toLocaleString()} bytes)
              </span>
            </span>
          </InfoRow>
          <InfoRow label="File type">{analysis.file_type || 'PE'}</InfoRow>
          <InfoRow label="Uploaded">{formatDateTime(analysis.created_at)}</InfoRow>
          <InfoRow label="Started">{formatDateTime(analysis.started_at)}</InfoRow>
          <InfoRow label="Completed">{formatDateTime(analysis.completed_at)}</InfoRow>
          <InfoRow label="Sample ID" mono>
            {analysis.sample_id}
          </InfoRow>
        </div>

        <div className="mt-4 rounded-xl border border-white/[0.06] bg-white/[0.015] px-4 py-2">
          <div className="flex items-center gap-2 border-b border-white/[0.05] pb-2 pt-1">
            <CalendarClock className="h-3.5 w-3.5 text-slate-500" />
            <span className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
              Cryptographic hashes
            </span>
          </div>
          <div className="divide-y divide-white/[0.04]">
            <HashRow label="MD5" value={hashes.md5} />
            <HashRow label="SHA1" value={hashes.sha1} />
            <HashRow label="SHA256" value={hashes.sha256} />
          </div>
        </div>
      </div>
    </Card>
  );
}
