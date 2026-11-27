/**
 * Shared page frame for starting an analysis, used by StaticNewPage and DynamicNewPage.
 *
 * Props: icon, title and subtitle (page heading), file and onFile (the chosen sample),
 * settings (mode-specific controls, shown in step 2), side (the info column on the right),
 * submit (called by the Start button), uploading and progress (upload state), error and
 * onDismissError (an upload error), submitLabel, and extraBlockers (messages that block
 * submitting, for example "no profile enabled").
 *
 * It reads the server's limits from /api/meta through useMeta (maximum upload size and accepted
 * file types) and shows them next to the dropzone. The Start button stays disabled until a file
 * is chosen, and while the file is over the size limit, an upload is running or any blocker
 * exists. The page says that the server decides the real file type from its bytes, not its
 * name. This layout holds no analysis logic and sends nothing itself.
 */
import { ArrowRight } from 'lucide-react';
import { Link } from 'react-router-dom';
import { Card, CardHeader, ErrorBanner, ProgressBar, Spinner } from '../../../components/ui.jsx';
import { useMeta } from '../../../lib/useMeta.js';
import { formatBytes } from '../../../lib/format.js';
import FileDropzone from './FileDropzone.jsx';

/** Shared frame for the two modes: title, dropzone, mode-specific settings, submit, side info. */
export default function NewAnalysisLayout({
  icon: Icon,
  title,
  subtitle,
  file,
  onFile,
  settings,
  side,
  submit,
  uploading,
  progress,
  error,
  onDismissError,
  submitLabel,
  extraBlockers = [],
}) {
  const { meta } = useMeta();
  const maxBytes = meta?.max_upload_bytes;
  const typeLabel = meta?.file_types?.join(', ') || '…';
  const tooBig = file && maxBytes && file.size > maxBytes;
  const blocked = !file || tooBig || uploading || extraBlockers.length > 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-4">
        <span className="flex h-12 w-12 items-center justify-center rounded-2xl bg-sky-400/15 text-sky-200 ring-1 ring-sky-300/30">
          <Icon className="h-6 w-6" />
        </span>
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">{title}</h1>
          <p className="text-sm text-slate-400">{subtitle}</p>
        </div>
      </div>

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="space-y-6">
          <Card>
            <CardHeader title="1 · Sample" subtitle={`Accepted types: ${typeLabel}${maxBytes ? ` · up to ${formatBytes(maxBytes)}` : ''}`} />
            <div className="p-5">
              <FileDropzone
                file={file}
                onFile={onFile}
                disabled={uploading}
                maxBytes={maxBytes}
                hint={`The server verifies the real file type from its bytes, not its name. Accepted: ${typeLabel}.`}
              />
            </div>
          </Card>

          <Card>
            <CardHeader title="2 · Settings" subtitle="These apply to this run only" />
            <div className="space-y-5 p-5">{settings}</div>
          </Card>

          {error ? <ErrorBanner title="Upload failed" message={error} onDismiss={onDismissError} /> : null}

          <div className="flex flex-wrap items-center gap-4">
            <button type="button" className="btn-primary px-6 py-3" disabled={blocked} onClick={submit}>
              {uploading ? <Spinner className="h-4 w-4" /> : <ArrowRight className="h-4 w-4" />}
              {uploading ? `Uploading… ${progress}%` : submitLabel}
            </button>
            {uploading ? <ProgressBar value={progress} className="w-48" /> : null}
            {extraBlockers.length ? <p className="text-xs text-amber-300">{extraBlockers[0]}</p> : null}
            <Link to="/" className="ml-auto text-xs text-slate-400 hover:text-white">
              Cancel
            </Link>
          </div>
        </div>

        <aside className="space-y-4">{side}</aside>
      </div>
    </div>
  );
}
