// Drag-and-drop file picker with client-side size check.
import { useRef, useState } from 'react';
import { FileCode2, UploadCloud, X } from 'lucide-react';
import { formatBytes } from '../../../lib/format.js';

export default function FileDropzone({ file, onFile, accept, hint, disabled, maxBytes }) {
  const input = useRef(null);
  const [over, setOver] = useState(false);
  const tooBig = file && maxBytes && file.size > maxBytes;

  const take = (list) => {
    const f = list?.[0];
    if (f) onFile(f);
  };

  if (file) {
    return (
      <div className={`flex items-center gap-3 rounded-2xl border p-4 ${tooBig ? 'border-rose-400/50 bg-rose-500/10' : 'border-sky-300/30 bg-sky-400/[0.07]'}`}>
        <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-sky-400/15 text-sky-200">
          <FileCode2 className="h-5 w-5" />
        </span>
        <div className="min-w-0 flex-1">
          <p className="truncate text-sm font-semibold text-white">{file.name}</p>
          <p className="text-xs text-slate-400">
            {formatBytes(file.size)}
            {tooBig ? <span className="ml-2 font-medium text-rose-300">exceeds the {formatBytes(maxBytes)} limit</span> : null}
          </p>
        </div>
        <button type="button" className="icon-btn" onClick={() => onFile(null)} disabled={disabled} aria-label="Remove file">
          <X className="h-3.5 w-3.5" />
        </button>
      </div>
    );
  }

  return (
    <button
      type="button"
      disabled={disabled}
      onClick={() => input.current?.click()}
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        take(e.dataTransfer.files);
      }}
      className={`flex w-full flex-col items-center justify-center rounded-2xl border-2 border-dashed px-6 py-12 text-center transition ${
        over ? 'border-sky-300 bg-sky-400/10' : 'border-white/20 bg-white/[0.03] hover:border-sky-300/60 hover:bg-white/[0.06]'
      }`}
    >
      <UploadCloud className="h-9 w-9 text-sky-300" />
      <p className="mt-3 text-sm font-semibold text-white">Drop a file here, or click to browse</p>
      <p className="mt-1 text-xs text-slate-400">{hint}</p>
      <input ref={input} type="file" accept={accept} className="hidden" onChange={(e) => take(e.target.files)} />
    </button>
  );
}
