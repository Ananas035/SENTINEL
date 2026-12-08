/**
 * API calls for analyses (an uploaded sample plus one run of one mode, static or dynamic).
 *
 * Exports `analysesApi` with:
 *  - upload({ file, mode, options, onProgress, signal }): POST /api/analyses?mode=... as
 *    multipart form data (the file plus the mode options as JSON). It uses XMLHttpRequest
 *    instead of fetch only because fetch cannot report upload progress; onProgress receives
 *    0 to 100. An AbortSignal cancels the upload. It sends the session cookie and fails with
 *    the same ApiError shape as every other call.
 *  - get(id): GET /api/analyses/{id}, the run with its status, stage and results.
 *  - report(id): GET /api/analyses/{id}/report.
 *  - list(limit = 50): GET /api/analyses?limit=N.
 * The server decides what is accepted (file types, size, options). The UI only mirrors the
 * limits it reads from /api/meta. Ids and numbers are URL-encoded before going into a URL.
 */
import { API_BASE, ApiError, errorFromPayload, request } from './client.js';

function upload({ file, mode, options, onProgress, signal }) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const form = new FormData();
    form.append('file', file, file.name);
    if (options) form.append('options', JSON.stringify(options));

    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      fn(value);
    };
    const onAbort = () => xhr.abort();

    xhr.open('POST', `${API_BASE}/api/analyses?mode=${encodeURIComponent(mode)}`, true);
    xhr.withCredentials = true;
    xhr.setRequestHeader('Accept', 'application/json');
    if (onProgress) {
      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable && e.total > 0) onProgress(Math.round((e.loaded / e.total) * 100));
      };
    }
    xhr.onerror = () => finish(reject, new ApiError('Cannot reach the Sentinel API. Is the backend running?', { code: 'network_error' }));
    xhr.onabort = () => finish(reject, new DOMException('Upload cancelled', 'AbortError'));
    xhr.onload = () => {
      let payload = null;
      try {
        payload = xhr.responseText ? JSON.parse(xhr.responseText) : null;
      } catch {
        payload = xhr.responseText;
      }
      if (xhr.status >= 200 && xhr.status < 300) finish(resolve, payload);
      else finish(reject, errorFromPayload(xhr.status, payload));
    };
    if (signal?.aborted) return reject(new DOMException('Upload cancelled', 'AbortError'));
    signal?.addEventListener('abort', onAbort, { once: true });
    xhr.send(form);
  });
}

export function vncTunnelUrl(id) {
  const path = `/api/analyses/${encodeURIComponent(id)}/vnc/tunnel`;
  if (API_BASE) {
    const wsBase = API_BASE.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:');
    return `${wsBase}${path}`;
  }
  const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${scheme}//${window.location.host}${path}`;
}

export const analysesApi = {
  upload,
  get: (id) => request(`/api/analyses/${encodeURIComponent(id)}`),
  stopVm: (id) => request(`/api/analyses/${encodeURIComponent(id)}/stop-vm`, { method: 'POST' }),
  vncStatus: (id) => request(`/api/analyses/${encodeURIComponent(id)}/vnc`),
  report: (id) => request(`/api/analyses/${encodeURIComponent(id)}/report`),
  generateReport: (id) => request(`/api/analyses/${encodeURIComponent(id)}/report`, { method: 'POST' }),
  list: (limit = 50) => request(`/api/analyses?limit=${encodeURIComponent(limit)}`),
};
