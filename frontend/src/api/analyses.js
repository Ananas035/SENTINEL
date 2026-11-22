// API calls for analyses: upload (with progress), list, get, report.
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

export const analysesApi = {
  upload,
  get: (id) => request(`/api/analyses/${encodeURIComponent(id)}`),
  report: (id) => request(`/api/analyses/${encodeURIComponent(id)}/report`),
  list: (limit = 50) => request(`/api/analyses?limit=${encodeURIComponent(limit)}`),
};
