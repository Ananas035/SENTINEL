// Thin fetch wrapper shared by every API module. Session lives in an httpOnly cookie.
export const API_BASE = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/+$/, '');

const ERROR_TEXT = {
  invalid_credentials: 'Incorrect email or password.',
  email_taken: 'An account with this email already exists.',
  weak_password: 'That password is too short.',
  registration_disabled: 'Sign-up is disabled on this server.',
  not_authenticated: 'Your session has expired. Please sign in again.',
  unsupported_file_type: 'That file type is not accepted for this analysis mode.',
  LIMIT_FILE_SIZE: 'The file is larger than the server upload limit.',
  file_required: 'Attach a non-empty file first.',
  not_found: 'That item could not be found.',
  report_not_ready: 'No report is available for this analysis.',
  network_error: 'Cannot reach the Sentinel API. Is the backend running?',
};

export class ApiError extends Error {
  constructor(message, { status = 0, code = 'request_failed', detail = null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

export function errorFromPayload(status, payload) {
  const code = payload && typeof payload === 'object' && payload.error ? String(payload.error) : 'http_error';
  const detail = payload && typeof payload === 'object' && payload.detail ? String(payload.detail) : null;
  const message = detail || ERROR_TEXT[code] || `Request failed (HTTP ${status}).`;
  return new ApiError(message, { status, code, detail });
}

export async function request(path, { method = 'GET', json, body, headers, signal } = {}) {
  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method,
      credentials: 'include',
      headers: {
        Accept: 'application/json',
        ...(json !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...headers,
      },
      body: json !== undefined ? JSON.stringify(json) : body,
      signal,
    });
  } catch (error) {
    if (error?.name === 'AbortError') throw error;
    throw new ApiError(ERROR_TEXT.network_error, { code: 'network_error', detail: String(error?.message || error) });
  }

  const text = await response.text();
  let payload = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = text;
    }
  }
  if (!response.ok) throw errorFromPayload(response.status, payload);
  return payload;
}
