/**
 * API calls for server information that does not belong to a user.
 *
 * Exports `metaApi`:
 *  - get(): GET /api/meta, the capabilities and limits (accepted file types, upload size and
 *    so on), so the UI follows the server instead of hardcoding them.
 *  - health(): GET /api/health, whether the API and its database are up.
 * Used by lib/useMeta.js (meta) and by the status dot in app/layout/AppShell.jsx (health).
 */
import { request } from './client.js';

export const metaApi = {
  get: () => request('/api/meta'),
  health: () => request('/api/health'),
};
