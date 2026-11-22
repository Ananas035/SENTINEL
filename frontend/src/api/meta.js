// API call for server capabilities and limits (/api/meta).
import { request } from './client.js';

export const metaApi = {
  get: () => request('/api/meta'),
  health: () => request('/api/health'),
};
