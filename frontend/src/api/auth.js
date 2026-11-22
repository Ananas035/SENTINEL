// API calls for sign-up, sign-in, sign-out and the current user.
import { request } from './client.js';

export const authApi = {
  me: () => request('/api/auth/me'),
  login: (email, password) => request('/api/auth/login', { method: 'POST', json: { email, password } }),
  register: (name, email, password) =>
    request('/api/auth/register', { method: 'POST', json: { name, email, password } }),
  logout: () => request('/api/auth/logout', { method: 'POST' }),
};
