/**
 * API calls for accounts and the login session.
 *
 * Exports `authApi`: me() (GET /api/auth/me), login(email, password), register(name, email,
 * password) and logout(), all under /api/auth.
 * Passwords are sent once, in the request body, and are never stored in the browser. The
 * session itself is an httpOnly cookie that the backend sets and clears, so no token is
 * handled in JavaScript.
 * Used by features/auth/AuthProvider.jsx, which keeps the current user for the rest of the app.
 */
import { request } from './client.js';

export const authApi = {
  me: () => request('/api/auth/me'),
  login: (email, password) => request('/api/auth/login', { method: 'POST', json: { email, password } }),
  register: (name, email, password) =>
    request('/api/auth/register', { method: 'POST', json: { name, email, password } }),
  logout: () => request('/api/auth/logout', { method: 'POST' }),
};
