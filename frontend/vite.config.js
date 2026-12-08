/**
 * Vite build and dev-server configuration for the frontend.
 *
 * Enables the React plugin. For `npm run dev` it serves the app on 127.0.0.1:5173, so only this
 * machine can reach it, and it fails instead of silently picking another port.
 * Requests to /api are proxied to the backend, so the browser talks to a single origin and the
 * httpOnly session cookie works without CORS. The proxy target is http://127.0.0.1:8000 unless
 * VITE_DEV_API_TARGET is set in the frontend .env.
 * The proxy exists only in development. A production build needs a reverse proxy or
 * VITE_API_BASE_URL (see src/api/client.js).
 */
import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), 'VITE_');
  return {
    plugins: [react()],
    server: {
      host: '127.0.0.1',
      port: 5173,
      strictPort: true,
      proxy: {
        '/api': {
          target: env.VITE_DEV_API_TARGET || 'http://127.0.0.1:8000',
          changeOrigin: true,
          ws: true,
        },
      },
    },
  };
});
