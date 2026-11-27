/**
 * React hook that loads the server's capabilities and limits (GET /api/meta) once.
 *
 * Returns { meta, error }. meta stays null until the request succeeds. The first successful
 * answer is cached at module level, so every component that calls useMeta() shares it and the
 * request is not repeated. A failed request is not cached: error holds its message, and the
 * request is tried again the next time the hook is mounted.
 * It lets forms follow the server's limits (accepted file types, upload size, dynamic bounds)
 * instead of hardcoding them. The server still enforces every limit itself.
 */
import { useEffect, useState } from 'react';
import { metaApi } from '../api/meta.js';

let cached = null;

/** Server-published capabilities and limits (file types, upload size, dynamic bounds). */
export function useMeta() {
  const [meta, setMeta] = useState(cached);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (cached) return undefined;
    let alive = true;
    metaApi
      .get()
      .then((m) => {
        cached = m;
        if (alive) setMeta(m);
      })
      .catch((e) => alive && setError(e.message));
    return () => {
      alive = false;
    };
  }, []);

  return { meta, error };
}
