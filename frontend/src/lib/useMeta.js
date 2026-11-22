// Hook that loads server capabilities and limits once.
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
