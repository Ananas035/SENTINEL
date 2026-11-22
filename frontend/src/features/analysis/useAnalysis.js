// Hook that loads an analysis and polls it while it is queued or running.
import { useCallback, useEffect, useRef, useState } from 'react';
import { analysesApi } from '../../api/analyses.js';

const ACTIVE = new Set(['queued', 'running']);

/** Loads one analysis and keeps polling while it is queued or running. */
export function useAnalysis(analysisId, intervalMs = 2000) {
  const [analysis, setAnalysis] = useState(null);
  const [error, setError] = useState(null);
  const timer = useRef(null);

  const load = useCallback(async () => {
    try {
      const data = await analysesApi.get(analysisId);
      setAnalysis(data);
      setError(null);
      return data;
    } catch (e) {
      setError(e);
      return null;
    }
  }, [analysisId]);

  useEffect(() => {
    let alive = true;
    setAnalysis(null);
    setError(null);

    const tick = async () => {
      const data = await load();
      if (!alive) return;
      if (data && ACTIVE.has(data.status)) timer.current = setTimeout(tick, intervalMs);
    };
    tick();
    return () => {
      alive = false;
      clearTimeout(timer.current);
    };
  }, [analysisId, intervalMs, load]);

  return { analysis, error, reload: load };
}
