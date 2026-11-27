/**
 * Hook that loads one analysis from the API and keeps it fresh while it is running.
 *
 * useAnalysis(analysisId, intervalMs = 2000) returns { analysis, error, reload }. It fetches
 * through analysesApi.get, then fetches again every intervalMs for as long as the status is
 * "queued" or "running". Polling stops once the run reaches any other status, when a request
 * fails (the error is returned), or when the component unmounts or the ID changes.
 *
 * Used by AnalysisPage. The hook only passes data through; it never changes or guesses status.
 */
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
