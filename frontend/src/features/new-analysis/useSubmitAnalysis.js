// Hook that uploads a sample, tracks progress and navigates to the new analysis.
import { useCallback, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { analysesApi } from '../../api/analyses.js';

export function useSubmitAnalysis(mode) {
  const navigate = useNavigate();
  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState(null);
  const controller = useRef(null);

  const submit = useCallback(
    async (file, options) => {
      setUploading(true);
      setProgress(0);
      setError(null);
      controller.current = new AbortController();
      try {
        const created = await analysesApi.upload({
          file,
          mode,
          options,
          onProgress: setProgress,
          signal: controller.current.signal,
        });
        navigate(`/analyses/${created.analysis_id}`);
      } catch (e) {
        if (e?.name !== 'AbortError') setError(e.message);
      } finally {
        setUploading(false);
      }
    },
    [mode, navigate],
  );

  return { submit, uploading, progress, error, clearError: () => setError(null) };
}
