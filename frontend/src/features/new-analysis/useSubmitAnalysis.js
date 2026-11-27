/**
 * Hook that uploads a sample and starts an analysis in the given mode.
 *
 * useSubmitAnalysis(mode) ("static" or "dynamic") returns { submit, uploading, progress, error,
 * clearError }. submit(file, options) sends the file and the mode's options to the backend
 * through analysesApi.upload, reports upload progress as a percentage, and on success opens the
 * new analysis page (/analyses/:analysisId). A failed upload sets "error" to the message from
 * the backend; the hook never reports success on failure.
 *
 * Used by StaticNewPage and DynamicNewPage. The browser does not validate the file type or the
 * options in any binding way: the backend does that and its error is shown to the user.
 */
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
