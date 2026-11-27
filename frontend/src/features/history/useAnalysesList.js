/**
 * Hook that loads the signed-in user's list of analyses from the API.
 *
 * useAnalysesList(limit = 50) returns { items, error, reload }. "items" stays null until the
 * first response arrives, then holds the list (an empty list if the backend sends none). "error"
 * is the error message text when loading fails. "reload" fetches the list again. The hook loads
 * once on mount, and again if the limit changes. It does not poll.
 *
 * Used by HomePage (recent runs, limit 6) and HistoryPage (limit 200).
 */
import { useCallback, useEffect, useState } from 'react';
import { analysesApi } from '../../api/analyses.js';

export function useAnalysesList(limit = 50) {
  const [items, setItems] = useState(null);
  const [error, setError] = useState(null);

  const reload = useCallback(async () => {
    try {
      const data = await analysesApi.list(limit);
      setItems(data.items || []);
      setError(null);
    } catch (e) {
      setError(e.message);
    }
  }, [limit]);

  useEffect(() => {
    reload();
  }, [reload]);

  return { items, error, reload };
}
