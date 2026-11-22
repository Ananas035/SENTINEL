// Hook that loads (and refreshes) the analyses list.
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
