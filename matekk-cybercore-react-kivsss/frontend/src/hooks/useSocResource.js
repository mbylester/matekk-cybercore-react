import { useCallback, useEffect, useState } from "react";

export function useSocResource(loader, initialData) {
  const [data, setData] = useState(initialData);
  const [source, setSource] = useState("demo");
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const result = await loader();
      setData(result.data);
      setSource(result.source);
      setError(result.error);
      return result;
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
      return null;
    } finally {
      setLoading(false);
    }
  }, [loader]);

  useEffect(() => { void refresh(); }, [refresh]);
  return { data, source, error, loading, refresh, setData };
}
