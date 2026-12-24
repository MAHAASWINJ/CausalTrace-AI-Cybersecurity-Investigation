import { useCallback, useEffect, useRef, useState } from "react";
import { api, errorMessage } from "./api";

/** Fetch JSON from the API with loading / error state and a reload function. */
export function useApi<T>(url: string | null, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(!!url);
  const seq = useRef(0);

  const load = useCallback(async () => {
    if (!url) {
      setLoading(false);
      return;
    }
    const id = ++seq.current;
    setLoading(true);
    setError(null);
    try {
      const res = await api.get<T>(url);
      if (id === seq.current) setData(res.data);
    } catch (e) {
      if (id === seq.current) setError(errorMessage(e, "Failed to load data"));
    } finally {
      if (id === seq.current) setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [url, ...deps]);

  useEffect(() => {
    void load();
  }, [load]);

  return { data, error, loading, reload: load, setData };
}

const INV_KEY = "ct.currentInvestigation";

export function getCurrentInvestigation(): number | null {
  const v = localStorage.getItem(INV_KEY);
  return v ? Number(v) : null;
}

export function setCurrentInvestigation(id: number | null) {
  if (id == null) localStorage.removeItem(INV_KEY);
  else localStorage.setItem(INV_KEY, String(id));
  window.dispatchEvent(new Event("ct-investigation"));
}

export function useCurrentInvestigation(): number | null {
  const [id, setId] = useState<number | null>(getCurrentInvestigation());
  useEffect(() => {
    const h = () => setId(getCurrentInvestigation());
    window.addEventListener("ct-investigation", h);
    return () => window.removeEventListener("ct-investigation", h);
  }, []);
  return id;
}
