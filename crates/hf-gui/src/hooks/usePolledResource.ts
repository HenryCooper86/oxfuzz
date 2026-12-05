import { useCallback, useEffect, useMemo, useState } from "react";
import { createLatestRefresh } from "../lib/scheduleRecovery";

/** Poll one context, discarding superseded responses and previous-context data; a failed poll keeps the last good data. */
export function usePolledResource<T>(load: () => Promise<T>, enabled = true) {
  const [state, setState] = useState<{ source: typeof load; data: T | null; error: string | null; loading: boolean }>({ source: load, data: null, error: null, loading: true });
  const refresh = useMemo(() => createLatestRefresh({
    load,
    onStart: () => setState(previous => {
      const data = previous.source === load ? previous.data : null;
      // Background polls keep what is on screen; only the first read is "loading".
      return { source: load, data, error: data === null ? null : previous.error, loading: data === null };
    }),
    commit: data => setState({ source: load, data, error: null, loading: false }),
  }), [load]);
  const reload = useCallback(() => refresh.refresh().catch((cause: unknown) => {
    // A failed poll keeps the last good data; the error is shown beside it.
    setState(previous => ({ source: load, data: previous.source === load ? previous.data : null, error: String(cause), loading: false }));
  }), [load, refresh]);
  useEffect(() => {
    if (!enabled) return;
    refresh.activate(); void reload();
    const timer = setInterval(() => void reload(), 5000);
    return () => { refresh.deactivate(); clearInterval(timer); };
  }, [enabled, refresh, reload]);
  const current = enabled && state.source === load ? state : { data: null, error: null, loading: enabled };
  return { ...current, reload };
}
