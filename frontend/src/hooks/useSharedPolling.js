import { useEffect, useRef } from "react";
import { useLive } from "../context/LiveContext.jsx";

/**
 * Polls a callback at a fixed interval.
 *
 * Options:
 *   - intervalMs: poll interval in milliseconds (default 10000)
 *   - pauseWhenSseConnected: when true, stops polling while the SSE feed is live
 *   - immediate: when true, invokes the callback immediately on mount
 */
export function useSharedPolling(callback, { intervalMs = 10000, pauseWhenSseConnected = false, immediate = false } = {}) {
  const { connected } = useLive();
  const callbackRef = useRef(callback);
  const intervalRef = useRef(null);

  // Keep the callback ref current so we don't restart the interval on every render.
  useEffect(() => {
    callbackRef.current = callback;
  }, [callback]);

  useEffect(() => {
    let active = true;

    const run = () => {
      if (!active) return;
      if (pauseWhenSseConnected && connected) return;
      void callbackRef.current();
    };

    if (immediate) {
      void callbackRef.current();
    }

    intervalRef.current = setInterval(run, intervalMs);

    return () => {
      active = false;
      if (intervalRef.current) {
        clearInterval(intervalRef.current);
        intervalRef.current = null;
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [intervalMs, pauseWhenSseConnected, immediate, connected]);
}
