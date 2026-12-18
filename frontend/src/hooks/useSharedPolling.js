import { useEffect, useRef } from "react";
import { useLiveConnection } from "../context/LiveContext.jsx";

export function useSharedPolling(callback, {
  intervalMs = 30000,
  pauseWhenSseConnected = false,
  immediate = true,
} = {}) {
  const callbackRef = useRef(callback);
  const inFlightRef = useRef(false);
  const { connected } = useLiveConnection();
  callbackRef.current = callback;

  useEffect(() => {
    let active = true;
    const run = async () => {
      if (!active || inFlightRef.current || (pauseWhenSseConnected && connected)) return;
      inFlightRef.current = true;
      try {
        await callbackRef.current();
      } catch {
        // Callers own request error state; polling failures should not reject globally.
      } finally {
        inFlightRef.current = false;
      }
    };

    if (immediate) void run();
    const timer = window.setInterval(run, Math.max(1000, intervalMs));
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [connected, immediate, intervalMs, pauseWhenSseConnected]);
}
