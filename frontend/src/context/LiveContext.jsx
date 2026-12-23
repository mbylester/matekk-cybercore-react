import { createContext, useContext, useEffect, useRef, useState, useCallback, useMemo } from "react";
import { useLiveFeed } from "../api/client.js";

const LiveStatusContext = createContext({ connected: false });
const LiveEventsContext = createContext({ lines: [], alertCreated: null });
const AlertUpdatesContext = createContext(() => () => {});

export function LiveProvider({ children }) {
  const [lines, setLines] = useState([]);
  const updateListeners = useRef(new Set());
  const [alertCreated, setAlertCreated] = useState(null);

  const onFeedLine = useCallback((line) => {
    setLines(prev => [...prev.slice(-29), line]);
  }, []);

  const onAlertUpdate = useCallback((alert) => {
    for (const listener of updateListeners.current) listener(alert);
  }, []);
  const subscribeToUpdates = useCallback((listener) => {
    updateListeners.current.add(listener);
    return () => updateListeners.current.delete(listener);
  }, []);

  const onAlertCreated = useCallback((alert) => {
    setAlertCreated({ alert, ts: Date.now() });
  }, []);

  const { connected } = useLiveFeed(onFeedLine, onAlertUpdate, onAlertCreated);
  const statusValue = useMemo(() => ({ connected }), [connected]);
  const eventsValue = useMemo(() => ({ lines, alertCreated }), [lines, alertCreated]);

  return (
    <LiveStatusContext.Provider value={statusValue}>
      <LiveEventsContext.Provider value={eventsValue}>
        <AlertUpdatesContext.Provider value={subscribeToUpdates}>
          {children}
        </AlertUpdatesContext.Provider>
      </LiveEventsContext.Provider>
    </LiveStatusContext.Provider>
  );
}

export function useLive() {
  return useContext(LiveStatusContext);
}

export function useLiveConnection() {
  return useContext(LiveStatusContext);
}

/**
 * Calls the listener for every changed alert. Many can arrive at once, and state
 * that holds only the latest would drop the others. Pass a stable function.
 */
export function useAlertUpdates(listener) {
  const subscribe = useContext(AlertUpdatesContext);
  useEffect(() => {
    const unsubscribe = subscribe(listener);
    return () => { unsubscribe(); };
  }, [subscribe, listener]);
}

export function useLiveEvents() {
  return useContext(LiveEventsContext);
}
