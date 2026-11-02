import { createContext, useContext, useState, useCallback, useMemo } from "react";
import { useLiveFeed } from "../api/client.js";

const LiveStatusContext = createContext({ connected: false, lastUpdate: null });
const LiveEventsContext = createContext({ lines: [] });

export function LiveProvider({ children }) {
  const [lines, setLines] = useState([]);
  const [lastUpdate, setLastUpdate] = useState(null);

  const onFeedLine = useCallback((line) => {
    setLines(prev => [...prev.slice(-29), line]);
  }, []);

  const onAlertUpdate = useCallback((alert) => {
    setLastUpdate({ alert, ts: Date.now() });
  }, []);

  const { connected } = useLiveFeed(onFeedLine, onAlertUpdate);
  const statusValue = useMemo(() => ({ connected, lastUpdate }), [connected, lastUpdate]);
  const eventsValue = useMemo(() => ({ lines }), [lines]);

  return (
    <LiveStatusContext.Provider value={statusValue}>
      <LiveEventsContext.Provider value={eventsValue}>
        {children}
      </LiveEventsContext.Provider>
    </LiveStatusContext.Provider>
  );
}

export function useLive() {
  return useContext(LiveContext);
}

export function useLiveConnection() {
  const { connected, collectorActive, lastUpdate } = useContext(LiveContext);
  return { connected, collectorActive, lastUpdate };
}

export function useLiveEvents() {
  const { lines } = useContext(LiveContext);
  return { lines };
}
