import { createContext, useContext, useState, useCallback } from "react";
import { useLiveFeed } from "../api/client.js";

const LiveContext = createContext(null);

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

  return (
    <LiveContext.Provider value={{ connected, lines, lastUpdate }}>
      {children}
    </LiveContext.Provider>
  );
}

export function useLive() {
  return useContext(LiveContext);
}
