import { createContext, useContext, useState, useCallback, useEffect, useMemo } from "react";
import { useLiveFeed } from "../api/client.js";
import { feedLines } from "../../../backend/data/mock.js";
import { socApi } from "../services/socApi.js";

const LiveContext = createContext(null);

export function LiveProvider({ children }) {
  const [lines, setLines] = useState(() => feedLines.map((line, index) => ({ ...line, id: `demo-${index}`, source: "demo" })));
  const [lastUpdate, setLastUpdate] = useState(null);
  const [collectorActive, setCollectorActive] = useState(false);

  useEffect(() => {
    let active = true;
    const checkStatus = () => socApi.getCollectorStatus().then(result => {
      if (active) setCollectorActive(result.source === "live" && ["monitoring", "live"].includes(String(result.data.state).toLowerCase()));
    });
    void checkStatus();
    const timer = window.setInterval(checkStatus, 15_000);
    return () => { active = false; window.clearInterval(timer); };
  }, []);

  const onFeedLine = useCallback((line) => {
    setLines(prev => [...prev.slice(-29), { ...line, id: `${line.ts || Date.now()}-${prev.length}`, source: collectorActive ? "live" : "demo" }]);
  }, [collectorActive]);

  const onAlertUpdate = useCallback((alert) => {
    setLastUpdate({ alert, ts: Date.now() });
  }, []);

  const { connected } = useLiveFeed(onFeedLine, onAlertUpdate);
  const taggedLines = useMemo(() => lines.map(line => ({ ...line })), [lines]);
  useEffect(() => {
    socApi.setLiveFeed(taggedLines.filter(line => line.source === "live"));
  }, [taggedLines]);

  return (
    <LiveContext.Provider value={{ connected, collectorActive, lines: taggedLines, lastUpdate }}>
      {children}
    </LiveContext.Provider>
  );
}

export function useLive() {
  return useContext(LiveContext);
}
