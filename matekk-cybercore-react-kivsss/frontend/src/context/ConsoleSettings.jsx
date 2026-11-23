import { createContext, useContext, useEffect, useMemo, useState } from "react";

const STORAGE_KEY = "mk-console-settings";
const DEFAULT_SETTINGS = { refreshSeconds: 0, clockFormat: "24h" };
const Ctx = createContext({ settings: DEFAULT_SETTINGS, updateSettings: () => {} });

export const useConsoleSettings = () => useContext(Ctx);

function readSettings() {
  try {
    return { ...DEFAULT_SETTINGS, ...JSON.parse(localStorage.getItem(STORAGE_KEY) || "{}") };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export function ConsoleSettingsProvider({ children }) {
  const [settings, setSettings] = useState(readSettings);
  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(settings)); } catch {}
  }, [settings]);

  const value = useMemo(() => ({
    settings,
    updateSettings: patch => setSettings(current => ({ ...current, ...patch }))
  }), [settings]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}