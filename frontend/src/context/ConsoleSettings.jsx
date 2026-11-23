import { createContext, useContext, useEffect, useMemo, useState } from "react";

const STORAGE_KEY = "mk-console-settings";
const SETTINGS_VERSION_KEY = `${STORAGE_KEY}-version`;
const SETTINGS_VERSION = 1;
const DEFAULT_SETTINGS = { refreshSeconds: 5, clockFormat: "24h" };
const Ctx = createContext({ settings: DEFAULT_SETTINGS, updateSettings: () => {} });

export const useConsoleSettings = () => useContext(Ctx);

function readSettings() {
  try {
    const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) || "{}");
    const settings = { ...DEFAULT_SETTINGS, ...stored };
    const savedVersion = Number(localStorage.getItem(SETTINGS_VERSION_KEY) || 0);
    if (savedVersion < SETTINGS_VERSION && stored.refreshSeconds === 0) {
      settings.refreshSeconds = DEFAULT_SETTINGS.refreshSeconds;
    }
    localStorage.setItem(SETTINGS_VERSION_KEY, String(SETTINGS_VERSION));
    return settings;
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