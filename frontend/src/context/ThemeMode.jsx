import { createContext, useContext, useEffect, useMemo, useState } from "react";
import { ThemeProvider, CssBaseline, GlobalStyles } from "@mui/material";
import { buildTheme, cssVars } from "../theme.js";

const Ctx = createContext({ mode: "dark", setMode: () => {}, toggle: () => {} });
export const useThemeMode = () => useContext(Ctx);

export function ThemeModeProvider({ children }) {
  const [mode, setMode] = useState(() => {
    try { return localStorage.getItem("mk-theme") || (window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"); }
    catch { return "dark"; }
  });
  useEffect(() => { try { localStorage.setItem("mk-theme", mode); } catch {} }, [mode]);
  const theme = useMemo(() => buildTheme(mode), [mode]);
  const value = useMemo(() => ({ mode, setMode, toggle: () => setMode(m => (m === "dark" ? "light" : "dark")) }), [mode]);

  return (
    <Ctx.Provider value={value}>
      <ThemeProvider theme={theme}>
        <CssBaseline />
        <GlobalStyles styles={{
          ":root": { ...cssVars(mode), colorScheme: mode },
          body: {
            backgroundColor: "var(--bg)",
            backgroundImage: "linear-gradient(var(--grid) 1px, transparent 1px), linear-gradient(90deg, var(--grid) 1px, transparent 1px)",
            backgroundSize: "36px 36px", backgroundAttachment: "fixed", transition: "background-color .25s"
          },
          "::selection": { background: "rgba(var(--accent-rgb),0.35)" },
          "*::-webkit-scrollbar": { width: 8, height: 8 },
          "*::-webkit-scrollbar-thumb": { background: "var(--border)", borderRadius: 8 }
        }} />
        {children}
      </ThemeProvider>
    </Ctx.Provider>
  );
}
