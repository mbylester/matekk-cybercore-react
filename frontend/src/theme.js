import { createTheme } from "@mui/material/styles";

// MATEKK CYBERCORE v0.4 — "Neon Ops" palette. Two real palettes (dark/light);
// components use `colors.*` which are CSS variables, so the theme can flip
// instantly without re-rendering every component.
export const palettes = {
  dark: {
    bg: "#050A14", bgSoft: "#070E1B", panel: "#0C1626", panel2: "rgba(12,22,38,0.55)", border: "#17304A",
    text: "#E6F1FF", textDim: "#8FA8C4", textFaint: "#7790AB",
    accent: "#22D3EE", accentRgb: "34,211,238", accent2: "#FF9F6E", onAccent: "#03121A",
    ok: "#34D399", warn: "#FBBF24", crit: "#FB5B7D", terminal: "#030712", grid: "rgba(34,211,238,0.045)",
    terminalText: "#E6F1FF", terminalTextDim: "#B8C7D9", terminalAccent: "#65DDF0",
    shadow: "0 10px 40px -22px rgba(34,211,238,0.55)"
  },
  light: {
    bg: "#EEF3F9", bgSoft: "#F8FAFD", panel: "#FFFFFF", panel2: "rgba(244,248,252,0.9)", border: "#D3DEEB",
    text: "#0B1B2E", textDim: "#34495E", textFaint: "#50657A",
    accent: "#087F8C", accentRgb: "8,127,140", accent2: "#C65335", onAccent: "#FFFFFF",
    ok: "#059669", warn: "#D97706", crit: "#E11D48", terminal: "#FFFFFF", grid: "rgba(8,145,178,0.07)",
    terminalText: "#000000", terminalTextDim: "#263746", terminalAccent: "#006B75",
    shadow: "0 10px 30px -20px rgba(15,60,100,0.35)"
  }
};

const kebab = k => k.replace(/[A-Z]/g, m => "-" + m.toLowerCase());
const v = k => `var(--${kebab(k)})`;

export const colors = {
  bg: v("bg"), bgSoft: v("bgSoft"), panel: v("panel"), panel2: v("panel2"), panelBorder: v("border"),
  text: v("text"), textDim: v("textDim"), textFaint: v("textFaint"),
  accent: v("accent"), accent2: v("accent2"), onAccent: v("onAccent"),
  ok: v("ok"), warn: v("warn"), crit: v("crit"), terminal: v("terminal"),
  terminalText: v("terminalText"), terminalTextDim: v("terminalTextDim"), terminalAccent: v("terminalAccent")
};

// alpha helper that works with CSS-variable colors:  tint(colors.crit, 15)
export const tint = (c, pct) => `color-mix(in srgb, ${c} ${pct}%, transparent)`;

export function cssVars(mode) {
  const p = palettes[mode];
  const out = {};
  for (const k of Object.keys(p)) out[`--${kebab(k)}`] = p[k];
  return out;
}

export function buildTheme(mode) {
  const p = palettes[mode];
  return createTheme({
    palette: {
      mode,
      background: { default: p.bg, paper: p.panel },
      primary: { main: p.accent, contrastText: p.onAccent },
      secondary: { main: p.accent2 },
      success: { main: p.ok }, warning: { main: p.warn }, error: { main: p.crit, contrastText: p.onAccent },
      text: { primary: p.text, secondary: p.textDim },
      divider: p.border
    },
    shape: { borderRadius: 8 },
    typography: {
      fontFamily: "'Bahnschrift', 'Segoe UI', sans-serif",
      h1: { fontWeight: 800 }, h2: { fontWeight: 800 },
      button: { textTransform: "none", fontWeight: 700 }
    },
    components: {
      MuiPaper: { styleOverrides: { root: {
        backgroundImage: "none", border: "1px solid var(--border)", boxShadow: "var(--shadow)",
        transition: "border-color .2s, box-shadow .2s",
        "&:hover": { borderColor: "rgba(var(--accent-rgb),0.45)" }
      } } },
      MuiChip: { styleOverrides: { root: { fontWeight: 700 } } },
      MuiButton: { styleOverrides: { containedPrimary: {
        backgroundImage: "linear-gradient(90deg, var(--accent), var(--accent2))", color: "var(--on-accent)"
      } } }
    }
  });
}
