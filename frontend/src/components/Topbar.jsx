import { useEffect, useState } from "react";
import { Box, Stack, Typography, Chip, Avatar, Button, IconButton, Tooltip } from "@mui/material";
import LightModeIcon from "@mui/icons-material/LightModeOutlined";
import DarkModeIcon from "@mui/icons-material/DarkModeOutlined";
import NotificationBell from "./NotificationBell.jsx";
import { useThemeMode } from "../context/ThemeMode.jsx";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import { colors } from "../theme.js";

function UtcClock() {
  const [t, setT] = useState(new Date());
  useEffect(() => { const i = setInterval(() => setT(new Date()), 1000); return () => clearInterval(i); }, []);
  return (
    <Box sx={{ display: { xs: "none", md: "block" }, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 12, color: colors.textDim, textAlign: "right", lineHeight: 1.3 }}>
      <Box sx={{ color: colors.accent, fontWeight: 700 }}>{t.toISOString().slice(11, 19)} UTC</Box>
      <Box sx={{ fontSize: 10.5, color: colors.textFaint }}>{t.toISOString().slice(0, 10)}</Box>
    </Box>
  );
}

export default function Topbar({ title, subtitle, connected, onOpenPalette, right }) {
  const { mode, toggle } = useThemeMode();
  return (
    <Stack
      direction="row" alignItems="center" justifyContent="space-between"
      sx={{ px: 3.5, py: 2.2, borderBottom: `1px solid ${colors.panelBorder}`, bgcolor: colors.bgSoft, backdropFilter: "blur(8px)", position: "sticky", top: 0, zIndex: 5 }}
    >
      <Box>
        <Typography variant="h1" sx={{ fontSize: 20, mb: 0.3 }}>{title}</Typography>
        {subtitle && <Typography sx={{ fontSize: 12.5, color: colors.textFaint }}>{subtitle}</Typography>}
      </Box>
      <Stack direction="row" alignItems="center" gap={1.6}>
        <Button
          size="small" onClick={onOpenPalette} startIcon={<SearchIcon sx={{ fontSize: 16 }} />}
          sx={{ color: colors.textFaint, border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel, px: 1.6, borderRadius: "9px", fontSize: 12 }}
        >
          Jump to... <Box component="kbd" sx={{ ml: 1, fontSize: 10, fontWeight: 700, color: colors.textDim, bgcolor: colors.bgSoft, border: `1px solid ${colors.panelBorder}`, borderRadius: "4px", px: 0.6 }}>Ctrl K</Box>
        </Button>
        <Chip
          size="small"
          icon={<Box sx={{
            width: 7, height: 7, borderRadius: "50%", bgcolor: connected ? colors.ok : colors.textFaint,
            animation: connected ? "livePulse 1.8s infinite" : "none",
            "@keyframes livePulse": { "0%,100%": { boxShadow: "0 0 0 0 rgba(52,211,153,0.5)" }, "70%": { boxShadow: "0 0 0 6px rgba(52,211,153,0)" } }
          }} />}
          label={connected ? "LIVE" : "OFFLINE"}
          sx={{
            color: connected ? colors.ok : colors.textFaint,
            bgcolor: connected ? "rgba(52,211,153,0.1)" : "rgba(110,102,147,0.1)",
            border: `1px solid ${connected ? "rgba(52,211,153,0.3)" : colors.panelBorder}`,
            fontWeight: 700, fontSize: 11
          }}
        />
        <UtcClock />
        <NotificationBell />
        {right}
        <Tooltip title={mode === "dark" ? "Switch to light theme" : "Switch to dark theme"}>
          <IconButton onClick={toggle} size="small" sx={{ color: colors.accent, border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel }}>
            {mode === "dark" ? <LightModeIcon fontSize="small" /> : <DarkModeIcon fontSize="small" />}
          </IconButton>
        </Tooltip>
        <Avatar sx={{ width: 32, height: 32, fontSize: 12, fontWeight: 700, bgcolor: colors.accent, color: colors.onAccent }}>L</Avatar>
      </Stack>
    </Stack>
  );
}
