import { useEffect, useState } from "react";
import { Box, Stack, Typography, Chip, Avatar, Button, IconButton, Tooltip } from "@mui/material";
import LightModeIcon from "@mui/icons-material/LightModeOutlined";
import DarkModeIcon from "@mui/icons-material/DarkModeOutlined";
import LogoutIcon from "@mui/icons-material/LogoutOutlined";
import NotificationBell from "./NotificationBell.jsx";
import { useThemeMode } from "../context/ThemeMode.jsx";
import { useAuth } from "../context/AuthContext.jsx";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import MenuIcon from "@mui/icons-material/MenuRounded";
import { colors } from "../theme.js";
import { useConsoleSettings } from "../context/ConsoleSettings.jsx";

function UtcClock() {
  const [t, setT] = useState(new Date());
  const { settings } = useConsoleSettings();
  useEffect(() => {
    let timer;
    const updateClock = () => {
      const now = new Date();
      setT(now);
      timer = window.setTimeout(updateClock, 1000 - (now.getTime() % 1000) + 10);
    };
    const syncClock = () => {
      window.clearTimeout(timer);
      updateClock();
    };
    const handleVisibilityChange = () => {
      if (document.visibilityState === "visible") syncClock();
    };

    syncClock();
    window.addEventListener("focus", syncClock);
    document.addEventListener("visibilitychange", handleVisibilityChange);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", syncClock);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, []);
  const time = new Intl.DateTimeFormat("en-US", {
    hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short",
    ...(settings.clockFormat === "12h" ? { hour12: true } : { hourCycle: "h23" })
  }).format(t);
  const date = new Intl.DateTimeFormat("en-CA", {
    year: "numeric", month: "2-digit", day: "2-digit"
  }).format(t);
  return (
    <Box sx={{ display: { xs: "none", md: "block" }, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 12, color: colors.textDim, textAlign: "right", lineHeight: 1.3 }}>
      <Box component="time" dateTime={t.toISOString()} sx={{ color: colors.accent, fontWeight: 700 }}>{time}</Box>
      <Box sx={{ fontSize: 10.5, color: colors.textFaint }}>{date}</Box>
    </Box>
  );
}

export default function Topbar({ title, subtitle, connected, onOpenPalette, onMenuOpen, right }) {
  const { mode, toggle } = useThemeMode();
  const { username, signOut } = useAuth();
  return (
    <Stack
      direction="row" alignItems="center" justifyContent="space-between"
      sx={{ px: { xs: 1.5, sm: 2.5, lg: 3.5 }, py: { xs: 1.25, sm: 1.8 }, gap: 1, borderBottom: `1px solid ${colors.panelBorder}`, bgcolor: colors.bgSoft, backdropFilter: "blur(8px)", position: "sticky", top: 0, zIndex: 5 }}
    >
      <Stack direction="row" alignItems="center" gap={1} sx={{ minWidth: 0 }}>
        <IconButton aria-label="Open navigation" onClick={onMenuOpen} size="small" sx={{ display: { xs: "inline-flex", md: "none" }, color: colors.text, border: `1px solid ${colors.panelBorder}` }}>
          <MenuIcon fontSize="small" />
        </IconButton>
        <Box sx={{ minWidth: 0 }}>
          <Typography variant="h1" noWrap sx={{ fontSize: { xs: 17, sm: 20 }, mb: 0.3 }}>{title}</Typography>
          {subtitle && <Typography noWrap sx={{ display: { xs: "none", sm: "block" }, fontSize: 12.5, color: colors.textFaint }}>{subtitle}</Typography>}
        </Box>
      </Stack>
      <Stack direction="row" alignItems="center" gap={{ xs: 0.6, sm: 1.2 }} sx={{ flex: "none" }}>
        <Button
          size="small" onClick={onOpenPalette} startIcon={<SearchIcon sx={{ fontSize: 16 }} />}
          sx={{ color: colors.textFaint, border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel, px: { xs: 0.8, sm: 1.6 }, minWidth: { xs: 34, sm: "auto" }, borderRadius: "8px", fontSize: 12 }}
        >
          <Box component="span" sx={{ display: { xs: "none", sm: "inline" } }}>Jump to...</Box>
          <Box component="kbd" sx={{ display: { xs: "none", sm: "inline-block" }, ml: 1, fontSize: 10, fontWeight: 700, color: colors.textDim, bgcolor: colors.bgSoft, border: `1px solid ${colors.panelBorder}`, borderRadius: "4px", px: 0.6 }}>Ctrl K</Box>
        </Button>
        <Chip
          sx={{ display: { xs: "none", sm: "flex" },
            color: connected ? colors.ok : colors.textFaint,
            bgcolor: connected ? "rgba(52,211,153,0.1)" : "rgba(110,102,147,0.1)",
            border: `1px solid ${connected ? "rgba(52,211,153,0.3)" : colors.panelBorder}`,
            fontWeight: 700, fontSize: 11
          }}
          size="small"
          icon={<Box sx={{
            width: 7, height: 7, borderRadius: "50%", bgcolor: connected ? colors.ok : colors.textFaint,
            animation: connected ? "livePulse 1.8s infinite" : "none",
            "@keyframes livePulse": { "0%,100%": { boxShadow: "0 0 0 0 rgba(52,211,153,0.5)" }, "70%": { boxShadow: "0 0 0 6px rgba(52,211,153,0)" } }
          }} />}
          label={connected ? "CONNECTED" : "DISCONNECTED"}
        />
        <UtcClock />
        <NotificationBell />
        {right}
        <Tooltip title={mode === "dark" ? "Switch to light theme" : "Switch to dark theme"}>
          <IconButton onClick={toggle} size="small" sx={{ color: colors.accent, border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel }}>
            {mode === "dark" ? <LightModeIcon fontSize="small" /> : <DarkModeIcon fontSize="small" />}
          </IconButton>
        </Tooltip>
        <Tooltip title={`Signed in as ${username}`}>
          <Avatar sx={{ display: { xs: "none", sm: "flex" }, width: 32, height: 32, fontSize: 12, fontWeight: 700, bgcolor: colors.accent, color: colors.onAccent }}>
            {username.slice(0, 1).toUpperCase()}
          </Avatar>
        </Tooltip>
        <Tooltip title="Sign out">
          <IconButton aria-label="Sign out" onClick={signOut} size="small" sx={{ color: colors.textDim, border: `1px solid ${colors.panelBorder}` }}>
            <LogoutIcon fontSize="small" />
          </IconButton>
        </Tooltip>
      </Stack>
    </Stack>
  );
}
