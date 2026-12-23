import { useEffect, useState } from "react";
import { Box, Stack, Typography, Chip, Avatar, Button, Divider, IconButton, Popover, Tooltip, useMediaQuery } from "@mui/material";
import LightModeIcon from "@mui/icons-material/LightModeOutlined";
import DarkModeIcon from "@mui/icons-material/DarkModeOutlined";
import LogoutIcon from "@mui/icons-material/LogoutOutlined";
import MoreIcon from "@mui/icons-material/MoreVertRounded";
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
  useEffect(() => { const i = setInterval(() => setT(new Date()), 1000); return () => clearInterval(i); }, []);
  const time = new Intl.DateTimeFormat("en-US", {
    timeZone: "UTC", hour: "2-digit", minute: "2-digit", second: "2-digit",
    ...(settings.clockFormat === "12h" ? { hour12: true } : { hourCycle: "h23" })
  }).format(t);
  return (
    <Box sx={{ display: { xs: "none", md: "block" }, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 12, color: colors.textDim, textAlign: "right", lineHeight: 1.3 }}>
      <Box sx={{ color: colors.accent, fontWeight: 700 }}>{time} UTC</Box>
      <Box sx={{ fontSize: 10.5, color: colors.textFaint }}>{t.toISOString().slice(0, 10)}</Box>
    </Box>
  );
}

function ConnectionChip({ connected }) {
  const pending = connected === null;
  return (
    <Chip
      role="status"
      sx={{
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
      label={connected ? "CONNECTED" : pending ? "CONNECTING" : "DISCONNECTED"}
    />
  );
}

// Holds the actions that don't fit in a phone header. It is a popover rather than
// a menu because pages put selects and switches here, not only commands.
function OverflowActions({ connected, right }) {
  const { mode, toggle } = useThemeMode();
  const { username, signOut } = useAuth();
  const [anchor, setAnchor] = useState(null);
  const close = () => setAnchor(null);
  return (
    <>
      <IconButton
        aria-label="More actions" aria-haspopup="dialog" aria-expanded={Boolean(anchor)}
        onClick={event => setAnchor(event.currentTarget)} size="small"
        sx={{ color: colors.text, border: `1px solid ${colors.panelBorder}` }}
      >
        <MoreIcon fontSize="small" />
      </IconButton>
      <Popover
        open={Boolean(anchor)} anchorEl={anchor} onClose={close} keepMounted
        anchorOrigin={{ vertical: "bottom", horizontal: "right" }}
        transformOrigin={{ vertical: "top", horizontal: "right" }}
        slotProps={{ paper: { role: "dialog", "aria-label": "More actions", sx: { mt: 0.75, p: 1.5, width: 260 } } }}
      >
        <Stack gap={1.25} onClick={event => { if (event.target.closest("button")) close(); }}>
          <Stack direction="row" alignItems="center" justifyContent="space-between" gap={1}>
            <Typography noWrap sx={{ fontSize: 12.5, color: colors.textDim }}>{username}</Typography>
            <ConnectionChip connected={connected} />
          </Stack>
          {right && (
            <Box sx={{
              display: "flex", flexDirection: "column", alignItems: "stretch",
              "& > .MuiStack-root": { flexDirection: "column", alignItems: "stretch", gap: 1 },
              "& > .MuiStack-root > *": { m: 0 }
            }}>
              {right}
            </Box>
          )}
          <Divider />
          <Button size="small" onClick={toggle} startIcon={mode === "dark" ? <LightModeIcon /> : <DarkModeIcon />}>
            {mode === "dark" ? "Switch to light theme" : "Switch to dark theme"}
          </Button>
          <Button size="small" color="inherit" onClick={signOut} startIcon={<LogoutIcon />}>Sign out</Button>
        </Stack>
      </Popover>
    </>
  );
}

export default function Topbar({ title, subtitle, connected, onOpenPalette, onMenuOpen, right }) {
  const { mode, toggle } = useThemeMode();
  const { username, signOut } = useAuth();
  const compact = useMediaQuery(theme => theme.breakpoints.down("md"), { noSsr: true });
  return (
    <Stack
      direction="row" alignItems="center" justifyContent="space-between" flexWrap={{ xs: "nowrap", md: "wrap" }}
      sx={{ px: { xs: 1.5, sm: 2.5, lg: 3.5 }, py: { xs: 1.25, sm: 1.8 }, gap: 1, borderBottom: `1px solid ${colors.panelBorder}`, bgcolor: colors.bgSoft, backdropFilter: "blur(8px)", position: "sticky", top: 0, zIndex: 5 }}
    >
      <Stack direction="row" alignItems="center" gap={1} sx={{ minWidth: 0, flex: "1 1 auto" }}>
        <IconButton aria-label="Open navigation" onClick={onMenuOpen} size="small" sx={{ flex: "none", display: { xs: "inline-flex", md: "none" }, color: colors.text, border: `1px solid ${colors.panelBorder}` }}>
          <MenuIcon fontSize="small" />
        </IconButton>
        <Box sx={{ minWidth: 0, flex: "1 1 auto" }}>
          <Typography variant="h1" sx={{ fontSize: { xs: 17, sm: 20 }, mb: 0.3, whiteSpace: { md: "nowrap" } }}>{title}</Typography>
          {/* Zero width plus min-width: the subtitle is shortened to fit and never squeezes the title. */}
          {subtitle && <Typography noWrap sx={{ width: 0, minWidth: "100%", display: { xs: "none", sm: "block" }, fontSize: 12.5, color: colors.textFaint }}>{subtitle}</Typography>}
        </Box>
      </Stack>
      <Stack direction="row" alignItems="center" gap={{ xs: 0.6, sm: 1.2 }} sx={{ flex: "none" }}>
        <Button
          size="small" aria-label="Jump to a page or record" onClick={onOpenPalette} startIcon={<SearchIcon sx={{ fontSize: 16 }} />}
          sx={{ color: colors.textFaint, border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel, px: { xs: 0.8, sm: 1.6 }, minWidth: { xs: 34, sm: "auto" }, borderRadius: "8px", fontSize: 12 }}
        >
          <Box component="span" sx={{ display: { xs: "none", sm: "inline" } }}>Jump to...</Box>
          <Box component="kbd" sx={{ display: { xs: "none", sm: "inline-block" }, ml: 1, fontSize: 10, fontWeight: 700, color: colors.textDim, bgcolor: colors.bgSoft, border: `1px solid ${colors.panelBorder}`, borderRadius: "4px", px: 0.6 }}>Ctrl K</Box>
        </Button>
        {!compact && <ConnectionChip connected={connected} />}
        <UtcClock />
        <NotificationBell />
        {compact ? <OverflowActions connected={connected} right={right} /> : (
          <>
          {right}
          <Tooltip title={mode === "dark" ? "Switch to light theme" : "Switch to dark theme"}>
            <IconButton onClick={toggle} size="small" sx={{ color: colors.accent, border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel }}>
              {mode === "dark" ? <LightModeIcon fontSize="small" /> : <DarkModeIcon fontSize="small" />}
            </IconButton>
          </Tooltip>
          <Tooltip title={`Signed in as ${username}`}>
            <Avatar sx={{ width: 32, height: 32, fontSize: 12, fontWeight: 700, bgcolor: colors.accent, color: colors.onAccent }}>
              {username.slice(0, 1).toUpperCase()}
            </Avatar>
          </Tooltip>
          <Tooltip title="Sign out">
            <IconButton aria-label="Sign out" onClick={signOut} size="small" sx={{ color: colors.textDim, border: `1px solid ${colors.panelBorder}` }}>
              <LogoutIcon fontSize="small" />
            </IconButton>
          </Tooltip>
          </>
        )}
      </Stack>
    </Stack>
  );
}
