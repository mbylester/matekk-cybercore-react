import { Box, Button, FormControl, FormLabel, MenuItem, Select, Stack, ToggleButton, ToggleButtonGroup, Typography } from "@mui/material";
import PaletteIcon from "@mui/icons-material/PaletteOutlined";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import ScheduleIcon from "@mui/icons-material/ScheduleOutlined";
import RestartIcon from "@mui/icons-material/RestartAltRounded";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import { useConsoleSettings } from "../context/ConsoleSettings.jsx";
import { useThemeMode } from "../context/ThemeMode.jsx";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

export default function Settings({ onOpenPalette }) {
  const { settings, updateSettings } = useConsoleSettings();
  const { mode, setMode } = useThemeMode();
  const { connected } = useLiveConnection();

  function resetPreferences() {
    updateSettings({ refreshSeconds: 5, clockFormat: "24h" });
    setMode("dark");
  }

  return (
    <Layout title="Settings" subtitle="Console appearance, data refresh and time display" connected={connected} onOpenPalette={onOpenPalette}>
      <Stack spacing={2} sx={{ maxWidth: 920 }}>
        <Panel title="Appearance" meta="Applied across the console">
          <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={2}>
            <Stack direction="row" gap={1.2} alignItems="center">
              <Box sx={{ width: 38, height: 38, display: "grid", placeItems: "center", border: `1px solid ${colors.panelBorder}`, borderRadius: "8px", color: colors.accent }}><PaletteIcon fontSize="small" /></Box>
              <Box><Typography sx={{ fontSize: 13, fontWeight: 700 }}>Color theme</Typography><Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>Choose the console's light or dark palette.</Typography></Box>
            </Stack>
            <ToggleButtonGroup exclusive size="small" value={mode} onChange={(_, value) => value && setMode(value)} aria-label="Color theme">
              <ToggleButton value="dark">Dark</ToggleButton>
              <ToggleButton value="light">Light</ToggleButton>
            </ToggleButtonGroup>
          </Stack>
        </Panel>

        <Panel title="Data & Time" meta="Stored locally in this browser">
          <Stack divider={<Box sx={{ borderBottom: `1px solid ${colors.panelBorder}` }} />}>
            <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1.5} sx={{ py: 1.2 }}>
              <Stack direction="row" gap={1.2} alignItems="center">
                <Box sx={{ width: 38, height: 38, display: "grid", placeItems: "center", border: `1px solid ${colors.panelBorder}`, borderRadius: "8px", color: colors.accent }}><RefreshIcon fontSize="small" /></Box>
                <Box><Typography sx={{ fontSize: 13, fontWeight: 700 }}>Dashboard auto-refresh</Typography><Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>Alerts, agents, cases, and readiness refresh every 5 seconds by default; analytics refreshes at least every 30 seconds.</Typography></Box>
              </Stack>
              <FormControl size="small" sx={{ minWidth: { xs: "100%", sm: 180 } }}>
                <FormLabel sx={{ display: "none" }}>Dashboard auto-refresh interval</FormLabel>
                <Select value={settings.refreshSeconds} onChange={event => updateSettings({ refreshSeconds: Number(event.target.value) })} inputProps={{ "aria-label": "Dashboard auto-refresh interval" }}>
                  <MenuItem value={0}>Off</MenuItem>
                  <MenuItem value={5}>Every 5 seconds</MenuItem>
                  <MenuItem value={30}>Every 30 seconds</MenuItem>
                  <MenuItem value={60}>Every minute</MenuItem>
                  <MenuItem value={300}>Every 5 minutes</MenuItem>
                </Select>
              </FormControl>
            </Stack>

            <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1.5} sx={{ py: 1.2 }}>
              <Stack direction="row" gap={1.2} alignItems="center">
                <Box sx={{ width: 38, height: 38, display: "grid", placeItems: "center", border: `1px solid ${colors.panelBorder}`, borderRadius: "8px", color: colors.accent }}><ScheduleIcon fontSize="small" /></Box>
                <Box><Typography sx={{ fontSize: 13, fontWeight: 700 }}>Clock format</Typography><Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>Uses this device's local time zone.</Typography></Box>
              </Stack>
              <FormControl size="small" sx={{ minWidth: { xs: "100%", sm: 180 } }}>
                <Select value={settings.clockFormat} onChange={event => updateSettings({ clockFormat: event.target.value })} inputProps={{ "aria-label": "Clock format" }}>
                  <MenuItem value="24h">24-hour</MenuItem>
                  <MenuItem value="12h">12-hour</MenuItem>
                </Select>
              </FormControl>
            </Stack>
          </Stack>
        </Panel>

        <Panel title="Preferences" meta="This only resets local console settings">
          <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1.2}>
            <Box><Typography sx={{ fontSize: 13, fontWeight: 700 }}>Restore defaults</Typography><Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>Dark theme, 5-second dashboard refresh and 24-hour local time.</Typography></Box>
            <Button startIcon={<RestartIcon />} variant="outlined" onClick={resetPreferences}>Reset preferences</Button>
          </Stack>
        </Panel>
      </Stack>
    </Layout>
  );
}