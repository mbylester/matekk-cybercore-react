import { useEffect, useState } from "react";
import { Alert as MuiAlert, Box, Button, FormControl, FormControlLabel, Paper, Radio, RadioGroup, Stack, Typography } from "@mui/material";
import Layout from "../components/Layout.jsx";
import { useLive } from "../context/LiveContext.jsx";
import { useThemeMode } from "../context/ThemeMode.jsx";
import { colors } from "../theme.js";
import { socApi } from "../services/socApi.js";

export default function Settings({ onOpenPalette }) {
  const { connected } = useLive();
  const { mode, setMode } = useThemeMode();
  const [audit, setAudit] = useState([]);
  const [auditError, setAuditError] = useState("");

  async function refreshAudit() {
    const result = await socApi.getAudit();
    setAudit(result.data);
    setAuditError(result.error || "");
  }

  useEffect(() => { void refreshAudit(); }, []);

  return (
    <Layout title="Settings" subtitle="Manage your display preferences" connected={connected} onOpenPalette={onOpenPalette}>
      <Paper sx={{ p: { xs: 2, sm: "24px 26px" }, borderRadius: "16px", maxWidth: 760, background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Stack gap={2.5}>
          <Box>
            <Typography sx={{ fontSize: 16, fontWeight: 700, mb: 0.5 }}>Appearance</Typography>
            <Typography sx={{ fontSize: 13, color: colors.textDim }}>Choose a theme for the Cybercore dashboard. Your choice is saved in this browser.</Typography>
          </Box>
          <FormControl>
            <RadioGroup
              aria-label="Color theme"
              value={mode}
              onChange={event => setMode(event.target.value)}
            >
              <FormControlLabel value="dark" control={<Radio />} label="Dark theme" />
              <FormControlLabel value="light" control={<Radio />} label="Light theme" />
            </RadioGroup>
          </FormControl>
          <Box sx={{ pt: 2, borderTop: `1px solid ${colors.panelBorder}` }}>
            <Typography sx={{ fontSize: 14, fontWeight: 700, mb: 0.5 }}>About this dashboard</Typography>
            <Typography sx={{ fontSize: 12.5, color: colors.textDim }}>MATEKK Cybercore · Version 0.6.0</Typography>
          </Box>
        </Stack>
      </Paper>
      <Paper sx={{ mt: 2.5, p: { xs: 2, sm: "24px 26px" }, borderRadius: "16px", maxWidth: 960, background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 1.5 }}>
          <Box>
            <Typography sx={{ fontSize: 16, fontWeight: 700 }}>Recent activity</Typography>
            <Typography sx={{ fontSize: 12, color: colors.textFaint }}>In-memory demo audit events; cleared when the backend restarts.</Typography>
          </Box>
          <Button size="small" onClick={() => void refreshAudit()}>Refresh</Button>
        </Stack>
        {auditError && <MuiAlert severity="warning" sx={{ mb: 1.5 }}>Could not load audit activity: {auditError}</MuiAlert>}
        <Stack gap={0.8}>
          {audit.slice(0, 30).map(event => (
            <Box key={event.id} sx={{ p: 1.1, borderRadius: "8px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}`, display: "flex", justifyContent: "space-between", gap: 2, flexWrap: "wrap" }}>
              <Box>
                <Typography sx={{ fontSize: 12.5, fontWeight: 700 }}>{event.action.replace(/[._]/g, " ")}</Typography>
                <Typography sx={{ fontSize: 11, color: colors.textDim }}>{Object.entries(event.details || {}).map(([key, value]) => `${key}: ${Array.isArray(value) ? value.join(", ") : typeof value === "object" ? JSON.stringify(value) : value}`).join(" · ")}</Typography>
              </Box>
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{new Date(event.time).toLocaleString()}</Typography>
            </Box>
          ))}
          {!auditError && audit.length === 0 && <Typography sx={{ py: 2, textAlign: "center", fontSize: 12, color: colors.textFaint }}>No activity recorded yet.</Typography>}
        </Stack>
      </Paper>
    </Layout>
  );
}
