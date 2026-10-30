import { useEffect, useState } from "react";
import { Grid, Box, Typography, Button, Switch, Stack, CircularProgress } from "@mui/material";
import HubIcon from "@mui/icons-material/HubOutlined";
import CheckIcon from "@mui/icons-material/CheckCircleOutline";
import SpeedIcon from "@mui/icons-material/SpeedOutlined";
import Layout from "../components/Layout.jsx";
import DataSourceNotice from "../components/DataSourceNotice.jsx";
import StatCard from "../components/StatCard.jsx";
import Panel from "../components/Panel.jsx";
import { Pill } from "../components/DataGrid.jsx";
import { useToast } from "../context/Toast.jsx";
import { socApi } from "../services/socApi.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

const stColor = s => (s === "connected" ? colors.ok : s === "degraded" ? colors.warn : colors.crit);

export default function Integrations({ onOpenPalette }) {
  const [items, setItems] = useState([]);
  const [busy, setBusy] = useState(null);
  const { connected } = useLiveConnection();
  const toast = useToast();
  useEffect(() => { socApi.getIntegrations().then(result => setItems(result.data)); }, []);
  const put = u => setItems(prev => prev.map(x => (x.id === u.id ? u : x)));

  async function test(i) {
    setBusy(i.id);
    try { const u = await socApi.testIntegration(i.id); put(u); toast(`${u.name}: ${u.status} (${u.latencyMs} ms)`, { severity: u.status === "connected" ? "success" : "warning" }); }
    catch { toast(`${i.name} is disabled. Enable it first.`, { severity: "error" }); }
    finally { setBusy(null); }
  }
  async function toggle(i) { put(await socApi.toggleIntegration(i.id)); }

  const live = items.filter(i => i.enabled && i.latencyMs);
  const avg = live.length ? Math.round(live.reduce((s, i) => s + i.latencyMs, 0) / live.length) : 0;

  return (
    <Layout title="Integrations" subtitle="Planned SIEM, SOAR, EDR, case management, and threat-intelligence connectors" connected={connected} onOpenPalette={onOpenPalette}>
      <DataSourceNotice>
        Connector states, latency, event volumes, enable toggles, and connection checks are simulated. No external products are contacted from this page.
      </DataSourceNotice>
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={4}><StatCard label="Demo connectors enabled" value={`${items.filter(i => i.enabled).length}/${items.length}`} hint="local display state only" icon={<CheckIcon sx={{ fontSize: 16 }} />} tone={colors.ok} /></Grid>
        <Grid item xs={12} sm={4}><StatCard label="Sample latency" value={`${avg} ms`} hint="simulated values" icon={<SpeedIcon sx={{ fontSize: 16 }} />} tone={colors.accent} /></Grid>
        <Grid item xs={12} sm={4}><StatCard label="Sample events / day" value={items.reduce((s, i) => s + i.eventsPerDay, 0).toLocaleString()} hint="not measured from sources" icon={<HubIcon sx={{ fontSize: 16 }} />} tone={colors.accent2} /></Grid>
      </Grid>
      <Grid container spacing={2}>
        {items.map(i => (
          <Grid item xs={12} md={6} key={i.id}>
            <Panel sx={{ opacity: i.enabled ? 1 : 0.65 }}>
              <Stack direction="row" justifyContent="space-between" alignItems="flex-start" sx={{ mb: 1.6 }}>
                <Box>
                  <Typography sx={{ fontSize: 11, color: colors.accent, fontWeight: 800, letterSpacing: "0.03em" }}>{i.category}</Typography>
                  <Typography sx={{ fontSize: 16, fontWeight: 700 }}>{i.name}</Typography>
                  <Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>Version {i.version}</Typography>
                </Box>
                <Stack alignItems="flex-end" gap={0.6}>
                  <Pill label={i.status} color={stColor(i.status)} />
                  <Switch size="small" checked={i.enabled} onChange={() => toggle(i)} />
                </Stack>
              </Stack>
              <Grid container spacing={2} alignItems="center">
                <Grid item xs={4}><Typography sx={{ fontSize: 11, color: colors.textFaint }}>Latency</Typography><Typography sx={{ fontWeight: 800, fontSize: 18 }}>{i.latencyMs ? `${i.latencyMs} ms` : "—"}</Typography></Grid>
                <Grid item xs={4}><Typography sx={{ fontSize: 11, color: colors.textFaint }}>Events per day</Typography><Typography sx={{ fontWeight: 800, fontSize: 18 }}>{i.eventsPerDay.toLocaleString()}</Typography></Grid>
                <Grid item xs={4}><Typography sx={{ fontSize: 11, color: colors.textFaint }}>Last sync</Typography><Typography sx={{ fontWeight: 700, fontSize: 12.5 }}>{new Date(i.lastSync).toLocaleTimeString()}</Typography></Grid>
              </Grid>
              <Stack direction="row" justifyContent="flex-end" sx={{ mt: 1.6 }}>
                <Button size="small" variant="outlined" disabled={busy === i.id} onClick={() => test(i)} startIcon={busy === i.id ? <CircularProgress size={14} /> : null}>Run demo check</Button>
              </Stack>
            </Panel>
          </Grid>
        ))}
      </Grid>
    </Layout>
  );
}
