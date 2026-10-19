import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Grid, Paper, Box, Typography } from "@mui/material";
import FolderIcon from "@mui/icons-material/FolderOpenOutlined";
import WarnIcon from "@mui/icons-material/WarningAmberOutlined";
import SpeedIcon from "@mui/icons-material/SpeedOutlined";
import BoltIcon from "@mui/icons-material/BoltOutlined";
import Layout from "../components/Layout.jsx";
import StatCard from "../components/StatCard.jsx";
import VolumeChart from "../components/VolumeChart.jsx";
import SeverityDonut from "../components/SeverityDonut.jsx";
import ThreatGauge from "../components/ThreatGauge.jsx";
import LiveFeed from "../components/LiveFeed.jsx";
import AlertsTable from "../components/AlertsTable.jsx";
import CasesTable from "../components/CasesTable.jsx";
import AlertDetailDrawer from "../components/AlertDetailDrawer.jsx";
import { api } from "../api/client.js";
import { useLive } from "../context/LiveContext.jsx";
import Panel from "../components/Panel.jsx";
import { Bar, riskColor } from "../components/DataGrid.jsx";
import { colors } from "../theme.js";

export default function Dashboard({ onOpenPalette }) {
  const [stats, setStats] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [cases, setCases] = useState([]);
  const [volume, setVolume] = useState([]);
  const [selected, setSelected] = useState(null);
  const navigate = useNavigate();
  const [analysts, setAnalysts] = useState([]);
  const [mitre, setMitre] = useState([]);
  const { connected, lines, lastUpdate } = useLive();

  useEffect(() => {
    api.stats().then(setStats).catch(() => {});
    api.alerts().then(setAlerts).catch(() => {});
    api.cases().then(setCases).catch(() => {});
    api.volume().then(setVolume).catch(() => {});
    api.analysts().then(setAnalysts).catch(() => {});
    api.mitre().then(setMitre).catch(() => {});
  }, []);

  useEffect(() => {
    if (!lastUpdate) return;
    setAlerts(prev => prev.map(a => a.id === lastUpdate.alert.id ? lastUpdate.alert : a));
  }, [lastUpdate]);

  const topTech = mitre.flatMap(t => t.techniques.map(x => ({ ...x, tactic: t.tactic }))).sort((a, b) => b.count - a.count).slice(0, 5);

  async function handleStatusChange(id, status) {
    const updated = await api.setAlertStatus(id, status);
    setAlerts(prev => prev.map(a => a.id === id ? updated : a));
    setSelected(updated);
  }

  return (
    <Layout title="Dashboard" subtitle="Unified view across SIEM detections, SOAR cases, and NIST CSF coverage"
      connected={connected} onOpenPalette={onOpenPalette}>

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard to="/cases" label="Open Cases" value={stats?.casesOpen ?? "—"} hint={`of ${stats?.casesTotal ?? "—"} total`} icon={<FolderIcon sx={{ fontSize: 16 }} />} tone={colors.accent} glow="rgba(var(--accent-rgb),0.3)" />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard to="/alerts" label="Assigned Alerts" value={stats?.alertsAssigned ?? "—"} hint="awaiting triage" icon={<WarnIcon sx={{ fontSize: 16 }} />} tone={colors.warn} glow="rgba(255,182,72,0.3)" />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard to="/mitre" label="Mean Time to Detect" value={stats ? `${stats.mttdMinutes}m` : "—"} hint="rolling 30 days" icon={<SpeedIcon sx={{ fontSize: 16 }} />} tone={colors.ok} glow="rgba(52,211,153,0.3)" />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard to="/playbooks" label="Mean Time to Respond" value={stats ? `${stats.mttrMinutes}m` : "—"} hint="rolling 30 days" icon={<BoltIcon sx={{ fontSize: 16 }} />} tone={colors.crit} glow="rgba(255,92,122,0.3)" />
        </Grid>
      </Grid>

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} md={7}>
          <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
            <PanelHead title="Alert Volume — Last 7 Days" meta="Splunk ingest" />
            <VolumeChart data={volume} />
          </Paper>
        </Grid>
        <Grid item xs={12} md={5}>
          <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
            <PanelHead title="Severity Mix" meta="Open alerts" />
            <SeverityDonut alerts={alerts} />
          </Paper>
        </Grid>
      </Grid>

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} md={5}>
          <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
            <PanelHead title="Threat Level" meta="Composite score" />
            <ThreatGauge value={stats?.threatLevel ?? 0} />
          </Paper>
        </Grid>
        <Grid item xs={12} md={7}>
          <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
            <PanelHead title="Live Operations Feed" meta={connected ? "Streaming via SSE" : "Backend not running"} />
            <LiveFeed lines={lines} />
          </Paper>
        </Grid>
      </Grid>

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} md={6}>
          <Panel title="Analyst Workload & SLA" meta="Current shift">
            {analysts.map(a => (
              <Box key={a.name} onClick={() => navigate("/cases")} sx={{ display: "grid", gridTemplateColumns: "130px 1fr 90px", alignItems: "center", gap: 1.5, mb: 1, p: "6px 8px", borderRadius: "8px", cursor: "pointer", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                <Box><Typography sx={{ fontSize: 13, fontWeight: 600 }}>{a.name}</Typography><Typography sx={{ fontSize: 11, color: colors.textFaint }}>{a.role}</Typography></Box>
                <Bar value={a.sla} color={a.sla >= 95 ? colors.ok : a.sla >= 90 ? colors.warn : colors.crit} />
                <Typography sx={{ fontSize: 11.5, color: colors.textDim, textAlign: "right" }}>{a.open} open · {a.resolved} done</Typography>
              </Box>
            ))}
          </Panel>
        </Grid>
        <Grid item xs={12} md={6}>
          <Panel title="Top ATT&CK Techniques" meta="Last 30 days">
            {topTech.map(t => (
              <Box key={t.id} onClick={() => navigate("/mitre")} sx={{ display: "grid", gridTemplateColumns: "60px 1fr 140px", alignItems: "center", gap: 1.5, mb: 1, p: "6px 8px", borderRadius: "8px", cursor: "pointer", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                <Typography sx={{ fontSize: 12, fontFamily: "ui-monospace, Consolas, monospace", color: colors.accent, fontWeight: 700 }}>{t.id}</Typography>
                <Box><Typography sx={{ fontSize: 13, fontWeight: 600 }}>{t.name}</Typography><Typography sx={{ fontSize: 11, color: colors.textFaint }}>{t.tactic}</Typography></Box>
                <Bar value={t.count} max={12} color={riskColor(t.count * 8)} />
              </Box>
            ))}
          </Panel>
        </Grid>
      </Grid>

      <Paper sx={{ p: "20px 22px", borderRadius: "16px", mb: 2.5, background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <PanelHead title="Recent Alerts" meta="Source: Splunk → correlated via SOAR" />
        <AlertsTable data={alerts.slice(0, 6)} onRowClick={setSelected} />
      </Paper>

      <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <PanelHead title="Open Cases" meta="Source: IRIS" />
        <CasesTable data={cases} />
      </Paper>

      <AlertDetailDrawer alert={selected} onClose={() => setSelected(null)} onStatusChange={handleStatusChange} />
    </Layout>
  );
}

function PanelHead({ title, meta }) {
  return (
    <Box sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", mb: 2 }}>
      <Typography sx={{ fontSize: 15, fontWeight: 700 }}>{title}</Typography>
      <Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>{meta}</Typography>
    </Box>
  );
}
