import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Grid, Paper, Box, Typography, Button, Stack, CircularProgress } from "@mui/material";
import FolderIcon from "@mui/icons-material/FolderOpenOutlined";
import WarnIcon from "@mui/icons-material/WarningAmberOutlined";
import SpeedIcon from "@mui/icons-material/SpeedOutlined";
import BoltIcon from "@mui/icons-material/BoltOutlined";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import DownloadIcon from "@mui/icons-material/DownloadRounded";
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
import GeoMap from "../components/GeoMap.jsx";
import { useEntity } from "../context/Entity.jsx";
import Panel from "../components/Panel.jsx";
import { Bar, riskColor } from "../components/DataGrid.jsx";
import { colors } from "../theme.js";
import { useConsoleSettings } from "../context/ConsoleSettings.jsx";

export default function Dashboard({ onOpenPalette }) {
  const [stats, setStats] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [cases, setCases] = useState([]);
  const [volume, setVolume] = useState([]);
  const [selected, setSelected] = useState(null);
  const navigate = useNavigate();
  const { open: openEntity } = useEntity();
  const [ov, setOv] = useState(null);
  const [geo, setGeo] = useState({ target: null, origins: [] });
  const [analysts, setAnalysts] = useState([]);
  const [mitre, setMitre] = useState([]);
  const [refreshing, setRefreshing] = useState(false);
  const [updatedAt, setUpdatedAt] = useState(null);
  const { connected, lines, lastUpdate } = useLive();
  const { settings } = useConsoleSettings();

  async function refreshDashboard() {
    setRefreshing(true);
    const results = await Promise.allSettled([
      api.stats(), api.alerts(), api.cases(), api.volume(),
      api.analysts(), api.overview(), api.geo(), api.mitre()
    ]);
    const setters = [setStats, setAlerts, setCases, setVolume, setAnalysts, setOv, setGeo, setMitre];
    results.forEach((result, index) => {
      if (result.status === "fulfilled") setters[index](result.value);
    });
    setUpdatedAt(new Date());
    setRefreshing(false);
  }

  useEffect(() => {
    refreshDashboard();
    if (!settings.refreshSeconds) return undefined;
    const timer = window.setInterval(refreshDashboard, settings.refreshSeconds * 1000);
    return () => window.clearInterval(timer);
  }, [settings.refreshSeconds]);

  function exportAlerts() {
    const columns = ["id", "severity", "title", "source", "status", "time"];
    const rows = [columns, ...alerts.map(alert => columns.map(column => alert[column] ?? ""))];
    const csv = rows.map(row => row.map(value => `"${String(value).replaceAll('"', '""')}"`).join(",")).join("\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "matekk-dashboard-alerts.csv";
    document.body.appendChild(link);
    link.click();
    window.setTimeout(() => {
      link.remove();
      URL.revokeObjectURL(url);
    }, 1000);
  }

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
      connected={connected} onOpenPalette={onOpenPalette} topRight={(
        <Stack direction="row" alignItems="center" gap={0.75}>
          <Typography sx={{ display: { xs: "none", lg: "block" }, fontSize: 11, color: colors.textFaint, mr: 0.5 }}>
            {updatedAt ? `Updated ${updatedAt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}` : "Loading dashboard"}
          </Typography>
          <Button aria-label="Export alerts" size="small" onClick={exportAlerts} disabled={!alerts.length} startIcon={<DownloadIcon />} sx={{ minWidth: { xs: 34, sm: "auto" }, px: { xs: 0.7, sm: 1.2 }, border: `1px solid ${colors.panelBorder}`, color: colors.textDim }}>
            <Box component="span" sx={{ display: { xs: "none", sm: "inline" } }}>Export</Box>
          </Button>
          <Button aria-label="Refresh dashboard" size="small" onClick={refreshDashboard} disabled={refreshing} startIcon={refreshing ? <CircularProgress size={14} /> : <RefreshIcon />} sx={{ minWidth: { xs: 34, sm: "auto" }, px: { xs: 0.7, sm: 1.2 }, bgcolor: colors.accent, color: colors.onAccent, "&:hover": { bgcolor: colors.accent, filter: "brightness(1.08)" } }}>
            <Box component="span" sx={{ display: { xs: "none", sm: "inline" } }}>{refreshing ? "Refreshing" : "Refresh"}</Box>
          </Button>
        </Stack>
      )}>

      {ov && (
        <Paper sx={{ p: "14px 20px", mb: 2.5, borderRadius: "16px", display: "flex", alignItems: "center", gap: 2, flexWrap: "wrap",
          borderColor: ov.posture.level === "CRITICAL" ? colors.crit : ov.posture.level === "ELEVATED" ? colors.warn : colors.ok,
          background: `linear-gradient(90deg, color-mix(in srgb, ${ov.posture.level === "CRITICAL" ? colors.crit : ov.posture.level === "ELEVATED" ? colors.warn : colors.ok} 12%, transparent), transparent)` }}>
          <Box>
            <Typography sx={{ fontSize: 10.5, fontWeight: 800, letterSpacing: "0.1em", color: colors.textFaint }}>SECURITY POSTURE</Typography>
            <Typography sx={{ fontSize: 22, fontWeight: 800, color: ov.posture.level === "CRITICAL" ? colors.crit : ov.posture.level === "ELEVATED" ? colors.warn : colors.ok }}>{ov.posture.level} · {ov.posture.score}/100</Typography>
          </Box>
          <Box sx={{ flex: 1 }} />
          {[
            [`${ov.posture.unackedCritical} critical alerts unacknowledged`, "/alerts?severity=critical", colors.crit],
            [`${ov.posture.isolated} host isolated`, "/assets", colors.warn],
            [`${ov.posture.playbookRunsToday} playbook runs today`, "/playbooks", colors.accent]
          ].map(([t, to, c]) => (
            <Box key={t} onClick={() => navigate(to)} sx={{ px: 1.5, py: 0.7, borderRadius: "20px", fontSize: 12.5, fontWeight: 700, cursor: "pointer", color: c, border: `1px solid ${c}`, "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.08)" } }}>{t}</Box>
          ))}
        </Paper>
      )}

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard to="/cases" trend={ov?.trends.casesOpen} label="Open Cases" value={stats?.casesOpen ?? "—"} hint={`of ${stats?.casesTotal ?? "—"} total`} icon={<FolderIcon sx={{ fontSize: 16 }} />} tone={colors.accent} glow="rgba(var(--accent-rgb),0.3)" />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard to="/alerts" trend={ov?.trends.alertsAssigned} label="Assigned Alerts" value={stats?.alertsAssigned ?? "—"} hint="awaiting triage" icon={<WarnIcon sx={{ fontSize: 16 }} />} tone={colors.warn} glow="rgba(255,182,72,0.3)" />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard to="/mitre" trend={ov?.trends.mttd} label="Mean Time to Detect" value={stats ? `${stats.mttdMinutes}m` : "—"} hint="rolling 30 days" icon={<SpeedIcon sx={{ fontSize: 16 }} />} tone={colors.ok} glow="rgba(52,211,153,0.3)" />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard to="/playbooks" trend={ov?.trends.mttr} label="Mean Time to Respond" value={stats ? `${stats.mttrMinutes}m` : "—"} hint="rolling 30 days" icon={<BoltIcon sx={{ fontSize: 16 }} />} tone={colors.crit} glow="rgba(255,92,122,0.3)" />
        </Grid>
      </Grid>

      {ov && (
        <Grid container spacing={1.5} sx={{ mb: 2.5 }}>
          {[
            ["Threats blocked today", ov.mini.blockedToday.toLocaleString(), colors.ok, "/threat-map"],
            ["Assets at risk", ov.mini.assetsAtRisk, colors.crit, "/assets"],
            ["Malicious IOCs", ov.mini.iocMatches, colors.crit, "/threat-intel"],
            ["Auto-resolved", `${ov.mini.autoResolvedPct}%`, colors.accent, "/playbooks"],
            ["SLA breaches", ov.mini.slaBreaches, colors.warn, "/cases"],
            ["Unique attackers", ov.mini.uniqueAttackers, colors.accent2, "/threat-map"],
            ["Overdue case tasks", ov.caseManagement?.overdueTasks ?? 0, colors.warn, "/cases"]
          ].map(([l, v, c, to]) => (
            <Grid item xs={6} sm={4} md={2} key={l}>
              <Paper onClick={() => navigate(to)} sx={{ p: "12px 14px", borderRadius: "12px", cursor: "pointer", "&:hover": { transform: "translateY(-2px)" }, transition: "transform .15s" }}>
                <Typography sx={{ fontSize: 10.5, color: colors.textFaint, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.06em" }}>{l}</Typography>
                <Typography sx={{ fontSize: 22, fontWeight: 800, color: c }}>{v}</Typography>
              </Paper>
            </Grid>
          ))}
        </Grid>
      )}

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

      {ov && (<>
        <Grid container spacing={2} sx={{ mb: 2.5 }}>
          <Grid item xs={12} md={7}>
            <Panel title="Global Attack Origins" meta="Click to open the full Threat Map">
              <Box onClick={() => navigate("/threat-map")} sx={{ cursor: "pointer" }}>
                <GeoMap uid="mini" compact origins={geo.origins} target={geo.target} />
              </Box>
            </Panel>
          </Grid>
          <Grid item xs={12} md={5}>
            <Panel title="Kill Chain Progress" meta="Detections by attack stage">
              {ov.killChain.map((k, i) => (
                <Box key={k.stage} onClick={() => navigate("/mitre")} sx={{ display: "grid", gridTemplateColumns: "26px 150px 1fr", alignItems: "center", gap: 1, mb: 1, cursor: "pointer", "&:hover": { opacity: 0.8 } }}>
                  <Box sx={{ width: 22, height: 22, borderRadius: "50%", bgcolor: "rgba(var(--accent-rgb),0.14)", color: colors.accent, fontSize: 11, fontWeight: 800, display: "flex", alignItems: "center", justifyContent: "center" }}>{i + 1}</Box>
                  <Typography sx={{ fontSize: 12.5 }}>{k.stage}</Typography>
                  <Bar value={k.count} max={Math.max(...ov.killChain.map(x => x.count))} color={riskColor(k.count * 6)} />
                </Box>
              ))}
            </Panel>
          </Grid>
        </Grid>

        <Grid container spacing={2} sx={{ mb: 2.5 }}>
          <Grid item xs={12} md={4}>
            <Panel title="Top Attackers" meta="Click for Entity 360">
              {ov.topAttackers.map(a => (
                <Box key={a.ip} onClick={() => openEntity(a.ip)} sx={{ display: "grid", gridTemplateColumns: "1fr 90px", alignItems: "center", gap: 1, mb: 1, p: "6px 8px", borderRadius: "8px", cursor: "pointer", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                  <Box><Typography sx={{ fontSize: 13, fontWeight: 700, fontFamily: "ui-monospace, Consolas, monospace", color: colors.accent }}>{a.ip}</Typography>
                  <Typography sx={{ fontSize: 11, color: colors.textFaint }}>{a.country} · {a.type}</Typography></Box>
                  <Bar value={a.count} max={ov.topAttackers[0].count} color={colors.crit} />
                </Box>
              ))}
            </Panel>
          </Grid>
          <Grid item xs={12} md={4}>
            <Panel title="Most Targeted Assets" meta="Click for Entity 360">
              {ov.topTargets.map(a => (
                <Box key={a.ip} onClick={() => openEntity(a.ip)} sx={{ display: "grid", gridTemplateColumns: "1fr 90px", alignItems: "center", gap: 1, mb: 1, p: "6px 8px", borderRadius: "8px", cursor: "pointer", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                  <Box><Typography sx={{ fontSize: 13, fontWeight: 700 }}>{a.hostname}</Typography>
                  <Typography sx={{ fontSize: 11, color: colors.textFaint }}>{a.ip} · risk {a.risk}</Typography></Box>
                  <Bar value={a.count} max={ov.topTargets[0].count} color={riskColor(a.risk)} />
                </Box>
              ))}
            </Panel>
          </Grid>
          <Grid item xs={12} md={4}>
            <Panel title="Alerts by Source" meta="Open alerts">
              {ov.bySource.map(b => (
                <Box key={b.name} onClick={() => navigate("/alerts")} sx={{ display: "grid", gridTemplateColumns: "90px 1fr", alignItems: "center", gap: 1, mb: 1.4, cursor: "pointer" }}>
                  <Typography sx={{ fontSize: 13, color: colors.textDim }}>{b.name}</Typography>
                  <Bar value={b.value} max={ov.bySource[0].value} color={colors.accent2} />
                </Box>
              ))}
            </Panel>
          </Grid>
        </Grid>
      </>)}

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

      {ov?.caseManagement && (
        <Grid container spacing={2} sx={{ mb: 2.5 }}>
          <Grid item xs={12} md={6}>
            <Panel title="Cases by Analyst" meta="Open and investigating cases">
              {ov.caseManagement.casesByAnalyst.length ? ov.caseManagement.casesByAnalyst.map(analyst => (
                <Box key={analyst.name} onClick={() => navigate("/cases")} sx={{ display: "grid", gridTemplateColumns: "minmax(100px, 150px) 1fr 82px", alignItems: "center", gap: 1.2, mb: 1.1, p: "6px 8px", borderRadius: "8px", cursor: "pointer", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                  <Typography sx={{ fontSize: 12.5, fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{analyst.name}</Typography>
                  <Bar value={analyst.total} max={Math.max(...ov.caseManagement.casesByAnalyst.map(item => item.total), 1)} color={colors.accent} />
                  <Typography sx={{ fontSize: 10.5, color: colors.textFaint, textAlign: "right" }}>{analyst.open} open · {analyst.investigating} active</Typography>
                </Box>
              )) : (
                <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No active cases assigned.</Typography>
              )}
            </Panel>
          </Grid>
          <Grid item xs={12} md={6}>
            <Panel title="Case Resolutions" meta="Cases closed per day · last 7 days">
              <Box sx={{ height: 122, display: "grid", gridTemplateColumns: "repeat(7, minmax(0, 1fr))", alignItems: "end", gap: 1, pt: 1 }}>
                {ov.caseManagement.resolutions.map(day => {
                  const peak = Math.max(...ov.caseManagement.resolutions.map(item => item.count), 1);
                  return (
                    <Box key={day.day} title={`${day.day}: ${day.count} cases closed`} sx={{ display: "flex", height: "100%", flexDirection: "column", justifyContent: "end", alignItems: "center", gap: 0.7 }}>
                      <Typography sx={{ fontSize: 10.5, color: colors.textDim }}>{day.count}</Typography>
                      <Box sx={{ width: "min(100%, 28px)", height: `${Math.max(day.count ? 12 : 4, (day.count / peak) * 74)}px`, borderRadius: "5px 5px 2px 2px", bgcolor: day.count ? colors.ok : colors.panelBorder, opacity: day.count ? 0.9 : 0.6 }} />
                      <Typography sx={{ fontSize: 10, color: colors.textFaint }}>{day.label}</Typography>
                    </Box>
                  );
                })}
              </Box>
            </Panel>
          </Grid>
        </Grid>
      )}

      {ov && (
        <Panel title="Alert Activity Heatmap" meta="Last 7 days by hour (UTC) · darker = more alerts" sx={{ mb: 2.5 }}>
          <Box sx={{ overflowX: "auto" }}>
            <Box sx={{ minWidth: 640 }}>
              <Box sx={{ display: "grid", gridTemplateColumns: "42px repeat(24, 1fr)", gap: "3px", mb: "3px" }}>
                <span />{Array.from({ length: 24 }, (_, h) => <Typography key={h} sx={{ fontSize: 9.5, color: colors.textFaint, textAlign: "center" }}>{h % 3 === 0 ? String(h).padStart(2, "0") : ""}</Typography>)}
              </Box>
              {ov.heatmap.map((row, d) => (
                <Box key={d} sx={{ display: "grid", gridTemplateColumns: "42px repeat(24, 1fr)", gap: "3px", mb: "3px" }}>
                  <Typography sx={{ fontSize: 11, color: colors.textFaint }}>{["Fri", "Sat", "Sun", "Mon", "Tue", "Wed", "Thu"][d]}</Typography>
                  {row.map((v, h) => (
                    <Box key={h} title={`${v} alerts · ${String(h).padStart(2, "0")}:00`} onClick={() => navigate("/alerts")}
                      sx={{ height: 20, borderRadius: "4px", cursor: "pointer", bgcolor: `color-mix(in srgb, ${v > 10 ? "var(--crit)" : "var(--accent)"} ${Math.min(95, 8 + v * 8)}%, transparent)`, "&:hover": { outline: `1px solid ${colors.accent}` } }} />
                  ))}
                </Box>
              ))}
            </Box>
          </Box>
        </Panel>
      )}

      <Paper sx={{ p: "20px 22px", borderRadius: "16px", mb: 2.5, background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <PanelHead title="Recent Alerts" meta="Source: Splunk → correlated via SOAR" />
        <AlertsTable data={alerts.slice(0, 6)} onRowClick={setSelected} />
      </Paper>

      <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <PanelHead title="Open Cases" meta="Source: IRIS" />
        <Box sx={{ overflowX: "auto" }}>
          <Box sx={{ minWidth: 450 }}><CasesTable data={cases} /></Box>
        </Box>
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
