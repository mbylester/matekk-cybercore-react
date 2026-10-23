import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Grid, Paper, Box, Typography, Button, Stack, CircularProgress } from "@mui/material";
import AgentIcon from "@mui/icons-material/DnsOutlined";
import DetectionIcon from "@mui/icons-material/NotificationsActiveOutlined";
import SeverityIcon from "@mui/icons-material/ReportProblemOutlined";
import OnlineIcon from "@mui/icons-material/CloudDoneOutlined";
import BoltIcon from "@mui/icons-material/BoltOutlined";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import DownloadIcon from "@mui/icons-material/DownloadRounded";
import ArrowForwardIcon from "@mui/icons-material/ArrowForwardRounded";
import PublicIcon from "@mui/icons-material/PublicOutlined";
import ShieldCheckIcon from "@mui/icons-material/ShieldOutlined";
import Layout from "../components/Layout.jsx";
import StatCard from "../components/StatCard.jsx";
import VolumeChart from "../components/VolumeChart.jsx";
import SeverityDonut from "../components/SeverityDonut.jsx";
import LiveFeed from "../components/LiveFeed.jsx";
import AlertsTable from "../components/AlertsTable.jsx";
import CasesTable from "../components/CasesTable.jsx";
import AlertDetailDrawer from "../components/AlertDetailDrawer.jsx";
import { api, detectionAgentApi } from "../api/client.js";
import { useLive } from "../context/LiveContext.jsx";
import GeoMap from "../components/GeoMap.jsx";
import { useEntity } from "../context/Entity.jsx";
import Panel from "../components/Panel.jsx";
import { Bar, riskColor } from "../components/DataGrid.jsx";
import { colors } from "../theme.js";
import { useConsoleSettings } from "../context/ConsoleSettings.jsx";

export default function Dashboard({ onOpenPalette }) {
  const [alerts, setAlerts] = useState([]);
  const [cases, setCases] = useState([]);
  const [volume, setVolume] = useState([]);
  const [selected, setSelected] = useState(null);
  const navigate = useNavigate();
  const { open: openEntity } = useEntity();
  const [ov, setOv] = useState(null);
  const [geo, setGeo] = useState({ target: null, origins: [] });
  const [agents, setAgents] = useState([]);
  const [fastApiConnected, setFastApiConnected] = useState(false);
  const [mitre, setMitre] = useState([]);
  const [refreshing, setRefreshing] = useState(false);
  const [updatedAt, setUpdatedAt] = useState(null);
  const { connected: feedConnected, lines } = useLive();
  const { settings } = useConsoleSettings();

  async function refreshDashboard() {
    setRefreshing(true);
    const results = await Promise.allSettled([
      detectionAgentApi.health(), detectionAgentApi.agents(), detectionAgentApi.alerts(),
      api.cases(), api.volume(), api.overview(), api.geo(), api.mitre()
    ]);
    const setters = [null, setAgents, setAlerts, setCases, setVolume, setOv, setGeo, setMitre];
    results.forEach((result, index) => {
      if (index === 0) {
        setFastApiConnected(result.status === "fulfilled" && result.value.ok === true);
      } else if (result.status === "fulfilled") {
        const value = index === 2 ? result.value.map(toDashboardAlert) : result.value;
        setters[index](value);
      }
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

  const topTech = mitre.flatMap(t => t.techniques.map(x => ({ ...x, tactic: t.tactic }))).sort((a, b) => b.count - a.count).slice(0, 5);
  const priorityAlerts = [...alerts]
    .filter(alert => alert.status !== "closed" && ["critical", "high"].includes(alert.severity))
    .sort((a, b) => (a.severity === "critical" ? 0 : 1) - (b.severity === "critical" ? 0 : 1))
    .slice(0, 3);
  const geoEvents24h = geo.origins.reduce((sum, origin) => sum + origin.count, 0);
  const postureTone = ov?.posture.level === "CRITICAL" ? colors.crit : ov?.posture.level === "ELEVATED" ? colors.warn : colors.ok;
  const onlineAgents = agents.filter(agent => agent.status === "active").length;
  const highSeverityDetections = alerts.filter(alert => alert.severity === "high" || alert.severity === "critical").length;
  const criticalDetections = alerts.filter(alert => alert.severity === "critical").length;

  return (
    <Layout title="Dashboard" subtitle="Unified view across SIEM detections, SOAR cases, and NIST CSF coverage"
      connected={fastApiConnected} onOpenPalette={onOpenPalette} topRight={(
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

      <Paper sx={{ position: "relative", overflow: "hidden", p: { xs: 2, md: 2.5 }, mb: 2.5, borderRadius: "14px",
        borderColor: ov ? postureTone : colors.panelBorder,
        background: `linear-gradient(115deg, color-mix(in srgb, ${postureTone} 10%, ${colors.panel}) 0%, ${colors.panel} 48%, var(--panel2) 100%)`,
        "&::before": { content: '""', position: "absolute", inset: 0, pointerEvents: "none", backgroundImage: "linear-gradient(rgba(var(--accent-rgb),0.035) 1px, transparent 1px), linear-gradient(90deg, rgba(var(--accent-rgb),0.035) 1px, transparent 1px)", backgroundSize: "28px 28px", maskImage: "linear-gradient(90deg, black, transparent 85%)" }
      }}>
        <Grid container spacing={{ xs: 2, md: 3 }} sx={{ position: "relative" }}>
          <Grid item xs={12} md={7}>
            <Stack direction="row" alignItems="center" gap={{ xs: 1.5, sm: 2.5 }}>
              <Box sx={{ width: { xs: 82, sm: 108 }, aspectRatio: "1", flex: "none", borderRadius: "50%", p: "5px",
                background: `conic-gradient(${postureTone} ${ov?.posture.score ?? 0}%, color-mix(in srgb, ${colors.panelBorder} 70%, transparent) 0)` }}>
                <Box sx={{ width: "100%", height: "100%", borderRadius: "50%", display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                  <Typography sx={{ fontSize: { xs: 25, sm: 31 }, lineHeight: 1, fontWeight: 800, color: postureTone }}>{ov?.posture.score ?? "—"}</Typography>
                  <Typography sx={{ fontSize: 9, color: colors.textFaint, letterSpacing: "0.08em" }}>RISK / 100</Typography>
                </Box>
              </Box>
              <Box sx={{ minWidth: 0 }}>
                <Stack direction="row" alignItems="center" gap={1} sx={{ mb: 0.5 }}>
                  <Typography sx={{ fontSize: 10, fontWeight: 800, letterSpacing: "0.14em", color: colors.textFaint }}>24-HOUR SECURITY BRIEF</Typography>
                  <Box sx={{ width: 6, height: 6, borderRadius: "50%", bgcolor: connected ? colors.ok : colors.textFaint, boxShadow: connected ? `0 0 10px ${colors.ok}` : "none" }} />
                  <Typography sx={{ fontSize: 9.5, color: connected ? colors.ok : colors.textFaint }}>{connected ? "LIVE" : "SNAPSHOT"}</Typography>
                </Stack>
                <Typography sx={{ fontSize: { xs: 19, sm: 25 }, lineHeight: 1.15, fontWeight: 800, color: postureTone }}>
                  {ov ? `${ov.posture.level} posture` : "Security posture loading"}
                </Typography>
                <Typography sx={{ fontSize: 12, lineHeight: 1.55, color: colors.textDim, mt: 0.6, maxWidth: 460 }}>
                  {ov ? ov.posture.unackedCritical > 0
                    ? `${ov.posture.unackedCritical} critical alert${ov.posture.unackedCritical === 1 ? "" : "s"} need acknowledgment. Review the priority queue to start triage.`
                    : "No critical alerts are awaiting acknowledgment. Review active cases and watch the live signal." : "Connecting to the operations API to load the current security brief."}
                </Typography>
              </Box>
            </Stack>
            <Grid container spacing={1} sx={{ mt: { xs: 1.2, sm: 2 } }}>
              {[
                { label: "GEO EVENTS", note: "simulated · 24h", value: geoEvents24h ? geoEvents24h.toLocaleString() : "—", icon: <PublicIcon sx={{ fontSize: 14 }} />, color: colors.accent },
                { label: "RISKY ASSETS", note: "risk score ≥ 75", value: ov?.mini.assetsAtRisk ?? "—", icon: <ShieldCheckIcon sx={{ fontSize: 14 }} />, color: colors.crit },
                { label: "AUTO-BLOCKS", note: "today", value: ov?.mini.blockedToday?.toLocaleString() ?? "—", icon: <BoltIcon sx={{ fontSize: 14 }} />, color: colors.ok }
              ].map(metric => (
                <Grid item xs={4} key={metric.label}>
                  <Box sx={{ minWidth: 0, pt: 1.2, borderTop: `1px solid ${colors.panelBorder}` }}>
                    <Stack direction="row" gap={0.5} alignItems="center" sx={{ color: metric.color, mb: 0.4 }}>{metric.icon}<Typography noWrap sx={{ fontSize: 8.5, lineHeight: 1.3, letterSpacing: "0.06em", fontWeight: 700, color: colors.textFaint }}>{metric.label}</Typography></Stack>
                    <Typography sx={{ fontSize: { xs: 17, sm: 21 }, fontWeight: 800, color: metric.color }}>{metric.value}</Typography>
                    <Typography noWrap sx={{ fontSize: 9, color: colors.textFaint }}>{metric.note}</Typography>
                  </Box>
                </Grid>
              ))}
            </Grid>
          </Grid>

          <Grid item xs={12} md={5} sx={{ borderLeft: { md: `1px solid ${colors.panelBorder}` }, pl: { md: "24px !important" } }}>
            <Stack direction="row" alignItems="center" justifyContent="space-between" sx={{ mb: 0.7 }}>
              <Typography sx={{ fontSize: 11, fontWeight: 800, letterSpacing: "0.1em", color: colors.textDim }}>PRIORITY QUEUE</Typography>
              <Button size="small" endIcon={<ArrowForwardIcon />} onClick={() => navigate("/alerts")} sx={{ fontSize: 10.5, color: colors.accent }}>All alerts</Button>
            </Stack>
            {priorityAlerts.length ? priorityAlerts.map(alert => (
              <Button key={alert.id} fullWidth color="inherit" onClick={() => setSelected(alert)} sx={{ justifyContent: "flex-start", textAlign: "left", textTransform: "none", minWidth: 0, p: 1, mb: 0.4, borderRadius: "8px", border: `1px solid transparent`, "&:hover": { borderColor: colors.panelBorder, bgcolor: "rgba(var(--accent-rgb),0.055)" } }}>
                <Box sx={{ width: 7, height: 7, flex: "none", borderRadius: "50%", mr: 1, bgcolor: alert.severity === "critical" ? colors.crit : colors.warn, boxShadow: `0 0 9px ${alert.severity === "critical" ? colors.crit : colors.warn}` }} />
                <Box sx={{ minWidth: 0, flex: 1 }}>
                  <Typography noWrap sx={{ fontSize: 11.5, fontWeight: 700, color: colors.text }}>{alert.title}</Typography>
                  <Typography noWrap sx={{ fontSize: 10, color: colors.textFaint }}>{alert.attacker} → {alert.target} · {alert.status}</Typography>
                </Box>
                <Typography sx={{ ml: 1, fontSize: 8.5, fontWeight: 800, color: alert.severity === "critical" ? colors.crit : colors.warn, textTransform: "uppercase" }}>{alert.severity}</Typography>
              </Button>
            )) : (
              <Box sx={{ p: 1.5, borderRadius: "8px", border: `1px dashed ${colors.panelBorder}` }}>
                <Typography sx={{ fontSize: 12, fontWeight: 700, color: colors.textDim }}>{alerts.length ? "No high-priority open alerts" : "Alert telemetry unavailable"}</Typography>
                <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.3 }}>{alerts.length ? "The active queue is clear at this severity." : "Check the backend connection before relying on this view."}</Typography>
              </Box>
            )}
          </Grid>
        </Grid>
      </Paper>

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard label="Detection Agents" value={fastApiConnected ? agents.length : "—"} hint={fastApiConnected ? "registered with FastAPI" : "FastAPI unavailable"} icon={<AgentIcon sx={{ fontSize: 16 }} />} tone={colors.accent} glow="rgba(var(--accent-rgb),0.3)" />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard to="/detection-agents" label="Detections" value={fastApiConnected ? alerts.length : "—"} hint="latest 100 from FastAPI" icon={<DetectionIcon sx={{ fontSize: 16 }} />} tone={colors.warn} glow="rgba(255,182,72,0.3)" />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard to="/detection-agents" label="High / Critical" value={fastApiConnected ? highSeverityDetections : "—"} hint={fastApiConnected ? `${criticalDetections} critical detections` : "waiting for FastAPI"} icon={<SeverityIcon sx={{ fontSize: 16 }} />} tone={colors.crit} glow="rgba(255,92,122,0.3)" />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard label="Agents Online" value={fastApiConnected ? onlineAgents : "—"} hint={fastApiConnected ? `of ${agents.length} registered` : "waiting for FastAPI"} icon={<OnlineIcon sx={{ fontSize: 16 }} />} tone={colors.ok} glow="rgba(255,92,122,0.3)" />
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
            ["Unique attackers", ov.mini.uniqueAttackers, colors.accent2, "/threat-map"]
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
            <PanelHead title="FastAPI Detection Service" meta="Health check" />
            <Box sx={{ minHeight: 150, display: "flex", flexDirection: "column", justifyContent: "center", alignItems: "center", gap: 1 }}>
              <Typography sx={{ fontSize: 22, fontWeight: 800, color: fastApiConnected ? colors.ok : colors.crit }}>
                {fastApiConnected ? "Connected" : "Unavailable"}
              </Typography>
              <Typography sx={{ fontSize: 12, color: colors.textFaint, textAlign: "center" }}>
                {fastApiConnected ? `${onlineAgents} of ${agents.length} agents active · ${alerts.length} detections loaded` : "Start the FastAPI service and refresh to load agents and detections."}
              </Typography>
            </Box>
          </Paper>
        </Grid>
        <Grid item xs={12} md={7}>
          <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
            <PanelHead title="Live Operations Feed" meta={feedConnected ? "Streaming via SSE" : "Backend not running"} />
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
          <Panel title="Detection Agent Fleet" meta={fastApiConnected ? `${onlineAgents} active · ${agents.length - onlineAgents} disconnected` : "FastAPI unavailable"}>
            {agents.map(agent => (
              <Box key={agent.agent_id} sx={{ display: "grid", gridTemplateColumns: "1fr 110px 100px", alignItems: "center", gap: 1.5, mb: 1, p: "6px 8px", borderRadius: "8px" }}>
                <Box><Typography sx={{ fontSize: 13, fontWeight: 600 }}>{agent.hostname}</Typography><Typography sx={{ fontSize: 11, color: colors.textFaint }}>{agent.agent_id}</Typography></Box>
                <Typography sx={{ fontSize: 11.5, color: colors.textDim }}>{agent.last_seen ? toBackendDate(agent.last_seen).toLocaleString() : "No heartbeat"}</Typography>
                <Typography sx={{ fontSize: 11, fontWeight: 700, color: agent.status === "active" ? colors.ok : colors.textFaint, textAlign: "right", textTransform: "capitalize" }}>{agent.status || "unknown"}</Typography>
              </Box>
            ))}
            {fastApiConnected && agents.length === 0 && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No agents have checked in yet.</Typography>}
            {!fastApiConnected && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>Agent status will appear when FastAPI is available.</Typography>}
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

      <AlertDetailDrawer alert={selected} onClose={() => setSelected(null)} readOnly />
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

function toDashboardAlert(alert) {
  const severity = alert.level >= 12 ? "critical" : alert.level >= 8 ? "high" : alert.level >= 5 ? "medium" : "low";
  const parsedTime = toBackendDate(alert.ts);
  return {
    id: String(alert.id),
    title: alert.description,
    classification: `Rule #${alert.rule_id} · ${alert.agent_id}`,
    attacker: alert.source_ip || "Unknown",
    target: alert.hostname || "Unknown",
    severity,
    status: "new",
    source: "FastAPI detection",
    time: Number.isNaN(parsedTime.getTime()) ? "" : parsedTime.toISOString(),
    evidence: alert.log
  };
}

function toBackendDate(value) {
  if (typeof value === "number" || (typeof value === "string" && /^\d+(?:\.\d+)?$/.test(value))) {
    return new Date(Number(value) * 1000);
  }
  return new Date(value);
}
