import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Alert as InlineAlert, Grid, Paper, Box, Typography, Button, Stack, CircularProgress, TextField } from "@mui/material";
import AgentIcon from "@mui/icons-material/DnsOutlined";
import DetectionIcon from "@mui/icons-material/NotificationsActiveOutlined";
import SeverityIcon from "@mui/icons-material/ReportProblemOutlined";
import OnlineIcon from "@mui/icons-material/CloudDoneOutlined";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import DownloadIcon from "@mui/icons-material/DownloadRounded";
import Layout from "../components/Layout.jsx";
import StatCard from "../components/StatCard.jsx";
import VolumeChart from "../components/VolumeChart.jsx";
import SeverityDonut from "../components/SeverityDonut.jsx";
import LiveFeed from "../components/LiveFeed.jsx";
import AlertsTable from "../components/AlertsTable.jsx";
import CasesTable from "../components/CasesTable.jsx";
import AlertDetailDrawer from "../components/AlertDetailDrawer.jsx";
import { api, detectionAgentApi } from "../api/client.js";
import { useLiveConnection, useLiveEvents } from "../context/LiveContext.jsx";
import GeoMap from "../components/GeoMap.jsx";
import { useEntity } from "../context/Entity.jsx";
import Panel from "../components/Panel.jsx";
import { Bar, riskColor } from "../components/DataGrid.jsx";
import { colors } from "../theme.js";
import { useConsoleSettings } from "../context/ConsoleSettings.jsx";
import { groupDuplicateAlerts } from "../utils/selectors.js";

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
  const [serviceHealth, setServiceHealth] = useState(null);
  const [coverage, setCoverage] = useState(null);
  const [operations, setOperations] = useState(null);
  const [operationsError, setOperationsError] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [updatedAt, setUpdatedAt] = useState(null);
  const refreshInFlight = useRef(false);
  const operationsRefreshInFlight = useRef(false);
  const { settings } = useConsoleSettings();

  async function refreshDashboard() {
    if (refreshInFlight.current) return;
    refreshInFlight.current = true;
    setRefreshing(true);
    try {
      const results = await Promise.allSettled([
        detectionAgentApi.readiness(), detectionAgentApi.agents(),
        detectionAgentApi.alerts(), api.cases()
      ]);
      results.forEach((result, index) => {
        if (index === 0) {
          setServiceHealth(result.status === "fulfilled" ? result.value : null);
          setFastApiConnected(result.status === "fulfilled" && result.value.ready === true);
        } else if (result.status === "fulfilled") {
          const setter = [null, setAgents, setAlerts, setCases][index];
          setter(index === 2 ? result.value.map(toDashboardAlert) : result.value);
        }
      });
      setUpdatedAt(new Date());
    } finally {
      refreshInFlight.current = false;
      setRefreshing(false);
    }
  }

  async function refreshOperations() {
    if (operationsRefreshInFlight.current) return;
    operationsRefreshInFlight.current = true;
    try {
      setOperations(await api.detectionOperations());
      setOperationsError("");
    } catch (error) {
      setOperationsError(error instanceof Error ? error.message : "Operational metrics unavailable.");
    } finally {
      operationsRefreshInFlight.current = false;
    }
  }

  useEffect(() => {
    refreshDashboard();
    refreshOperations();
    if (!settings.refreshSeconds) return undefined;
    const dashboardTimer = window.setInterval(refreshDashboard, settings.refreshSeconds * 1000);
    const operationsTimer = window.setInterval(
      refreshOperations,
      Math.max(settings.refreshSeconds, 30) * 1000
    );
    return () => {
      window.clearInterval(dashboardTimer);
      window.clearInterval(operationsTimer);
    };
  }, [settings.refreshSeconds]);

  useEffect(() => {
    let active = true;
    Promise.allSettled([api.volume(), api.overview(), api.geo(), api.detectionCoverage()]).then(results => {
      if (!active) return;
      const setters = [setVolume, setOv, setGeo, setCoverage];
      results.forEach((result, index) => {
        if (result.status === "fulfilled") setters[index](result.value);
      });
    });
    return () => { active = false; };
  }, []);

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

  const topTech = (coverage?.techniques || []).filter(item => item.has_rule).slice(0, 5);
  const onlineAgents = agents.filter(agent => agent.status === "active").length;
  const highSeverityDetections = alerts.filter(alert => alert.severity === "high" || alert.severity === "critical").length;
  const criticalDetections = alerts.filter(alert => alert.severity === "critical").length;

  return (
    <Layout title="SOC overview" subtitle="Backend detections, agent inventory, incident records, and service readiness"
      connected={fastApiConnected} onOpenPalette={onOpenPalette} topRight={(
        <Stack direction="row" alignItems="center" gap={0.75}>
          <Typography sx={{ display: { xs: "none", lg: "block" }, fontSize: 11, color: colors.textFaint, mr: 0.5 }}>
            {updatedAt ? `Updated ${updatedAt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })}` : "Loading dashboard"}
          </Typography>
          <Button aria-label="Export alerts" size="small" onClick={exportAlerts} disabled={!alerts.length} startIcon={<DownloadIcon />} sx={{ minWidth: { xs: 34, sm: "auto" }, px: { xs: 0.7, sm: 1.2 }, border: `1px solid ${colors.panelBorder}`, color: colors.textDim }}>
            <Box component="span" sx={{ display: { xs: "none", sm: "inline" } }}>Export</Box>
          </Button>
          <Button aria-label="Refresh dashboard" size="small" onClick={() => { refreshDashboard(); refreshOperations(); }} disabled={refreshing} startIcon={refreshing ? <CircularProgress size={14} /> : <RefreshIcon />} sx={{ minWidth: { xs: 34, sm: "auto" }, px: { xs: 0.7, sm: 1.2 }, bgcolor: colors.accent, color: colors.onAccent, "&:hover": { bgcolor: colors.accent, filter: "brightness(1.08)" } }}>
            <Box component="span" sx={{ display: { xs: "none", sm: "inline" } }}>{refreshing ? "Refreshing" : "Refresh"}</Box>
          </Button>
        </Stack>
      )}>

      <InlineAlert severity="info" sx={{ mb: 2.5 }}>
        Live backend data: detections, agents, cases, and service readiness. Threat posture, trend charts, attack origins, ATT&amp;CK counts, and several dashboard indicators use bundled sample data.
      </InlineAlert>

      {ov && (
        <Paper sx={{ p: "14px 20px", mb: 2.5, borderRadius: "16px", display: "flex", alignItems: "center", gap: 2, flexWrap: "wrap",
          borderColor: ov.posture.level === "CRITICAL" ? colors.crit : ov.posture.level === "ELEVATED" ? colors.warn : colors.ok,
          background: `linear-gradient(90deg, color-mix(in srgb, ${ov.posture.level === "CRITICAL" ? colors.crit : ov.posture.level === "ELEVATED" ? colors.warn : colors.ok} 12%, transparent), transparent)` }}>
          <Box>
            <Typography sx={{ fontSize: 10.5, fontWeight: 800, letterSpacing: "0.1em", color: colors.textFaint }}>SAMPLE SECURITY POSTURE</Typography>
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

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12}>
          <OperationsSummary data={operations} error={operationsError} onRefresh={refreshDashboard} />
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
            <PanelHead title="Sample alert volume — last 7 days" meta="Bundled reference data" />
            <VolumeChart data={volume} />
          </Paper>
        </Grid>
        <Grid item xs={12} md={5}>
          <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
            <PanelHead title="Severity mix" meta="Latest backend detections" />
            <SeverityDonut alerts={alerts} />
          </Paper>
        </Grid>
      </Grid>

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} md={5}>
          <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
            <PanelHead title="Service readiness" meta="Backend /ready check" />
            <Stack gap={1.1} sx={{ py: 0.5 }}>
              <HealthRow label="FastAPI" ready={serviceHealth !== null} detail={serviceHealth ? "Responding" : "No response"} />
              <HealthRow label="PostgreSQL" ready={serviceHealth?.database_available} detail={serviceHealth?.database_available ? "Available" : serviceHealth ? "Unavailable" : "Unknown"} />
              {serviceHealth?.queue && <HealthRow label="Redis" ready={serviceHealth.queue.redis_available} detail={serviceHealth.queue.redis_available ? "Available" : "Unavailable"} />}
              {serviceHealth?.queue && <HealthRow label="Queue worker" ready={serviceHealth.queue.worker_alive} detail={serviceHealth.queue.worker_alive ? "Heartbeat seen" : "No recent heartbeat"} />}
              <Typography sx={{ pt: 0.5, color: fastApiConnected ? colors.ok : colors.warn, fontSize: 12, fontWeight: 700 }}>
                {fastApiConnected ? "Ready to accept and process events" : serviceHealth ? "Not ready — inspect unavailable dependencies" : "Backend is unreachable"}
              </Typography>
            </Stack>
          </Paper>
        </Grid>
        <Grid item xs={12} md={7}>
          <OperationsFeed />
        </Grid>
      </Grid>

      {ov && (<>
        <Grid container spacing={2} sx={{ mb: 2.5 }}>
          <Grid item xs={12} md={7}>
            <Panel title="Sample attack origins" meta="Bundled reference data · not live telemetry">
              <Box onClick={() => navigate("/threat-map")} sx={{ cursor: "pointer" }}>
                <GeoMap uid="mini" compact origins={geo.origins} target={geo.target} />
              </Box>
            </Panel>
          </Grid>
          <Grid item xs={12} md={5}>
            <Panel title="Sample kill-chain distribution" meta="Bundled reference data">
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
            <Panel title="Sample top attackers" meta="Bundled reference data">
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
            <Panel title="Sample targeted assets" meta="Bundled reference data">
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
            <Panel title="Sample alerts by source" meta="Bundled reference data">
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
          <Panel title="ATT&CK coverage evidence" meta={coverage ? `${coverage.summary.test_referenced_covered}/${coverage.summary.in_scope_techniques} test-referenced · ${coverage.summary.claimed_covered}/${coverage.summary.in_scope_techniques} rule-mapped` : "Coverage unavailable"}>
            {topTech.map(t => (
              <Box key={t.id} onClick={() => navigate("/mitre")} sx={{ display: "grid", gridTemplateColumns: "60px 1fr 140px", alignItems: "center", gap: 1.5, mb: 1, p: "6px 8px", borderRadius: "8px", cursor: "pointer", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                <Typography sx={{ fontSize: 12, fontFamily: "ui-monospace, Consolas, monospace", color: colors.accent, fontWeight: 700 }}>{t.id}</Typography>
                <Box><Typography sx={{ fontSize: 13, fontWeight: 600 }}>{t.name}</Typography><Typography sx={{ fontSize: 11, color: colors.textFaint }}>Rules {t.rule_ids.join(", ")}</Typography></Box>
                <Typography sx={{ fontSize: 11, fontWeight: 700, textAlign: "right", color: t.attack_validated ? colors.ok : t.covered ? colors.accent : colors.textDim, textTransform: "capitalize" }}>{t.status === "fully_covered" ? "test-referenced" : t.coverage_state.replaceAll("_", " ")}</Typography>
              </Box>
            ))}
            {coverage && topTech.length === 0 && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No rule-backed ATT&CK techniques are available.</Typography>}
            {!coverage && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>Rule-backed coverage will appear when the detection API is available.</Typography>}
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
        <Panel title="Sample alert activity heatmap" meta="Bundled reference data · UTC" sx={{ mb: 2.5 }}>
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
        <PanelHead title="Recent backend detections" meta={`${groupDuplicateAlerts(alerts).length} alert groups · ${alerts.length} latest events`} />
        <AlertsTable
          data={groupDuplicateAlerts(alerts).slice(0, 6).map(group => ({
            ...group.alert,
            occurrenceCount: group.events.length,
            firstSeen: group.events[group.events.length - 1]?.time || group.alert.time
          }))}
          onRowClick={setSelected}
        />
      </Paper>

      <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <PanelHead title="Case records" meta="Stored by this backend" />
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

function HealthRow({ label, ready, detail }) {
  const color = ready === true ? colors.ok : ready === false ? colors.crit : colors.textFaint;
  return (
    <Box sx={{ display: "grid", gridTemplateColumns: "minmax(95px, 0.7fr) minmax(0, 1fr) auto", alignItems: "center", gap: 1 }}>
      <Typography sx={{ fontSize: 12.5, fontWeight: 700 }}>{label}</Typography>
      <Typography sx={{ fontSize: 12, color: colors.textDim }}>{detail}</Typography>
      <Box component="span" sx={{ width: 8, height: 8, borderRadius: "50%", bgcolor: color, boxShadow: ready === true ? `0 0 10px ${color}` : "none" }} />
    </Box>
  );
}

function OperationsSummary({ data, error, onRefresh }) {
  const [reviewNotes, setReviewNotes] = useState({});
  const [reviewingId, setReviewingId] = useState(null);
  const [reviewError, setReviewError] = useState("");
  if (!data) {
    return (
      <InlineAlert severity={error ? "error" : "info"}>
        {error ? `Detection operations metrics unavailable: ${error}` : "Loading detection operations metrics."}
      </InlineAlert>
    );
  }
  const sources = data.sources?.sources || [];
  const unhealthySources = sources.filter(source => source.status !== "healthy");
  const runtime = data.runtime || {};
  const evaluation = data.evaluation || {};
  const severity = data.alerts?.counts_by_severity || {};
  const coverage = data.coverage?.summary || {};
  const statusColor = status => status === "healthy" ? colors.ok : status === "stale" ? colors.warn : colors.crit;

  async function markFeedbackReviewed(item) {
    const note = String(reviewNotes[item.id] || "").trim();
    if (note.length < 10) {
      setReviewError("Review notes must be at least 10 characters.");
      return;
    }
    setReviewingId(item.id);
    setReviewError("");
    try {
      await api.reviewDetectionFeedback(item.id, { review_note: note });
      setReviewNotes(previous => {
        const next = { ...previous };
        delete next[item.id];
        return next;
      });
      await onRefresh?.();
    } catch (reviewFailure) {
      setReviewError(reviewFailure instanceof Error ? reviewFailure.message : "Could not update the tuning queue.");
    } finally {
      setReviewingId(null);
    }
  }

  return (
    <Panel title="Detection operations & quality" meta={`${data.window_days}-day window · generated ${new Date(data.generated_at).toLocaleTimeString()}`}>
      {error && <InlineAlert severity="warning" sx={{ mb: 1.5 }}>A refresh failed; showing the last successful operations snapshot. {error}</InlineAlert>}
      <Grid container spacing={1.5} sx={{ mb: 2 }}>
        <Grid item xs={6} md={2}>
          <OperationMetric label="Production alerts" value={data.alerts?.total ?? 0}
            detail={`Critical ${severity.critical ?? 0} · High ${severity.high ?? 0}`} />
        </Grid>
        <Grid item xs={6} md={2}>
          <OperationMetric label="Enabled rules · zero hits" value={`${data.rules?.enabled ?? 0} · ${data.rules?.zero_hit_window?.length ?? 0}`}
            detail={`Enabled rules only · ${data.rules?.zero_hit_window_days ?? 30}-day window`} />
        </Grid>
        <Grid item xs={6} md={2}>
          <OperationMetric label="Claimed coverage" value={coverage.claimed_covered ?? 0}
            detail={`Independently validated: ${coverage.attack_validated ?? 0}`} />
        </Grid>
        <Grid item xs={6} md={2}>
          <OperationMetric label="Events / second" value={runtime.events_per_second ?? 0}
            detail={`p95 evaluation: ${runtime.evaluation_latency_ms?.p95 ?? "—"} ms`} />
        </Grid>
        <Grid item xs={6} md={2}>
          <OperationMetric label="State estimate" value={formatBytes(runtime.state?.shallow_estimate_bytes)}
            detail="Approximate in-process state" />
        </Grid>
        <Grid item xs={6} md={2}>
          <OperationMetric label="Test MTTD" value={evaluation.mean_time_to_detect_seconds == null
            ? "—" : `${Number(evaluation.mean_time_to_detect_seconds).toFixed(1)} s`}
          detail={evaluation.run_name || "No evaluation run"} />
        </Grid>
      </Grid>
      <Grid container spacing={2}>
        <Grid item xs={12} md={6}>
          <Typography sx={{ mb: 0.8, fontSize: 11, fontWeight: 800, letterSpacing: ".08em", color: colors.textFaint }}>
            EXPECTED LOG SOURCES · 24H
          </Typography>
          <Stack gap={0.6}>
            {sources.map(source => (
              <Box key={source.source_id} sx={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) auto auto", gap: 1, alignItems: "center" }}>
                <Typography sx={{ fontSize: 12 }}>{source.label}</Typography>
                <Typography sx={{ color: colors.textFaint, fontSize: 11 }}>
                  {source.events_sampled_24h} sampled · {source.last_seen ? `${Math.floor(source.last_seen_age_seconds / 60)}m ago` : "no sample"}
                </Typography>
                <Typography sx={{ color: statusColor(source.status), fontWeight: 800, fontSize: 10, textTransform: "uppercase" }}>
                  {source.status.replaceAll("_", " ")}
                </Typography>
              </Box>
            ))}
            {!sources.length && <Typography sx={{ color: colors.textFaint, fontSize: 12 }}>No expected sources are configured.</Typography>}
            {data.sources?.sample_truncated && <Typography sx={{ color: colors.textFaint, fontSize: 10.5 }}>Source counts and field completeness are sample-based; absent sources are not called silent when the sample is truncated.</Typography>}
          </Stack>
          {unhealthySources.length > 0 && (
            <InlineAlert severity="warning" sx={{ mt: 1.2 }}>
              {unhealthySources.length} expected source(s) are not currently healthy.
            </InlineAlert>
          )}
        </Grid>
        <Grid item xs={12} md={6}>
          <Typography sx={{ mb: 0.8, fontSize: 11, fontWeight: 800, letterSpacing: ".08em", color: colors.textFaint }}>
            TOP RULE VOLUME / ANALYST FALSE-POSITIVE FEEDBACK
          </Typography>
          <Stack gap={0.6}>
            {(data.rules?.top_noisy || []).slice(0, 5).map(rule => (
              <Box key={rule.rule_id} sx={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) auto auto", gap: 1, alignItems: "center" }}>
                <Typography sx={{ fontSize: 12 }}>{rule.title} <Box component="span" sx={{ color: colors.textFaint }}>#{rule.rule_id}</Box></Typography>
                <Typography sx={{ color: colors.textDim, fontSize: 11 }}>{rule.alert_count_window} alerts</Typography>
                <Typography sx={{ color: rule.pending_false_positive_feedback ? colors.warn : colors.textFaint, fontSize: 11 }}>
                  {rule.false_positive_feedback_window} FP feedback · {rule.pending_false_positive_feedback} pending
                </Typography>
              </Box>
            ))}
            {!(data.rules?.top_noisy || []).length && <Typography sx={{ color: colors.textFaint, fontSize: 12 }}>No rule activity in this window.</Typography>}
            <Typography sx={{ color: colors.textFaint, fontSize: 10.5 }}>
              {data.feedback?.pending_false_positive_total ?? 0} pending false-positive review(s); feedback never disables a rule automatically.
            </Typography>
            {(data.feedback?.tuning_queue || []).slice(0, 3).map(item => (
              <Box key={item.id} sx={{ mt: 0.8, p: 1, borderRadius: "8px", bgcolor: colors.bgSoft }}>
                <Typography sx={{ fontSize: 11, fontWeight: 700 }}>
                  Alert #{item.alert_id} · Rule #{item.rule_id} · {item.actor_username}
                </Typography>
                <Typography sx={{ mt: 0.3, fontSize: 11, color: colors.textDim }}>{item.reason}</Typography>
                <Stack direction={{ xs: "column", sm: "row" }} gap={0.8} sx={{ mt: 0.8 }}>
                  <TextField
                    fullWidth
                    size="small"
                    placeholder="Review note (min. 10 characters)"
                    value={reviewNotes[item.id] || ""}
                    onChange={event => setReviewNotes(previous => ({ ...previous, [item.id]: event.target.value }))}
                    inputProps={{ maxLength: 2000, "aria-label": `Review note for feedback ${item.id}` }}
                  />
                  <Button
                    size="small"
                    variant="outlined"
                    disabled={reviewingId === item.id || String(reviewNotes[item.id] || "").trim().length < 10}
                    onClick={() => markFeedbackReviewed(item)}
                  >
                    {reviewingId === item.id ? <CircularProgress size={16} /> : "Mark reviewed"}
                  </Button>
                </Stack>
              </Box>
            ))}
            {reviewError && <Typography role="alert" sx={{ mt: 0.8, color: colors.crit, fontSize: 11 }}>{reviewError}</Typography>}
          </Stack>
        </Grid>
      </Grid>
    </Panel>
  );
}

function OperationMetric({ label, value, detail }) {
  return (
    <Paper sx={{ p: 1.2, height: "100%", borderRadius: "10px", bgcolor: colors.bgSoft }}>
      <Typography sx={{ fontSize: 9.5, color: colors.textFaint, textTransform: "uppercase", letterSpacing: ".06em", fontWeight: 800 }}>{label}</Typography>
      <Typography sx={{ fontSize: 20, fontWeight: 800, mt: 0.3 }}>{value}</Typography>
      <Typography sx={{ fontSize: 10.5, color: colors.textDim }}>{detail}</Typography>
    </Paper>
  );
}

function formatBytes(value) {
  if (!Number.isFinite(value)) return "—";
  if (value < 1024) return `${value} B`;
  if (value < 1024 ** 2) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / 1024 ** 2).toFixed(1)} MB`;
}

function OperationsFeed() {
  const { connected } = useLiveConnection();
  const { lines } = useLiveEvents();
  return (
    <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
      <PanelHead title="Console activity feed" meta={connected ? "SSE connected · sample activity" : "SSE disconnected"} />
      <LiveFeed lines={lines} />
    </Paper>
  );
}

function toDashboardAlert(alert) {
  const severity = alert.level >= 12 ? "critical" : alert.level >= 8 ? "high" : alert.level >= 5 ? "medium" : "low";
  const parsedTime = toBackendDate(alert.ts);
  return {
    id: String(alert.id),
    title: alert.description,
    classification: `Rule #${alert.rule_id}`,
    ruleId: alert.rule_id,
    agentId: alert.agent_id,
    attacker: alert.source_ip || "Unknown",
    sourceIp: alert.source_ip,
    target: alert.hostname || "Unknown",
    hostname: alert.hostname,
    severity,
    status: alert.status || "new",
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
