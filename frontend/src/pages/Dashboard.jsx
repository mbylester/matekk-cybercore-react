import { useEffect, useMemo, useRef, useState } from "react";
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
import DemoDataBanner from "../components/DemoDataBanner.jsx";
import { api, detectionAgentApi } from "../api/client.js";
import { useLiveConnection, useLiveEvents } from "../context/LiveContext.jsx";
import { useEntity } from "../context/Entity.jsx";
import { useCollectorStatus } from "../hooks/useCollectorStatus.js";
import Panel from "../components/Panel.jsx";
import { Bar } from "../components/DataGrid.jsx";
import { colors } from "../theme.js";
import { useConsoleSettings } from "../context/ConsoleSettings.jsx";
import { groupDuplicateAlerts } from "../utils/selectors.js";
import CaseDetectionFeedbackPanel from "../components/CaseDetectionFeedbackPanel.jsx";

export default function Dashboard({ onOpenPalette }) {
  const collector = useCollectorStatus();
  const [alerts, setAlerts] = useState([]);
  const [cases, setCases] = useState([]);
  const [selected, setSelected] = useState(null);
  const navigate = useNavigate();
  const { open: openEntity } = useEntity();
  const [ov, setOv] = useState(null);
  const [agents, setAgents] = useState([]);
  const [agentsSource, setAgentsSource] = useState("unavailable");
  const [alertsSource, setAlertsSource] = useState("unavailable");
  const [alertsSlow, setAlertsSlow] = useState(false);
  const [alertsError, setAlertsError] = useState("");
  const [casesSource, setCasesSource] = useState("unavailable");
  const [overviewSource, setOverviewSource] = useState("unavailable");
  const [fastApiConnected, setFastApiConnected] = useState(false);
  const [serviceHealth, setServiceHealth] = useState(null);
  const [coverage, setCoverage] = useState(null);
  const [operations, setOperations] = useState(null);
  const [operationsError, setOperationsError] = useState("");
  const [operationsSlow, setOperationsSlow] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [updatedAt, setUpdatedAt] = useState(null);
  const refreshInFlight = useRef(false);
  const alertsInFlight = useRef(false);
  const operationsInFlight = useRef(false);
  const { settings } = useConsoleSettings();

  async function refreshAlerts() {
    if (alertsInFlight.current) return;
    alertsInFlight.current = true;
    let slowRequestTimer;
    setAlertsSlow(false);
    setAlertsError("");
    try {
      slowRequestTimer = window.setTimeout(() => {
        setAlertsSlow(true);
        setAlertsSource(previous => previous === "recorded" || previous === "stale" ? "stale" : previous);
      }, 15000);
      const result = await detectionAgentApi.alerts();
      setAlerts(result.map(toDashboardAlert));
      setAlertsSource("recorded");
    } catch (error) {
      setAlertsError(error instanceof Error ? error.message : "Alert data is unavailable.");
      setAlertsSource(previous => previous === "recorded" || previous === "stale" ? "stale" : "unavailable");
    } finally {
      window.clearTimeout(slowRequestTimer);
      setAlertsSlow(false);
      alertsInFlight.current = false;
    }
  }

  async function refreshOperations() {
    if (operationsInFlight.current) return;
    operationsInFlight.current = true;
    let slowRequestTimer;
    setOperationsError("");
    setOperationsSlow(false);
    try {
      slowRequestTimer = window.setTimeout(() => {
        setOperationsSlow(true);
      }, 15000);
      setOperations(await api.detectionOperations());
    } catch (error) {
      setOperationsError(error instanceof Error ? error.message : "Operational metrics unavailable.");
    } finally {
      window.clearTimeout(slowRequestTimer);
      setOperationsSlow(false);
      operationsInFlight.current = false;
    }
  }

  async function refreshDashboard() {
    if (refreshInFlight.current) return;
    refreshInFlight.current = true;
    setRefreshing(true);
    void refreshAlerts();
    void refreshOperations();
    const controller = new AbortController();
    const requestTimeout = window.setTimeout(() => controller.abort(), 15000);
    try {
      const requestOptions = { signal: controller.signal };
      const results = await Promise.allSettled([
        detectionAgentApi.readiness(requestOptions), detectionAgentApi.agents(requestOptions),
        api.cases(requestOptions)
      ]);
      const [health, agentResult, caseResult] = results;
      setServiceHealth(health.status === "fulfilled" ? health.value : null);
      setFastApiConnected(health.status === "fulfilled" && health.value.ready === true);
      if (agentResult.status === "fulfilled") {
        setAgents(agentResult.value);
        setAgentsSource("recorded");
      } else {
        setAgentsSource(previous => previous === "recorded" || previous === "stale" ? "stale" : "unavailable");
      }
      if (caseResult.status === "fulfilled") {
        setCases(caseResult.value);
        setCasesSource("recorded");
      } else {
        setCasesSource(previous => previous === "recorded" || previous === "stale" ? "stale" : "unavailable");
      }
      setUpdatedAt(new Date());
    } finally {
      window.clearTimeout(requestTimeout);
      refreshInFlight.current = false;
      setRefreshing(false);
    }
  }

  useEffect(() => {
    refreshDashboard();
    if (!settings.refreshSeconds) return undefined;
    const timer = window.setInterval(refreshDashboard, settings.refreshSeconds * 1000);
    return () => window.clearInterval(timer);
  }, [settings.refreshSeconds]);

  useEffect(() => {
    let active = true;
    Promise.allSettled([api.overview(), api.detectionCoverage()]).then(results => {
      if (!active) return;
      const setters = [setOv, setCoverage];
      results.forEach((result, index) => {
        if (result.status === "fulfilled") {
          setters[index](result.value);
          if (index === 0) setOverviewSource("recorded");
        } else if (index === 0) {
          setOv(null);
          setOverviewSource("unavailable");
        }
      });
    });
    return () => { active = false; };
  }, []);

  function exportAlerts() {
    const columns = ["id", "severity", "attackType", "attackTool", "title", "source", "status", "time"];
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
  const volume = useMemo(() => {
    const today = new Date();
    const todayUtc = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate()));
    const dayKeys = Array.from({ length: 7 }, (_, index) => {
      const day = new Date(todayUtc);
      day.setUTCDate(day.getUTCDate() - (6 - index));
      return day.toISOString().slice(0, 10);
    });
    const counts = new Map(dayKeys.map(day => [day, 0]));
    alerts.forEach(alert => {
      const timestamp = Date.parse(alert.time || "");
      if (!Number.isFinite(timestamp)) return;
      const day = new Date(timestamp).toISOString().slice(0, 10);
      if (counts.has(day)) counts.set(day, counts.get(day) + 1);
    });
    return dayKeys.map(day => ({
      day: new Date(`${day}T00:00:00Z`).toLocaleDateString(undefined, { weekday: "short", timeZone: "UTC" }),
      count: counts.get(day)
    }));
  }, [alerts]);
  const onlineAgents = agents.filter(agent => agent.status === "active").length;
  const highSeverityDetections = alerts.filter(alert => alert.severity === "high" || alert.severity === "critical").length;
  const criticalDetections = alerts.filter(alert => alert.severity === "critical").length;
  return (
    <Layout title="SOC overview" subtitle="Backend detections, agent inventory, incident records, and service readiness"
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

      <InlineAlert severity="info" sx={{ mb: 2.5 }}>
        Counts and charts use persisted, non-synthetic alerts returned by CyberCore; the volume chart is bounded to the newest 100 loaded alerts. Collector freshness is shown separately from stored records.
      </InlineAlert>
      {alertsSlow && <InlineAlert severity="warning" sx={{ mb: 2.5 }}>Alert data is taking longer than usual; the rest of the dashboard has refreshed.</InlineAlert>}
      {alertsError && <InlineAlert severity="warning" sx={{ mb: 2.5 }}>Alert data could not be refreshed; showing the last successful data where available. {alertsError}</InlineAlert>}

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard source={agentsSource} label="Detection Agents" value={agents.length} hint={fastApiConnected ? "registered with FastAPI" : "latest loaded inventory"} icon={<AgentIcon sx={{ fontSize: 16 }} />} tone={colors.accent} glow="rgba(var(--accent-rgb),0.3)" />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard source={alertsSource} to="/detection-agents" label="Detections" value={alerts.length} hint="latest 100 persisted alerts" icon={<DetectionIcon sx={{ fontSize: 16 }} />} tone={colors.warn} glow="rgba(255,182,72,0.3)" />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard source={alertsSource} to="/detection-agents" label="High / Critical" value={highSeverityDetections} hint={`${criticalDetections} critical detections`} icon={<SeverityIcon sx={{ fontSize: 16 }} />} tone={colors.crit} glow="rgba(255,92,122,0.3)" />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard source={agentsSource} label="Agents Online" value={onlineAgents} hint={`of ${agents.length} registered`} icon={<OnlineIcon sx={{ fontSize: 16 }} />} tone={colors.ok} glow="rgba(255,92,122,0.3)" />
        </Grid>
      </Grid>

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12}>
          <OperationsSummary data={operations} coverageTechniques={coverage?.techniques || []} error={operationsError} loadingSlow={operationsSlow} onRefresh={refreshDashboard} />
        </Grid>
      </Grid>

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} md={7}>
          <Panel source={alertsSource} title="Recorded alert volume · last 7 days" meta={`Newest ${alerts.length} persisted alerts`}>
            <VolumeChart data={volume} />
            <Typography sx={{ mt: 0.5, fontSize: 10.5, color: colors.textFaint }}>
              Counts use the newest 100 non-synthetic alerts loaded for this dashboard and may not represent the full historical volume.
            </Typography>
          </Panel>
        </Grid>
        <Grid item xs={12} md={5}>
          <Panel source={alertsSource} title="Alert severity" meta="Newest persisted detections">
            <SeverityDonut alerts={alerts} />
            {!alerts.length && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No alerts are available in the current record set.</Typography>}
          </Panel>
        </Grid>
      </Grid>

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} md={5}>
          <Panel source="live" title="Service readiness" meta="Backend /ready check">
            <Stack gap={1.1} sx={{ py: 0.5 }}>
              <HealthRow label="FastAPI" ready={serviceHealth !== null} detail={serviceHealth ? "Responding" : "No response"} />
              <HealthRow label="PostgreSQL" ready={serviceHealth?.database_available} detail={serviceHealth?.database_available ? "Available" : serviceHealth ? "Unavailable" : "Unknown"} />
              {serviceHealth?.queue && <HealthRow label="Redis" ready={serviceHealth.queue.redis_available} detail={serviceHealth.queue.redis_available ? "Available" : "Unavailable"} />}
              {serviceHealth?.queue && <HealthRow label="Queue worker" ready={serviceHealth.queue.worker_alive} detail={serviceHealth.queue.worker_alive ? "Heartbeat seen" : "No recent heartbeat"} />}
              <HealthRow
                label="Collector"
                ready={collector.data?.state === "online" ? true : collector.data?.state === "offline" ? false : null}
                detail={collector.error || collector.data?.state || "Checking status"}
              />
              {!collector.loading && <DemoDataBanner source={collector.source} />}
              {collector.error && (
                <InlineAlert
                  severity="error"
                  action={<Button color="inherit" size="small" onClick={() => void collector.refresh()}>Retry</Button>}
                >
                  {collector.error}
                </InlineAlert>
              )}
              <Typography sx={{ pt: 0.5, color: fastApiConnected ? colors.ok : colors.warn, fontSize: 12, fontWeight: 700 }}>
                {fastApiConnected ? "Ready to accept and process events" : serviceHealth ? "Not ready — inspect unavailable dependencies" : "Backend is unreachable"}
              </Typography>
            </Stack>
          </Panel>
        </Grid>
        <Grid item xs={12} md={7}>
          <OperationsFeed />
        </Grid>
      </Grid>

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} md={4}>
          <Panel source={overviewSource} title="Observed source IPs" meta="From recorded alerts">
            {(ov?.topAttackers || []).length ? ov.topAttackers.map(item => (
              <Box key={item.ip} onClick={() => openEntity(item.ip)} sx={{ display: "grid", gridTemplateColumns: "1fr 90px", alignItems: "center", gap: 1, mb: 1, p: "6px 8px", borderRadius: "8px", cursor: "pointer", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                <Typography sx={{ fontSize: 12.5, fontFamily: "ui-monospace, Consolas, monospace", color: colors.accent }}>{item.ip}</Typography>
                <Bar value={item.count} max={Math.max(...ov.topAttackers.map(source => source.count), 1)} color={colors.crit} />
              </Box>
            )) : <Typography sx={{ fontSize: 12, color: colors.textFaint }}>{ov ? "No source IPs are recorded on current alerts." : "Alert summary is unavailable."}</Typography>}
          </Panel>
        </Grid>
        <Grid item xs={12} md={4}>
          <Panel source={overviewSource} title="Observed targets" meta="Recorded host / destination">
            {(ov?.topTargets || []).length ? ov.topTargets.map((item, index) => (
              <Box key={`${item.hostname}-${item.ip || "no-ip"}-${index}`} onClick={() => item.ip && openEntity(item.ip)} sx={{ display: "grid", gridTemplateColumns: "1fr 90px", alignItems: "center", gap: 1, mb: 1, p: "6px 8px", borderRadius: "8px", cursor: item.ip ? "pointer" : "default" }}>
                <Box>
                  <Typography sx={{ fontSize: 12.5, fontWeight: 600 }}>{item.hostname || "Host not recorded"}</Typography>
                  <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{item.ip || "Destination IP not recorded"}</Typography>
                </Box>
                <Bar value={item.count} max={Math.max(...ov.topTargets.map(target => target.count), 1)} color={colors.accent2} />
              </Box>
            )) : <Typography sx={{ fontSize: 12, color: colors.textFaint }}>{ov ? "No target details are recorded on current alerts." : "Alert summary is unavailable."}</Typography>}
          </Panel>
        </Grid>
        <Grid item xs={12} md={4}>
          <Panel source={overviewSource} title="Alerts by source" meta="Persisted alert attribution">
            {(ov?.bySource || []).length ? ov.bySource.map(item => (
              <Box key={item.name} onClick={() => navigate("/alerts")} sx={{ display: "grid", gridTemplateColumns: "minmax(80px, 100px) 1fr", alignItems: "center", gap: 1, mb: 1.2, cursor: "pointer" }}>
                <Typography sx={{ fontSize: 12, color: colors.textDim }}>{item.name}</Typography>
                <Bar value={item.value} max={Math.max(...ov.bySource.map(source => source.value), 1)} color={colors.accent2} />
              </Box>
            )) : <Typography sx={{ fontSize: 12, color: colors.textFaint }}>{ov ? "No source attribution is recorded." : "Alert summary is unavailable."}</Typography>}
          </Panel>
        </Grid>
      </Grid>

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} md={6}>
          <Panel source={agentsSource} title="Detection Agent Fleet" meta={fastApiConnected ? `${onlineAgents} active · ${agents.length - onlineAgents} disconnected` : "Latest loaded inventory"}>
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
          <Panel source={coverage ? "configured" : "unavailable"} title="Rule-backed ATT&CK coverage" meta={coverage ? `${coverage.summary.covered} fully covered · ${coverage.techniques.filter(item => item.has_rule).length} rule-backed` : "Coverage unavailable"}>
            {topTech.map(t => (
              <Box key={t.id} onClick={() => navigate("/mitre")} sx={{ display: "grid", gridTemplateColumns: "60px 1fr 140px", alignItems: "center", gap: 1.5, mb: 1, p: "6px 8px", borderRadius: "8px", cursor: "pointer", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                <Typography sx={{ fontSize: 12, fontFamily: "ui-monospace, Consolas, monospace", color: colors.accent, fontWeight: 700 }}>{t.id}</Typography>
                <Box><Typography sx={{ fontSize: 13, fontWeight: 600 }}>{t.name}</Typography><Typography sx={{ fontSize: 11, color: colors.textFaint }}>Rules {t.rule_ids.join(", ")}</Typography></Box>
                <Typography sx={{ fontSize: 11, fontWeight: 700, textAlign: "right", color: t.covered ? colors.ok : colors.textDim, textTransform: "capitalize" }}>{t.coverage_state.replaceAll("_", " ")}</Typography>
              </Box>
            ))}
            {coverage && topTech.length === 0 && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No rule-backed ATT&CK techniques are available.</Typography>}
            {!coverage && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>Rule-backed coverage will appear when the detection API is available.</Typography>}
          </Panel>
        </Grid>
      </Grid>

      <Panel source={alertsSource} title="Recent backend detections" meta={`${groupDuplicateAlerts(alerts).length} alert groups · ${alerts.length} latest events`} sx={{ mb: 2.5 }}>
        <AlertsTable
          data={groupDuplicateAlerts(alerts).slice(0, 6).map(group => ({
            ...group.alert,
            occurrenceCount: group.events.length,
            firstSeen: group.events[group.events.length - 1]?.time || group.alert.time
          }))}
          onRowClick={setSelected}
        />
      </Panel>

      <Panel source={casesSource} title="Case records" meta="Stored by this backend">
        <Box sx={{ overflowX: "auto" }}>
          <Box sx={{ minWidth: 450 }}><CasesTable data={cases} /></Box>
        </Box>
      </Panel>

      <AlertDetailDrawer alert={selected} onClose={() => setSelected(null)} readOnly />
    </Layout>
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

function OperationsSummary({ data, coverageTechniques = [], error, loadingSlow = false, onRefresh }) {
  const [reviewNotes, setReviewNotes] = useState({});
  const [reviewingId, setReviewingId] = useState(null);
  const [reviewError, setReviewError] = useState("");
  if (!data) {
    return (
      <InlineAlert severity={error ? "error" : loadingSlow ? "warning" : "info"}>
        {error
          ? `Detection operations metrics unavailable: ${error}`
          : loadingSlow
            ? "Detection operations metrics are still loading; the rest of the dashboard has refreshed."
            : "Loading detection operations metrics."}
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
    <Panel source={error ? "stale" : "recorded"} title="Detection operations & quality" meta={`${data.window_days}-day window · generated ${new Date(data.generated_at).toLocaleTimeString()}`}>
      {loadingSlow && <InlineAlert severity="info" sx={{ mb: 1.5 }}>Metrics are taking longer than usual; showing the last successful snapshot.</InlineAlert>}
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
            detail={`Attack validated: ${coverage.attack_validated ?? 0}`} />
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
            <CaseDetectionFeedbackPanel
              feedback={data.feedback}
              coverageTechniques={coverageTechniques}
              onRefresh={onRefresh}
            />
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
    <Panel source={connected ? "live" : "unavailable"} title="Console activity feed" meta={connected ? "SSE connected" : "SSE disconnected"}>
      <LiveFeed lines={lines} />
    </Panel>
  );
}

function toDashboardAlert(alert) {
  const severity = alert.level >= 12 ? "critical" : alert.level >= 8 ? "high" : alert.level >= 5 ? "medium" : "low";
  const parsedTime = toBackendDate(alert.ts);
  return {
    id: String(alert.id),
    title: alert.description,
    attackType: alert.attack_type || "Detection rule match",
    attackCategory: alert.attack_category || "other",
    attackTool: alert.attack_tool || null,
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
