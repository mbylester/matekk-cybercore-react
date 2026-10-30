import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Alert, Box, Button, Chip, CircularProgress, Drawer, Grid, IconButton, InputAdornment,
  MenuItem, Paper, Stack, TextField, Tooltip, Typography
} from "@mui/material";
import AgentIcon from "@mui/icons-material/DnsOutlined";
import AlertIcon from "@mui/icons-material/NotificationsActiveOutlined";
import CriticalIcon from "@mui/icons-material/ReportProblemOutlined";
import OnlineIcon from "@mui/icons-material/CloudDoneOutlined";
import RefreshIcon from "@mui/icons-material/RefreshOutlined";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import DownloadIcon from "@mui/icons-material/DownloadOutlined";
import CloseIcon from "@mui/icons-material/CloseRounded";
import CopyIcon from "@mui/icons-material/ContentCopyOutlined";
import CaseIcon from "@mui/icons-material/CreateNewFolderOutlined";
import ScheduleIcon from "@mui/icons-material/ScheduleOutlined";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import StatCard from "../components/StatCard.jsx";
import { api, detectionAgentApi } from "../api/client.js";
import { colors } from "../theme.js";
import { useToast } from "../context/Toast.jsx";
import { useNavigate } from "react-router-dom";

const LEVELS = [
  { label: "Critical", key: "critical", min: 12, color: "error" },
  { label: "High", key: "high", min: 8, color: "warning" },
  { label: "Medium", key: "medium", min: 5, color: "info" },
  { label: "Low", key: "low", min: 0, color: "success" }
];

function severity(level) {
  return LEVELS.find(item => level >= item.min) || LEVELS[LEVELS.length - 1];
}

function formatTime(timestamp) {
  const date = new Date(typeof timestamp === "number" ? timestamp * 1000 : timestamp);
  return Number.isNaN(date.getTime()) ? "Unknown" : date.toLocaleString();
}

function csvCell(value) {
  let text = String(value ?? "");
  if (/^[\s]*[=+\-@]/.test(text)) text = `'${text}`;
  return `"${text.replaceAll('"', '""')}"`;
}

function exportAlerts(alerts) {
  const columns = ["id", "rule_id", "description", "hostname", "level", "source_ip", "ts", "log"];
  const content = [
    columns.join(","),
    ...alerts.map(alert => columns.map(column => csvCell(alert[column])).join(","))
  ].join("\r\n");
  const url = URL.createObjectURL(new Blob([content], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "matekk-detection-alerts.csv";
  link.click();
  URL.revokeObjectURL(url);
}

function MetricCard({ label, value, detail, icon: Icon, tone }) {
  return (
    <Paper sx={{ height: "100%", p: 1.8, borderRadius: "14px", background: `linear-gradient(145deg, color-mix(in srgb, ${tone} 9%, ${colors.panel}), ${colors.panel})` }}>
      <Stack direction="row" alignItems="center" justifyContent="space-between" gap={1}>
        <Typography sx={{ fontSize: 10, color: colors.textFaint, fontWeight: 800, letterSpacing: "0.09em", textTransform: "uppercase" }}>{label}</Typography>
        <Box sx={{ display: "grid", placeItems: "center", width: 30, height: 30, borderRadius: "9px", color: tone, bgcolor: `color-mix(in srgb, ${tone} 12%, transparent)` }}>
          <Icon sx={{ fontSize: 17 }} />
        </Box>
      </Stack>
      <Typography sx={{ mt: 1.1, fontSize: 27, lineHeight: 1, fontWeight: 800, color: tone }}>{value}</Typography>
      <Typography sx={{ mt: 0.7, fontSize: 11, color: colors.textDim }}>{detail}</Typography>
    </Paper>
  );
}

export default function DetectionAgents({ onOpenPalette }) {
  const [agents, setAgents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [connected, setConnected] = useState(false);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [agentQuery, setAgentQuery] = useState("");
  const [agentStatus, setAgentStatus] = useState("all");
  const [alertQuery, setAlertQuery] = useState("");
  const [alertSeverity, setAlertSeverity] = useState("all");
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [creatingCase, setCreatingCase] = useState(false);
  const [updatedAt, setUpdatedAt] = useState(null);
  const toast = useToast();
  const navigate = useNavigate();

  const load = useCallback(async (showLoading = true) => {
    if (showLoading) setLoading(true);
    setError("");
    try {
      const [health, agentList, alertList] = await Promise.all([
        detectionAgentApi.readiness(),
        detectionAgentApi.agents(),
        detectionAgentApi.alerts()
      ]);
      setConnected(health.ready === true);
      setAgents(agentList);
      setAlerts(alertList);
      setUpdatedAt(new Date());
    } catch (err) {
      setConnected(false);
      setError(err instanceof Error ? err.message : "Could not load detection agent data.");
    } finally {
      if (showLoading) setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    load();
    if (!autoRefresh) return undefined;
    const interval = window.setInterval(() => load(false), 5000);
    return () => window.clearInterval(interval);
  }, [autoRefresh, load]);

  const activeAgents = agents.filter(agent => agent.status === "active").length;
  const disconnectedAgents = agents.length - activeAgents;
  const criticalAlerts = alerts.filter(alert => alert.level >= 12).length;
  const highAlerts = alerts.filter(alert => alert.level >= 8 && alert.level < 12).length;

  const filteredAgents = useMemo(() => agents.filter(agent => {
    const query = agentQuery.trim().toLowerCase();
    const matchesQuery = !query || `${agent.hostname} ${agent.agent_id}`.toLowerCase().includes(query);
    return matchesQuery && (agentStatus === "all" || agent.status === agentStatus);
  }), [agents, agentQuery, agentStatus]);

  const filteredAlerts = useMemo(() => alerts.filter(alert => {
    const query = alertQuery.trim().toLowerCase();
    const matchesQuery = !query || `${alert.description} ${alert.hostname} ${alert.agent_id} ${alert.source_ip} ${alert.rule_id} ${alert.log}`.toLowerCase().includes(query);
    return matchesQuery && (alertSeverity === "all" || severity(alert.level).key === alertSeverity);
  }), [alerts, alertQuery, alertSeverity]);
  const hasAgentFilters = Boolean(agentQuery.trim()) || agentStatus !== "all";
  const hasAlertFilters = Boolean(alertQuery.trim()) || alertSeverity !== "all";

  function copyValue(value) {
    if (!value || !navigator.clipboard) {
      toast("Clipboard access is unavailable", { severity: "warning" });
      return;
    }
    navigator.clipboard.writeText(String(value))
      .then(() => toast("Copied to clipboard", { severity: "info" }))
      .catch(() => toast("Could not copy to clipboard", { severity: "error" }));
  }

  async function escalateAlert() {
    if (!selectedAlert || creatingCase) return;
    setCreatingCase(true);
    try {
      const created = await api.createCase({
        title: `Detection #${selectedAlert.id}: ${selectedAlert.description}`,
        severity: severity(selectedAlert.level).key
      });
      toast(`${created.id} created`, {
        action: <Button color="inherit" size="small" onClick={() => navigate("/cases")}>View case</Button>
      });
      setSelectedAlert(null);
    } catch {
      toast("Could not create an incident case", { severity: "error" });
    } finally {
      setCreatingCase(false);
    }
  }

  const latest = updatedAt
    ? updatedAt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
    : "Waiting for first sync";

  return (
    <Layout
      title="Detection Agents"
      subtitle="Fleet health, endpoint telemetry and rule-based detection triage"
      connected={connected}
      onOpenPalette={onOpenPalette}
      topRight={(
        <Stack direction="row" alignItems="center" gap={0.7}>
          <Tooltip title={autoRefresh ? "Pause automatic refresh" : "Resume automatic refresh"}>
            <Button
              size="small"
              onClick={() => setAutoRefresh(value => !value)}
              startIcon={<ScheduleIcon />}
              sx={{ display: { xs: "none", sm: "inline-flex" }, color: autoRefresh ? colors.ok : colors.textDim, border: `1px solid ${colors.panelBorder}` }}
            >
              {autoRefresh ? "Auto · 5s" : "Paused"}
            </Button>
          </Tooltip>
          <Button
            size="small"
            onClick={() => { setRefreshing(true); load(); }}
            startIcon={refreshing || loading ? <CircularProgress size={14} /> : <RefreshIcon />}
            disabled={refreshing || loading}
            sx={{ border: `1px solid ${colors.panelBorder}`, color: colors.textDim }}
          >
            Refresh
          </Button>
        </Stack>
      )}
    >
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}

      <Paper sx={{
        position: "relative", overflow: "hidden", p: { xs: 2, md: 2.5 }, mb: 2.2, borderRadius: "16px",
        background: `linear-gradient(115deg, color-mix(in srgb, ${connected ? colors.ok : colors.warn} 10%, ${colors.panel}), ${colors.panel} 62%, var(--panel2))`,
        "&::after": { content: '""', position: "absolute", width: 220, height: 220, right: -70, top: -130, borderRadius: "50%", border: `1px solid color-mix(in srgb, ${connected ? colors.ok : colors.warn} 22%, transparent)`, boxShadow: `0 0 0 24px color-mix(in srgb, ${connected ? colors.ok : colors.warn} 3%, transparent), 0 0 0 48px color-mix(in srgb, ${connected ? colors.ok : colors.warn} 2%, transparent)`, pointerEvents: "none" }
      }}>
        <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={2} sx={{ position: "relative", zIndex: 1 }}>
          <Box>
            <Stack direction="row" alignItems="center" gap={1} sx={{ mb: 0.7 }}>
              <Box sx={{ width: 8, height: 8, borderRadius: "50%", bgcolor: connected ? colors.ok : colors.warn, boxShadow: `0 0 12px ${connected ? colors.ok : colors.warn}` }} />
              <Typography sx={{ fontSize: 10, letterSpacing: "0.12em", textTransform: "uppercase", color: connected ? colors.ok : colors.warn, fontWeight: 800 }}>
                {connected ? "Collection service operational" : "Collection service unavailable"}
              </Typography>
            </Stack>
            <Typography sx={{ fontSize: { xs: 18, sm: 21 }, fontWeight: 800 }}>Endpoint fleet operations</Typography>
            <Typography sx={{ mt: 0.4, fontSize: 12, color: colors.textDim }}>
              Monitor agent check-ins, investigate detections and promote high-confidence signals into cases.
            </Typography>
          </Box>
          <Stack direction="row" gap={1} flexWrap="wrap">
            <Chip label={`${activeAgents} active`} size="small" sx={{ color: colors.ok, bgcolor: `color-mix(in srgb, ${colors.ok} 10%, transparent)`, border: `1px solid color-mix(in srgb, ${colors.ok} 30%, transparent)` }} />
            <Chip label={`${disconnectedAgents} disconnected`} size="small" sx={{ color: disconnectedAgents ? colors.warn : colors.textDim, bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }} />
            <Chip label={`Synced ${latest}`} size="small" sx={{ color: colors.textDim, bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}`, fontFamily: "ui-monospace, Consolas, monospace" }} />
          </Stack>
        </Stack>
      </Paper>

      <Grid container spacing={1.4} sx={{ mb: 2.2 }}>
        <Grid item xs={6} md={3}><MetricCard label="Registered agents" value={agents.length} detail="Known endpoint identities" icon={AgentIcon} tone={colors.accent} /></Grid>
        <Grid item xs={6} md={3}><MetricCard label="Online now" value={activeAgents} detail={agents.length ? `${Math.round(activeAgents / agents.length * 100)}% of registered fleet` : "No agent check-ins yet"} icon={OnlineIcon} tone={colors.ok} /></Grid>
        <Grid item xs={6} md={3}><MetricCard label="Recent detections" value={alerts.length} detail="Latest events returned by the API" icon={AlertIcon} tone={colors.accent2} /></Grid>
        <Grid item xs={6} md={3}><MetricCard label="High priority" value={criticalAlerts + highAlerts} detail={`${criticalAlerts} critical · ${highAlerts} high`} icon={CriticalIcon} tone={criticalAlerts ? colors.crit : colors.warn} /></Grid>
      </Grid>

      <Grid container spacing={1.8}>
        <Grid item xs={12} lg={5}>
          <Panel title="Agent fleet" meta={`${filteredAgents.length} of ${agents.length} endpoints`}>
            <Stack direction={{ xs: "column", sm: "row" }} gap={1} sx={{ mb: 1.5 }}>
              <TextField
                size="small"
                value={agentQuery}
                onChange={event => setAgentQuery(event.target.value)}
                placeholder="Find hostname or agent ID"
                inputProps={{ "aria-label": "Search agents" }}
                InputProps={{ startAdornment: <InputAdornment position="start"><SearchIcon sx={{ fontSize: 18, color: colors.textFaint }} /></InputAdornment> }}
                sx={{ flex: 1 }}
              />
              <TextField select size="small" label="Fleet status" value={agentStatus} onChange={event => setAgentStatus(event.target.value)} sx={{ minWidth: { xs: "100%", sm: 150 } }}>
                <MenuItem value="all">All endpoints</MenuItem>
                <MenuItem value="active">Active</MenuItem>
                <MenuItem value="disconnected">Disconnected</MenuItem>
              </TextField>
            </Stack>

            {loading && agents.length === 0 ? (
              <Box sx={{ display: "grid", placeItems: "center", minHeight: 160 }}><CircularProgress size={24} /></Box>
            ) : filteredAgents.length === 0 ? (
              <Box sx={{ p: { xs: 2, sm: 3 }, minHeight: 176, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", textAlign: "center", border: `1px dashed ${colors.panelBorder}`, borderRadius: "12px", bgcolor: `color-mix(in srgb, ${colors.panel} 70%, transparent)` }}>
                <AgentIcon sx={{ color: colors.textFaint, fontSize: 28, mb: 1 }} />
                <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{hasAgentFilters ? "No endpoints match these filters" : "Waiting for your first agent"}</Typography>
                <Typography sx={{ mt: 0.5, maxWidth: 300, fontSize: 11.5, color: colors.textFaint }}>
                  {hasAgentFilters ? "Try a different search or fleet status." : "Agents appear here after they report to the event-ingestion API."}
                </Typography>
              </Box>
            ) : (
              <Stack gap={0.7} sx={{ maxHeight: 430, overflowY: "auto", pr: 0.3 }}>
                {filteredAgents.map(agent => (
                  <Paper key={agent.agent_id} variant="outlined" sx={{ p: 1.2, borderRadius: "11px", boxShadow: "none", bgcolor: colors.panel, borderColor: colors.panelBorder }}>
                    <Stack direction="row" alignItems="center" gap={1.1}>
                      <Box sx={{ display: "grid", placeItems: "center", flex: "none", width: 34, height: 34, borderRadius: "10px", color: agent.status === "active" ? colors.ok : colors.textFaint, bgcolor: agent.status === "active" ? `color-mix(in srgb, ${colors.ok} 10%, transparent)` : colors.bgSoft }}>
                        <AgentIcon sx={{ fontSize: 18 }} />
                      </Box>
                      <Box sx={{ minWidth: 0, flex: 1 }}>
                        <Typography noWrap sx={{ fontSize: 12.5, fontWeight: 700 }}>{agent.hostname}</Typography>
                        <Typography noWrap sx={{ fontSize: 10.5, color: colors.textFaint, fontFamily: "ui-monospace, Consolas, monospace" }}>{agent.agent_id}</Typography>
                      </Box>
                      <Box sx={{ textAlign: "right", flex: "none" }}>
                        <Chip size="small" label={agent.status} color={agent.status === "active" ? "success" : "default"} sx={{ height: 21, fontSize: 10, textTransform: "capitalize" }} />
                        <Typography sx={{ mt: 0.4, fontSize: 9.5, color: colors.textFaint }}>Seen {formatTime(agent.last_seen)}</Typography>
                      </Box>
                    </Stack>
                  </Paper>
                ))}
              </Stack>
            )}
          </Panel>
        </Grid>

        <Grid item xs={12} lg={7}>
          <Panel title="Detection triage" meta={`${filteredAlerts.length} of ${alerts.length} recent signals`}>
            <Stack direction={{ xs: "column", sm: "row" }} gap={1} sx={{ mb: 1.5 }}>
              <TextField
                size="small"
                value={alertQuery}
                onChange={event => setAlertQuery(event.target.value)}
                placeholder="Search rule, host, IP or evidence"
                inputProps={{ "aria-label": "Search detection alerts" }}
                InputProps={{ startAdornment: <InputAdornment position="start"><SearchIcon sx={{ fontSize: 18, color: colors.textFaint }} /></InputAdornment> }}
                sx={{ flex: 1 }}
              />
              <TextField select size="small" label="Severity" value={alertSeverity} onChange={event => setAlertSeverity(event.target.value)} sx={{ minWidth: { xs: "100%", sm: 145 } }}>
                <MenuItem value="all">All levels</MenuItem>
                {LEVELS.map(level => <MenuItem key={level.key} value={level.key}>{level.label}</MenuItem>)}
              </TextField>
              <Tooltip title="Export filtered detections as CSV">
                <span>
                  <IconButton aria-label="Export detections as CSV" onClick={() => exportAlerts(filteredAlerts)} disabled={!filteredAlerts.length} sx={{ alignSelf: { xs: "flex-end", sm: "center" }, color: colors.accent, border: `1px solid ${colors.panelBorder}`, borderRadius: "9px" }}>
                    <DownloadIcon fontSize="small" />
                  </IconButton>
                </span>
              </Tooltip>
            </Stack>

            {loading && alerts.length === 0 ? (
              <Box sx={{ display: "grid", placeItems: "center", minHeight: 160 }}><CircularProgress size={24} /></Box>
            ) : filteredAlerts.length === 0 ? (
              <Box sx={{ p: { xs: 2, sm: 3 }, minHeight: 176, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", textAlign: "center", border: `1px dashed ${colors.panelBorder}`, borderRadius: "12px", bgcolor: `color-mix(in srgb, ${colors.panel} 70%, transparent)` }}>
                <AlertIcon sx={{ color: colors.textFaint, fontSize: 28, mb: 1 }} />
                <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{hasAlertFilters ? "No detections match these filters" : "No detections in the current window"}</Typography>
                <Typography sx={{ mt: 0.5, maxWidth: 310, fontSize: 11.5, color: colors.textFaint }}>
                  {hasAlertFilters ? "Clear the search or choose another severity." : "New rule matches will appear here as the backend receives endpoint events."}
                </Typography>
              </Box>
            ) : (
              <Box sx={{ overflowX: "auto" }}>
                <Box sx={{ minWidth: 680 }}>
                  <Box sx={{ display: "grid", gridTemplateColumns: "minmax(195px, 2fr) minmax(100px, 1fr) 94px 105px 32px", gap: 1, px: 0.8, pb: 0.9, borderBottom: `1px solid ${colors.panelBorder}`, color: colors.textFaint, fontSize: 9, fontWeight: 800, letterSpacing: "0.07em", textTransform: "uppercase" }}>
                    <span>Detection</span><span>Endpoint</span><span>Severity</span><span>Seen</span><span />
                  </Box>
                  <Stack>
                    {filteredAlerts.map(alert => {
                      const level = severity(alert.level);
                      return (
                        <Box
                          key={alert.id}
                          component="button"
                          onClick={() => setSelectedAlert(alert)}
                          sx={{ display: "grid", gridTemplateColumns: "minmax(195px, 2fr) minmax(100px, 1fr) 94px 105px 32px", alignItems: "center", gap: 1, width: "100%", px: 0.8, py: 1.15, textAlign: "left", color: colors.text, bgcolor: "transparent", border: 0, borderBottom: `1px solid ${colors.panelBorder}`, cursor: "pointer", "&:hover": { bgcolor: `color-mix(in srgb, ${colors.accent} 5%, transparent)` } }}
                        >
                          <Box sx={{ minWidth: 0 }}>
                            <Typography noWrap sx={{ fontSize: 11.5, fontWeight: 700 }}>#{alert.id} · {alert.description}</Typography>
                            <Typography noWrap sx={{ mt: 0.25, fontSize: 10, color: colors.textFaint }}>Rule {alert.rule_id}{alert.source_ip ? ` · ${alert.source_ip}` : ""}</Typography>
                          </Box>
                          <Typography noWrap sx={{ fontSize: 10.5, color: colors.textDim }}>{alert.hostname || alert.agent_id || "Unknown"}</Typography>
                          <Chip size="small" label={level.label} color={level.color} sx={{ width: "fit-content", height: 21, fontSize: 9.5, textTransform: "capitalize" }} />
                          <Typography sx={{ fontSize: 10, color: colors.textFaint }}>{formatTime(alert.ts)}</Typography>
                          <Typography aria-hidden="true" sx={{ color: colors.accent, textAlign: "center", fontSize: 16 }}>›</Typography>
                        </Box>
                      );
                    })}
                  </Stack>
                </Box>
              </Box>
            )}
          </Panel>
        </Grid>
      </Grid>

      <Drawer
        anchor="right"
        open={!!selectedAlert}
        onClose={() => setSelectedAlert(null)}
        PaperProps={{ sx: { width: { xs: "100vw", sm: 460 }, p: { xs: 2.2, sm: 3 }, bgcolor: colors.bgSoft, borderLeft: `1px solid ${colors.panelBorder}` } }}
      >
        {selectedAlert && (
          <>
            <Stack direction="row" alignItems="flex-start" justifyContent="space-between" gap={1.5} sx={{ mb: 2 }}>
              <Box sx={{ minWidth: 0 }}>
                <Typography sx={{ fontSize: 10, color: colors.accent, fontWeight: 800, letterSpacing: "0.1em" }}>DETECTION · #{selectedAlert.id}</Typography>
                <Typography sx={{ mt: 0.4, fontSize: 19, lineHeight: 1.25, fontWeight: 800 }}>{selectedAlert.description}</Typography>
              </Box>
              <IconButton aria-label="Close detection details" size="small" onClick={() => setSelectedAlert(null)} sx={{ border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel }}><CloseIcon fontSize="small" /></IconButton>
            </Stack>
            <Stack direction="row" gap={0.8} sx={{ mb: 2.5 }}>
              <Chip size="small" label={severity(selectedAlert.level).label} color={severity(selectedAlert.level).color} sx={{ textTransform: "capitalize" }} />
              <Chip size="small" variant="outlined" label={`Rule ${selectedAlert.rule_id}`} />
            </Stack>
            <Grid container spacing={1.4} sx={{ mb: 2.6 }}>
              {[
                ["Endpoint", selectedAlert.hostname || "Unknown"],
                ["Agent ID", selectedAlert.agent_id || "—"],
                ["Source IP", selectedAlert.source_ip || "Not recorded"],
                ["Observed", formatTime(selectedAlert.ts)]
              ].map(([label, value]) => (
                <Grid item xs={6} key={label}>
                  <Typography sx={{ mb: 0.4, fontSize: 9.5, color: colors.textFaint, fontWeight: 800, letterSpacing: "0.08em", textTransform: "uppercase" }}>{label}</Typography>
                  <Stack direction="row" alignItems="center" gap={0.2}>
                    <Typography sx={{ minWidth: 0, fontSize: 12, fontWeight: 600, overflowWrap: "anywhere" }}>{value}</Typography>
                    {label === "Source IP" && selectedAlert.source_ip && <IconButton aria-label="Copy source IP" size="small" onClick={() => copyValue(selectedAlert.source_ip)}><CopyIcon sx={{ fontSize: 14 }} /></IconButton>}
                  </Stack>
                </Grid>
              ))}
            </Grid>
            <Typography sx={{ mb: 0.8, fontSize: 9.5, color: colors.textFaint, fontWeight: 800, letterSpacing: "0.08em", textTransform: "uppercase" }}>Event evidence</Typography>
            <Box component="pre" sx={{ minHeight: 90, maxHeight: 280, overflow: "auto", m: 0, p: 1.5, border: `1px solid ${colors.panelBorder}`, borderRadius: "10px", bgcolor: colors.terminal, color: colors.textDim, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 11, lineHeight: 1.6, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
              {selectedAlert.log || "No raw event log was attached to this detection."}
            </Box>
            <Box sx={{ mt: "auto", pt: 2.5 }}>
              <Button fullWidth variant="contained" startIcon={creatingCase ? <CircularProgress size={15} color="inherit" /> : <CaseIcon />} onClick={escalateAlert} disabled={creatingCase}>
                {creatingCase ? "Creating incident case…" : "Escalate to incident case"}
              </Button>
              <Typography sx={{ mt: 1, textAlign: "center", fontSize: 10.5, color: colors.textFaint }}>
                Creates a case with this detection's severity and rule context.
              </Typography>
            </Box>
          </>
        )}
      </Drawer>
    </Layout>
  );
}
