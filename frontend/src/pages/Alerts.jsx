import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link as RouterLink, useSearchParams } from "react-router-dom";
import {
  Alert as InlineAlert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  MenuItem,
  Paper,
  Stack,
  Switch,
  Tab,
  Tabs,
  TextField,
  Typography
} from "@mui/material";
import DownloadIcon from "@mui/icons-material/FileDownloadOutlined";
import RefreshIcon from "@mui/icons-material/RefreshOutlined";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import BoltIcon from "@mui/icons-material/BoltOutlined";
import RadarIcon from "@mui/icons-material/RadarOutlined";
import Layout from "../components/Layout.jsx";
import AlertsTable from "../components/AlertsTable.jsx";
import AlertDetailDrawer from "../components/AlertDetailDrawer.jsx";
import ReportExportButton from "../components/ReportExportButton.jsx";
import CaseAssigneeField from "../components/CaseAssigneeField.jsx";
import { api, detectionAgentApi } from "../api/client.js";
import { getIdentity } from "../auth/keycloak.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { useToast } from "../context/Toast.jsx";
import { colors } from "../theme.js";
import { groupDuplicateAlerts } from "../utils/selectors.js";
import { getToolingStatus } from "../utils/toolAttribution.js";
import { getCaseAssignmentRequest } from "../lib/caseAssignment.js";

const SEVERITIES = ["all", "critical", "high", "medium", "low"];
const STATUSES = ["all", "new", "acknowledged", "investigating", "closed"];
const TOOLING_FILTERS = ["all", "named", "client", "behavior"];
const MAX_CASE_ALERTS = 50;
const SEVERITY_RANK = { low: 0, medium: 1, high: 2, critical: 3 };

function isValidDateFilter(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value || "")) return false;
  const date = new Date(`${value}T00:00:00.000Z`);
  return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function toLocalDateInputValue(value) {
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return "";
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

function toGroupedAlert(group, alert = group.alert) {
  return {
    ...alert,
    occurrenceCount: group.events.length,
    firstSeen: group.events[group.events.length - 1]?.time || alert.time,
    groupedAlerts: group.events,
    groupedAlertIds: group.groupedAlertIds,
    groupedDetections: group.groupedDetections,
    groupedTools: group.groupedTools,
    techniqueFamily: group.techniqueFamily,
    groupedByTechnique: group.groupedByTechnique
  };
}

function QueueMetric({ label, value, color }) {
  return (
    <Paper sx={{ p: 1.6, borderRadius: "12px", background: colors.panel }}>
      <Typography sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700 }}>{label}</Typography>
      <Typography sx={{ mt: 0.4, fontSize: 24, color, fontWeight: 800 }}>{value}</Typography>
    </Paper>
  );
}

function sourceStatusLabel(status) {
  return ({
    healthy: "Receiving",
    delayed: "Delayed",
    degraded: "Field quality",
    stale: "Stale",
    silent: "No recent events",
    unverified_sample_limit: "Unverified sample"
  })[status] || "Unknown";
}

function sourceAge(seconds) {
  if (!Number.isFinite(seconds)) return "no event in sample";
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

function sourceStatusColor(status) {
  if (status === "healthy") return "success";
  if (["delayed", "degraded", "stale", "silent"].includes(status)) return "warning";
  return "default";
}

function SignalOverview({ alerts, connected, updatedAt }) {
  const now = Date.now();
  const windowMs = 24 * 60 * 60 * 1000;
  const recent = alerts.filter(alert => {
    const time = new Date(alert.time).getTime();
    return Number.isFinite(time) && time >= now - windowMs && time <= now + 60_000;
  });
  const buckets = Array.from({ length: 12 }, (_, index) => {
    const start = now - windowMs + index * 2 * 60 * 60 * 1000;
    const end = start + 2 * 60 * 60 * 1000;
    return recent.filter(alert => {
      const time = new Date(alert.time).getTime();
      return time >= start && time < end;
    }).length;
  });
  const maxBucket = Math.max(1, ...buckets);
  const points = buckets.map((count, index) => {
    const x = 8 + index * (284 / Math.max(1, buckets.length - 1));
    const y = 76 - (count / maxBucket) * 58;
    return `${x},${y}`;
  }).join(" ");
  const severe = recent.filter(alert => ["high", "critical"].includes(alert.severity)).length;
  const mapped = recent.filter(alert => alert.mitreTechnique).length;
  const hosts = new Set(recent.map(alert => alert.hostname).filter(Boolean)).size;
  const latest = [...alerts].sort((a, b) => new Date(b.time) - new Date(a.time)).slice(0, 3);
  const relativeUpdated = updatedAt ? `${Math.max(0, Math.floor((now - updatedAt) / 1000))}s ago` : "Waiting for first sync";

  return (
    <Paper sx={{
      mb: 2, overflow: "hidden", position: "relative", borderRadius: "16px",
      background: `radial-gradient(ellipse at 12% -25%, rgba(var(--accent-rgb),0.16), transparent 58%), linear-gradient(135deg, ${colors.panel}, var(--bg-soft))`,
      "&::after": { content: '""', position: "absolute", inset: 0, pointerEvents: "none", opacity: 0.28,
        backgroundImage: "linear-gradient(rgba(var(--accent-rgb),0.035) 1px, transparent 1px), linear-gradient(90deg, rgba(var(--accent-rgb),0.035) 1px, transparent 1px)", backgroundSize: "28px 28px" }
    }}>
      <Box sx={{ position: "relative", zIndex: 1, p: { xs: 1.6, sm: 2.2 } }}>
        <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" alignItems={{ sm: "center" }} gap={1} sx={{ mb: 1.7 }}>
          <Stack direction="row" gap={1.1} alignItems="center">
            <Box sx={{ width: 38, height: 38, display: "grid", placeItems: "center", borderRadius: "11px", color: colors.accent, bgcolor: "rgba(var(--accent-rgb),0.1)", border: "1px solid rgba(var(--accent-rgb),0.25)" }}><RadarIcon /></Box>
            <Box>
              <Typography sx={{ color: colors.text, fontWeight: 800, fontSize: 15 }}>Live signal intelligence</Typography>
              <Typography sx={{ color: colors.textFaint, fontSize: 11.5 }}>A rolling view of recorded alert activity · last 24 hours</Typography>
            </Box>
          </Stack>
          <Stack direction="row" gap={0.8} alignItems="center" sx={{ color: connected ? colors.ok : colors.warn, fontSize: 11, fontWeight: 800, letterSpacing: 0.4 }}>
            <Box sx={{ width: 7, height: 7, borderRadius: "50%", bgcolor: "currentColor", boxShadow: "0 0 12px currentColor", animation: connected ? "alert-pulse 1.8s ease-out infinite" : "none", "@keyframes alert-pulse": { "0%": { boxShadow: "0 0 0 0 rgba(52,211,153,.55)" }, "70%": { boxShadow: "0 0 0 7px rgba(52,211,153,0)" }, "100%": { boxShadow: "0 0 0 0 rgba(52,211,153,0)" } } }} />
            {connected ? "CONNECTED" : "RECONNECTING"}<Typography component="span" sx={{ color: colors.textFaint, fontSize: 10.5, fontWeight: 500, ml: 0.4 }}>· sync {relativeUpdated} · refreshes every 5s</Typography>
          </Stack>
        </Stack>

        <Box sx={{ display: "grid", gridTemplateColumns: { xs: "1fr", lg: "1.45fr 1fr" }, gap: 1.4 }}>
          <Box sx={{ minWidth: 0, p: 1.5, borderRadius: "12px", border: `1px solid ${colors.panelBorder}`, bgcolor: "rgba(3,10,22,0.46)" }}>
            <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 0.6 }}>
              <Stack direction="row" gap={0.7} alignItems="center"><BoltIcon sx={{ color: colors.accent, fontSize: 17 }} /><Typography sx={{ color: colors.text, fontSize: 12, fontWeight: 800 }}>Event activity</Typography></Stack>
              <Typography sx={{ color: colors.textFaint, fontSize: 10 }}>2 hour intervals</Typography>
            </Stack>
            <Box sx={{ display: "flex", alignItems: "flex-end", gap: 1.4 }}>
              <Box>
                <Typography sx={{ color: colors.accent, fontSize: 29, fontWeight: 900, lineHeight: 1.1 }}>{recent.length}</Typography>
                <Typography sx={{ color: colors.textFaint, fontSize: 10 }}>events recorded</Typography>
              </Box>
              <Box sx={{ flex: 1, minWidth: 0, height: 82 }}>
                <svg viewBox="0 0 300 88" preserveAspectRatio="none" width="100%" height="100%" role="img" aria-label="Alert event volume over the last 24 hours">
                  <defs><linearGradient id="alert-area" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="var(--accent)" stopOpacity=".32" /><stop offset="100%" stopColor="var(--accent)" stopOpacity="0" /></linearGradient></defs>
                  {[25, 50, 75].map(y => <line key={y} x1="0" x2="300" y1={y} y2={y} stroke="rgba(var(--accent-rgb),.12)" strokeDasharray="3 5" />)}
                  <polygon points={`8,84 ${points} 292,84`} fill="url(#alert-area)" />
                  <polyline points={points} fill="none" stroke="var(--accent)" strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
                  {buckets.map((count, index) => count > 0 && <circle key={index} cx={8 + index * (284 / Math.max(1, buckets.length - 1))} cy={76 - (count / maxBucket) * 58} r="3" fill="var(--accent)" stroke="var(--panel)" strokeWidth="2" />)}
                </svg>
              </Box>
            </Box>
            <Stack direction="row" gap={{ xs: 1, sm: 2.6 }} sx={{ mt: 1.2, pt: 1, borderTop: `1px solid ${colors.panelBorder}` }}>
              {[{ label: "HIGH PRIORITY", value: severe, color: colors.crit }, { label: "MAPPED TO ATT&CK", value: mapped, color: colors.accent }, { label: "AFFECTED HOSTS", value: hosts, color: colors.warn }].map(item => (
                <Box key={item.label}><Typography sx={{ color: colors.textFaint, fontSize: 9, fontWeight: 800, letterSpacing: 0.6 }}>{item.label}</Typography><Typography sx={{ color: item.color, fontSize: 16, fontWeight: 900 }}>{item.value}</Typography></Box>
              ))}
            </Stack>
          </Box>

          <Box sx={{ minWidth: 0, p: 1.5, borderRadius: "12px", border: `1px solid ${colors.panelBorder}`, bgcolor: "rgba(3,10,22,0.46)" }}>
            <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 0.7 }}>
              <Typography sx={{ color: colors.text, fontSize: 12, fontWeight: 800 }}>Latest detections</Typography>
              <Typography sx={{ color: colors.textFaint, fontSize: 10 }}>from loaded events</Typography>
            </Stack>
            {latest.length ? latest.map((alert, index) => {
              const severityColor = alert.severity === "critical" || alert.severity === "high" ? colors.crit : alert.severity === "medium" ? colors.warn : colors.accent;
              return <Stack key={alert.id} direction="row" gap={1} alignItems="center" sx={{ py: 0.75, borderTop: index ? `1px solid ${colors.panelBorder}` : "none" }}>
                <Box sx={{ width: 8, height: 8, flex: "0 0 auto", borderRadius: "50%", bgcolor: severityColor, boxShadow: `0 0 10px ${severityColor}` }} />
                <Box sx={{ minWidth: 0, flex: 1 }}>
                  <Typography noWrap sx={{ color: colors.text, fontSize: 11.5, fontWeight: 700 }}>{alert.title || "Detection rule match"}</Typography>
                  <Typography noWrap sx={{ color: colors.textFaint, fontSize: 10 }}>{alert.hostname || "Unknown host"} · {alert.mitreTechnique || "ATT&CK unmapped"}{alert.synthetic ? " · TEST" : ""}</Typography>
                </Box>
                <Typography sx={{ color: severityColor, fontSize: 9, fontWeight: 900, textTransform: "uppercase" }}>{alert.severity}</Typography>
              </Stack>;
            }) : <Typography sx={{ color: colors.textFaint, fontSize: 11, py: 2 }}>No recorded detections in the current feed.</Typography>}
          </Box>
        </Box>
      </Box>
    </Paper>
  );
}

function toAlert(detection) {
  const matchedEvents = Array.isArray(detection.matched_events) ? detection.matched_events : [];
  const lastMatchedEvent = matchedEvents[matchedEvents.length - 1];
  const eventContext = lastMatchedEvent && typeof lastMatchedEvent === "object"
    ? lastMatchedEvent
    : {};
  const matchedFields = detection.matched_fields || {};
  const sourceIp = detection.source_ip
    || eventContext.source_ip
    || matchedFields.source_ip
    || matchedFields.src_ip
    || null;
  const targetIp = detection.target_ip
    || eventContext.target_ip
    || matchedFields.destination_ip
    || matchedFields.dst_ip
    || matchedFields.DestinationIp
    || matchedFields.DestinationAddress
    || matchedFields.host_ip
    || matchedFields.HostIp
    || matchedFields.HostIP
    || eventContext.host_ip
    || detection.host_ip
    || null;
  const resolvedSourceIp = sourceIp
    || matchedFields.src_ip
    || matchedFields.SourceIp
    || matchedFields.SourceAddress
    || matchedFields.SourceNetworkAddress
    || matchedFields.IpAddress
    || null;
  const targetIpIsEndpoint = Boolean(
    matchedFields.host_ip || matchedFields.HostIp || matchedFields.HostIP
    || eventContext.host_ip || detection.host_ip
  ) && !(
    eventContext.target_ip || matchedFields.destination_ip || matchedFields.dst_ip
    || matchedFields.DestinationIp || matchedFields.DestinationAddress
  );
  const eventId = detection.event_id || eventContext.event_id || null;
  const sourceType = detection.source || eventContext.source_type || eventContext.source || null;
  const eventTime = eventContext.event_time || detection.ts;
  const severity = detection.level >= 12
    ? "critical"
    : detection.level >= 8
      ? "high"
      : detection.level >= 5
        ? "medium"
        : "low";

  return {
    id: String(detection.id),
    title: detection.description,
    attackType: detection.attack_type || "Detection rule match",
    attackCategory: detection.attack_category || "other",
    attackTool: detection.attack_tool || null,
    classification: `Rule #${detection.rule_id}`,
    ruleId: detection.rule_id,
    level: detection.level,
    agentId: detection.agent_id,
    attacker: resolvedSourceIp || "Unknown source",
    sourceIp: resolvedSourceIp,
    targetIpIsEndpoint,
    targetIp,
    hasSourceIp: Boolean(String(resolvedSourceIp || "").trim()),
    eventId,
    sourceType,
    channel: eventContext.channel || matchedFields.channel || matchedFields.Channel || null,
    target: detection.hostname,
    hostname: detection.hostname,
    severity,
    status: detection.status,
    confidence: detection.confidence,
    mitreTechnique: detection.mitre_technique,
    matchedFields,
    matchedEvents,
    caseId: detection.case_id || null,
    synthetic: Boolean(detection.synthetic),
    reportedToolAttribution: detection.reportedToolAttribution || null,
    source: `${sourceType || "Unknown"}${eventId ? ` · E${eventId}` : ""}`,
    time: new Date(eventTime).toISOString(),
    evidence: detection.log
  };
}

export default function Alerts({ onOpenPalette }) {
  const [alerts, setAlerts] = useState([]);
  const [telemetryHealth, setTelemetryHealth] = useState(null);
  const [telemetryHealthError, setTelemetryHealthError] = useState("");
  const [correlationCoverage, setCorrelationCoverage] = useState(null);
  const [correlationCoverageError, setCorrelationCoverageError] = useState("");
  const [selected, setSelected] = useState(null);
  const alertDetailLoad = useRef({ id: null, pending: false, failed: false });
  const [params, setParams] = useSearchParams();
  const [loading, setLoading] = useState(true);
  const [updatedAt, setUpdatedAt] = useState(null);
  const [savingStatus, setSavingStatus] = useState(false);
  const [savingCase, setSavingCase] = useState(false);
  const [creatingCase, setCreatingCase] = useState(false);
  const [caseOptions, setCaseOptions] = useState([]);
  const [assignmentDirectory, setAssignmentDirectory] = useState({ users: [], teams: [] });
  const [assignmentDirectoryLoading, setAssignmentDirectoryLoading] = useState(true);
  const [assignmentDirectoryError, setAssignmentDirectoryError] = useState("");
  const [selectedAlertIds, setSelectedAlertIds] = useState(() => new Set());
  const [createCaseOpen, setCreateCaseOpen] = useState(false);
  const [caseAlertIdsDraft, setCaseAlertIdsDraft] = useState(null);
  const [caseDraft, setCaseDraft] = useState({ title: "", summary: "", severity: "medium", assignment: "team:Tier%201%20Analyst" });
  const [history, setHistory] = useState([]);
  const [historyError, setHistoryError] = useState("");
  const [feedback, setFeedback] = useState(null);
  const [feedbackReason, setFeedbackReason] = useState("");
  const [feedbackError, setFeedbackError] = useState("");
  const [savingFeedback, setSavingFeedback] = useState(false);
  const [toolAttributionError, setToolAttributionError] = useState("");
  const [savingToolAttribution, setSavingToolAttribution] = useState(false);
  const [error, setError] = useState("");
  const [updatingError, setUpdatingError] = useState("");
  const identity = getIdentity();
  const [query, setQuery] = useState("");
  const severityFilter = params.get("severity") || "all";
  const statusFilter = params.get("status") || "all";
  const requestedFromDate = params.get("fromDate") || "";
  const fromDateFilter = isValidDateFilter(requestedFromDate) ? requestedFromDate : "";
  const requestedToDate = params.get("toDate") || "";
  const toDateFilter = isValidDateFilter(requestedToDate) ? requestedToDate : "";
  const requestedSourceFilter = params.get("source");
  const sourceFilter = ["unknown", "identified"].includes(requestedSourceFilter)
    ? requestedSourceFilter
    : "all";
  const requestedToolingFilter = params.get("tooling");
  const toolingFilter = TOOLING_FILTERS.includes(requestedToolingFilter)
    ? requestedToolingFilter
    : "all";
  const includeSynthetic = params.get("synthetic") === "true";
  const { connected } = useLiveConnection();
  const toast = useToast();

  const load = useCallback(async (showLoading = true) => {
    if (showLoading) setLoading(true);
    setError("");
    try {
      const detections = await detectionAgentApi.alerts(includeSynthetic);
      setAlerts(detections.map(toAlert));
      setUpdatedAt(Date.now());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load detection alerts.");
    } finally {
      if (showLoading) setLoading(false);
    }
  }, [includeSynthetic]);

  useEffect(() => {
    load();
    const interval = setInterval(() => load(false), 5000);
    return () => clearInterval(interval);
  }, [load]);

  useEffect(() => {
    const selectableIds = new Set(alerts.filter(alert => !alert.caseId).map(alert => alert.id));
    setSelectedAlertIds(previous => {
      if ([...previous].every(id => selectableIds.has(id))) return previous;
      return new Set([...previous].filter(id => selectableIds.has(id)));
    });
  }, [alerts]);

  useEffect(() => {
    if (new URLSearchParams(window.location.search).has("synthetic")) return undefined;
    let active = true;
    detectionAgentApi.health()
      .then(health => {
        if (!active || !health.simulation?.enabled) return;
        setParams(current => {
          if (current.has("synthetic")) return current;
          const next = new URLSearchParams(current);
          next.set("synthetic", "true");
          return next;
        }, { replace: true });
      })
      .catch(err => {
        if (active) {
          setError(err instanceof Error ? err.message : "Could not check simulation status.");
        }
      });
    return () => { active = false; };
  }, [setParams]);

  useEffect(() => {
    api.cases()
      .then(setCaseOptions)
      .catch(err => setUpdatingError(err instanceof Error ? err.message : "Could not load cases."));
    api.caseAssignees()
      .then(setAssignmentDirectory)
      .catch(err => setAssignmentDirectoryError(err instanceof Error ? err.message : "Could not load case assignees."))
      .finally(() => setAssignmentDirectoryLoading(false));
  }, []);

  useEffect(() => {
    let active = true;
    let healthRequestInFlight = false;
    const refreshHealth = () => {
      if (healthRequestInFlight) return;
      healthRequestInFlight = true;
      api.detectionSourceHealth()
        .then(data => {
          if (!active) return;
          setTelemetryHealth(data || null);
          setTelemetryHealthError("");
        })
        .catch(err => {
          if (active) setTelemetryHealthError(err instanceof Error ? err.message : "Telemetry health is unavailable.");
        })
        .finally(() => { healthRequestInFlight = false; });
    };
    refreshHealth();
    const interval = window.setInterval(refreshHealth, 15000);
    return () => { active = false; window.clearInterval(interval); };
  }, []);

  useEffect(() => {
    let active = true;
    const refreshCoverage = () => api.detectionCorrelationCoverage()
      .then(data => {
        if (!active) return;
        setCorrelationCoverage(data || null);
        setCorrelationCoverageError("");
      })
      .catch(err => {
        if (active) {
          setCorrelationCoverageError(err instanceof Error ? err.message : "Correlation coverage is unavailable.");
        }
      });
    refreshCoverage();
    const interval = window.setInterval(refreshCoverage, 60000);
    return () => { active = false; window.clearInterval(interval); };
  }, []);

  useEffect(() => {
    if (!selected) {
      setHistory([]);
      setHistoryError("");
      setFeedback(null);
      setFeedbackReason("");
      setFeedbackError("");
      return;
    }
    let active = true;
    setHistoryError("");
    api.getAlertHistory(selected.id)
      .then(items => { if (active) setHistory(items); })
      .catch(err => {
        if (active) setHistoryError(err instanceof Error ? err.message : "Could not load alert history.");
      });
    return () => { active = false; };
  }, [selected?.id]);

  useEffect(() => {
    if (!selected) return undefined;
    let active = true;
    setFeedbackError("");
    api.detectionFeedback(selected.id)
      .then(record => {
        if (active) {
          setFeedback(record);
          setFeedbackReason(record?.reason || "");
        }
      })
      .catch(err => {
        if (active) setFeedbackError(err instanceof Error ? err.message : "Could not load analyst feedback.");
      });
    return () => { active = false; };
  }, [selected?.id]);

  useEffect(() => {
    const id = params.get("id");
    if (!id) {
      alertDetailLoad.current = { id: null, pending: false, failed: false };
      return undefined;
    }
    if (selected?.id === id) return undefined;
    const group = groupDuplicateAlerts(alerts).find(item => item.events.some(event => event.id === id));
    const linkedAlert = group?.events.find(event => event.id === id);
    if (group && linkedAlert) {
      setSelected(toGroupedAlert(group, linkedAlert));
      return undefined;
    }

    if (alertDetailLoad.current.id !== id) {
      alertDetailLoad.current = { id, pending: false, failed: false };
    }
    if (alertDetailLoad.current.pending || alertDetailLoad.current.failed) return undefined;

    let active = true;
    alertDetailLoad.current.pending = true;
    detectionAgentApi.alert(id)
      .then(alert => {
        if (active) setSelected(toAlert(alert));
      })
      .catch(err => {
        if (active && alertDetailLoad.current.id === id) {
          alertDetailLoad.current.failed = true;
          setSelected(null);
          toast(err instanceof Error ? err.message : "Could not load this alert.");
        }
      })
      .finally(() => {
        if (alertDetailLoad.current.id === id) {
          alertDetailLoad.current.pending = false;
        }
      });

    return () => {
      active = false;
    };
  }, [params, alerts, selected?.id, toast]);

  const matchingAlerts = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    return alerts.filter(alert => {
      const matchesSeverity = severityFilter === "all"
        || (severityFilter === "critical" && ["critical", "high"].includes(alert.severity))
        || alert.severity === severityFilter;
      const matchesStatus = statusFilter === "all" || alert.status === statusFilter;
      const matchesSource = sourceFilter === "all"
        || (sourceFilter === "unknown" && !alert.hasSourceIp)
        || (sourceFilter === "identified" && alert.hasSourceIp);
      const alertDate = fromDateFilter || toDateFilter ? toLocalDateInputValue(alert.time) : "";
      const matchesDate = (!fromDateFilter && !toDateFilter)
        || (alertDate !== ""
          && (!fromDateFilter || alertDate >= fromDateFilter)
          && (!toDateFilter || alertDate <= toDateFilter));
      const matchesQuery = !normalizedQuery || [
        alert.attackType, alert.attackTool, alert.title, alert.classification, alert.sourceIp, alert.targetIp, alert.sourceType,
        alert.eventId, alert.hostname, alert.agentId, alert.evidence
      ].some(value => String(value || "").toLowerCase().includes(normalizedQuery));
      return matchesSeverity && matchesStatus && matchesSource && matchesDate && matchesQuery;
    });
  }, [alerts, fromDateFilter, query, severityFilter, sourceFilter, statusFilter, toDateFilter]);

  const shown = useMemo(
    () => groupDuplicateAlerts(matchingAlerts)
      .map(group => toGroupedAlert(group))
      .filter(alert => toolingFilter === "all" || getToolingStatus(alert) === toolingFilter),
    [matchingAlerts, toolingFilter]
  );

  const alertGroups = useMemo(() => groupDuplicateAlerts(alerts), [alerts]);
  const toolingCounts = useMemo(() => {
    const counts = { named: 0, client: 0, behavior: 0 };
    for (const group of alertGroups) {
      counts[getToolingStatus(toGroupedAlert(group))] += 1;
    }
    return counts;
  }, [alertGroups]);
  const counts = useMemo(() => ({
    open: alertGroups.filter(group => group.alert.status !== "closed").length,
    critical: alertGroups.filter(group => group.alert.severity === "critical" && group.alert.status !== "closed").length,
    investigating: alertGroups.filter(group => group.alert.status === "investigating").length,
    closed: alertGroups.filter(group => group.alert.status === "closed").length,
    unknownSource: alertGroups.filter(group => !group.alert.hasSourceIp).length,
    identifiedSource: alertGroups.filter(group => group.alert.hasSourceIp).length
  }), [alertGroups]);

  const attackAttempts = useMemo(() => {
    const byKey = new Map();
    for (const alert of alerts) {
      const key = `${alert.rule_id || "unknown"}|${alert.title || "Alert"}`;
      const current = byKey.get(key) || {
        key,
        rule_id: alert.rule_id || "—",
        title: alert.title || "Alert",
        severity: alert.severity || "low",
        count: 0,
        lastSeen: alert.time || null,
      };
      current.count += 1;
      if (alert.time && (!current.lastSeen || new Date(alert.time) > new Date(current.lastSeen))) {
        current.lastSeen = alert.time;
        current.severity = alert.severity || current.severity;
      }
      byKey.set(key, current);
    }
    return [...byKey.values()]
      .sort((a, b) => b.count - a.count || String(b.lastSeen || "").localeCompare(String(a.lastSeen || "")))
      .slice(0, 8);
  }, [alerts]);
  const selectedForCase = useMemo(
    () => alerts.filter(alert => selectedAlertIds.has(alert.id)),
    [alerts, selectedAlertIds]
  );
  const caseAlerts = useMemo(() => caseAlertIdsDraft
    ? alerts.filter(alert => caseAlertIdsDraft.includes(alert.id))
    : selectedForCase, [alerts, caseAlertIdsDraft, selectedForCase]);
  const relatedAlerts = useMemo(() => {
    if (!selected) return [];
    const selectedTime = Date.parse(selected.time || "");
    if (!Number.isFinite(selectedTime)) return [];
    const selectedGroup = alertGroups.find(group => group.events.some(item => item.id === selected.id));
    const selectedIds = new Set(selectedGroup?.events.map(item => item.id) || [selected.id]);
    const normalize = value => String(value || "").trim().toLowerCase();
    return alerts.flatMap(candidate => {
      if (selectedIds.has(candidate.id)) return [];
      const candidateTime = Date.parse(candidate.time || "");
      const differenceMs = Math.abs(candidateTime - selectedTime);
      const minutesApart = Math.round(differenceMs / 60000);
      if (!Number.isFinite(candidateTime) || differenceMs > 30 * 60 * 1000) return [];
      const reasons = [];
      if (normalize(selected.hostname) && normalize(selected.hostname) === normalize(candidate.hostname)) reasons.push(`Same host · ${candidate.hostname}`);
      if (normalize(selected.sourceIp) && normalize(selected.sourceIp) === normalize(candidate.sourceIp)) reasons.push(`Same source IP · ${candidate.sourceIp}`);
      if (normalize(selected.targetIp) && normalize(selected.targetIp) === normalize(candidate.targetIp)) reasons.push(`Same target IP · ${candidate.targetIp}`);
      if (selected.ruleId != null && String(selected.ruleId) === String(candidate.ruleId)) reasons.push(`Same rule · #${candidate.ruleId}`);
      return reasons.length ? [{ ...candidate, relatedReasons: reasons, minutesApart }] : [];
    }).sort((a, b) => a.minutesApart - b.minutesApart).slice(0, 10);
  }, [alerts, alertGroups, selected]);

  function setFilter(key, value) {
    const next = new URLSearchParams(params);
    if (!value || value === "all") next.delete(key);
    else next.set(key, value);
    setParams(next);
  }

  function clearDateFilters() {
    const next = new URLSearchParams(params);
    next.delete("fromDate");
    next.delete("toDate");
    setParams(next);
  }

  async function updateStatus(id, status) {
    setSavingStatus(true);
    setUpdatingError("");
    try {
      await api.setAlertStatus(id, status);
      setAlerts(previous => previous.map(alert => alert.id === String(id) ? { ...alert, status } : alert));
      setSelected(previous => previous?.id === String(id) ? { ...previous, status } : previous);
      api.getAlertHistory(id)
        .then(setHistory)
        .catch(err => setHistoryError(err instanceof Error ? err.message : "Could not load alert history."));
      toast(`Alert #${id} marked ${status}.`, { severity: "success" });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Could not update this alert.";
      setUpdatingError(message);
      toast("Alert status was not saved.", { severity: "error" });
    } finally {
      setSavingStatus(false);
    }
  }

  async function updateCaseLink(id, caseId) {
    setSavingCase(true);
    setUpdatingError("");
    try {
      const updated = await api.linkAlertToCase(id, caseId);
      setAlerts(previous => previous.map(alert => alert.id === String(id)
        ? { ...alert, caseId: updated.caseId }
        : alert));
      setSelected(previous => previous?.id === String(id)
        ? { ...previous, caseId: updated.caseId }
        : previous);
      api.getAlertHistory(id)
        .then(setHistory)
        .catch(err => setHistoryError(err instanceof Error ? err.message : "Could not load alert history."));
      toast(updated.caseId ? `Alert #${id} linked to ${updated.caseId}.` : `Alert #${id} unlinked from its case.`);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Could not link this alert to a case.";
      setUpdatingError(message);
      toast("Alert case link was not saved.", { severity: "error" });
    } finally {
      setSavingCase(false);
    }
  }

  function toggleAlertSelection(ids, checked) {
    const additions = checked
      ? ids.filter(id => !selectedAlertIds.has(id) && alerts.some(alert => alert.id === id && !alert.caseId))
      : [];
    if (selectedAlertIds.size + additions.length > MAX_CASE_ALERTS) {
      toast(`A case can include at most ${MAX_CASE_ALERTS} alerts.`, { severity: "warning" });
    }
    setSelectedAlertIds(previous => {
      const next = new Set(previous);
      if (!checked) {
        ids.forEach(id => next.delete(id));
        return next;
      }
      for (const id of ids) {
        if (next.size >= MAX_CASE_ALERTS) break;
        if (alerts.some(alert => alert.id === id && !alert.caseId)) next.add(id);
      }
      return next;
    });
  }

  function configureCaseDraft(targetAlerts) {
    if (!targetAlerts.length) return;
    const severity = targetAlerts.reduce(
      (highest, alert) => SEVERITY_RANK[alert.severity] > SEVERITY_RANK[highest] ? alert.severity : highest,
      "low"
    );
    const summary = targetAlerts.map(alert => (
      `Alert #${alert.id} · ${alert.severity} · ${alert.title} · host ${alert.hostname || "not recorded"} · source IP ${alert.sourceIp || "not recorded"} · target IP ${alert.targetIp || "not recorded"} · event source ${alert.sourceType || "not recorded"} · event ID ${alert.eventId || "not recorded"} · rule ${alert.ruleId || "not recorded"} · ATT&CK ${alert.mitreTechnique || "not mapped"} · event ${alert.time || "time not recorded"}${alert.occurrenceCount > 1 ? ` · ${alert.occurrenceCount} grouped matches` : ""}`
    )).join("\n").slice(0, 10000);
    setCaseDraft({
      title: targetAlerts.length === 1
        ? `Investigate alert #${targetAlerts[0].id}`
        : `Investigate ${targetAlerts.length} selected alerts`,
      summary,
      severity,
      assignment: "team:Tier%201%20Analyst"
    });
    setCreateCaseOpen(true);
  }

  function openCreateCaseDialog() {
    if (!selectedForCase.length) return;
    setCaseAlertIdsDraft(null);
    configureCaseDraft(selectedForCase);
  }

  function openCreateCaseDialogForAlert(alert) {
    if (!alert || alert.caseId || alert.synthetic && !includeSynthetic) return;
    const groupedIds = new Set(alert.groupedAlertIds || [alert.id]);
    const groupedAlerts = alerts.filter(candidate => groupedIds.has(candidate.id) && !candidate.caseId);
    if (!groupedAlerts.length) return;
    setCaseAlertIdsDraft(groupedAlerts.map(candidate => candidate.id));
    configureCaseDraft(groupedAlerts);
  }

  async function createCaseFromSelection() {
    if (!caseDraft.title.trim() || !caseAlerts.length || creatingCase) return;
    const alertIds = caseAlerts.map(alert => alert.id);
    setCreatingCase(true);
    setUpdatingError("");
    try {
      const { assignment, ...caseDetails } = caseDraft;
      const created = await api.createCaseFromAlerts({
        ...caseDetails,
        ...getCaseAssignmentRequest(assignment),
        alert_ids: alertIds,
        title: caseDraft.title.trim(),
        summary: caseDraft.summary.trim() || null,
        severity: caseDraft.severity
      });
      setCaseOptions(previous => [created, ...previous.filter(item => item.id !== created.id)]);
      setAlerts(previous => previous.map(alert => (
        alertIds.includes(alert.id) ? { ...alert, caseId: created.id } : alert
      )));
      setSelected(previous => previous && alertIds.includes(previous.id)
        ? { ...previous, caseId: created.id }
        : previous);
      setSelectedAlertIds(new Set());
      setCaseAlertIdsDraft(null);
      setCreateCaseOpen(false);
      toast(`${created.id} created with ${alertIds.length} linked alerts.`);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Could not create a case from the selected alerts.";
      setUpdatingError(message);
      toast("Case was not created; the selected alerts were not changed.", { severity: "error" });
    } finally {
      setCreatingCase(false);
    }
  }

  async function submitFeedback(verdict) {
    if (!selected) return;
    setSavingFeedback(true);
    setFeedbackError("");
    try {
      const record = await api.submitDetectionFeedback(selected.id, {
        verdict,
        reason: feedbackReason.trim()
      });
      setFeedback(record);
      setFeedbackReason(record.reason);
      toast(`Analyst feedback saved as ${verdict.replaceAll("_", " ")}.`, { severity: "success" });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Could not save analyst feedback.";
      setFeedbackError(message);
      toast("Analyst feedback was not saved.", { severity: "error" });
    } finally {
      setSavingFeedback(false);
    }
  }

  async function reportToolAttribution(id, reportedTool) {
    setSavingToolAttribution(true);
    setToolAttributionError("");
    try {
      const report = await api.reportToolAttribution(id, {
        reported_tool: reportedTool.trim()
      });
      const alertId = String(id);
      setAlerts(previous => previous.map(alert => (
        alert.id === alertId
          ? { ...alert, reportedToolAttribution: report }
          : alert
      )));
      setSelected(previous => previous?.id === alertId
        ? { ...previous, reportedToolAttribution: report }
        : previous);
      toast(`${report.reported_tool} saved as user-reported and unverified.`, { severity: "success" });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Could not save the tool attribution report.";
      setToolAttributionError(message);
      toast("Tool attribution report was not saved.", { severity: "error" });
    } finally {
      setSavingToolAttribution(false);
    }
  }

  function exportCsv() {
    const cols = ["id", "attackType", "attackTool", "title", "classification", "attacker", "target", "targetIp", "severity", "status", "source", "time"];
    const esc = value => `"${String(value ?? "").replace(/"/g, '""')}"`;
    const csv = [cols.join(","), ...shown.map(alert => cols.map(column => esc(alert[column])).join(","))].join("\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url; link.download = `alerts-${sourceFilter}-${severityFilter}-${new Date().toISOString().slice(0, 10)}.csv`; link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <Layout title="Alerts" subtitle="Detection alerts reported by connected agents"
      connected={connected} onOpenPalette={onOpenPalette}
      topRight={(
        <Stack direction="row" gap={0.8} alignItems="center">
          <Button size="small" onClick={() => load()} startIcon={<RefreshIcon />} disabled={loading}>Refresh</Button>
          <ReportExportButton
            reportType="alerts"
            filename={`cybercore-alerts-${new Date().toISOString().slice(0, 10)}.pdf`}
            label="PDF report"
            options={{
              title: "CyberCore alerts report",
              filters: {
                limit: 1000,
                status: statusFilter === "all" ? undefined : statusFilter,
                include_synthetic: includeSynthetic
              }
            }}
          />
          <Button size="small" variant="outlined" startIcon={<DownloadIcon />} onClick={exportCsv} disabled={!shown.length}>Export</Button>
        </Stack>
      )}
    >
      {error && <InlineAlert severity="error" sx={{ mb: 2 }}>{error}</InlineAlert>}
      {updatingError && <InlineAlert severity="error" onClose={() => setUpdatingError("")} sx={{ mb: 2 }}>{updatingError}</InlineAlert>}

      <Paper sx={{ p: 1.4, mb: 2, borderRadius: "12px", background: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
        <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" alignItems={{ sm: "center" }} gap={1}>
          <Box>
            <Typography sx={{ fontSize: 12.5, fontWeight: 750 }}>Telemetry freshness</Typography>
            <Typography sx={{ mt: 0.25, fontSize: 10.5, color: colors.textFaint }}>
              Health is inferred from backend event receipt across source families, not a direct collector heartbeat.
            </Typography>
          </Box>
          <Button component={RouterLink} to="/operations" size="small" variant="outlined">Source health details</Button>
        </Stack>
        {telemetryHealthError && <InlineAlert severity="warning" sx={{ mt: 1 }}>{telemetryHealthError}</InlineAlert>}
        {telemetryHealth?.sources?.length > 0 ? (
          <Stack direction="row" gap={0.7} flexWrap="wrap" sx={{ mt: 1.1 }}>
            {telemetryHealth.sources.map(source => (
              <Chip
                key={source.source_id}
                size="small"
                color={sourceStatusColor(source.status)}
                variant={source.status === "healthy" ? "outlined" : "filled"}
                label={`${source.label} · ${sourceStatusLabel(source.status)} · ${sourceAge(source.last_seen_age_seconds)}`}
              />
            ))}
          </Stack>
        ) : !telemetryHealthError && <Typography sx={{ mt: 0.8, fontSize: 10.5, color: colors.textFaint }}>Checking recent event receipt…</Typography>}
        {telemetryHealth && <>
          <Typography sx={{ mt: 0.8, fontSize: 10, color: colors.textFaint }}>
            Source-family status and hostname completeness are aggregate samples{telemetryHealth.generated_at ? ` · updated ${new Date(telemetryHealth.generated_at).toLocaleTimeString()}` : ""}. Missing IPs are reported as absent from the stored event; current source-health metrics do not prove an IP was dropped by a collector.
          </Typography>
          {telemetryHealth.note && <InlineAlert severity={telemetryHealth.sample_truncated ? "warning" : "info"} sx={{ mt: 1, py: 0, "& .MuiAlert-message": { fontSize: 10.5 } }}>
            {telemetryHealth.note}
          </InlineAlert>}
        </>}
      </Paper>

      <Paper sx={{ p: 1.4, mb: 2, borderRadius: "12px", background: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
        <Box sx={{ mb: 1 }}>
          <Typography sx={{ fontSize: 12.5, fontWeight: 750 }}>Sysmon correlation coverage · last 24 hours</Typography>
          <Typography sx={{ mt: 0.25, fontSize: 10.5, color: colors.textFaint }}>
            Event ID 3 is network telemetry; Event ID 1 is process creation. Web-alert match rates use eligible non-synthetic alerts and require the same endpoint, client IP, and a ±30-second window. A match is correlation evidence, not proof of causation.
          </Typography>
        </Box>
        {correlationCoverageError && <InlineAlert severity="warning" sx={{ mb: 1 }}>{correlationCoverageError}</InlineAlert>}
        {!correlationCoverage && !correlationCoverageError && (
          <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>Loading endpoint correlation coverage…</Typography>
        )}
        {correlationCoverage && (
          <>
            <Box sx={{ overflowX: "auto" }}>
              <Box role="table" aria-label="Sysmon correlation coverage by endpoint" sx={{ minWidth: 650 }}>
                <Box role="row" sx={{ display: "grid", gridTemplateColumns: "minmax(190px, 1.5fr) repeat(2, minmax(110px, 0.8fr)) minmax(220px, 1.4fr)", gap: 1, px: 0.8, pb: 0.7, borderBottom: `1px solid ${colors.panelBorder}` }}>
                  {["Endpoint", "Sysmon Event ID 3", "Sysmon Event ID 1", "Web-alert correlation"].map(label => (
                    <Typography role="columnheader" key={label} sx={{ fontSize: 9.5, color: colors.textFaint, fontWeight: 700 }}>{label}</Typography>
                  ))}
                </Box>
                {correlationCoverage.endpoints?.map(endpoint => (
                  <Box
                    role="row"
                    key={`${endpoint.agent_id}:${endpoint.hostname}`}
                    sx={{ display: "grid", gridTemplateColumns: "minmax(190px, 1.5fr) repeat(2, minmax(110px, 0.8fr)) minmax(220px, 1.4fr)", gap: 1, alignItems: "center", px: 0.8, py: 0.85, borderBottom: `1px solid ${colors.panelBorder}` }}
                  >
                    <Box role="cell">
                      <Stack direction="row" gap={0.6} alignItems="center" flexWrap="wrap">
                        <Typography sx={{ fontSize: 10.5, fontWeight: 700 }}>{endpoint.hostname}</Typography>
                        <Chip size="small" variant="outlined" color={endpoint.status === "active" ? "success" : "default"} label={endpoint.status} />
                      </Stack>
                      {endpoint.agent_id !== endpoint.hostname && (
                        <Typography sx={{ mt: 0.2, fontSize: 9, color: colors.textFaint, overflowWrap: "anywhere" }}>{endpoint.agent_id}</Typography>
                      )}
                    </Box>
                    <Box role="cell">
                      <Chip size="small" variant={endpoint.sysmon_network_events ? "outlined" : "filled"} color={endpoint.sysmon_network_events ? "success" : "default"} label={`${endpoint.sysmon_network_events} observed`} />
                    </Box>
                    <Box role="cell">
                      <Chip size="small" variant={endpoint.sysmon_process_events ? "outlined" : "filled"} color={endpoint.sysmon_process_events ? "success" : "default"} label={`${endpoint.sysmon_process_events} observed`} />
                    </Box>
                    <Box role="cell">
                      <Typography sx={{ fontSize: 10.5, color: colors.textDim }}>
                        {endpoint.eligible_web_alerts
                          ? `${endpoint.correlated_web_alerts}/${endpoint.eligible_web_alerts} matched · ${endpoint.correlation_rate_percent}%`
                          : "No eligible web alerts"}
                      </Typography>
                      <Typography sx={{ mt: 0.2, fontSize: 9.5, color: colors.textFaint }}>
                        {endpoint.web_alerts} web alerts · {endpoint.process_correlated_web_alerts} joined to Event ID 1
                      </Typography>
                    </Box>
                  </Box>
                ))}
                {!correlationCoverage.endpoints?.length && (
                  <Typography sx={{ px: 0.8, py: 1, fontSize: 10.5, color: colors.textFaint }}>
                    No registered endpoints or recent telemetry in this window.
                  </Typography>
                )}
              </Box>
            </Box>
            <Typography sx={{ mt: 0.8, fontSize: 9.5, color: colors.textFaint }}>
              Counts and rates are based on retained 24-hour samples{correlationCoverage.generated_at ? ` · updated ${new Date(correlationCoverage.generated_at).toLocaleTimeString()}` : ""}.
            </Typography>
            {correlationCoverage.sample?.truncated && (
              <InlineAlert severity="warning" sx={{ mt: 0.8, py: 0, "& .MuiAlert-message": { fontSize: 10 } }}>
                The 24-hour telemetry or alert sample reached its query limit; counts and correlation rates may be incomplete.
              </InlineAlert>
            )}
          </>
        )}
      </Paper>

      <Box sx={{ display: "grid", gridTemplateColumns: { xs: "repeat(2, minmax(0, 1fr))", md: "repeat(4, minmax(0, 1fr))" }, gap: 1.2, mb: 2 }}>
        <QueueMetric label="Open alert groups" value={counts.open} color={colors.accent} />
        <QueueMetric label="Open critical groups" value={counts.critical} color={colors.crit} />
        <QueueMetric label="Investigating groups" value={counts.investigating} color={colors.warn} />
        <QueueMetric label="Closed groups" value={counts.closed} color={colors.textDim} />
      </Box>

      <Paper sx={{ p: 1.3, mb: 2, borderRadius: "12px", background: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
        <Stack direction={{ xs: "column", md: "row" }} gap={1} alignItems={{ md: "center" }} justifyContent="space-between">
          <Box>
            <Typography sx={{ fontSize: 11.5, fontWeight: 750 }}>Tooling attribution coverage</Typography>
            <Typography sx={{ mt: 0.2, fontSize: 10, color: colors.textFaint }}>
              Counts use the loaded alert groups. A client fingerprint is not a named attack tool.
            </Typography>
          </Box>
          <Stack direction="row" gap={0.7} flexWrap="wrap">
            <Chip
              size="small"
              clickable
              color="warning"
              variant={toolingFilter === "named" ? "filled" : "outlined"}
              label={`Named tool · ${toolingCounts.named}`}
              onClick={() => setFilter("tooling", toolingFilter === "named" ? "all" : "named")}
            />
            <Chip
              size="small"
              clickable
              color="info"
              variant={toolingFilter === "client" ? "filled" : "outlined"}
              label={`Client only · ${toolingCounts.client}`}
              onClick={() => setFilter("tooling", toolingFilter === "client" ? "all" : "client")}
            />
            <Chip
              size="small"
              clickable
              variant={toolingFilter === "behavior" ? "filled" : "outlined"}
              label={`Behavior only · ${toolingCounts.behavior}`}
              onClick={() => setFilter("tooling", toolingFilter === "behavior" ? "all" : "behavior")}
            />
          </Stack>
        </Stack>
      </Paper>

      <SignalOverview alerts={alerts} connected={connected} updatedAt={updatedAt} />

      <Paper sx={{ p: 1.4, mb: 2, borderRadius: "12px", background: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
        <Stack direction={{ xs: "column", md: "row" }} justifyContent="space-between" alignItems={{ md: "center" }} gap={1} sx={{ mb: 1 }}>
          <Box>
            <Typography sx={{ fontSize: 12.5, fontWeight: 750 }}>Live attack attempts</Typography>
            <Typography sx={{ mt: 0.25, fontSize: 10.5, color: colors.textFaint }}>
              Detected attacks grouped by rule (how many times each attack was seen in the loaded window).
            </Typography>
          </Box>
          <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
            {alerts.length} alert event(s) loaded
          </Typography>
        </Stack>
        <Stack direction="row" gap={1} flexWrap="wrap">
          {attackAttempts.length === 0 ? (
            <Typography sx={{ fontSize: 11, color: colors.textFaint }}>No attacks detected in the current window.</Typography>
          ) : attackAttempts.map((item) => (
            <Box key={item.key} sx={{ px: 1.1, py: 0.9, borderRadius: "10px", border: `1px solid ${colors.panelBorder}`, background: colors.bg, minWidth: 220 }}>
              <Stack direction="row" justifyContent="space-between" alignItems="center" gap={1}>
                <Typography sx={{ fontSize: 11, fontWeight: 700, color: colors.text, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {item.title}
                </Typography>
                <Chip size="small" label={`${item.count}x`} color={item.severity === "critical" || item.severity === "high" ? "error" : "warning"} />
              </Stack>
              <Typography sx={{ mt: 0.35, fontSize: 10, color: colors.textFaint }}>
                Rule {item.rule_id} · last {item.lastSeen ? new Date(item.lastSeen).toLocaleTimeString() : "—"}
              </Typography>
            </Box>
          ))}
        </Stack>
      </Paper>

      <Paper sx={{ p: { xs: 1.5, sm: 2.2 }, borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <InlineAlert severity="info" sx={{ mb: 1.5 }}>
          These are rule matches, not confirmed attacks or every collected log. The attack type is derived from the rule and event evidence; verify it against the raw event before attributing an attack. The observed source IP is the address recorded by the sensor, not necessarily the attacker's device when NAT, VPNs, or proxies are involved. "Unknown source" means no source IP was recorded; it does not by itself mean the activity is malicious. Raw events remain available in Search (SIEM).
        </InlineAlert>
        <Tabs
          value={sourceFilter}
          onChange={(_, value) => setFilter("source", value)}
          variant="scrollable"
          allowScrollButtonsMobile
          sx={{ mb: 1.5, borderBottom: `1px solid ${colors.panelBorder}` }}
        >
          <Tab value="all" label={`All groups (${alertGroups.length})`} />
          <Tab value="unknown" label={`Unknown source (${counts.unknownSource})`} />
          <Tab value="identified" label={`Identified source (${counts.identifiedSource})`} />
        </Tabs>
        {selectedForCase.length > 0 && (
          <Stack
            direction={{ xs: "column", sm: "row" }}
            gap={1}
            alignItems={{ sm: "center" }}
            justifyContent="space-between"
            sx={{ mb: 1.5, p: 1.2, borderRadius: "10px", bgcolor: "rgba(var(--accent-rgb),0.07)", border: `1px solid ${colors.panelBorder}` }}
          >
            <Typography sx={{ fontSize: 12, color: colors.textDim }}>
              {selectedForCase.length}/{MAX_CASE_ALERTS} unlinked alerts selected for a new case
            </Typography>
            <Stack direction="row" gap={1}>
              <Button size="small" onClick={() => setSelectedAlertIds(new Set())}>Clear selection</Button>
              <Button size="small" variant="contained" onClick={openCreateCaseDialog}>
                Create case from alerts
              </Button>
            </Stack>
          </Stack>
        )}
        <Stack direction={{ xs: "column", lg: "row" }} gap={1} alignItems={{ lg: "center" }} justifyContent="space-between" sx={{ mb: 1.5 }}>
          <Stack direction="row" gap={1} flexWrap="wrap">
            <TextField select size="small" label="Severity" value={severityFilter} onChange={event => setFilter("severity", event.target.value)} sx={{ minWidth: 145 }}>
              {SEVERITIES.map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value === "all" ? "All severities" : value === "critical" ? "High + critical" : value}</MenuItem>)}
            </TextField>
            <TextField select size="small" label="Status" value={statusFilter} onChange={event => setFilter("status", event.target.value)} sx={{ minWidth: 165 }}>
              {STATUSES.map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value === "all" ? "All statuses" : value}</MenuItem>)}
            </TextField>
            <TextField select size="small" label="Tooling" value={toolingFilter} onChange={event => setFilter("tooling", event.target.value)} sx={{ minWidth: 175 }}>
              <MenuItem value="all">All attribution states</MenuItem>
              <MenuItem value="named">Named tool signature ({toolingCounts.named})</MenuItem>
              <MenuItem value="client">Client fingerprint only ({toolingCounts.client})</MenuItem>
              <MenuItem value="behavior">Behavior only ({toolingCounts.behavior})</MenuItem>
            </TextField>
            <FormControlLabel
              control={(
                <Switch
                  size="small"
                  checked={includeSynthetic}
                  onChange={event => setFilter("synthetic", event.target.checked ? "true" : "")}
                />
              )}
              label="Include synthetic test alerts"
              sx={{ ml: 0.25, color: colors.textDim, "& .MuiFormControlLabel-label": { fontSize: 12 } }}
            />
            <TextField
              size="small"
              type="date"
              label="From date"
              value={fromDateFilter}
              onChange={event => setFilter("fromDate", event.target.value)}
              InputLabelProps={{ shrink: true }}
              inputProps={{ "aria-label": "Filter alerts from date", max: toDateFilter || undefined }}
              sx={{ width: 165 }}
            />
            <TextField
              size="small"
              type="date"
              label="To date"
              value={toDateFilter}
              onChange={event => setFilter("toDate", event.target.value)}
              InputLabelProps={{ shrink: true }}
              inputProps={{ "aria-label": "Filter alerts to date", min: fromDateFilter || undefined }}
              sx={{ width: 165 }}
            />
            {(fromDateFilter || toDateFilter) && (
              <Button size="small" onClick={clearDateFilters}>Clear dates</Button>
            )}
          </Stack>
          <TextField
            size="small"
            value={query}
            onChange={event => setQuery(event.target.value)}
            placeholder="Search alert, host, IP, rule, or evidence"
            inputProps={{ "aria-label": "Search alerts" }}
            InputProps={{ startAdornment: <SearchIcon sx={{ color: colors.textFaint, mr: 1, fontSize: 18 }} /> }}
            sx={{ width: { xs: "100%", lg: 360 } }}
          />
        </Stack>

        <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ pb: 1.2 }}>
          <Typography sx={{ color: colors.textDim, fontSize: 12.5 }}>
            Showing {shown.length} alert groups from {shown.reduce((total, alert) => total + alert.occurrenceCount, 0)} matching events ({alerts.length} recent events loaded)
          </Typography>
          {loading && <CircularProgress size={16} />}
        </Stack>

        {loading && alerts.length === 0
          ? <Box sx={{ py: 5, textAlign: "center" }}><CircularProgress size={24} /></Box>
          : shown.length
            ? <Box sx={{ overflowX: "auto" }}><AlertsTable
                data={shown}
                selectedIds={selectedAlertIds}
                onToggleSelection={toggleAlertSelection}
                onRowClick={alert => { setSelected(alert); setParams(previous => { const next = new URLSearchParams(previous); next.set("id", alert.id); return next; }); }}
              /></Box>
            : <Typography sx={{ py: 5, color: colors.textFaint, fontSize: 13, textAlign: "center" }}>
                {alerts.length ? "No alerts match these filters." : "No backend detections have been recorded yet."}
              </Typography>}
      </Paper>

      <AlertDetailDrawer
        alert={selected}
        telemetrySources={telemetryHealth?.sources || []}
        caseOptions={caseOptions}
        history={history}
        historyError={historyError}
        feedback={feedback}
        feedbackReason={feedbackReason}
        feedbackError={feedbackError}
        toolAttributionError={toolAttributionError}
        saving={savingStatus}
        savingCase={savingCase}
        creatingCase={creatingCase}
        savingFeedback={savingFeedback}
        savingToolAttribution={savingToolAttribution}
        relatedAlerts={relatedAlerts}
        onFeedbackReasonChange={setFeedbackReason}
        onFeedback={submitFeedback}
        onReportToolAttribution={reportToolAttribution}
        onCaseChange={updateCaseLink}
        onCreateCase={openCreateCaseDialogForAlert}
        onOpenRelatedAlert={alert => {
          setSelected(alert);
          setParams(previous => { const next = new URLSearchParams(previous); next.set("id", alert.id); return next; });
        }}
        onClose={() => { setSelected(null); setParams(previous => { const next = new URLSearchParams(previous); next.delete("id"); return next; }); }}
        onStatusChange={updateStatus}
      />

      <Dialog
        open={createCaseOpen}
        onClose={() => { if (!creatingCase) { setCreateCaseOpen(false); setCaseAlertIdsDraft(null); } }}
        fullWidth
        maxWidth="sm"
      >
        <DialogTitle>{caseAlerts.length === 1 ? "Create case from alert" : "Create case from selected alerts"}</DialogTitle>
        <DialogContent>
          <Stack gap={1.5} sx={{ pt: 1 }}>
            <InlineAlert severity="info">
              {caseAlerts.length} {caseAlerts.length === 1 ? "alert" : "alerts"} will be linked in the same transaction with recorded host/IP, rule, ATT&CK mapping, and event context. The source alert and its stored evidence will remain available from the case timeline. If an alert was linked elsewhere meanwhile, the case will not be created.
            </InlineAlert>
            {caseAlerts.some(alert => alert.synthetic) && (
              <InlineAlert severity="warning">
                Synthetic/test alerts are included. Keep them separate from real incident investigations.
              </InlineAlert>
            )}
            <TextField
              autoFocus
              label="Case title"
              value={caseDraft.title}
              onChange={event => setCaseDraft(previous => ({ ...previous, title: event.target.value }))}
              inputProps={{ maxLength: 128 }}
            />
            <TextField
              multiline
              minRows={3}
              maxRows={8}
              label="Summary"
              value={caseDraft.summary}
              onChange={event => setCaseDraft(previous => ({ ...previous, summary: event.target.value }))}
              inputProps={{ maxLength: 10000 }}
            />
            <TextField
              select
              label="Severity"
              value={caseDraft.severity}
              onChange={event => setCaseDraft(previous => ({ ...previous, severity: event.target.value }))}
            >
              {["low", "medium", "high", "critical"].map(value => (
                <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value}</MenuItem>
              ))}
            </TextField>
            {assignmentDirectoryError && (
              <InlineAlert severity="warning">Assignment options could not be loaded: {assignmentDirectoryError}.</InlineAlert>
            )}
            <CaseAssigneeField
              label="Assign to"
              value={caseDraft.assignment}
              onChange={assignment => setCaseDraft(previous => ({ ...previous, assignment }))}
              users={assignmentDirectory.users}
              teams={assignmentDirectory.teams}
              currentUserSub={identity.sub}
              disabled={assignmentDirectoryLoading || Boolean(assignmentDirectoryError)}
            />
          </Stack>
        </DialogContent>
        <DialogActions sx={{ p: 2 }}>
          <Button onClick={() => { setCreateCaseOpen(false); setCaseAlertIdsDraft(null); }} disabled={creatingCase}>Cancel</Button>
          <Button
            variant="contained"
            onClick={createCaseFromSelection}
            disabled={!caseDraft.title.trim() || !caseAlerts.length || creatingCase || assignmentDirectoryLoading || Boolean(assignmentDirectoryError)}
          >
            {creatingCase ? <CircularProgress size={18} /> : "Create and link"}
          </Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}
