import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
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
import Layout from "../components/Layout.jsx";
import CollapsibleFilters, { usePhoneFilters } from "../components/CollapsibleFilters.jsx";
import AlertsTable from "../components/AlertsTable.jsx";
import AlertDetailDrawer from "../components/AlertDetailDrawer.jsx";
import ReportExportButton from "../components/ReportExportButton.jsx";
import CaseAssigneeField from "../components/CaseAssigneeField.jsx";
import { api, detectionAgentApi } from "../api/client.js";
import { getIdentity } from "../auth/keycloak.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { useToast } from "../context/Toast.jsx";
import { useAlertsPageData } from "../hooks/useAlertsPageData.js";
import { colors } from "../theme.js";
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

function toAlert(detection) {
  const sourceIp = detection.source_ip || null;
  const targetIp = detection.target_ip || null;
  const alertTime = detection.last_seen || detection.ts;
  const severity = detection.level >= 12
    ? "critical"
    : detection.level >= 8
      ? "high"
      : detection.level >= 5
        ? "medium"
        : "low";

  return {
    id: String(detection.id),
    occurrenceCount: Math.max(1, Number(detection.occurrence_count) || 1),
    firstSeen: detection.first_seen || alertTime,
    lastSeen: alertTime,
    title: detection.description,
    attackType: detection.attack_type || "Detection rule match",
    attackCategory: detection.attack_category || "other",
    attackTool: detection.attack_tool || null,
    classification: `Rule #${detection.rule_id}`,
    ruleId: detection.rule_id,
    level: detection.level,
    agentId: detection.agent_id,
    attacker: sourceIp || "Unknown source",
    sourceIp,
    targetIp,
    hasSourceIp: Boolean(String(sourceIp || "").trim()),
    target: detection.hostname,
    hostname: detection.hostname,
    severity,
    status: detection.status,
    confidence: detection.confidence,
    mitreTechnique: detection.mitre_technique,
    caseId: detection.case_id || null,
    synthetic: Boolean(detection.synthetic),
    reportedToolAttribution: detection.reportedToolAttribution || null,
    time: new Date(alertTime).toISOString()
  };
}

export default function Alerts({ onOpenPalette }) {
  const navigate = useNavigate();
  const [selected, setSelected] = useState(null);
  const closedAlertId = useRef(null);
  const alertDetailLoad = useRef({ id: null, pending: false, failed: false });
  const [params, setParams] = useSearchParams();
  const [savingStatus, setSavingStatus] = useState(false);
  const [savingBulkStatus, setSavingBulkStatus] = useState(false);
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
  const [statusError, setStatusError] = useState("");
  const [updatingError, setUpdatingError] = useState("");
  const identity = getIdentity();
  const [query, setQuery] = useState("");
  const [agents, setAgents] = useState([]);
  const agentFilter = params.get("agent_id") || "all";
  const severityFilter = params.get("severity") || "all";
  const requestedStatusFilter = params.get("status");
  const statusFilter = STATUSES.includes(requestedStatusFilter) ? requestedStatusFilter : "all";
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
  const {
    alerts,
    setAlerts,
    loading,
    loadingMore,
    hasMoreBatches,
    loadMoreBatch,
    error: loadError,
    updatedAt,
    load,
    telemetryHealth,
    telemetryHealthError,
    correlationCoverage,
    correlationCoverageError,
  } = useAlertsPageData(includeSynthetic, toAlert, agentFilter === "all" ? "" : agentFilter);
  const error = statusError || loadError;
  const alertsPending = loading && !alerts.length;
  const countLabel = count => alertsPending ? "…" : count;

  useEffect(() => { detectionAgentApi.agents().then(setAgents).catch(() => setAgents([])); }, []);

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
          setStatusError(err instanceof Error ? err.message : "Could not check simulation status.");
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
      closedAlertId.current = null;
      return undefined;
    }
    // The URL can still hold the id of a drawer that was just closed; don't reopen it.
    if (closedAlertId.current === id) return undefined;
    if (selected?.id === id) return undefined;
    const listedAlert = alerts.find(alert => alert.id === id);
    if (listedAlert) {
      setSelected(listedAlert);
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
        alert.attackType, alert.attackTool, alert.title, alert.classification, alert.sourceIp, alert.targetIp,
        alert.hostname, alert.agentId
      ].some(value => String(value || "").toLowerCase().includes(normalizedQuery));
      return matchesSeverity && matchesStatus && matchesSource && matchesDate && matchesQuery;
    });
  }, [alerts, fromDateFilter, query, severityFilter, sourceFilter, statusFilter, toDateFilter]);

  const shown = useMemo(
    () => matchingAlerts.filter(alert => toolingFilter === "all" || getToolingStatus(alert) === toolingFilter),
    [matchingAlerts, toolingFilter]
  );

  const ALERTS_PER_PAGE = 100;
  const [visibleCount, setVisibleCount] = useState(ALERTS_PER_PAGE);
  useEffect(() => { setVisibleCount(ALERTS_PER_PAGE); }, [query, severityFilter, statusFilter, sourceFilter, toolingFilter, fromDateFilter, toDateFilter, includeSynthetic]);
  const pagedShown = useMemo(() => shown.slice(0, visibleCount), [shown, visibleCount]);
  const canLoadMore = shown.length > visibleCount || hasMoreBatches;
  const handleLoadMore = async () => {
    if (shown.length > visibleCount) {
      setVisibleCount((c) => c + ALERTS_PER_PAGE);
      return;
    }
    if (hasMoreBatches) {
      await loadMoreBatch();
      setVisibleCount((c) => c + ALERTS_PER_PAGE);
    }
  };

  const toolingCounts = useMemo(() => {
    const counts = { named: 0, client: 0, behavior: 0 };
    for (const alert of alerts) {
      counts[getToolingStatus(alert)] += 1;
    }
    return counts;
  }, [alerts]);
  const counts = useMemo(() => ({
    unknownSource: alerts.filter(alert => !alert.hasSourceIp).length,
    identifiedSource: alerts.filter(alert => alert.hasSourceIp).length
  }), [alerts]);
  const statusCounts = useMemo(() => Object.fromEntries([
    ["all", alerts.length],
    ...STATUSES.filter(status => status !== "all").map(status => [
      status,
      alerts.filter(alert => alert.status === status).length
    ])
  ]), [alerts]);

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
    const normalize = value => String(value || "").trim().toLowerCase();
    return alerts.flatMap(candidate => {
      if (candidate.id === selected.id) return [];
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
  }, [alerts, selected]);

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

  async function updateSelectedStatuses(status) {
    const ids = [...selectedAlertIds];
    if (!ids.length) return;
    setSavingBulkStatus(true);
    setUpdatingError("");
    try {
      const results = await Promise.allSettled(ids.map(id => api.setAlertStatus(id, status)));
      const updatedIds = new Set(
        results.flatMap((result, index) => result.status === "fulfilled" ? [ids[index]] : [])
      );
      if (updatedIds.size) {
        setAlerts(previous => previous.map(alert => (
          updatedIds.has(alert.id) ? { ...alert, status } : alert
        )));
        setSelectedAlertIds(previous => new Set([...previous].filter(id => !updatedIds.has(id))));
      }

      const failedCount = results.length - updatedIds.size;
      if (failedCount) {
        const firstFailure = results.find(result => result.status === "rejected")?.reason;
        const message = `${updatedIds.size} alert${updatedIds.size === 1 ? "" : "s"} updated; ${failedCount} could not be updated${firstFailure instanceof Error ? `: ${firstFailure.message}` : "."}`;
        setUpdatingError(message);
        toast(message, { severity: "error" });
      } else {
        toast(`${updatedIds.size} alert${updatedIds.size === 1 ? "" : "s"} marked ${status}.`, { severity: "success" });
      }
    } finally {
      setSavingBulkStatus(false);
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
      `Alert #${alert.id} · ${alert.severity} · ${alert.title} · host ${alert.hostname || "not recorded"} · source IP ${alert.sourceIp || "not recorded"} · target IP ${alert.targetIp || "not recorded"} · rule ${alert.ruleId || "not recorded"} · ATT&CK ${alert.mitreTechnique || "not mapped"} · first seen ${alert.firstSeen || "not recorded"} · last seen ${alert.lastSeen || alert.time || "not recorded"} · ${alert.occurrenceCount} firings`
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
    const cols = ["id", "occurrenceCount", "firstSeen", "lastSeen", "attackType", "attackTool", "title", "classification", "attacker", "target", "targetIp", "severity", "status", "time"];
    const esc = value => `"${String(value ?? "").replace(/"/g, '""')}"`;
    const csv = [cols.join(","), ...shown.map(alert => cols.map(column => esc(alert[column])).join(","))].join("\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url; link.download = `alerts-${sourceFilter}-${severityFilter}-${new Date().toISOString().slice(0, 10)}.csv`; link.click();
    URL.revokeObjectURL(url);
  }

  const phoneFilters = usePhoneFilters();
  const activeFilterCount = [
    sourceFilter !== "all", agentFilter !== "all", severityFilter !== "all", toolingFilter !== "all",
    includeSynthetic, Boolean(fromDateFilter), Boolean(toDateFilter)
  ].filter(Boolean).length;
  const sourceTabs = (
    <Tabs
      value={sourceFilter}
      onChange={(_, value) => setFilter("source", value)}
      variant="scrollable"
      allowScrollButtonsMobile
      sx={{ mb: 1.5, borderBottom: `1px solid ${colors.panelBorder}` }}
    >
      <Tab value="all" label={`All alerts (${countLabel(alerts.length)})`} />
      <Tab value="unknown" label={`Unknown source (${countLabel(counts.unknownSource)})`} />
      <Tab value="identified" label={`Identified source (${countLabel(counts.identifiedSource)})`} />
    </Tabs>
  );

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

      <Paper sx={{ p: { xs: 1.5, sm: 2.2 }, borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Tabs
          value={statusFilter}
          onChange={(_, value) => setFilter("status", value)}
          variant="scrollable"
          allowScrollButtonsMobile
          sx={{ mb: 1, borderBottom: `1px solid ${colors.panelBorder}` }}
        >
          {STATUSES.map(status => (
            <Tab
              key={status}
              value={status}
              label={`${status === "all" ? "All statuses" : status[0].toUpperCase() + status.slice(1)} (${countLabel(statusCounts[status])})`}
            />
          ))}
        </Tabs>
        {!phoneFilters && sourceTabs}
        {selectedForCase.length > 0 && (
          <Stack
            direction={{ xs: "column", sm: "row" }}
            gap={1}
            alignItems={{ sm: "center" }}
            justifyContent="space-between"
            sx={{ mb: 1.5, p: 1.2, borderRadius: "10px", bgcolor: "rgba(var(--accent-rgb),0.07)", border: `1px solid ${colors.panelBorder}` }}
          >
            <Typography sx={{ fontSize: 12, color: colors.textDim }}>
              {selectedForCase.length}/{MAX_CASE_ALERTS} unlinked alerts selected
            </Typography>
            <Stack direction={{ xs: "column", sm: "row" }} flexWrap="wrap" gap={1}>
              <Button size="small" disabled={savingBulkStatus} onClick={() => updateSelectedStatuses("acknowledged")}>
                Acknowledge
              </Button>
              <Button size="small" disabled={savingBulkStatus} onClick={() => updateSelectedStatuses("investigating")}>
                Mark investigating
              </Button>
              <Button size="small" disabled={savingBulkStatus} onClick={() => updateSelectedStatuses("closed")}>
                Close selected
              </Button>
              <Button size="small" onClick={() => setSelectedAlertIds(new Set())}>Clear selection</Button>
              <Button size="small" variant="contained" disabled={savingBulkStatus} onClick={openCreateCaseDialog}>
                Create case from alerts
              </Button>
            </Stack>
          </Stack>
        )}
        <Stack direction={{ xs: "column", lg: "row" }} gap={1} alignItems={{ lg: "center" }} justifyContent="space-between" sx={{ mb: 1.5 }}>
          <CollapsibleFilters activeCount={activeFilterCount}>
          {phoneFilters && sourceTabs}
          <Stack direction="row" gap={1} rowGap={1.5} flexWrap="wrap" sx={{ "& > .MuiTextField-root": { flex: { xs: "1 1 145px", md: "none" } } }}>
            <TextField select size="small" label="Agent / host" value={agentFilter} onChange={event => setFilter("agent_id", event.target.value)} sx={{ minWidth: 185 }}>
              <MenuItem value="all">All agents</MenuItem>{agents.map(agent => <MenuItem key={agent.agent_id} value={agent.agent_id}>{agent.hostname}</MenuItem>)}
            </TextField>
            <TextField select size="small" label="Severity" value={severityFilter} onChange={event => setFilter("severity", event.target.value)} sx={{ minWidth: 145 }}>
              {SEVERITIES.map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value === "all" ? "All severities" : value === "critical" ? "High + critical" : value}</MenuItem>)}
            </TextField>
            <TextField select size="small" label="Tooling" value={toolingFilter} onChange={event => setFilter("tooling", event.target.value)} sx={{ minWidth: 175 }}>
              <MenuItem value="all">All attribution states</MenuItem>
              <MenuItem value="named">Named tool signature ({countLabel(toolingCounts.named)})</MenuItem>
              <MenuItem value="client">Client fingerprint only ({countLabel(toolingCounts.client)})</MenuItem>
              <MenuItem value="behavior">Behavior only ({countLabel(toolingCounts.behavior)})</MenuItem>
            </TextField>
            <FormControlLabel
              control={(
                <Switch
                  size="small"
                  checked={includeSynthetic}
                  onChange={event => setFilter("synthetic", event.target.checked ? "true" : "")}
                />
              )}
              label="Include test alerts"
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
          </CollapsibleFilters>
          <TextField
            size="small"
            value={query}
            onChange={event => setQuery(event.target.value)}
            placeholder="Search alert, host, IP, or rule"
            inputProps={{ "aria-label": "Search alerts" }}
            InputProps={{ startAdornment: <SearchIcon sx={{ color: colors.textFaint, mr: 1, fontSize: 18 }} /> }}
            sx={{ width: { xs: "100%", lg: 360 } }}
          />
        </Stack>

        <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ pb: 1.2 }}>
          <Typography sx={{ color: colors.textDim, fontSize: 12.5 }}>
            {alertsPending ? "Loading alerts…" : `Showing ${pagedShown.length} of ${shown.length} loaded alert records`}
          </Typography>
          {loading && <CircularProgress size={16} />}
        </Stack>

        {loading && alerts.length === 0
          ? <Box sx={{ py: 5, textAlign: "center" }}><CircularProgress size={24} /></Box>
          : pagedShown.length
            ? <Box sx={{ overflowX: "auto" }}><AlertsTable
                  data={pagedShown}
                  selectedIds={selectedAlertIds}
                  onToggleSelection={toggleAlertSelection}
                  onRowClick={alert => { setSelected(alert); setParams(previous => { const next = new URLSearchParams(previous); next.set("id", alert.id); return next; }); }}
                /></Box>
            : <Typography sx={{ py: 5, color: colors.textFaint, fontSize: 13, textAlign: "center" }}>
                {alerts.length
                  ? hasMoreBatches
                    ? "No loaded alert records match these filters yet. Load more to continue searching."
                    : "No alerts match these filters."
                  : "No detections have been recorded yet."}
              </Typography>}
        {canLoadMore && (
          <Stack direction="row" justifyContent="center" sx={{ pt: 1.5 }}>
            <Button
              variant="outlined"
              size="small"
              onClick={() => void handleLoadMore()}
              disabled={loadingMore}
              sx={{ textTransform: "none", borderColor: colors.border, color: colors.text }}
            >
              {loadingMore ? "Loading..." : shown.length > visibleCount ? "Show more alerts" : "Load more alerts"}
            </Button>
          </Stack>
        )}
      </Paper>

      <AlertDetailDrawer
        alert={selected}
        onOpenEventManagement={alert => navigate(`/event-management?alertId=${encodeURIComponent(alert.id)}`)}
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
        onClose={() => { closedAlertId.current = selected?.id ?? null; setSelected(null); setParams(previous => { const next = new URLSearchParams(previous); next.delete("id"); return next; }); }}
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
              {caseAlerts.length} {caseAlerts.length === 1 ? "alert" : "alerts"} will be linked in the same transaction with their host/IP, rule, ATT&CK mapping, and firing counts. If an alert was linked elsewhere meanwhile, the case will not be created.
            </InlineAlert>
            {caseAlerts.some(alert => alert.synthetic) && (
              <InlineAlert severity="warning">
                Test alerts are included. Keep them separate from real incident investigations.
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
