import { useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  Alert as InlineAlert,
  Box,
  Button,
  Chip,
  CircularProgress,
  MenuItem,
  Paper,
  Stack,
  TextField,
  Typography
} from "@mui/material";
import DownloadIcon from "@mui/icons-material/FileDownloadOutlined";
import RefreshIcon from "@mui/icons-material/RefreshOutlined";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import Layout from "../components/Layout.jsx";
import AlertsTable from "../components/AlertsTable.jsx";
import AlertDetailDrawer from "../components/AlertDetailDrawer.jsx";
import { api, detectionAgentApi } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { useToast } from "../context/Toast.jsx";
import { colors } from "../theme.js";

function toAlert(detection) {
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
    classification: `Rule #${detection.rule_id}`,
    ruleId: detection.rule_id,
    agentId: detection.agent_id,
    attacker: detection.source_ip || "Unknown",
    sourceIp: detection.source_ip || "",
    target: detection.hostname,
    hostname: detection.hostname,
    severity,
    level: detection.level,
    status: detection.status,
    source: detection.agent_id === "simulated-pc-06"
      ? "SIMULATION ONLY · Synthetic event"
      : "Backend detection rules",
    time: new Date(detection.ts).toISOString(),
    evidence: detection.log
  };
}

const STATUSES = ["all", "new", "acknowledged", "investigating", "closed"];
const SEVERITIES = ["all", "critical", "high", "medium", "low"];

export default function Alerts({ onOpenPalette }) {
  const [alerts, setAlerts] = useState([]);
  const [selected, setSelected] = useState(null);
  const [params, setParams] = useSearchParams();
  const [loading, setLoading] = useState(true);
  const [savingStatus, setSavingStatus] = useState(false);
  const [error, setError] = useState("");
  const [updatingError, setUpdatingError] = useState("");
  const severityFilter = params.get("severity") || "all";
  const statusFilter = params.get("status") || "all";
  const hostnameFilter = params.get("hostname") || "";
  const sourceIpFilter = params.get("source_ip") || "";
  const ruleFilter = params.get("rule_id") || "";
  const sinceFilter = params.get("since") || "";
  const untilFilter = params.get("until") || "";
  const originFilter = params.get("origin") || "all";
  const query = params.get("q") || "";
  const serverFilters = useMemo(() => {
    const severityLevels = {
      critical: { min_level: 12 },
      high: { min_level: 8, max_level: 11 },
      medium: { min_level: 5, max_level: 7 },
      low: { min_level: 0, max_level: 4 }
    };
    const filters = {
      limit: 1000,
      ...severityLevels[severityFilter]
    };
    if (statusFilter !== "all") filters.status = statusFilter;
    if (hostnameFilter.trim()) filters.hostname = hostnameFilter.trim();
    if (sourceIpFilter.trim()) filters.source_ip = sourceIpFilter.trim();
    if (/^\d+$/.test(ruleFilter)) filters.rule_id = ruleFilter;
    if (sinceFilter) filters.since = `${sinceFilter}T00:00:00Z`;
    if (untilFilter) filters.until = `${untilFilter}T23:59:59.999999Z`;
    if (originFilter === "simulation") filters.agent_id = "simulated-pc-06";
    if (originFilter === "live") filters.exclude_agent_id = "simulated-pc-06";
    return filters;
  }, [
    hostnameFilter,
    originFilter,
    ruleFilter,
    severityFilter,
    sinceFilter,
    sourceIpFilter,
    statusFilter,
    untilFilter
  ]);
  const { connected } = useLiveConnection();
  const toast = useToast();

  const load = useCallback(async (showLoading = true) => {
    if (showLoading) setLoading(true);
    setError("");
    try {
      const detections = await detectionAgentApi.alerts(serverFilters);
      setAlerts(detections.map(toAlert));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load detection alerts.");
    } finally {
      if (showLoading) setLoading(false);
    }
  }, [serverFilters]);

  useEffect(() => {
    load();
    const interval = setInterval(() => load(false), 5000);
    return () => clearInterval(interval);
  }, [load]);

  useEffect(() => {
    const id = params.get("id");
    if (id && alerts.length) setSelected(alerts.find(alert => alert.id === id) || null);
  }, [params, alerts]);

  const shown = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    return alerts.filter(alert => {
      const matchesStatus = statusFilter === "all" || alert.status === statusFilter;
      const matchesSeverity = severityFilter === "all"
        || alert.severity === severityFilter;
      const matchesQuery = !normalizedQuery || [
        alert.title, alert.classification, alert.sourceIp, alert.hostname, alert.agentId,
        alert.evidence, alert.ruleId
      ].some(value => String(value || "").toLowerCase().includes(normalizedQuery));
      return matchesSeverity && matchesStatus && matchesQuery;
    });
  }, [alerts, query, severityFilter, statusFilter]);

  const relatedAlerts = useMemo(() => {
    if (!selected) return [];
    const selectedTime = new Date(selected.time).getTime();
    return alerts
      .filter(alert => {
        if (alert.id === selected.id || alert.hostname !== selected.hostname) return false;
        if (selected.sourceIp && alert.sourceIp !== selected.sourceIp) return false;
        return Math.abs(new Date(alert.time).getTime() - selectedTime) <= 30 * 60 * 1000;
      })
      .sort((left, right) => new Date(left.time) - new Date(right.time));
  }, [alerts, selected]);
  const hasHuntingFilters = Object.keys(serverFilters).some(key => key !== "limit")
    || query.trim().length > 0;

  const counts = useMemo(() => ({
    open: alerts.filter(alert => alert.status !== "closed").length,
    critical: alerts.filter(alert => alert.severity === "critical" && alert.status !== "closed").length,
    investigating: alerts.filter(alert => alert.status === "investigating").length,
    closed: alerts.filter(alert => alert.status === "closed").length
  }), [alerts]);

  function setFilter(key, value) {
    const next = new URLSearchParams(params);
    if (!value || value === "all") next.delete(key);
    else next.set(key, value);
    setParams(next);
  }

  function clearFilters() {
    const next = new URLSearchParams();
    if (params.get("id")) next.set("id", params.get("id"));
    setParams(next);
  }

  async function updateStatus(id, status) {
    setSavingStatus(true);
    setUpdatingError("");
    try {
      await api.setAlertStatus(id, status);
      setAlerts(previous => previous.map(alert => alert.id === String(id) ? { ...alert, status } : alert));
      setSelected(previous => previous?.id === String(id) ? { ...previous, status } : previous);
      toast(`Alert #${id} marked ${status}.`, { severity: "success" });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Could not update this alert.";
      setUpdatingError(message);
      toast("Alert status was not saved.", { severity: "error" });
    } finally {
      setSavingStatus(false);
    }
  }

  function exportCsv() {
    const cols = ["id", "title", "classification", "attacker", "sourceIp", "target", "severity", "status", "source", "time", "evidence"];
    const esc = value => {
      const text = String(value ?? "");
      const safeText = /^[\t\r ]*[=+\-@]/.test(text) ? `'${text}` : text;
      return `"${safeText.replace(/"/g, '""')}"`;
    };
    const csv = [cols.join(","), ...shown.map(alert => cols.map(column => esc(alert[column])).join(","))].join("\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `alerts-investigation-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function exportInvestigation() {
    const report = {
      generatedAt: new Date().toISOString(),
      filters: Object.fromEntries(params.entries()),
      resultCount: shown.length,
      alerts: shown.map(alert => ({
        ...alert,
        relatedAlertIds: alerts
          .filter(candidate => candidate.hostname === alert.hostname
            && candidate.sourceIp === alert.sourceIp
            && candidate.id !== alert.id
            && Math.abs(new Date(candidate.time) - new Date(alert.time)) <= 30 * 60 * 1000)
          .map(candidate => candidate.id)
      }))
    };
    const url = URL.createObjectURL(new Blob(
      [JSON.stringify(report, null, 2)],
      { type: "application/json;charset=utf-8" }
    ));
    const link = document.createElement("a");
    link.href = url;
    link.download = `alert-investigation-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <Layout title="Alert triage" subtitle="Review the latest 100 detections, investigate evidence, and record analyst disposition"
      connected={connected} onOpenPalette={onOpenPalette}
      topRight={(
        <Stack direction="row" gap={0.8} alignItems="center">
          <Button size="small" onClick={() => load()} startIcon={<RefreshIcon />} disabled={loading}>Refresh</Button>
          <Button size="small" variant="outlined" startIcon={<DownloadIcon />} onClick={exportCsv} disabled={!shown.length}>Export</Button>
          <Button size="small" variant="outlined" startIcon={<DownloadIcon />} onClick={exportInvestigation} disabled={!shown.length}>Investigation JSON</Button>
        </Stack>
      )}
    >
      {error && <InlineAlert severity="error" sx={{ mb: 2 }}>{error}</InlineAlert>}
      {updatingError && <InlineAlert severity="error" onClose={() => setUpdatingError("")} sx={{ mb: 2 }}>{updatingError}</InlineAlert>}

      <Box sx={{ display: "grid", gridTemplateColumns: { xs: "repeat(2, minmax(0, 1fr))", md: "repeat(4, minmax(0, 1fr))" }, gap: 1.2, mb: 2 }}>
        <QueueMetric label="Open alerts" value={counts.open} color={colors.accent} />
        <QueueMetric label="Open critical" value={counts.critical} color={colors.crit} />
        <QueueMetric label="Investigating" value={counts.investigating} color={colors.warn} />
        <QueueMetric label="Closed" value={counts.closed} color={colors.textDim} />
      </Box>

      <Paper sx={{ p: { xs: 1.5, sm: 2.2 }, borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Stack gap={1.2} sx={{ mb: 1.5 }}>
          <Stack direction="row" gap={1} flexWrap="wrap">
            <TextField select size="small" label="Severity" value={severityFilter} onChange={event => setFilter("severity", event.target.value)} sx={{ minWidth: 145 }}>
              {SEVERITIES.map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value === "all" ? "All severities" : value}</MenuItem>)}
            </TextField>
            <TextField select size="small" label="Status" value={statusFilter} onChange={event => setFilter("status", event.target.value)} sx={{ minWidth: 165 }}>
              {STATUSES.map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value === "all" ? "All statuses" : value}</MenuItem>)}
            </TextField>
            <TextField select size="small" label="Source" value={originFilter} onChange={event => setFilter("origin", event.target.value)} sx={{ minWidth: 155 }}>
              {["all", "live", "simulation"].map(value => <MenuItem key={value} value={value}>{value === "all" ? "All sources" : value === "live" ? "Live detections" : "Simulation only"}</MenuItem>)}
            </TextField>
            <TextField size="small" label="Host" value={hostnameFilter} onChange={event => setFilter("hostname", event.target.value)} inputProps={{ "aria-label": "Filter by host" }} sx={{ width: 150 }} />
            <TextField size="small" label="Source IP" value={sourceIpFilter} onChange={event => setFilter("source_ip", event.target.value)} inputProps={{ "aria-label": "Filter by source IP" }} sx={{ width: 150 }} />
            <TextField size="small" label="Rule ID" value={ruleFilter} onChange={event => setFilter("rule_id", event.target.value)} inputProps={{ "aria-label": "Filter by rule ID", inputMode: "numeric" }} sx={{ width: 120 }} />
            <TextField size="small" type="date" label="From" value={sinceFilter} onChange={event => setFilter("since", event.target.value)} InputLabelProps={{ shrink: true }} sx={{ width: 165 }} />
            <TextField size="small" type="date" label="To" value={untilFilter} onChange={event => setFilter("until", event.target.value)} InputLabelProps={{ shrink: true }} sx={{ width: 165 }} />
          </Stack>
          <Stack direction="row" gap={1} alignItems="center">
            <TextField
              size="small"
              value={query}
              onChange={event => setFilter("q", event.target.value)}
              placeholder="Search alert, host, IP, rule, or evidence"
              inputProps={{ "aria-label": "Search alerts" }}
              InputProps={{ startAdornment: <SearchIcon sx={{ color: colors.textFaint, mr: 1, fontSize: 18 }} /> }}
              sx={{ flex: 1, maxWidth: { lg: 480 } }}
            />
            <Button size="small" onClick={clearFilters} disabled={!hasHuntingFilters}>Clear filters</Button>
          </Stack>
        </Stack>

        <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ pb: 1.2 }}>
          <Typography sx={{ color: colors.textDim, fontSize: 12.5 }}>
            Showing {shown.length} of {alerts.length} matching detections · up to 1,000 results
          </Typography>
          {loading && <CircularProgress size={16} />}
        </Stack>

        {loading && alerts.length === 0
          ? <Box sx={{ py: 5, textAlign: "center" }}><CircularProgress size={24} /></Box>
          : shown.length
            ? <Box sx={{ overflowX: "auto" }}><AlertsTable data={shown} onRowClick={alert => { setSelected(alert); setParams(previous => { const next = new URLSearchParams(previous); next.set("id", alert.id); return next; }); }} /></Box>
            : <Typography sx={{ py: 5, color: colors.textFaint, fontSize: 13, textAlign: "center" }}>
                {alerts.length || hasHuntingFilters ? "No alerts match these filters." : "No backend detections have been recorded yet."}
              </Typography>}
      </Paper>

      <AlertDetailDrawer
        alert={selected}
        relatedAlerts={relatedAlerts}
        saving={savingStatus}
        onClose={() => { setSelected(null); setParams(previous => { const next = new URLSearchParams(previous); next.delete("id"); return next; }); }}
        onStatusChange={updateStatus}
      />
    </Layout>
  );
}

function QueueMetric({ label, value, color }) {
  return (
    <Paper sx={{ p: "13px 16px", borderRadius: "12px", minWidth: 0 }}>
      <Typography sx={{ fontSize: 10.5, color: colors.textFaint, textTransform: "uppercase", letterSpacing: ".07em", fontWeight: 700 }}>{label}</Typography>
      <Typography sx={{ mt: 0.35, fontSize: 24, lineHeight: 1.15, fontWeight: 800, color }}>{value}</Typography>
    </Paper>
  );
}
