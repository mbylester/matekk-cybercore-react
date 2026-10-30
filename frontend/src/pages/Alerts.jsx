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
import { groupDuplicateAlerts } from "../utils/selectors.js";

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
    classification: `Rule #${detection.rule_id} · ${detection.hostname}`,
    rule_id: detection.rule_id,
    hostname: detection.hostname,
    user_name: detection.user_name,
    attacker: detection.source_ip || "Unknown",
    sourceIp: detection.source_ip || "",
    target: detection.hostname,
    hostname: detection.hostname,
    severity,
    level: detection.level,
    status: detection.status,
    source: detection.synthetic ? "Synthetic test" : "Detection Agent",
    synthetic: detection.synthetic,
    event_id: detection.event_id,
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
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [savingStatus, setSavingStatus] = useState(false);
  const [error, setError] = useState("");
  const sev = params.get("severity") || "all";
  const synthetic = params.get("synthetic") === "true";
  const { connected } = useLive();

  const load = useCallback(async (showLoading = true) => {
    if (showLoading) setLoading(true);
    setError("");
    try {
      const detections = await detectionAgentApi.alerts(synthetic);
      setAlerts(detections.map(toAlert));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load detection alerts.");
    } finally {
      if (showLoading) setLoading(false);
    }
  }, [synthetic]);

  useEffect(() => {
    load();
    const interval = setInterval(() => load(false), 5000);
    return () => clearInterval(interval);
  }, [load]);

  useEffect(() => {
    const id = params.get("id");
    if (id && alerts.length) setSelected(alerts.find(alert => alert.id === id) || null);
  }, [params, alerts]);

  const shown = useMemo(() => alerts.filter(a =>
    sev === "all" || (sev === "critical" ? ["critical", "high"].includes(a.severity) : a.severity === sev)
  ), [alerts, sev]);
  const groupedShown = useMemo(() => groupDuplicateAlerts(shown), [shown]);

  function exportCsv() {
    const cols = ["id", "title", "classification", "attacker", "target", "severity", "status", "source", "event_id", "synthetic", "time"];
    const esc = v => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const csv = [cols.join(","), ...shown.map(a => cols.map(c => esc(a[c])).join(","))].join("\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `alerts-${statusFilter}-${severityFilter}-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <Layout title="Alert triage" subtitle="Review the latest 100 detections, investigate evidence, and record analyst disposition"
      connected={connected} onOpenPalette={onOpenPalette}
      topRight={<Stack direction="row" gap={1} alignItems="center"><Button size="small" onClick={() => load()} startIcon={<RefreshIcon />} disabled={loading}>Refresh</Button><Button size="small" variant="outlined" startIcon={<DownloadIcon />} onClick={exportCsv}>Export CSV</Button><Chip size="small" label={`${shown.length} of ${alerts.length} alerts`} sx={{ bgcolor: colors.panel, color: colors.textDim, border: `1px solid ${colors.panelBorder}` }} /></Stack>}
    >
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
      <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Stack direction="row" gap={0.8} flexWrap="wrap" sx={{ mb: 2 }}>
          {[
            { value: false, label: "Operational (non-synthetic)" },
            { value: true, label: "Synthetic tests" }
          ].map(filter => (
            <Chip
              key={String(filter.value)}
              size="small"
              label={filter.label}
              onClick={() => setParams(previous => {
                const next = new URLSearchParams(previous);
                if (filter.value) next.set("synthetic", "true");
                else next.delete("synthetic");
                return next;
              })}
              color={synthetic === filter.value ? "primary" : "default"}
              variant={synthetic === filter.value ? "filled" : "outlined"}
            />
          ))}
        </Stack>
        <Stack direction="row" gap={0.8} flexWrap="wrap" sx={{ mb: 2 }}>
          {["all", "critical", "medium", "low"].map(f => (
            <Chip key={f} size="small" label={f} onClick={() => setParams(previous => {
              const next = new URLSearchParams(previous);
              if (f === "all") next.delete("severity");
              else next.set("severity", f);
              return next;
            })}
              color={sev === f ? "primary" : "default"} variant={sev === f ? "filled" : "outlined"} sx={{ textTransform: "capitalize" }} />
          ))}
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
        <Stack direction={{ xs: "column", lg: "row" }} gap={1} alignItems={{ lg: "center" }} justifyContent="space-between" sx={{ mb: 1.5 }}>
          <Stack direction="row" gap={1} flexWrap="wrap">
            <TextField select size="small" label="Severity" value={severityFilter} onChange={event => setFilter("severity", event.target.value)} sx={{ minWidth: 145 }}>
              {SEVERITIES.map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value === "all" ? "All severities" : value === "critical" ? "High + critical" : value}</MenuItem>)}
            </TextField>
            <TextField select size="small" label="Status" value={statusFilter} onChange={event => setFilter("status", event.target.value)} sx={{ minWidth: 165 }}>
              {STATUSES.map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value === "all" ? "All statuses" : value}</MenuItem>)}
            </TextField>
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
            Showing {shown.length} of {alerts.length} latest backend detections
          </Typography>
          {loading && <CircularProgress size={16} />}
        </Stack>

        {loading && alerts.length === 0
          ? <CircularProgress size={22} />
          : groupedShown.length
            ? <AlertsTable data={groupedShown} onRowClick={setSelected} />
            : <Typography sx={{ color: colors.textFaint, fontSize: 13 }}>No detection alerts have been reported yet.</Typography>}
      </Paper>

      <AlertDetailDrawer
        alert={selected}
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
