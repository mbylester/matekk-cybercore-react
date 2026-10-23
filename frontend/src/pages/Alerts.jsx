import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useSearchParams } from "react-router-dom";
import {
  Alert as MuiAlert, Box, Button, Chip, Dialog, DialogActions, DialogContent,
  DialogTitle, FormControl, InputLabel, MenuItem, Paper, Select, Stack,
  Skeleton, TextField, Typography
} from "@mui/material";
import DownloadIcon from "@mui/icons-material/FileDownloadOutlined";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import Layout from "../components/Layout.jsx";
import AlertsTable from "../components/AlertsTable.jsx";
import AlertDetailDrawer from "../components/AlertDetailDrawer.jsx";
import DataSourceBadge from "../components/DataSourceBadge.jsx";
import { useLive } from "../context/LiveContext.jsx";
import { useAlerts } from "../hooks/useAlerts.js";
import { useCases } from "../hooks/useCases.js";
import { socApi } from "../services/socApi.js";
import { colors } from "../theme.js";
import { groupDuplicateAlerts } from "../utils/selectors.js";

const severities = ["all", "critical", "high", "medium", "low"];
const statuses = ["all", "new", "investigating", "closed"];
const timeRanges = ["all", "24h", "7d", "30d"];

export default function Alerts({ onOpenPalette }) {
  const { data: alerts, source, error, loading, setData } = useAlerts();
  const { data: cases, setData: setCases } = useCases();
  const [params, setParams] = useSearchParams();
  const [selected, setSelected] = useState(null);
  const [selectedIds, setSelectedIds] = useState([]);
  const [analysts, setAnalysts] = useState([]);
  const [assignTarget, setAssignTarget] = useState(null);
  const [assignee, setAssignee] = useState("");
  const [closeTarget, setCloseTarget] = useState(null);
  const [closeReason, setCloseReason] = useState("");
  const [pageSize, setPageSize] = useState(25);
  const [focusedId, setFocusedId] = useState(null);
  const [localError, setLocalError] = useState("");
  const [working, setWorking] = useState(false);
  const { connected, lastUpdate } = useLive();
  const navigate = useNavigate();

  const severity = params.get("severity") || "all";
  const status = params.get("status") || "all";
  const range = params.get("range") || "all";
  const search = params.get("q") || "";

  useEffect(() => {
    socApi.getAnalystNames().then(result => setAnalysts(result.data)).catch(error => setLocalError(error.message));
  }, []);

  useEffect(() => {
    if (!lastUpdate) return;
    setData(prev => prev.map(alert => alert.id === lastUpdate.alert.id ? { ...alert, ...lastUpdate.alert } : alert));
  }, [lastUpdate, setData]);

  useEffect(() => {
    const id = params.get("id");
    if (id && alerts.length) setSelected(alerts.find(alert => String(alert.id) === id) || null);
  }, [params, alerts]);

  const filteredAlerts = useMemo(() => {
    const query = search.trim().toLowerCase();
    const duration = range === "all" ? null : Number.parseInt(range, 10) * (range.endsWith("d") ? 24 : 1) * 60 * 60 * 1000;
    const cutoff = duration == null ? null : Date.now() - duration;
    return alerts.filter(alert => {
      const alertSeverity = String(alert.severity || "").toLowerCase();
      const alertStatus = String(alert.status || "").toLowerCase();
      const time = new Date(alert.time).getTime();
      return (severity === "all" || (severity === "critical" ? ["critical", "high"].includes(alertSeverity) : alertSeverity === severity))
        && (status === "all" || alertStatus === status)
        && (!cutoff || (Number.isFinite(time) && time >= cutoff))
        && (!query || [alert.id, alert.title, alert.classification, alert.attacker, alert.target, alert.status]
          .some(value => String(value || "").toLowerCase().includes(query)));
    });
  }, [alerts, range, search, severity, status]);

  const groups = useMemo(() => groupDuplicateAlerts(filteredAlerts), [filteredAlerts]);
  useEffect(() => {
    setSelectedIds(current => current.filter(id => groups.some(group => group.id === id)));
  }, [groups]);
  const selectedAlerts = useMemo(() => groups
    .filter(group => selectedIds.includes(group.id))
    .flatMap(group => group.events), [groups, selectedIds]);
  function updateFilter(key, value) {
    if (key === "q") {
      setParams(current => {
        const next = new URLSearchParams(current);
        if (value) next.set(key, value);
        else next.delete(key);
        next.delete("id");
        return next;
      }, { replace: true });
      return;
    }
    setParams(current => {
      const next = new URLSearchParams(current);
      if (!value || value === "all") next.delete(key);
      else next.set(key, value);
      next.delete("id");
      return next;
    });
    setSelected(null);
  }

  async function createLinkedCase(alert) {
    setWorking(true);
    try {
      const created = await socApi.createCase({
        title: `Investigate: ${alert.title}`,
        severity: alert.severity,
        alertIds: [String(alert.id)],
        evidence: {
          alertId: String(alert.id),
          title: alert.title,
          classification: alert.classification,
          attacker: alert.attacker,
          target: alert.target,
          time: alert.time
        }
      });
      setCases(current => [created, ...current.filter(item => item.id !== created.id)]);
      setSelected(null);
      navigate(`/cases?case=${encodeURIComponent(created.id)}`);
    } catch (caught) {
      setLocalError(`Could not create a linked case: ${caught.message}`);
    } finally {
      setWorking(false);
    }
  }

  function updateAlerts(patches) {
    setData(current => current.map(alert => patches[alert.id] ? { ...alert, ...patches[alert.id] } : alert));
  }

  async function persistStatus(target, nextStatus) {
    setWorking(true);
    try {
      const targets = target?.events || selectedAlerts;
      const patchById = {};
      for (const alert of targets) {
        const updated = await socApi.updateAlertStatus(alert.id, nextStatus);
        patchById[alert.id] = { ...updated, status: nextStatus };
      }
      updateAlerts(patchById);
      if (selected && patchById[selected.id]) setSelected(current => ({ ...current, ...patchById[current.id] }));
      setSelectedIds([]);
      setLocalError("");
    } catch (caught) {
      setLocalError(caught.message);
    } finally {
      setWorking(false);
    }
  }

  async function acknowledge(target) {
    await persistStatus(target, "investigating");
  }

  function requestStatus(target, nextStatus) {
    if (nextStatus === "closed") {
      setCloseTarget(target || { events: selectedAlerts });
      setCloseReason("");
      return;
    }
    void persistStatus(target, nextStatus);
  }

  async function confirmClose() {
    const reason = closeReason.trim();
    if (!reason || !closeTarget) return;
    setWorking(true);
    try {
      const patchById = {};
      for (const alert of closeTarget.events) {
        patchById[alert.id] = await socApi.closeAlert(alert.id, reason);
      }
      updateAlerts(patchById);
      if (selected && patchById[selected.id]) setSelected(current => ({ ...current, ...patchById[current.id] }));
      setSelectedIds([]);
      setCloseTarget(null);
      setLocalError("");
    } catch (caught) {
      setLocalError(caught.message);
    } finally {
      setWorking(false);
    }
  }

  async function confirmAssign() {
    if (!assignee || !assignTarget) return;
    setWorking(true);
    try {
      const patchById = {};
      for (const alert of assignTarget.events) patchById[alert.id] = await socApi.assignAlert(alert.id, assignee);
      updateAlerts(patchById);
      if (selected && patchById[selected.id]) setSelected(current => ({ ...current, ...patchById[current.id] }));
      setAssignTarget(null);
      setSelectedIds([]);
      setLocalError("");
    } catch (caught) {
      setLocalError(caught.message);
    } finally {
      setWorking(false);
    }
  }

  async function saveNotes(id, notes) {
    setWorking(true);
    try {
      const updated = await socApi.saveAlertNotes(id, notes);
      updateAlerts({ [id]: updated });
      setSelected(current => current?.id === id ? { ...current, ...updated } : current);
      setLocalError("");
    } catch (caught) { setLocalError(caught.message); }
    finally { setWorking(false); }
  }

  async function saveChecklist(id, checklist) {
    setWorking(true);
    try {
      const updated = await socApi.saveResponseChecklist(id, checklist);
      updateAlerts({ [id]: updated });
      setSelected(current => current?.id === id ? { ...current, ...updated } : current);
      setLocalError("");
    } catch (caught) { setLocalError(caught.message); }
    finally { setWorking(false); }
  }

  function exportCsv() {
    const columns = ["id", "title", "classification", "attacker", "target", "severity", "status", "time", "assignee"];
    const escape = value => `"${String(value ?? "").replace(/"/g, '""')}"`;
    const csv = [columns.join(","), ...filteredAlerts.map(alert => columns.map(key => escape(alert[key])).join(","))].join("\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `alerts-${severity}-${status}-${range}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  }

  useEffect(() => {
    function handleKeys(event) {
      if (event.target instanceof HTMLElement && ["INPUT", "TEXTAREA", "SELECT"].includes(event.target.tagName)) return;
      if (event.key === "Escape") { setSelected(null); return; }
      const currentIndex = groups.findIndex(group => group.id === focusedId);
      if (event.key.toLowerCase() === "j" || event.key.toLowerCase() === "k") {
        event.preventDefault();
        const delta = event.key.toLowerCase() === "j" ? 1 : -1;
        const next = Math.max(0, Math.min(groups.length - 1, currentIndex < 0 ? 0 : currentIndex + delta));
        setFocusedId(groups[next]?.id || null);
      } else if (event.key === "Enter" && focusedId) {
        const group = groups.find(item => item.id === focusedId);
        if (group) setSelected(group.alert);
      } else if (event.key.toLowerCase() === "a") {
        const group = groups.find(item => item.id === (focusedId || selected?.id));
        if (group) void acknowledge(group);
      }
    }
    window.addEventListener("keydown", handleKeys);
    return () => window.removeEventListener("keydown", handleKeys);
  }, [groups, focusedId, selected]);

  return (
    <Layout title="Alert Triage" subtitle="Investigate, assign, and track security events" connected={connected} onOpenPalette={onOpenPalette}
      topRight={<Stack direction="row" gap={1} alignItems="center"><DataSourceBadge type={source} /><Button size="small" variant="outlined" startIcon={<DownloadIcon />} onClick={exportCsv}>Export CSV</Button><Chip size="small" label={`${filteredAlerts.length} alerts`} sx={{ bgcolor: colors.panel, color: colors.textDim, border: `1px solid ${colors.panelBorder}` }} /></Stack>}>
      <MuiAlert severity="info" sx={{ mb: 2 }}>Demo environment: changes are processed by the local mock API and reset when the backend restarts. No external SIEM or response action is performed.</MuiAlert>
      {error && <MuiAlert severity="warning" sx={{ mb: 2 }}>Could not load alerts from the local API: {error} Showing sample alerts; updates are unavailable until the API reconnects.</MuiAlert>}
      {localError && <MuiAlert severity="error" sx={{ mb: 2 }}>{localError}</MuiAlert>}
      {loading && <Typography sx={{ color: colors.textFaint, mb: 1 }}>Loading alerts…</Typography>}

      <Paper sx={{ p: { xs: 1.5, sm: "18px 20px" }, borderRadius: "16px", mb: 2, background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Stack direction={{ xs: "column", lg: "row" }} gap={1.2} alignItems={{ lg: "center" }}>
          <TextField size="small" value={search} onChange={event => updateFilter("q", event.target.value)} placeholder="Search Alerts, IPs, Hosts…" aria-label="Search Alerts" InputProps={{ startAdornment: <SearchIcon sx={{ mr: 1, color: colors.textFaint }} /> }} sx={{ minWidth: { lg: 250 }, flex: 1 }} />
          <FilterSelect label="Severity" value={severity} values={severities} onChange={value => updateFilter("severity", value)} />
          <FilterSelect label="Status" value={status} values={statuses} onChange={value => updateFilter("status", value)} />
          <FilterSelect label="Time range" value={range} values={timeRanges} labels={{ all: "Any time", "24h": "Last 24 hours", "7d": "Last 7 days", "30d": "Last 30 days" }} onChange={value => updateFilter("range", value)} />
        </Stack>
      </Paper>

      {selectedIds.length > 0 && (
        <Paper sx={{ p: 1.2, mb: 1.5, borderColor: colors.accent }}>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
            <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{selectedIds.length} groups selected</Typography>
            <Button size="small" disabled={working} onClick={() => void acknowledge(null)}>Acknowledge</Button>
            <Button size="small" disabled={working} onClick={() => { setAssignTarget({ events: selectedAlerts }); setAssignee(""); }}>Assign to…</Button>
            <FormControl size="small" sx={{ minWidth: 165 }}><InputLabel>Change status</InputLabel><Select label="Change status" defaultValue="" disabled={working} onChange={event => requestStatus(null, event.target.value)}><MenuItem value="new">New</MenuItem><MenuItem value="investigating">Investigating</MenuItem><MenuItem value="closed">Closed (reason required)</MenuItem></Select></FormControl>
            <Button size="small" disabled={working} color="inherit" onClick={() => setSelectedIds([])}>Clear selection</Button>
          </Stack>
        </Paper>
      )}

      <Paper sx={{ p: { xs: 1, sm: "18px 20px" }, borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        {loading ? <Skeleton variant="rounded" height={280} />
          : filteredAlerts.length
          ? <AlertsTable data={groups} onRowClick={setSelected} selectedIds={selectedIds} onSelectionChange={setSelectedIds}
            onAcknowledge={acknowledge} onAssign={group => { setAssignTarget(group); setAssignee(group.alert.assignee || ""); }}
            onStatusChange={requestStatus} pageSize={pageSize} onPageSizeChange={setPageSize} onFocusedRow={setFocusedId} focusedId={focusedId} />
          : <Box sx={{ py: 7, textAlign: "center" }}><Typography sx={{ fontWeight: 700, mb: 0.5 }}>No alerts match these filters</Typography><Typography sx={{ color: colors.textFaint, fontSize: 13 }}>Try a different search or clear a filter.</Typography></Box>}
      </Paper>

      <AlertDetailDrawer alert={selected} alerts={alerts} relatedCases={cases.filter(item => (item.alertIds || []).map(String).includes(String(selected?.id)))} source={source} onClose={() => setSelected(null)} onSelectRelated={setSelected}
        onOpenCase={item => { setSelected(null); navigate(`/cases?case=${encodeURIComponent(item.id)}`); }}
        onCreateCase={createLinkedCase} onStatusChange={statusValue => requestStatus({ events: [selected] }, statusValue)}
        onCloseRequest={alert => requestStatus({ events: [alert] }, "closed")}
        onAssign={alert => { setAssignTarget({ events: [alert] }); setAssignee(alert.assignee || ""); }} onSaveNotes={saveNotes} onSaveChecklist={saveChecklist} />

      <Dialog open={!!assignTarget} onClose={() => setAssignTarget(null)} fullWidth maxWidth="xs">
        <DialogTitle>Assign alert <DataSourceBadge type="demo" /></DialogTitle>
        <DialogContent><Typography sx={{ color: colors.textFaint, fontSize: 12, mb: 1 }}>Assignment is simulated in the local API and resets when the backend restarts.</Typography>
          <FormControl fullWidth size="small"><InputLabel>Analyst</InputLabel><Select label="Analyst" value={assignee} onChange={event => setAssignee(event.target.value)}>{analysts.map(name => <MenuItem key={name} value={name}>{name}</MenuItem>)}</Select></FormControl>
        </DialogContent>
        <DialogActions><Button onClick={() => setAssignTarget(null)}>Cancel</Button><Button disabled={!assignee || working} onClick={() => void confirmAssign()}>Assign</Button></DialogActions>
      </Dialog>

      <Dialog open={!!closeTarget} onClose={() => setCloseTarget(null)} fullWidth maxWidth="sm">
        <DialogTitle>Close alert — reason required</DialogTitle>
        <DialogContent><Typography sx={{ color: colors.textFaint, fontSize: 12, mb: 1 }}>This close reason is stored in the local mock API and resets when the backend restarts.</Typography>
          <TextField autoFocus fullWidth multiline minRows={3} label="Close reason" value={closeReason} onChange={event => setCloseReason(event.target.value)} />
        </DialogContent>
        <DialogActions><Button onClick={() => setCloseTarget(null)}>Cancel</Button><Button color="error" disabled={!closeReason.trim()} onClick={() => void confirmClose()}>Close alert</Button></DialogActions>
      </Dialog>
    </Layout>
  );
}

function FilterSelect({ label, value, values, labels = {}, onChange }) {
  return <FormControl size="small" sx={{ minWidth: label === "Time range" ? 150 : 125 }}>
    <InputLabel>{label}</InputLabel>
    <Select label={label} value={value} onChange={event => onChange(event.target.value)}>
      {values.map(option => <MenuItem key={option} value={option}>{labels[option] || (option === "all" ? `All ${label.toLowerCase()}` : option[0].toUpperCase() + option.slice(1))}</MenuItem>)}
    </Select>
  </FormControl>;
}
