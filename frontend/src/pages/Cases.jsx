import { useEffect, useMemo, useRef, useState } from "react";
import { Grid, Chip, Drawer, Box, Typography, Button, Stack, TextField, MenuItem, Dialog, DialogTitle, DialogContent, DialogActions, Checkbox, IconButton, Divider } from "@mui/material";
import AddIcon from "@mui/icons-material/AddRounded";
import DownloadIcon from "@mui/icons-material/DownloadRounded";
import DeleteIcon from "@mui/icons-material/DeleteOutlineRounded";
import LinkIcon from "@mui/icons-material/LinkRounded";
import AttachFileIcon from "@mui/icons-material/AttachFileRounded";
import CasesIcon from "@mui/icons-material/FolderOpenOutlined";
import CriticalIcon from "@mui/icons-material/WarningAmberOutlined";
import ActiveIcon from "@mui/icons-material/ManageSearchRounded";
import ClosedIcon from "@mui/icons-material/TaskAltRounded";
import Layout from "../components/Layout.jsx";
import CasesTable from "../components/CasesTable.jsx";
import StatCard from "../components/StatCard.jsx";
import Panel from "../components/Panel.jsx";
import { api } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";
import { severityColor, statusColor } from "../lib/badges.js";
import { useToast } from "../context/Toast.jsx";

const OWNERS = ["Tier 1 Analyst", "Tier 2 Analyst", "Threat Hunter", "Incident Responder"];

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, character => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "\"": "&quot;",
    "'": "&#39;"
  })[character]);
}

function reportDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? escapeHtml(value) : escapeHtml(date.toLocaleString());
}

export default function Cases({ onOpenPalette }) {
  const [cases, setCases] = useState([]);
  const [selected, setSelected] = useState(null);
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [createOpen, setCreateOpen] = useState(false);
  const [draft, setDraft] = useState({ title: "", summary: "", severity: "medium", owner: "Tier 1 Analyst" });
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);
  const [alerts, setAlerts] = useState([]);
  const [taskDraft, setTaskDraft] = useState({ title: "", assignee: "", dueDate: "" });
  const [alertToLink, setAlertToLink] = useState("");
  const attachmentInput = useRef(null);
  const { connected } = useLiveConnection();
  const toast = useToast();
  const [severityFilter, setSeverityFilter] = useState("all");

  const loadCases = () => api.cases().then(setCases).catch(() => {
    toast("Could not load cases", { severity: "error" });
  });

  useEffect(() => { loadCases(); }, []);

  useEffect(() => {
    api.alerts().then(setAlerts).catch(() => {
      toast("Could not load alerts for case linking", { severity: "error" });
    });
  }, []);

  useEffect(() => {
    if (!selected?.id) return;
    api.case(selected.id)
      .then(setSelected)
      .catch(() => toast("Could not load case details", { severity: "error" }));
  }, [selected?.id]);

  const filtered = useMemo(() => cases.filter(item => {
    const searchable = `${item.id} ${item.title} ${item.owner}`.toLowerCase();
    return (statusFilter === "all" || item.status === statusFilter)
      && (severityFilter === "all" || item.severity === severityFilter)
      && searchable.includes(query.trim().toLowerCase());
  }), [cases, query, severityFilter, statusFilter]);

  async function updateSelected(changes) {
    if (!selected || saving) return;
    setSaving(true);
    try {
      const updated = changes.note
        ? await api.addCaseNote(selected.id, { author: "Analyst", body: changes.note })
        : await api.updateCase(selected.id, changes);
      setCases(prev => prev.map(item => item.id === updated.id ? updated : item));
      setSelected(updated);
      if (changes.note) setNote("");
      toast(changes.note ? "Case note added" : "Case updated");
    } catch {
      toast("Could not update case", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function refreshSelected() {
    if (!selected) return;
    const updated = await api.case(selected.id);
    setSelected(updated);
    setCases(prev => prev.map(item => item.id === updated.id ? updated : item));
  }

  async function addTask() {
    if (!selected || !taskDraft.title.trim() || saving) return;
    setSaving(true);
    try {
      await api.createCaseTask(selected.id, { ...taskDraft, title: taskDraft.title.trim() });
      await refreshSelected();
      setTaskDraft({ title: "", assignee: "", dueDate: "" });
      toast("Investigation task added");
    } catch {
      toast("Could not add task", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function toggleTask(task) {
    if (!selected || saving) return;
    setSaving(true);
    try {
      await api.updateCaseTask(selected.id, task.id, { completed: !task.completed });
      await refreshSelected();
    } catch {
      toast("Could not update task", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function removeTask(task) {
    if (!selected || saving) return;
    setSaving(true);
    try {
      await api.deleteCaseTask(selected.id, task.id);
      await refreshSelected();
      toast("Task removed");
    } catch {
      toast("Could not remove task", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function linkSelectedAlert() {
    if (!selected || !alertToLink || saving) return;
    setSaving(true);
    try {
      const updated = await api.linkAlertToCase(selected.id, alertToLink);
      setSelected(updated);
      setCases(prev => prev.map(item => item.id === updated.id ? updated : item));
      setAlertToLink("");
      toast(`Alert #${alertToLink} linked`);
    } catch {
      toast("Could not link alert", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function unlinkSelectedAlert(alertId) {
    if (!selected || saving) return;
    setSaving(true);
    try {
      await api.unlinkAlertFromCase(selected.id, alertId);
      await refreshSelected();
      toast(`Alert #${alertId} unlinked`);
    } catch {
      toast("Could not unlink alert", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function uploadEvidence(event) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!selected || !file || saving) return;
    if (file.size > 10 * 1024 * 1024) {
      toast("Evidence files must be 10 MB or smaller", { severity: "error" });
      return;
    }
    setSaving(true);
    try {
      const updated = await api.uploadCaseAttachment(selected.id, file);
      setSelected(updated);
      setCases(prev => prev.map(item => item.id === updated.id ? updated : item));
      toast("Evidence uploaded");
    } catch {
      toast("Could not upload evidence. Check the file type and try again.", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function removeEvidence(attachment) {
    if (!selected || saving) return;
    setSaving(true);
    try {
      await api.deleteCaseAttachment(selected.id, attachment.id);
      await refreshSelected();
      toast("Evidence removed");
    } catch {
      toast("Could not remove evidence", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function createCase() {
    if (!draft.title.trim() || saving) return;
    setSaving(true);
    try {
      const created = await api.createCase({
        ...draft,
        title: draft.title.trim(),
        summary: draft.summary.trim() || draft.title.trim()
      });
      setCases(prev => [created, ...prev]);
      setSelected(created);
      setCreateOpen(false);
      setDraft({ title: "", summary: "", severity: "medium", owner: "Tier 1 Analyst" });
      toast(`${created.id} created`);
    } catch {
      toast("Could not create case", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  function exportCaseReport() {
    if (!selected) return;
    const linkedAlerts = (selected.linkedAlertIds || []).map(id => alerts.find(alert => alert.id === id) || { id });
    const rows = (items, emptyMessage, renderRow) => items.length
      ? items.map(renderRow).join("")
      : `<tr><td colspan="4" class="empty">${escapeHtml(emptyMessage)}</td></tr>`;
    const report = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(selected.id)} - ${escapeHtml(selected.title)}</title>
  <style>
    :root { color-scheme: light; font-family: "Segoe UI", Arial, sans-serif; color: #172334; }
    body { max-width: 980px; margin: 36px auto; padding: 0 24px 48px; line-height: 1.5; }
    header { border-bottom: 3px solid #087f8c; padding-bottom: 18px; margin-bottom: 26px; }
    h1 { margin: 0 0 8px; font-size: 28px; }
    h2 { font-size: 17px; margin: 28px 0 10px; border-bottom: 1px solid #d3deeb; padding-bottom: 6px; }
    .meta { display: flex; flex-wrap: wrap; gap: 8px 24px; color: #44607c; font-size: 13px; }
    .summary { white-space: pre-wrap; background: #f4f8fc; border: 1px solid #d3deeb; border-radius: 8px; padding: 14px; }
    table { border-collapse: collapse; width: 100%; font-size: 13px; }
    th, td { text-align: left; vertical-align: top; border-bottom: 1px solid #e1e8f0; padding: 9px 8px; }
    th { color: #44607c; font-size: 11px; text-transform: uppercase; letter-spacing: .04em; }
    .empty { color: #6f86a0; text-align: center; padding: 16px; }
    .badge { display: inline-block; border: 1px solid #c5d2df; border-radius: 12px; padding: 1px 8px; text-transform: capitalize; }
    footer { margin-top: 36px; color: #6f86a0; font-size: 11px; }
    @media print { body { margin: 0; padding: 0; } @page { margin: 18mm; } }
  </style>
</head>
<body>
  <header>
    <h1>${escapeHtml(selected.title)}</h1>
    <div class="meta">
      <span><strong>Case:</strong> ${escapeHtml(selected.id)}</span>
      <span><strong>Status:</strong> ${escapeHtml(selected.status)}</span>
      <span><strong>Severity:</strong> ${escapeHtml(selected.severity)}</span>
      <span><strong>Owner:</strong> ${escapeHtml(selected.owner)}</span>
      <span><strong>Opened:</strong> ${escapeHtml(selected.opened)}</span>
      <span><strong>Generated:</strong> ${reportDate(new Date().toISOString())}</span>
    </div>
  </header>
  <h2>Case summary</h2>
  <div class="summary">${escapeHtml(selected.summary || selected.title)}</div>
  <h2>Linked alerts (${linkedAlerts.length})</h2>
  <table><thead><tr><th>ID</th><th>Alert</th><th>Severity</th><th>Status</th></tr></thead><tbody>
    ${rows(linkedAlerts, "No alerts linked.", alert => `<tr><td>#${escapeHtml(alert.id)}</td><td>${escapeHtml(alert.title || "Alert details unavailable")}</td><td>${escapeHtml(alert.severity || "—")}</td><td>${escapeHtml(alert.status || "—")}</td></tr>`)}
  </tbody></table>
  <h2>Investigation tasks (${(selected.tasks || []).length})</h2>
  <table><thead><tr><th>Task</th><th>Status</th><th>Assignee</th><th>Due date</th></tr></thead><tbody>
    ${rows(selected.tasks || [], "No investigation tasks.", task => `<tr><td>${escapeHtml(task.title)}</td><td>${task.completed ? "Complete" : "Open"}</td><td>${escapeHtml(task.assignee || "Unassigned")}</td><td>${escapeHtml(task.dueDate || "—")}</td></tr>`)}
  </tbody></table>
  <h2>Investigation notes (${(selected.notes || []).length})</h2>
  <table><thead><tr><th>Note</th><th>Author</th><th>Created</th></tr></thead><tbody>
    ${rows(selected.notes || [], "No investigation notes.", item => `<tr><td>${escapeHtml(item.body ?? item.text)}</td><td>${escapeHtml(item.author)}</td><td>${reportDate(item.created ?? item.createdAt)}</td></tr>`)}
  </tbody></table>
  <h2>Evidence (${(selected.attachments || []).length})</h2>
  <table><thead><tr><th>File</th><th>Type</th><th>Size</th><th>Uploaded</th></tr></thead><tbody>
    ${rows(selected.attachments || [], "No evidence attached.", item => `<tr><td>${escapeHtml(item.name)}</td><td>${escapeHtml(item.mime || "Unknown")}</td><td>${(Number(item.size || 0) / 1024).toFixed(1)} KB</td><td>${reportDate(item.created)}</td></tr>`)}
  </tbody></table>
  <h2>Activity timeline (${(selected.activity || []).length})</h2>
  <table><thead><tr><th>Event</th><th>Details</th><th>Actor</th><th>Time</th></tr></thead><tbody>
    ${rows(selected.activity || [], "No activity recorded.", event => `<tr><td>${escapeHtml(event.action)}</td><td>${escapeHtml(event.details)}</td><td>${escapeHtml(event.actor)}</td><td>${reportDate(event.created)}</td></tr>`)}
  </tbody></table>
  <footer>Generated by MATEKK CYBERCORE. Evidence files are not embedded in this report; download them from the case Evidence section.</footer>
</body>
</html>`;
    const url = URL.createObjectURL(new Blob([report], { type: "text/html;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `${selected.id}-investigation-report.html`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast("Investigation report downloaded");
  }

  const openCases = cases.filter(item => item.status !== "closed");
  const criticalCases = openCases.filter(item => item.severity === "critical" || item.severity === "high");
  const investigating = cases.filter(item => item.status === "investigating");
  const closedCases = cases.filter(item => item.status === "closed");

  return (
    <Layout title="Cases" subtitle="Incident case management — mirrors an IRIS-style workflow"
      connected={connected} onOpenPalette={onOpenPalette}
      topRight={<Button size="small" variant="contained" startIcon={<AddIcon />} onClick={() => setCreateOpen(true)}>New case</Button>}
    >
      <Grid container spacing={1.5} sx={{ mb: 2.5 }}>
        <Grid item xs={6} md={3}><StatCard label="Open cases" value={openCases.length} hint="active response queue" icon={<CasesIcon sx={{ fontSize: 16 }} />} tone={colors.accent} /></Grid>
        <Grid item xs={6} md={3}><StatCard label="High priority" value={criticalCases.length} hint="critical and high severity" icon={<CriticalIcon sx={{ fontSize: 16 }} />} tone={colors.crit} /></Grid>
        <Grid item xs={6} md={3}><StatCard label="Investigating" value={investigating.length} hint="actively being worked" icon={<ActiveIcon sx={{ fontSize: 16 }} />} tone={colors.warn} /></Grid>
        <Grid item xs={6} md={3}><StatCard label="Resolved" value={closedCases.length} hint="closed cases" icon={<ClosedIcon sx={{ fontSize: 16 }} />} tone={colors.ok} /></Grid>
      </Grid>
      <Panel title="Case Queue" meta={`${filtered.length} of ${cases.length} cases`}>
        <Stack direction={{ xs: "column", md: "row" }} gap={1.2} sx={{ mb: 1.5 }}>
          <TextField size="small" value={query} onChange={event => setQuery(event.target.value)} placeholder="Search case, title or owner" inputProps={{ "aria-label": "Search cases" }} sx={{ flex: 1 }} />
          <TextField select size="small" label="Status" value={statusFilter} onChange={event => setStatusFilter(event.target.value)} sx={{ minWidth: { xs: "100%", md: 180 } }}>
            {["all", "open", "investigating", "closed"].map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value === "all" ? "All statuses" : value}</MenuItem>)}
          </TextField>
          <TextField select size="small" label="Severity" value={severityFilter} onChange={event => setSeverityFilter(event.target.value)} sx={{ minWidth: { xs: "100%", md: 160 } }}>
            {["all", "critical", "high", "medium", "low"].map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value === "all" ? "All severities" : value}</MenuItem>)}
          </TextField>
        </Stack>
        <Box sx={{ overflowX: "auto" }}><Box sx={{ minWidth: 600 }}><CasesTable data={filtered} onRowClick={setSelected} /></Box></Box>
        {!filtered.length && <Typography sx={{ py: 2, fontSize: 13, textAlign: "center", color: colors.textFaint }}>No cases match the current filters.</Typography>}
      </Panel>

      <Drawer anchor="right" open={!!selected} onClose={() => setSelected(null)}
        PaperProps={{ sx: { width: { xs: "100vw", sm: 420 }, bgcolor: colors.bgSoft, borderLeft: `1px solid ${colors.panelBorder}`, p: "26px" } }}>
        {selected && (
          <>
            <Stack direction="row" alignItems="flex-start" justifyContent="space-between" gap={1} sx={{ mb: 2 }}>
              <Box sx={{ minWidth: 0 }}>
                <Typography sx={{ fontSize: 11, letterSpacing: "0.1em", color: colors.textFaint, fontWeight: 700, mb: 0.5 }}>CASE {selected.id}</Typography>
                <Typography sx={{ fontSize: 17, fontWeight: 700 }}>{selected.title}</Typography>
              </Box>
              <Button size="small" aria-label="Download investigation report" startIcon={<DownloadIcon />} onClick={exportCaseReport} sx={{ flexShrink: 0 }}>Report</Button>
            </Stack>
            <Stack direction="row" gap={1} sx={{ mb: 2.5 }}>
              <Chip size="small" label={selected.severity} color={severityColor(selected.severity)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
              <Chip size="small" label={selected.status} color={statusColor(selected.status)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
            </Stack>
            <TextField
              fullWidth
              size="small"
              label="Case title"
              value={selected.title}
              onChange={event => setSelected(item => ({ ...item, title: event.target.value }))}
              onBlur={() => selected.title.trim() && updateSelected({ title: selected.title.trim() })}
              disabled={saving}
              sx={{ mb: 2 }}
            />
            <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1.8, mb: 3 }}>
              <TextField select size="small" label="Owner" value={selected.owner} onChange={event => updateSelected({ owner: event.target.value })} disabled={saving}>
                {[...new Set([...OWNERS, selected.owner])].map(owner => <MenuItem key={owner} value={owner}>{owner}</MenuItem>)}
              </TextField>
              <Box><Typography sx={{ fontSize: 10.5, color: colors.textFaint, fontWeight: 700, mb: 0.4 }}>OPENED</Typography><Typography sx={{ fontSize: 13 }}>{selected.opened}</Typography></Box>
            </Box>
            <TextField select fullWidth size="small" label="Severity" value={selected.severity} onChange={event => updateSelected({ severity: event.target.value })} disabled={saving} sx={{ mb: 2 }}>
              {["low", "medium", "high", "critical"].map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value}</MenuItem>)}
            </TextField>
            <TextField select size="small" label="Case status" value={selected.status} onChange={event => updateSelected({ status: event.target.value })} disabled={saving} sx={{ mb: 2 }}>
              {["open", "investigating", "closed"].map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value}</MenuItem>)}
            </TextField>
            <TextField
              fullWidth
              multiline
              minRows={3}
              label="Case summary"
              value={selected.summary || ""}
              onChange={event => setSelected(item => ({ ...item, summary: event.target.value }))}
              onBlur={() => selected.summary?.trim() && updateSelected({ summary: selected.summary.trim() })}
              disabled={saving}
              sx={{ mb: 2 }}
            />
            <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 0.8 }}>CASE NOTES</Typography>
            <Stack gap={0.8} sx={{ mb: 1.5, maxHeight: 180, overflowY: "auto" }}>
              {(selected.notes || []).map((item, index) => <Box key={item.id ?? `${item.created}-${index}`} sx={{ p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                <Typography sx={{ fontSize: 12, whiteSpace: "pre-wrap" }}>{item.body ?? item.text}</Typography>
                <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.5 }}>{item.author} · {new Date(item.created ?? item.createdAt).toLocaleString()}</Typography>
              </Box>)}
              {!selected.notes?.length && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No notes yet.</Typography>}
            </Stack>
            <TextField multiline minRows={2} maxRows={5} value={note} onChange={event => setNote(event.target.value)} placeholder="Add an investigation note" inputProps={{ "aria-label": "Add a case note" }} sx={{ mb: 1.2 }} />
            <Stack gap={1}>
              <Button variant="contained" disabled={!note.trim() || saving} onClick={() => updateSelected({ note })}>Add note</Button>
            </Stack>

            <Divider sx={{ my: 2, borderColor: colors.panelBorder }} />
            <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 1 }}>
              <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700 }}>EVIDENCE</Typography>
              <Button size="small" startIcon={<AttachFileIcon />} onClick={() => attachmentInput.current?.click()} disabled={saving}>Upload file</Button>
              <input
                ref={attachmentInput}
                type="file"
                hidden
                accept=".txt,.log,.csv,.json,.pdf,.png,.jpg,.jpeg,.pcap"
                onChange={uploadEvidence}
              />
            </Stack>
            <Stack gap={0.8} sx={{ mb: 1 }}>
              {(selected.attachments || []).map(attachment => (
                <Stack key={attachment.id} direction="row" alignItems="center" gap={0.8} sx={{ p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                  <AttachFileIcon sx={{ fontSize: 16, color: colors.accent }} />
                  <Box sx={{ flex: 1, minWidth: 0 }}>
                    <Typography
                      component="a"
                      href={api.caseAttachmentUrl(selected.id, attachment.id)}
                      sx={{ fontSize: 12, color: colors.accent, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", display: "block" }}
                    >
                      {attachment.name}
                    </Typography>
                    <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
                      {(attachment.size / 1024).toFixed(1)} KB · {new Date(attachment.created).toLocaleString()}
                    </Typography>
                  </Box>
                  <IconButton size="small" aria-label={`Remove evidence ${attachment.name}`} onClick={() => removeEvidence(attachment)} disabled={saving}>
                    <DeleteIcon fontSize="small" />
                  </IconButton>
                </Stack>
              ))}
              {!selected.attachments?.length && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No evidence attached.</Typography>}
            </Stack>

            <Divider sx={{ my: 2, borderColor: colors.panelBorder }} />
            <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 1 }}>
              <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700 }}>INVESTIGATION TASKS</Typography>
              <Chip size="small" label={`${(selected.tasks || []).filter(task => task.completed).length}/${(selected.tasks || []).length} done`} />
            </Stack>
            <Stack gap={0.5} sx={{ mb: 1.5 }}>
              {(selected.tasks || []).map(task => (
                <Stack key={task.id} direction="row" alignItems="center" gap={0.5} sx={{ borderBottom: `1px solid ${colors.panelBorder}` }}>
                  <Checkbox size="small" checked={task.completed} onChange={() => toggleTask(task)} disabled={saving} />
                  <Box sx={{ flex: 1, minWidth: 0 }}>
                    <Typography sx={{ fontSize: 12, textDecoration: task.completed ? "line-through" : "none", color: task.completed ? colors.textFaint : colors.text }}>
                      {task.title}
                    </Typography>
                    <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
                      {[task.assignee, task.dueDate ? `Due ${task.dueDate}` : null].filter(Boolean).join(" · ") || "Unassigned"}
                    </Typography>
                  </Box>
                  <IconButton size="small" aria-label={`Remove task ${task.title}`} onClick={() => removeTask(task)} disabled={saving}>
                    <DeleteIcon fontSize="small" />
                  </IconButton>
                </Stack>
              ))}
              {!selected.tasks?.length && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No investigation tasks yet.</Typography>}
            </Stack>
            <Stack gap={1} sx={{ mb: 1 }}>
              <TextField size="small" label="New task" value={taskDraft.title} onChange={event => setTaskDraft(prev => ({ ...prev, title: event.target.value }))} />
              <TextField size="small" label="Assignee (optional)" value={taskDraft.assignee} onChange={event => setTaskDraft(prev => ({ ...prev, assignee: event.target.value }))} />
              <TextField size="small" type="date" label="Due date (optional)" value={taskDraft.dueDate} onChange={event => setTaskDraft(prev => ({ ...prev, dueDate: event.target.value }))} InputLabelProps={{ shrink: true }} />
              <Button variant="outlined" onClick={addTask} disabled={!taskDraft.title.trim() || saving}>Add task</Button>
            </Stack>

            <Divider sx={{ my: 2, borderColor: colors.panelBorder }} />
            <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 1 }}>LINKED ALERTS</Typography>
            <Stack gap={0.8} sx={{ mb: 1.5 }}>
              {(selected.linkedAlertIds || []).map(alertId => {
                const linkedAlert = alerts.find(item => item.id === alertId);
                return (
                  <Stack key={alertId} direction="row" alignItems="center" gap={0.8} sx={{ p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                    <Box sx={{ flex: 1, minWidth: 0 }}>
                      <Typography sx={{ fontSize: 11, color: colors.accent }}>ALERT #{alertId}</Typography>
                      <Typography sx={{ fontSize: 12, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        {linkedAlert?.title || "Alert details unavailable"}
                      </Typography>
                    </Box>
                    {linkedAlert && <Chip size="small" label={linkedAlert.severity} color={severityColor(linkedAlert.severity)} />}
                    <IconButton size="small" aria-label={`Unlink alert ${alertId}`} onClick={() => unlinkSelectedAlert(alertId)} disabled={saving}>
                      <DeleteIcon fontSize="small" />
                    </IconButton>
                  </Stack>
                );
              })}
              {!selected.linkedAlertIds?.length && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No alerts linked to this case.</Typography>}
            </Stack>
            <Stack direction={{ xs: "column", sm: "row" }} gap={1}>
              <TextField select size="small" label="Select alert" value={alertToLink} onChange={event => setAlertToLink(event.target.value)} sx={{ flex: 1 }}>
                {alerts.filter(item => !(selected.linkedAlertIds || []).includes(item.id)).map(item => (
                  <MenuItem key={item.id} value={item.id}>#{item.id} · {item.title}</MenuItem>
                ))}
              </TextField>
              <Button variant="outlined" startIcon={<LinkIcon />} onClick={linkSelectedAlert} disabled={!alertToLink || saving}>Link</Button>
            </Stack>

            <Divider sx={{ my: 2, borderColor: colors.panelBorder }} />
            <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 1 }}>ACTIVITY TIMELINE</Typography>
            <Stack gap={1.2} sx={{ borderLeft: `2px solid ${colors.panelBorder}`, pl: 1.5, mb: 1 }}>
              {(selected.activity || []).map(event => (
                <Box key={event.id} sx={{ position: "relative" }}>
                  <Box sx={{ position: "absolute", left: -21, top: 5, width: 8, height: 8, borderRadius: "50%", bgcolor: colors.accent }} />
                  <Typography sx={{ fontSize: 12, fontWeight: 700 }}>{event.action}</Typography>
                  <Typography sx={{ fontSize: 11.5, color: colors.textDim }}>{event.details}</Typography>
                  <Typography sx={{ fontSize: 10, color: colors.textFaint }}>{event.actor} · {new Date(event.created).toLocaleString()}</Typography>
                </Box>
              ))}
              {!selected.activity?.length && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No activity recorded yet.</Typography>}
            </Stack>
          </>
        )}
      </Drawer>

      <Dialog open={createOpen} onClose={() => setCreateOpen(false)} fullWidth maxWidth="xs">
        <DialogTitle>New case</DialogTitle>
        <DialogContent>
          <Stack gap={1.5} sx={{ pt: 1 }}>
            <TextField autoFocus label="Case title" value={draft.title} onChange={event => setDraft(prev => ({ ...prev, title: event.target.value }))} inputProps={{ "aria-label": "Case title" }} />
            <TextField multiline minRows={2} label="Summary" value={draft.summary} onChange={event => setDraft(prev => ({ ...prev, summary: event.target.value }))} />
            <TextField select label="Severity" value={draft.severity} onChange={event => setDraft(prev => ({ ...prev, severity: event.target.value }))}>
              {["low", "medium", "high", "critical"].map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value}</MenuItem>)}
            </TextField>
            <TextField select label="Owner" value={draft.owner} onChange={event => setDraft(prev => ({ ...prev, owner: event.target.value }))}>
              {OWNERS.map(owner => <MenuItem key={owner} value={owner}>{owner}</MenuItem>)}
            </TextField>
          </Stack>
        </DialogContent>
        <DialogActions sx={{ p: 2 }}>
          <Button onClick={() => setCreateOpen(false)}>Cancel</Button>
          <Button variant="contained" disabled={!draft.title.trim() || saving} onClick={createCase}>Create case</Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}
