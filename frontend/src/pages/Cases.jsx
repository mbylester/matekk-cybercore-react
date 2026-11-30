import { useEffect, useMemo, useRef, useState } from "react";
import { Alert, Grid, Chip, Drawer, Box, Typography, Button, Stack, TextField, MenuItem, Dialog, DialogTitle, DialogContent, DialogActions, Checkbox, IconButton, Divider } from "@mui/material";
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
import { getMitigationSteps, getMitreMitigationSteps, mitigationStatuses, MITIGATION_PHASES } from "../lib/mitigations.js";
import { useToast } from "../context/Toast.jsx";
import CaseEvidenceFiles from "../components/CaseEvidenceFiles.jsx";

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
  const [history, setHistory] = useState([]);
  const [historyError, setHistoryError] = useState("");
  const [loadError, setLoadError] = useState("");
  const [evidenceDraft, setEvidenceDraft] = useState({ title: "", uri: "", description: "" });
  const [saving, setSaving] = useState(false);
  const [alerts, setAlerts] = useState([]);
  const [coverage, setCoverage] = useState(null);
  const [coverageError, setCoverageError] = useState("");
  const [recoveryConfirmOpen, setRecoveryConfirmOpen] = useState(false);
  const [alertToLink, setAlertToLink] = useState("");
  const attachmentInput = useRef(null);
  const { connected } = useLiveConnection();
  const toast = useToast();
  const [severityFilter, setSeverityFilter] = useState("all");

  useEffect(() => {
    api.cases()
      .then(setCases)
      .catch(error => setLoadError(error instanceof Error ? error.message : "Could not load cases."));
    api.alerts()
      .then(setAlerts)
      .catch(() => setAlerts([]));
    api.detectionCoverage()
      .then(setCoverage)
      .catch(error => setCoverageError(
        error instanceof Error ? error.message : "Could not load mapped ATT&CK rules."
      ));
  }, []);

  useEffect(() => {
    if (!selected) {
      setHistory([]);
      setHistoryError("");
      return;
    }
    let active = true;
    setHistoryError("");
    api.getCaseHistory(selected.id)
      .then(items => { if (active) setHistory(items); })
      .catch(error => {
        if (active) setHistoryError(error instanceof Error ? error.message : "Could not load case history.");
      });
    return () => { active = false; };
  }, [selected?.id]);

  const filtered = useMemo(() => cases.filter(item => {
    const searchable = `${item.id} ${item.title} ${item.owner}`.toLowerCase();
    return (statusFilter === "all" || item.status === statusFilter)
      && (severityFilter === "all" || item.severity === severityFilter)
      && searchable.includes(query.trim().toLowerCase());
  }), [cases, query, severityFilter, statusFilter]);
  const ruleMappings = useMemo(() => {
    const mappings = new Map();
    for (const technique of coverage?.techniques || []) {
      for (const rule of technique.rules || []) {
        const key = String(rule.id);
        const entries = mappings.get(key) || [];
        if (!entries.some(entry => entry.techniqueId === technique.id)) {
          entries.push({
            techniqueId: technique.id,
            techniqueName: technique.name,
            technique,
            rule
          });
        }
        mappings.set(key, entries);
      }
    }
    return mappings;
  }, [coverage]);
  const caseTechniques = useMemo(() => {
    const techniques = new Map();
    const techniquesById = new Map((coverage?.techniques || []).map(item => [item.id, item]));
    for (const alert of selected?.alerts || []) {
      const directTechnique = techniquesById.get(alert.mitre_technique);
      if (directTechnique) techniques.set(directTechnique.id, directTechnique);
      if (alert.rule_id == null) continue;
      for (const mapping of ruleMappings.get(String(alert.rule_id)) || []) {
        techniques.set(mapping.techniqueId, mapping.technique);
      }
    }
    return [...techniques.values()];
  }, [coverage, ruleMappings, selected]);

  function buildRecoveryChecklist() {
    const stepsById = new Map();
    const sources = caseTechniques.length
      ? caseTechniques.map(technique => ({
        techniqueId: technique.id,
        steps: getMitreMitigationSteps(technique)
      }))
      : [{ techniqueId: null, steps: getMitigationSteps([]) }];

    for (const source of sources) {
      for (const step of source.steps) {
        const existing = stepsById.get(step.id);
        if (existing) {
          if (source.techniqueId && !existing.technique_ids.includes(source.techniqueId)) {
            existing.technique_ids.push(source.techniqueId);
          }
          continue;
        }
        stepsById.set(step.id, {
          ...step,
          technique_ids: source.techniqueId ? [source.techniqueId] : [],
          status: "not_started"
        });
      }
    }
    return [...stepsById.values()];
  }

  async function saveRecoveryChecklist(steps) {
    if (!selected || saving) return;
    setSaving(true);
    try {
      const updated = await api.updateCaseMitigationChecklist(selected.id, { steps });
      setCases(previous => previous.map(item => item.id === updated.id ? updated : item));
      setSelected(updated);
      api.getCaseHistory(updated.id)
        .then(setHistory)
        .catch(error => setHistoryError(error instanceof Error ? error.message : "Could not load case history."));
      toast("Mitigation checklist saved");
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not save mitigation checklist", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function generateRecoveryChecklist() {
    const previousSteps = new Map((selected?.recoveryChecklist || []).map(step => [step.id, step]));
    const steps = buildRecoveryChecklist().map(step => ({
      ...step,
      status: previousSteps.get(step.id)?.status || step.status
    }));
    await saveRecoveryChecklist(steps);
  }

  async function updateRecoveryStep(stepId, status) {
    const steps = (selected?.recoveryChecklist || []).map(step =>
      step.id === stepId ? { ...step, status } : step
    );
    await saveRecoveryChecklist(steps);
  }

  async function confirmCaseRecovered() {
    if (!selected || saving) return;
    setSaving(true);
    try {
      const updated = await api.markCaseRecovered(selected.id, { confirmed: true });
      setCases(previous => previous.map(item => item.id === updated.id ? updated : item));
      setSelected(updated);
      setRecoveryConfirmOpen(false);
      api.getCaseHistory(updated.id)
        .then(setHistory)
        .catch(error => setHistoryError(error instanceof Error ? error.message : "Could not load case history."));
      toast(`${updated.id} marked fully recovered`);
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not mark case fully recovered", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function updateSelected(changes) {
    if (!selected || saving) return;
    setSaving(true);
    try {
      const updated = changes.note
        ? await api.addCaseNote(selected.id, { author: "Analyst", body: changes.note })
        : await api.updateCase(selected.id, changes);
      setCases(prev => prev.map(item => item.id === updated.id ? updated : item));
      setSelected(updated);
      api.getCaseHistory(updated.id)
        .then(setHistory)
        .catch(error => setHistoryError(error instanceof Error ? error.message : "Could not load case history."));
      if (changes.note) setNote("");
      toast(changes.note ? "Case note added" : "Case updated");
    } catch {
      toast("Could not update case", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function addEvidence() {
    if (!selected || !evidenceDraft.title.trim() || !evidenceDraft.uri.trim() || saving) return;
    setSaving(true);
    try {
      const evidence = await api.addCaseEvidence(selected.id, {
        ...evidenceDraft,
        title: evidenceDraft.title.trim(),
        uri: evidenceDraft.uri.trim(),
        description: evidenceDraft.description.trim() || null
      });
      const updated = { ...selected, evidence: [evidence, ...(selected.evidence || [])] };
      setSelected(updated);
      setCases(previous => previous.map(item => item.id === updated.id ? updated : item));
      setEvidenceDraft({ title: "", uri: "", description: "" });
      api.getCaseHistory(updated.id)
        .then(setHistory)
        .catch(error => setHistoryError(error instanceof Error ? error.message : "Could not load case history."));
      toast("Evidence reference added");
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not add evidence reference", { severity: "error" });
    } finally {
      setSaving(false);
    }

    async function linkAlert() {
      if (!selected || !alertToLink || saving) return;
      setSaving(true);
      try {
        await api.linkAlertToCase(alertToLink, selected.id);
        const [freshCase, freshCases, freshAlerts] = await Promise.all([
          api.case(selected.id),
          api.cases(),
          api.alerts()
        ]);
        setSelected(freshCase);
        setCases(freshCases);
        setAlerts(freshAlerts);
        setAlertToLink("");
        toast(`Alert #${alertToLink} linked to ${selected.id}`);
      } catch (error) {
        toast(error instanceof Error ? error.message : "Could not link alert", { severity: "error" });
      } finally {
        setSaving(false);
      }
    }

    async function unlinkAlert(alertId) {
      if (!selected || saving) return;
      setSaving(true);
      try {
        await api.linkAlertToCase(alertId, null);
        const [freshCase, freshCases, freshAlerts] = await Promise.all([
          api.case(selected.id),
          api.cases(),
          api.alerts()
        ]);
        setSelected(freshCase);
        setCases(freshCases);
        setAlerts(freshAlerts);
        toast(`Alert #${alertId} unlinked`);
      } catch (error) {
        toast(error instanceof Error ? error.message : "Could not unlink alert", { severity: "error" });
      } finally {
        setSaving(false);
      }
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
      <span><strong>Status:</strong> ${escapeHtml(selected.status === "recovered" ? "Fully recovered" : selected.status)}</span>
      <span><strong>Severity:</strong> ${escapeHtml(selected.severity)}</span>
      <span><strong>Owner:</strong> ${escapeHtml(selected.owner)}</span>
      <span><strong>Opened:</strong> ${escapeHtml(selected.opened)}</span>
      <span><strong>Generated:</strong> ${reportDate(new Date().toISOString())}</span>
    </div>
  </header>
  <h2>Case summary</h2>
  <div class="summary">${escapeHtml(selected.summary || selected.title)}</div>
  <h2>Mitigation checklist (${(selected.recoveryChecklist || []).length})</h2>
  <table><thead><tr><th>Phase</th><th>Step</th><th>Status</th></tr></thead><tbody>
    ${rows(selected.recoveryChecklist || [], "No mitigation checklist generated.", step => `<tr><td>${escapeHtml(step.phase)}</td><td>${escapeHtml(step.title)}</td><td>${escapeHtml(step.status.replaceAll("_", " "))}</td></tr>`)}
  </tbody></table>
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

  const openCases = cases.filter(item => !["closed", "recovered"].includes(item.status));
  const criticalCases = openCases.filter(item => item.severity === "critical" || item.severity === "high");
  const investigating = cases.filter(item => item.status === "investigating");
  const closedCases = cases.filter(item => ["closed", "recovered"].includes(item.status));

  return (
    <Layout title="Cases" subtitle="Incident case management — mirrors an IRIS-style workflow"
      connected={connected} onOpenPalette={onOpenPalette}
      topRight={<Button size="small" variant="contained" startIcon={<AddIcon />} onClick={() => setCreateOpen(true)}>New case</Button>}
    >
      <Grid container spacing={1.5} sx={{ mb: 2.5 }}>
        <Grid item xs={6} md={3}><StatCard label="Open cases" value={openCases.length} hint="active response queue" icon={<CasesIcon sx={{ fontSize: 16 }} />} tone={colors.accent} /></Grid>
        <Grid item xs={6} md={3}><StatCard label="High priority" value={criticalCases.length} hint="critical and high severity" icon={<CriticalIcon sx={{ fontSize: 16 }} />} tone={colors.crit} /></Grid>
        <Grid item xs={6} md={3}><StatCard label="Investigating" value={investigating.length} hint="actively being worked" icon={<ActiveIcon sx={{ fontSize: 16 }} />} tone={colors.warn} /></Grid>
        <Grid item xs={6} md={3}><StatCard label="Resolved" value={closedCases.length} hint="fully recovered or closed" icon={<ClosedIcon sx={{ fontSize: 16 }} />} tone={colors.ok} /></Grid>
      </Grid>
      {loadError && <Typography role="alert" sx={{ color: colors.crit, mb: 1.5 }}>{loadError}</Typography>}
      <Panel title="Case Queue" meta={`${filtered.length} of ${cases.length} cases`}>
        <Stack direction={{ xs: "column", md: "row" }} gap={1.2} sx={{ mb: 1.5 }}>
          <TextField size="small" value={query} onChange={event => setQuery(event.target.value)} placeholder="Search case, title or owner" inputProps={{ "aria-label": "Search cases" }} sx={{ flex: 1 }} />
          <TextField select size="small" label="Status" value={statusFilter} onChange={event => setStatusFilter(event.target.value)} sx={{ minWidth: { xs: "100%", md: 180 } }}>
            {["all", "open", "investigating", "recovered", "closed"].map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value === "all" ? "All statuses" : value === "recovered" ? "Fully recovered" : value}</MenuItem>)}
          </TextField>
          <TextField select size="small" label="Severity" value={severityFilter} onChange={event => setSeverityFilter(event.target.value)} sx={{ minWidth: { xs: "100%", md: 160 } }}>
            {["all", "critical", "high", "medium", "low"].map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value === "all" ? "All severities" : value}</MenuItem>)}
          </TextField>
        </Stack>
        <Box sx={{ overflowX: "auto" }}><Box sx={{ minWidth: 850 }}><CasesTable data={filtered} onRowClick={setSelected} /></Box></Box>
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
              <Chip size="small" label={selected.status === "recovered" ? "Fully recovered" : selected.status} color={statusColor(selected.status)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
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
              {selected.status === "recovered" && <MenuItem value="recovered" disabled>Fully recovered (checklist confirmed)</MenuItem>}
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
            <Typography sx={{ mt: 2.5, fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 0.8 }}>LINKED ALERTS</Typography>
            <Stack gap={0.8} sx={{ mb: 1.5 }}>
              {(selected.alerts || []).map(alert => (
                <Box key={alert.id} sx={{ display: "flex", alignItems: "center", gap: 1, p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                  <Box sx={{ flex: 1, minWidth: 0 }}>
                    <Typography sx={{ fontSize: 12, fontWeight: 600 }}>Alert #{alert.id} · {alert.title}</Typography>
                    <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.4 }}>Status: {alert.status} · Severity: {alert.severity}</Typography>
                  </Box>
                  <IconButton
                    size="small"
                    aria-label={`Unlink alert ${alert.id}`}
                    disabled={saving}
                    onClick={() => unlinkAlert(alert.id)}
                    sx={{ color: colors.crit }}
                  >
                    <LinkIcon sx={{ transform: "rotate(45deg)", fontSize: 16 }} />
                  </IconButton>
                </Box>
              ))}
              {!selected.alerts?.length && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No alerts linked to this case.</Typography>}
            </Stack>
            <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 0.8 }}>MAPPED DETECTION RULES</Typography>
            {coverageError && <Alert severity="warning" sx={{ mb: 1 }}>{coverageError}</Alert>}
            <Stack gap={0.8} sx={{ mb: 1.5 }}>
              {(selected.alerts || []).map(alert => {
                const mappings = alert.rule_id == null
                  ? []
                  : ruleMappings.get(String(alert.rule_id)) || [];
                return (
                  <Box key={alert.id} sx={{ p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                    <Typography sx={{ fontSize: 12, fontWeight: 600 }}>
                      Alert #{alert.id} · Rule {alert.rule_id == null ? "not recorded" : `#${alert.rule_id}`}
                    </Typography>
                    {mappings.length ? mappings.map(mapping => (
                      <Typography key={`${alert.id}-${mapping.techniqueId}`} sx={{ fontSize: 11, color: colors.textDim, mt: 0.4 }}>
                        {mapping.rule.description || alert.title} · {mapping.techniqueId} {mapping.techniqueName}
                      </Typography>
                    )) : (
                      <Typography sx={{ fontSize: 11, color: colors.textFaint, mt: 0.4 }}>
                        {alert.rule_id == null
                          ? "This alert has no recorded rule ID."
                          : coverage
                            ? "This rule has no ATT&CK technique mapping in the current coverage catalog."
                            : "Loading rule mappings…"}
                      </Typography>
                    )}
                  </Box>
                );
              })}
              {!selected.alerts?.length && (
                <Typography sx={{ fontSize: 12, color: colors.textFaint }}>
                  Link an alert to this case to see its mapped detection rules.
                </Typography>
              )}
            </Stack>
            <Divider sx={{ my: 2, borderColor: colors.panelBorder }} />
            <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 0.8 }}>MITIGATION CHECKLIST</Typography>
            <Alert severity="info" sx={{ mb: 1.2 }}>
              Guidance only: no host, account, or network actions run automatically. An analyst must complete every item and confirm recovery.
            </Alert>
            {caseTechniques.length
              ? <Typography sx={{ fontSize: 11.5, color: colors.textDim, mb: 1 }}>Tailored to {caseTechniques.length} mapped ATT&amp;CK technique{caseTechniques.length === 1 ? "" : "s"}.</Typography>
              : <Typography sx={{ fontSize: 11.5, color: colors.textDim, mb: 1 }}>No mapped technique is available; generating a general incident-response checklist.</Typography>}
            <Button
              variant="outlined"
              size="small"
              disabled={saving || selected.status === "recovered" || (!coverage && !coverageError)}
              onClick={generateRecoveryChecklist}
              sx={{ mb: 1.2 }}
            >
              {selected.recoveryChecklist?.length ? "Refresh checklist" : "Generate mitigation checklist"}
            </Button>
            {(selected.recoveryChecklist || []).length > 0 && (
              <>
                <Typography sx={{ fontSize: 11.5, color: colors.textDim, mb: 1 }}>
                  {(selected.recoveryChecklist || []).filter(step => step.status === "done").length} of {(selected.recoveryChecklist || []).length} steps complete
                </Typography>
                <Stack gap={1.2} sx={{ mb: 1.5 }}>
                  {(selected.recoveryChecklist || []).map(step => (
                    <Box key={step.id} sx={{ p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                      <Stack direction="row" alignItems="flex-start" gap={1}>
                        <Box sx={{ flex: 1, minWidth: 0 }}>
                          <Typography sx={{ fontSize: 10, color: colors.textFaint, textTransform: "uppercase", fontWeight: 700 }}>
                            {MITIGATION_PHASES.find(phase => phase.id === step.phase)?.label || step.phase}
                          </Typography>
                          <Typography sx={{ fontSize: 12, fontWeight: 600, mt: 0.3 }}>{step.title}</Typography>
                          <Typography sx={{ fontSize: 11, color: colors.textDim, mt: 0.4 }}>{step.detail}</Typography>
                          {step.technique_ids?.length > 0 && (
                            <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.4 }}>
                              ATT&amp;CK: {step.technique_ids.join(", ")}
                            </Typography>
                          )}
                        </Box>
                        <TextField
                          select
                          size="small"
                          aria-label={`Status for ${step.title}`}
                          value={step.status}
                          onChange={event => updateRecoveryStep(step.id, event.target.value)}
                          disabled={saving || selected.status === "recovered"}
                          sx={{ width: 125, flexShrink: 0 }}
                        >
                          {mitigationStatuses.map(status => <MenuItem key={status.value} value={status.value}>{status.label}</MenuItem>)}
                        </TextField>
                      </Stack>
                    </Box>
                  ))}
                </Stack>
                {selected.status !== "recovered" && (
                  <Button
                    variant="contained"
                    color="success"
                    fullWidth
                    disabled={saving || !(selected.recoveryChecklist || []).every(step => step.status === "done")}
                    onClick={() => setRecoveryConfirmOpen(true)}
                    sx={{ mb: 2 }}
                  >
                    Mark fully recovered
                  </Button>
                )}
              </>
            )}
            <Stack direction="row" gap={1} sx={{ mb: 2.5 }}>
              <TextField
                select
                fullWidth
                size="small"
                label="Available alert"
                value={alertToLink}
                onChange={event => setAlertToLink(event.target.value)}
                disabled={saving}
              >
                {alerts
                  .filter(alert => !alert.caseId && !(selected.alerts || []).some(linked => linked.id === alert.id))
                  .map(alert => (
                    <MenuItem key={alert.id} value={alert.id}>
                      #{alert.id} · {alert.title}
                    </MenuItem>
                  ))}
                {!alerts.filter(alert => !alert.caseId).length && (
                  <MenuItem disabled value="">No unlinked alerts</MenuItem>
                )}
              </TextField>
              <Button
                variant="outlined"
                startIcon={<LinkIcon />}
                disabled={!alertToLink || saving}
                onClick={linkAlert}
                sx={{ flexShrink: 0 }}
              >
                Link
              </Button>
            </Stack>
            <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 0.8 }}>EVIDENCE REFERENCES</Typography>
            <Stack gap={0.8} sx={{ mb: 1.2 }}>
              {(selected.evidence || []).map(item => (
                <Box key={item.id} sx={{ p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                  <Typography component="a" href={item.uri} target="_blank" rel="noreferrer" sx={{ fontSize: 12, color: colors.accent, overflowWrap: "anywhere" }}>{item.title}</Typography>
                  {item.description && <Typography sx={{ fontSize: 11.5, mt: 0.4 }}>{item.description}</Typography>}
                  <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.4 }}>{item.createdBy} · {new Date(item.createdAt).toLocaleString()}</Typography>
                </Box>
              ))}
              {!selected.evidence?.length && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No evidence references yet.</Typography>}
            </Stack>
            <Stack gap={1} sx={{ mb: 2.5 }}>
              <TextField size="small" label="Evidence title" value={evidenceDraft.title} onChange={event => setEvidenceDraft(prev => ({ ...prev, title: event.target.value }))} />
              <TextField size="small" type="url" label="Evidence URL" value={evidenceDraft.uri} onChange={event => setEvidenceDraft(prev => ({ ...prev, uri: event.target.value }))} />
              <TextField size="small" multiline minRows={2} label="Description (optional)" value={evidenceDraft.description} onChange={event => setEvidenceDraft(prev => ({ ...prev, description: event.target.value }))} />
              <Button variant="outlined" disabled={!evidenceDraft.title.trim() || !evidenceDraft.uri.trim() || saving} onClick={addEvidence}>Add evidence reference</Button>
            </Stack>
            <CaseEvidenceFiles caseId={selected.id} />
            <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 0.8 }}>STATUS & AUDIT HISTORY</Typography>
            {historyError && <Typography role="alert" sx={{ fontSize: 12, color: colors.crit, mb: 1 }}>{historyError}</Typography>}
            <Stack gap={0.8} sx={{ mb: 2.5, maxHeight: 240, overflowY: "auto" }}>
              {history.map(item => (
                <Box key={item.id} sx={{ p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                  <Typography sx={{ fontSize: 12, fontWeight: 600 }}>{item.action.replaceAll("_", " ")}</Typography>
                  {item.action === "status_changed" && <Typography sx={{ fontSize: 11.5 }}>{item.details.from} → {item.details.to}</Typography>}
                  {item.action === "owner_changed" && <Typography sx={{ fontSize: 11.5 }}>{item.details.from} → {item.details.to}</Typography>}
                  <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.4 }}>{item.actorUsername} · {new Date(item.createdAt).toLocaleString()}</Typography>
                </Box>
              ))}
              {!history.length && !historyError && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No history yet.</Typography>}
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
      <Dialog open={recoveryConfirmOpen} onClose={() => !saving && setRecoveryConfirmOpen(false)} fullWidth maxWidth="xs">
        <DialogTitle>Confirm full recovery</DialogTitle>
        <DialogContent>
          <Typography sx={{ fontSize: 13 }}>
            This will mark {selected?.id} as fully recovered after your confirmation. No mitigation or containment actions will be executed. Confirm that every checklist item is complete and the affected systems have been verified.
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setRecoveryConfirmOpen(false)} disabled={saving}>Cancel</Button>
          <Button onClick={confirmCaseRecovered} variant="contained" color="success" disabled={saving}>Confirm fully recovered</Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}
