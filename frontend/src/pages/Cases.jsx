import { useEffect, useMemo, useState } from "react";
import { Grid, Chip, Drawer, Box, Typography, Button, Stack, TextField, MenuItem, Dialog, DialogTitle, DialogContent, DialogActions } from "@mui/material";
import AddIcon from "@mui/icons-material/AddRounded";
import CasesIcon from "@mui/icons-material/FolderOpenOutlined";
import CriticalIcon from "@mui/icons-material/WarningAmberOutlined";
import ActiveIcon from "@mui/icons-material/ManageSearchRounded";
import ClosedIcon from "@mui/icons-material/TaskAltRounded";
import Layout from "../components/Layout.jsx";
import CasesTable from "../components/CasesTable.jsx";
import StatCard from "../components/StatCard.jsx";
import Panel from "../components/Panel.jsx";
import { api } from "../api/client.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";
import { severityColor, statusColor } from "../lib/badges.js";
import { useToast } from "../context/Toast.jsx";

const OWNERS = ["Tier 1 Analyst", "Tier 2 Analyst", "Threat Hunter", "Incident Responder"];

export default function Cases({ onOpenPalette }) {
  const [cases, setCases] = useState([]);
  const [selected, setSelected] = useState(null);
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [createOpen, setCreateOpen] = useState(false);
  const [draft, setDraft] = useState({ title: "", summary: "", severity: "medium", owner: "Tier 1 Analyst" });
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);
  const { connected } = useLive();
  const toast = useToast();
  const [severityFilter, setSeverityFilter] = useState("all");

  const loadCases = () => api.cases().then(setCases).catch(() => {
    toast("Could not load cases", { severity: "error" });
  });

  useEffect(() => { loadCases(); }, []);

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
            <Typography sx={{ fontSize: 11, letterSpacing: "0.1em", color: colors.textFaint, fontWeight: 700, mb: 0.5 }}>CASE {selected.id}</Typography>
            <Typography sx={{ fontSize: 17, fontWeight: 700, mb: 2 }}>{selected.title}</Typography>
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
