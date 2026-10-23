import { useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Alert as MuiAlert, Paper, Chip, Drawer, Box, Typography, Button, Stack, TextField, MenuItem, FormControl, InputLabel, Select, CircularProgress } from "@mui/material";
import Layout from "../components/Layout.jsx";
import CasesTable from "../components/CasesTable.jsx";
import { useCases } from "../hooks/useCases.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";
import { severityColor, statusColor } from "../lib/badges.js";
import DataSourceBadge from "../components/DataSourceBadge.jsx";

const CASE_OWNERS = ["A. Reyes", "K. Tan", "L. Santos", "D. Lim", "Tier 1 Analyst", "Tier 2 Analyst", "Incident Responder", "Threat Hunter"];

export default function Cases({ onOpenPalette }) {
  const { data: cases, source, error, loading, refresh } = useCases();
  const [selected, setSelected] = useState(null);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [localError, setLocalError] = useState("");
  const [saving, setSaving] = useState(false);
  const { connected } = useLive();
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();

  const filteredCases = useMemo(() => {
    const query = search.trim().toLowerCase();
    return cases.filter(item =>
      (statusFilter === "all" || String(item.status).toLowerCase() === statusFilter)
      && (!query || [item.id, item.title, item.owner, item.severity, item.status].some(value => String(value || "").toLowerCase().includes(query)))
    );
  }, [cases, search, statusFilter]);

  useEffect(() => {
    const caseId = params.get("case");
    if (caseId) {
      const match = cases.find(item => item.id === caseId);
      if (match) setSelected(match);
    }
  }, [cases, params]);

  async function updateCase(id, changes) {
    setSaving(true);
    try {
      const updated = await socApi.updateCase(id, changes);
      setSelected(updated);
      await refresh();
      setLocalError("");
    } catch (caught) {
      setLocalError(`Could not update case: ${caught.message}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Layout title="Manage Cases" subtitle="Review and update incident case records"
      connected={connected} onOpenPalette={onOpenPalette}
      topRight={<Stack direction="row" gap={1} alignItems="center"><DataSourceBadge type={source} /><Chip size="small" label={`${filteredCases.length} of ${cases.length} cases`} sx={{ bgcolor: colors.panel, color: colors.textDim, border: `1px solid ${colors.panelBorder}` }} /></Stack>}
    >
      <MuiAlert severity="info" sx={{ mb: 2 }}>This demo uses sample data. Case changes are held in the local API memory and reset when the backend restarts.</MuiAlert>
      {error && <MuiAlert severity="warning" sx={{ mb: 2 }}>Using demo cases: {error}</MuiAlert>}
      {localError && <MuiAlert severity="error" sx={{ mb: 2 }}>{localError}</MuiAlert>}
      <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Stack direction={{ xs: "column", sm: "row" }} gap={1.2} sx={{ mb: 2 }}>
          <TextField size="small" fullWidth value={search} onChange={event => setSearch(event.target.value)} placeholder="Search Cases, Titles, Or Owners…" aria-label="Search Cases" />
          <FormControl size="small" sx={{ minWidth: 150 }}>
            <InputLabel id="case-status-label">Status</InputLabel>
            <Select labelId="case-status-label" label="Status" value={statusFilter} onChange={event => setStatusFilter(event.target.value)}>
              <MenuItem value="all">All statuses</MenuItem>
              <MenuItem value="open">Open</MenuItem>
              <MenuItem value="closed">Closed</MenuItem>
            </Select>
          </FormControl>
        </Stack>
        {loading ? <Typography sx={{ color: colors.textFaint }}>Loading cases…</Typography> : <CasesTable data={filteredCases} onRowClick={item => {
          setSelected(item);
          setParams(current => { const next = new URLSearchParams(current); next.set("case", item.id); return next; }, { replace: true });
        }} />}
        {!loading && !filteredCases.length && <Typography sx={{ py: 3, textAlign: "center", color: colors.textFaint, fontSize: 13 }}>No cases match your search.</Typography>}
      </Paper>

      <Drawer anchor="right" open={!!selected} onClose={() => { setSelected(null); setParams(current => { const next = new URLSearchParams(current); next.delete("case"); return next; }, { replace: true }); }}
        PaperProps={{ sx: { width: { xs: "100vw", sm: 420 }, bgcolor: colors.bgSoft, borderLeft: `1px solid ${colors.panelBorder}`, p: "26px" } }}>
        {selected && (
          <>
            <Typography sx={{ fontSize: 11, letterSpacing: "0.05em", color: colors.textFaint, fontWeight: 700, mb: 0.5 }}>Case {selected.id}</Typography>
            <Typography sx={{ fontSize: 17, fontWeight: 700, mb: 2 }}>{selected.title}</Typography>
            <Stack direction="row" gap={1} sx={{ mb: 2.5 }}>
              <Chip size="small" label={selected.severity} color={severityColor(selected.severity)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
              <Chip size="small" label={selected.status} color={statusColor(selected.status)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
            </Stack>
            <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1.8, mb: 3 }}>
              <Box>
                <Typography sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700, mb: 0.6 }}>Owner</Typography>
                <FormControl fullWidth size="small">
                  <Select value={selected.owner || ""} disabled={saving} onChange={event => void updateCase(selected.id, { owner: event.target.value })} inputProps={{ "aria-label": "Case owner" }}>
                    {[...new Set([...CASE_OWNERS, selected.owner].filter(Boolean))].map(owner => <MenuItem key={owner} value={owner}>{owner}</MenuItem>)}
                  </Select>
                </FormControl>
              </Box>
              <Box><Typography sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700, mb: 0.4 }}>Opened</Typography><Typography sx={{ fontSize: 13 }}>{selected.opened}</Typography></Box>
            </Box>
            <Typography sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700, mb: 0.6 }}>Case notes</Typography>
            <TextField fullWidth multiline minRows={4} value={selected.notes || ""} onChange={event => setSelected(current => ({ ...current, notes: event.target.value }))} placeholder="Add investigation notes…" sx={{ mb: 1.5 }} />
            {selected.evidence && typeof selected.evidence === "object" && (
              <Box sx={{ mb: 2 }}>
                <Typography sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700, mb: 0.7 }}>Alert evidence</Typography>
                <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1 }}>
                  {Object.entries(selected.evidence).map(([label, value]) => (
                    <Box key={label}>
                      <Typography sx={{ fontSize: 10, color: colors.textFaint }}>{label}</Typography>
                      <Typography sx={{ fontSize: 12, overflowWrap: "anywhere" }}>
                        {typeof value === "object" && value !== null ? JSON.stringify(value) : String(value ?? "—")}
                      </Typography>
                    </Box>
                  ))}
                </Box>
              </Box>
            )}
            {(selected.alertIds || []).length > 0 && (
              <Box sx={{ mb: 2 }}>
                <Typography sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700, mb: 0.7 }}>Linked alerts</Typography>
                <Stack direction="row" gap={0.8} flexWrap="wrap">
                  {selected.alertIds.map(alertId => <Button key={alertId} size="small" variant="outlined" onClick={() => navigate(`/alerts?id=${encodeURIComponent(alertId)}`)}>View alert #{alertId}</Button>)}
                </Stack>
              </Box>
            )}
            {selected.timeline?.length > 0 && (
              <Box sx={{ mb: 2 }}>
                <Typography sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700, mb: 0.8 }}>Case timeline</Typography>
                <Stack gap={0.8}>
                  {[...selected.timeline].reverse().map((entry, index) => (
                    <Box key={`${entry.time}-${index}`} sx={{ pl: 1.2, borderLeft: `2px solid ${colors.panelBorder}` }}>
                      <Typography sx={{ fontSize: 12 }}>{entry.text}</Typography>
                      <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{new Date(entry.time).toLocaleString()}</Typography>
                    </Box>
                  ))}
                </Stack>
              </Box>
            )}
            <Stack gap={1}>
              <Button variant="contained" disabled={saving} startIcon={saving ? <CircularProgress size={14} /> : null} onClick={() => void updateCase(selected.id, { notes: selected.notes || "" })}>Save Notes</Button>
              <Button variant="outlined" disabled={saving} color={selected.status === "closed" ? "primary" : "error"} onClick={() => void updateCase(selected.id, { status: selected.status === "closed" ? "open" : "closed" })}>
                {selected.status === "closed" ? "Reopen Case" : "Close Case"}
              </Button>
            </Stack>
          </>
        )}
      </Drawer>
    </Layout>
  );
}
