import { useEffect, useMemo, useState } from "react";
import { Grid, Box, Typography, Button, Switch, Stack, Dialog, DialogTitle, DialogContent, DialogActions, LinearProgress, CircularProgress, TextField, Chip } from "@mui/material";
import CheckIcon from "@mui/icons-material/CheckCircle";
import PendingIcon from "@mui/icons-material/RadioButtonUnchecked";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import PlaybooksIcon from "@mui/icons-material/AccountTreeOutlined";
import BoltIcon from "@mui/icons-material/BoltOutlined";
import HistoryIcon from "@mui/icons-material/HistoryRounded";
import { useToast } from "../context/Toast.jsx";
import PlayIcon from "@mui/icons-material/PlayArrowRounded";
import Layout from "../components/Layout.jsx";
import DataSourceNotice from "../components/DataSourceNotice.jsx";
import Panel from "../components/Panel.jsx";
import { Bar } from "../components/DataGrid.jsx";
import { api } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors, tint } from "../theme.js";
import StatCard from "../components/StatCard.jsx";


function Runner({ pb, onClose, onDone }) {
  const [idx, setIdx] = useState(0);
  const [log, setLog] = useState([]);
  const stamp = m => `${new Date().toISOString().slice(11, 19)}  ${m}`;
  useEffect(() => {
    if (!pb) return;
    let i = 0, dead = false, timer;
    setIdx(0); setLog([stamp(`Playbook ${pb.id} started`)]);
    const tick = () => {
      if (dead) return;
      setLog(l => [...l, stamp(`OK  ${pb.steps[i]}`)]);
      i++; setIdx(i);
      if (i < pb.steps.length) timer = setTimeout(tick, 800);
      else { setLog(l => [...l, stamp("Playbook completed successfully")]); onDone(pb); }
    };
    timer = setTimeout(tick, 800);
    return () => { dead = true; clearTimeout(timer); };
  }, [pb?.id]);
  const done = pb && idx >= pb.steps.length;
  return (
    <Dialog open={!!pb} onClose={onClose} fullWidth maxWidth="sm">
      <DialogTitle>{pb?.name}</DialogTitle>
      <DialogContent>
        <LinearProgress variant="determinate" value={pb ? (idx / pb.steps.length) * 100 : 0} sx={{ mb: 2, height: 6, borderRadius: 3 }} />
        {pb?.steps.map((s, i) => (
          <Stack key={i} direction="row" alignItems="center" gap={1.2} sx={{ mb: 1, opacity: i > idx ? 0.45 : 1 }}>
            {i < idx ? <CheckIcon sx={{ color: colors.ok, fontSize: 20 }} /> : i === idx ? <CircularProgress size={17} /> : <PendingIcon sx={{ fontSize: 20, color: colors.textFaint }} />}
            <Typography sx={{ fontSize: 13.5 }}>{s}</Typography>
          </Stack>
        ))}
        <Box sx={{ mt: 2, p: 1.4, borderRadius: "10px", bgcolor: colors.terminal, color: "#9ef0ff", fontFamily: "ui-monospace, Consolas, monospace", fontSize: 12, minHeight: 90 }}>
          {log.map((l, i) => <div key={i}>{l}</div>)}
        </Box>
      </DialogContent>
      <DialogActions sx={{ p: 2, pt: 0 }}><Button variant={done ? "contained" : "text"} onClick={onClose}>{done ? "Done" : "Close"}</Button></DialogActions>
    </Dialog>
  );
}

export default function Playbooks({ onOpenPalette }) {
  const [pbs, setPbs] = useState([]);
  const [active, setActive] = useState(null);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("all");
  const [toggling, setToggling] = useState(null);
  const toast = useToast();
  const { connected } = useLiveConnection();
  useEffect(() => { api.playbooks().then(setPbs).catch(() => {}); }, []);

  const filtered = useMemo(() => pbs.filter(playbook => {
    const matchesFilter = filter === "all" || (filter === "enabled" ? playbook.enabled : !playbook.enabled);
    const searchable = `${playbook.name} ${playbook.trigger} ${playbook.steps.join(" ")}`.toLowerCase();
    return matchesFilter && searchable.includes(query.trim().toLowerCase());
  }), [pbs, filter, query]);

  async function togglePlaybook(playbook) {
    setToggling(playbook.id);
    try {
      const updated = await api.togglePlaybook(playbook.id);
      setPbs(prev => prev.map(item => item.id === updated.id ? updated : item));
      toast(`${updated.name} ${updated.enabled ? "enabled" : "disabled"}`);
    } catch {
      toast(`Could not update ${playbook.name}`, { severity: "error" });
    } finally {
      setToggling(null);
    }
  }

  async function finish(p) {
    try {
      const u = await api.runPlaybook(p.id);
      setPbs(prev => prev.map(x => (x.id === u.id ? { ...u, enabled: x.enabled } : x)));
      toast(`${p.name} completed`);
    } catch { toast("Playbook run failed", { severity: "error" }); }
  }

  return (
    <Layout title="Playbook simulations" subtitle="Reference response workflows · no automated actions are sent to external systems" connected={connected} onOpenPalette={onOpenPalette}>
      <DataSourceNotice>
        Playbook steps and run history are demonstrations. Running a playbook only advances the local simulation; it will not isolate hosts, block indicators, or call an external service.
      </DataSourceNotice>
      <Grid container spacing={1.5} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={4}><StatCard label="Playbooks" value={pbs.length} hint="available workflows" icon={<PlaybooksIcon sx={{ fontSize: 16 }} />} tone={colors.accent} /></Grid>
        <Grid item xs={12} sm={4}><StatCard label="Enabled" value={pbs.filter(p => p.enabled).length} hint="accepting triggers" icon={<BoltIcon sx={{ fontSize: 16 }} />} tone={colors.ok} /></Grid>
        <Grid item xs={12} sm={4}><StatCard label="Recorded runs" value={pbs.reduce((sum, p) => sum + p.runs, 0)} hint="across all workflows" icon={<HistoryIcon sx={{ fontSize: 16 }} />} tone={colors.accent2} /></Grid>
      </Grid>
      <Panel title="Workflow Library" meta={`${filtered.length} of ${pbs.length} workflows`} sx={{ mb: 2 }}>
        <Stack direction={{ xs: "column", md: "row" }} alignItems={{ md: "center" }} justifyContent="space-between" gap={1.5}>
          <Stack direction="row" gap={0.7} flexWrap="wrap">
            {["all", "enabled", "disabled"].map(value => {
              const count = value === "all" ? pbs.length : pbs.filter(p => p.enabled === (value === "enabled")).length;
              const label = value === "all" ? "All" : value === "enabled" ? "Enabled" : "Disabled";
              return <Chip key={value} label={`${label} (${count})`} onClick={() => setFilter(value)} color={filter === value ? "primary" : "default"} variant={filter === value ? "filled" : "outlined"} size="small" />;
            })}
          </Stack>
          <TextField size="small" value={query} onChange={event => setQuery(event.target.value)} placeholder="Search names, triggers or steps" inputProps={{ "aria-label": "Search playbooks" }}
            InputProps={{ startAdornment: <SearchIcon sx={{ mr: 1, color: colors.textFaint, fontSize: 18 }} /> }} sx={{ width: { xs: "100%", md: 320 } }} />
        </Stack>
      </Panel>
      <Grid container spacing={2}>
        {filtered.map(p => (
          <Grid item xs={12} md={6} key={p.id}>
            <Panel sx={{ opacity: p.enabled ? 1 : 0.6 }}>
              <Stack direction="row" justifyContent="space-between" alignItems="flex-start" sx={{ mb: 1.5 }}>
                <Box>
                  <Typography sx={{ fontSize: 10.5, fontFamily: "ui-monospace, Consolas, monospace", color: colors.accent, fontWeight: 700 }}>{p.id}</Typography>
                  <Typography sx={{ fontSize: 16, fontWeight: 700 }}>{p.name}</Typography>
                  <Typography sx={{ fontSize: 12, color: colors.textFaint }}>Trigger: {p.trigger}</Typography>
                </Box>
                <Switch size="small" checked={p.enabled} disabled={toggling === p.id} onChange={() => togglePlaybook(p)} inputProps={{ "aria-label": `${p.enabled ? "Disable" : "Enable"} ${p.name}` }} />
              </Stack>
              <Stack direction="row" gap={0.6} flexWrap="wrap" sx={{ mb: 1.8 }}>
                {p.steps.map((s, i) => (
                  <Box key={i} sx={{ fontSize: 11, px: 1, py: 0.4, borderRadius: "6px", bgcolor: tint(colors.accent, 12), border: `1px solid ${tint(colors.accent, 30)}`, color: colors.textDim }}>
                    <b style={{ color: colors.accent }}>{i + 1}</b> {s}
                  </Box>
                ))}
              </Stack>
              <Grid container spacing={2} alignItems="center">
                <Grid item xs={4}><Typography sx={{ fontSize: 11, color: colors.textFaint }}>RUNS</Typography><Typography sx={{ fontWeight: 800, fontSize: 20 }}>{p.runs}</Typography></Grid>
                <Grid item xs={4}><Typography sx={{ fontSize: 11, color: colors.textFaint }}>AVG TIME</Typography><Typography sx={{ fontWeight: 800, fontSize: 20 }}>{p.avgSeconds}s</Typography></Grid>
                <Grid item xs={4}><Typography sx={{ fontSize: 11, color: colors.textFaint, mb: 0.5 }}>SUCCESS</Typography><Bar value={p.successRate} color={p.successRate >= 95 ? colors.ok : colors.warn} /></Grid>
              </Grid>
              <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mt: 1.8 }}>
                <Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>Last run: {new Date(p.lastRun).toLocaleString()}</Typography>
                <Button size="small" variant="contained" startIcon={<PlayIcon />} disabled={!p.enabled} onClick={() => setActive(p)}>
                  Run simulation
                </Button>
              </Stack>
            </Panel>
          </Grid>
        ))}
        {!filtered.length && <Grid item xs={12}><Panel><Typography sx={{ fontSize: 13, color: colors.textDim, textAlign: "center", py: 2 }}>No playbooks match these filters.</Typography></Panel></Grid>}
      </Grid>
    <Runner pb={active} onClose={() => setActive(null)} onDone={finish} />
    </Layout>
  );
}
