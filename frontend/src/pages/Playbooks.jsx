import { useEffect, useState } from "react";
import { Grid, Box, Typography, Button, Switch, Stack, Dialog, DialogTitle, DialogContent, DialogActions, LinearProgress, CircularProgress } from "@mui/material";
import CheckIcon from "@mui/icons-material/CheckCircle";
import PendingIcon from "@mui/icons-material/RadioButtonUnchecked";
import { useToast } from "../context/Toast.jsx";
import PlayIcon from "@mui/icons-material/PlayArrowRounded";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import { Bar } from "../components/DataGrid.jsx";
import { api } from "../api/client.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors, tint } from "../theme.js";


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
  const toast = useToast();
  const { connected } = useLive();
  useEffect(() => { api.playbooks().then(setPbs).catch(() => {}); }, []);

  async function finish(p) {
    try {
      const u = await api.runPlaybook(p.id);
      setPbs(prev => prev.map(x => (x.id === u.id ? { ...u, enabled: x.enabled } : x)));
      toast(`${p.name} completed`);
    } catch { toast("Playbook run failed", { severity: "error" }); }
  }

  return (
    <Layout title="SOAR Playbooks" subtitle="Automated response workflows — run history, success rate and step breakdown" connected={connected} onOpenPalette={onOpenPalette}>
      <Grid container spacing={2}>
        {pbs.map(p => (
          <Grid item xs={12} md={6} key={p.id}>
            <Panel sx={{ opacity: p.enabled ? 1 : 0.6 }}>
              <Stack direction="row" justifyContent="space-between" alignItems="flex-start" sx={{ mb: 1.5 }}>
                <Box>
                  <Typography sx={{ fontSize: 10.5, fontFamily: "ui-monospace, Consolas, monospace", color: colors.accent, fontWeight: 700 }}>{p.id}</Typography>
                  <Typography sx={{ fontSize: 16, fontWeight: 700 }}>{p.name}</Typography>
                  <Typography sx={{ fontSize: 12, color: colors.textFaint }}>Trigger: {p.trigger}</Typography>
                </Box>
                <Switch size="small" checked={p.enabled} onChange={() => setPbs(prev => prev.map(x => (x.id === p.id ? { ...x, enabled: !x.enabled } : x)))} />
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
                  Run now
                </Button>
              </Stack>
            </Panel>
          </Grid>
        ))}
      </Grid>
    <Runner pb={active} onClose={() => setActive(null)} onDone={finish} />
    </Layout>
  );
}
