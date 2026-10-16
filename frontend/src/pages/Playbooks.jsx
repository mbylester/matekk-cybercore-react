import { useEffect, useState } from "react";
import { Grid, Box, Typography, Button, Switch, Stack } from "@mui/material";
import PlayIcon from "@mui/icons-material/PlayArrowRounded";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import { Bar } from "../components/DataGrid.jsx";
import { api } from "../api/client.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors, tint } from "../theme.js";

export default function Playbooks({ onOpenPalette }) {
  const [pbs, setPbs] = useState([]);
  const [running, setRunning] = useState(null);
  const { connected } = useLive();
  useEffect(() => { api.playbooks().then(setPbs).catch(() => {}); }, []);

  async function run(p) {
    setRunning(p.id);
    try {
      const u = await api.runPlaybook(p.id);
      setPbs(prev => prev.map(x => (x.id === u.id ? { ...u, enabled: x.enabled } : x)));
    } finally { setTimeout(() => setRunning(null), 900); }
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
                <Button size="small" variant="contained" startIcon={<PlayIcon />} disabled={!p.enabled || running === p.id} onClick={() => run(p)}>
                  {running === p.id ? "Running…" : "Run now"}
                </Button>
              </Stack>
            </Panel>
          </Grid>
        ))}
      </Grid>
    </Layout>
  );
}
