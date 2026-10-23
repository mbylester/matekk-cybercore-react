import { useEffect, useRef, useState } from "react";
import { Alert as MuiAlert, Grid, Box, Typography, Button, Switch, Stack, Dialog, DialogTitle, DialogContent, DialogActions, LinearProgress, CircularProgress, Chip } from "@mui/material";
import CheckIcon from "@mui/icons-material/CheckCircle";
import PendingIcon from "@mui/icons-material/RadioButtonUnchecked";
import { useToast } from "../context/Toast.jsx";
import PlayIcon from "@mui/icons-material/PlayArrowRounded";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import { Bar } from "../components/DataGrid.jsx";
import { socApi } from "../services/socApi.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors, tint } from "../theme.js";

const WORKFLOW_LIBRARY = [
  {
    id: "LIB-01",
    name: "Malware IOC Response",
    category: "Threat intelligence",
    description: "Enrich a suspicious indicator, contain the affected endpoint, and notify responders.",
    trigger: "Malware IOC detected",
    steps: ["Enrich IOC reputation", "Identify affected endpoints", "Isolate affected host", "Notify incident responders"]
  },
  {
    id: "LIB-02",
    name: "Suspicious Login Investigation",
    category: "Identity security",
    description: "Investigate anomalous sign-ins and protect an account when activity is confirmed.",
    trigger: "Unusual sign-in detected",
    steps: ["Review sign-in context", "Check related alerts", "Revoke active sessions", "Request password reset"]
  },
  {
    id: "LIB-03",
    name: "Vulnerability Exposure Triage",
    category: "Vulnerability management",
    description: "Prioritize an exposed asset and route remediation to the responsible team.",
    trigger: "Critical vulnerability found",
    steps: ["Enrich vulnerability details", "Identify asset owner", "Create remediation case", "Notify asset owner"]
  }
];

function Runner({ pb, onClose, onRun, onFailure }) {
  const [steps, setSteps] = useState([]);
  const [status, setStatus] = useState("running");
  const [error, setError] = useState("");
  const [retry, setRetry] = useState(0);
  const runId = useRef("");

  useEffect(() => {
    if (!pb) return;
    let cancelled = false;
    if (!runId.current || retry === 0) runId.current = `${pb.id}-${Date.now()}-${Math.random().toString(36).slice(2)}`;
    setStatus("running");
    setError("");
    setSteps(pb.steps.map(name => ({ name, status: "queued", startedAt: null, endedAt: null })));
    let index = 0;
    let timer;
    const results = [];
    const stepNext = () => {
      if (cancelled) return;
      if (index >= pb.steps.length) {
        setSteps(results);
        Promise.resolve(onRun(pb, runId.current, results)).then(() => {
          if (!cancelled) setStatus("simulated");
        }).catch(caught => {
          if (cancelled) return;
          setError(caught.message || String(caught));
          setStatus("failed");
          onFailure?.({ runId: runId.current, playbookId: pb.id, name: pb.name, status: "failed", endedAt: new Date().toISOString(), error: caught.message || String(caught) });
        });
        return;
      }
      const startedAt = new Date().toISOString();
      setSteps(current => current.map((step, stepIndex) => stepIndex === index ? { ...step, status: "running", startedAt } : step));
      timer = setTimeout(() => {
        if (cancelled) return;
        const endedAt = new Date().toISOString();
        const result = { name: pb.steps[index], status: "simulated", startedAt, endedAt };
        results.push(result);
        setSteps(current => current.map((step, stepIndex) => stepIndex === index ? result : step));
        index += 1;
        timer = setTimeout(stepNext, 350);
      }, 450);
    };
    timer = setTimeout(stepNext, 250);
    return () => { cancelled = true; clearTimeout(timer); };
  }, [pb?.id, retry]);

  const completedSteps = steps.filter(step => step.status === "simulated").length;
  return (
    <Dialog open={!!pb} onClose={onClose} fullWidth maxWidth="sm">
      <DialogTitle>{pb?.name}</DialogTitle>
      <DialogContent>
        <MuiAlert severity="warning" sx={{ mb: 2 }}>Simulation only. These workflow steps are not sent to connected security tools.</MuiAlert>
        <Stack direction="row" justifyContent="space-between" sx={{ mb: 0.7 }}>
          <Typography sx={{ fontSize: 12, color: colors.textDim }}>{completedSteps} of {steps.length} steps simulated</Typography>
          <Chip size="small" label={status === "running" ? "Running simulation" : status === "failed" ? "API request failed" : "Simulation complete"} color={status === "failed" ? "error" : status === "simulated" ? "success" : "warning"} />
        </Stack>
        <LinearProgress variant="determinate" value={steps.length ? (completedSteps / steps.length) * 100 : 0} sx={{ mb: 2, height: 6, borderRadius: 3 }} />
        {steps.map((step, i) => (
          <Stack key={`${step.name}-${i}`} direction="row" alignItems="center" gap={1.2} sx={{ mb: 1 }}>
            {step.status === "simulated" ? <CheckIcon sx={{ color: colors.warn, fontSize: 20 }} /> : step.status === "running" ? <CircularProgress size={17} /> : <PendingIcon sx={{ fontSize: 20, color: colors.textFaint }} />}
            <Box sx={{ flex: 1 }}>
              <Typography sx={{ fontSize: 13.5 }}>{step.name} · {step.status === "simulated" ? "Simulated" : step.status === "running" ? "In progress" : "Queued"}</Typography>
              {step.startedAt && <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{new Date(step.startedAt).toLocaleTimeString()}{step.endedAt ? ` – ${new Date(step.endedAt).toLocaleTimeString()}` : ""}</Typography>}
            </Box>
          </Stack>
        ))}
        {status === "simulated" && <MuiAlert severity="success" sx={{ mt: 1 }}>Simulation recorded. It does not represent a real response action.</MuiAlert>}
        {error && <MuiAlert severity="error" sx={{ mt: 1 }}>Could not record the run: {error}. Retry uses the same run ID to avoid duplicate execution.</MuiAlert>}
      </DialogContent>
      <DialogActions sx={{ p: 2, pt: 0 }}>
        {status === "failed" && <Button onClick={() => setRetry(value => value + 1)}>Retry</Button>}
        <Button variant={status === "simulated" || status === "failed" ? "contained" : "text"} disabled={status === "running"} onClick={onClose}>Close</Button>
      </DialogActions>
    </Dialog>
  );
}

export default function Playbooks({ onOpenPalette }) {
  const [pbs, setPbs] = useState([]);
  const [active, setActive] = useState(null);
  const [runHistory, setRunHistory] = useState([]);
  const [loadError, setLoadError] = useState("");
  const toast = useToast();
  const { connected } = useLive();
  useEffect(() => {
    Promise.all([socApi.getPlaybooks(), socApi.getPlaybookRuns()]).then(([playbookResult, runResult]) => {
      setPbs(playbookResult.data);
      setRunHistory(runResult.data);
      setLoadError([playbookResult.error, runResult.error].filter(Boolean).join("; "));
    }).catch(error => setLoadError(error.message));
  }, []);

  async function finish(p, runId, steps) {
    if (p.localOnly) {
      const run = { runId, playbookId: p.id, name: p.name, startedAt: steps[0]?.startedAt, endedAt: new Date().toISOString(), status: "simulated", source: "local", steps };
      setRunHistory(current => [run, ...current.filter(item => item.runId !== runId)]);
      return;
    }
    const result = await socApi.runPlaybook(p.id, runId, steps);
    setPbs(prev => prev.map(item => (item.id === result.playbook.id ? { ...result.playbook, enabled: item.enabled } : item)));
    setRunHistory(current => [result.run, ...current.filter(item => item.runId !== runId)]);
    toast(`${p.name} simulation recorded`, { severity: "warning" });
    return result;
  }

  function recordFailure(failure) {
    setRunHistory(current => [failure, ...current.filter(item => item.runId !== failure.runId)]);
  }

  function addWorkflow(workflow) {
    setPbs(current => current.some(playbook => playbook.id === workflow.id) ? current : [
      ...current,
      { ...workflow, enabled: true, runs: 0, successRate: 100, avgSeconds: 0, lastRun: null, localOnly: true }
    ]);
  }

  const installedWorkflowIds = new Set(pbs.filter(playbook => playbook.localOnly).map(playbook => playbook.id));

  return (
    <Layout title="SOAR Playbooks" subtitle="Automated response workflows — run history, success rate and step breakdown" connected={connected} onOpenPalette={onOpenPalette}>
      <MuiAlert severity="info" sx={{ mb: 2 }}>Demo mode: playbook steps are simulated. The local API records run metadata only; it does not execute actions in SOAR.</MuiAlert>
      {loadError && <MuiAlert severity="warning" sx={{ mb: 2 }}>Could not load playbook data: {loadError}</MuiAlert>}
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
                <Grid item xs={4}><Typography sx={{ fontSize: 11, color: colors.textFaint }}>Runs</Typography><Typography sx={{ fontWeight: 800, fontSize: 20 }}>{p.runs}</Typography></Grid>
                <Grid item xs={4}><Typography sx={{ fontSize: 11, color: colors.textFaint }}>Average time</Typography><Typography sx={{ fontWeight: 800, fontSize: 20 }}>{p.avgSeconds}s</Typography></Grid>
                <Grid item xs={4}><Typography sx={{ fontSize: 11, color: colors.textFaint, mb: 0.5 }}>Success rate</Typography><Bar value={p.successRate} color={p.successRate >= 95 ? colors.ok : colors.warn} /></Grid>
              </Grid>
              <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mt: 1.8 }}>
                <Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>Last run: {p.lastRun ? new Date(p.lastRun).toLocaleString() : "Never"}</Typography>
                <Button size="small" variant="contained" startIcon={<PlayIcon />} disabled={!p.enabled} onClick={() => setActive(p)}>
                  Run now
                </Button>
              </Stack>
            </Panel>
          </Grid>
        ))}
      </Grid>
      <Panel title="Workflow Library" meta="Add starter workflows to your playbooks" sx={{ mt: 2.5 }}>
        <Grid container spacing={2}>
          {WORKFLOW_LIBRARY.map(workflow => {
            const installed = installedWorkflowIds.has(workflow.id);
            return (
              <Grid item xs={12} md={4} key={workflow.id}>
                <Box sx={{ height: "100%", p: 2, borderRadius: "12px", border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel, display: "flex", flexDirection: "column" }}>
                  <Typography sx={{ fontSize: 11, color: colors.accent, fontWeight: 800, letterSpacing: "0.03em" }}>{workflow.category}</Typography>
                  <Typography sx={{ mt: 0.5, fontSize: 15, fontWeight: 700 }}>{workflow.name}</Typography>
                  <Typography sx={{ mt: 0.6, mb: 1.5, fontSize: 12, lineHeight: 1.5, color: colors.textDim }}>{workflow.description}</Typography>
                  <Typography sx={{ fontSize: 11, color: colors.textFaint, mb: 1 }}>Trigger: {workflow.trigger}</Typography>
                  <Stack gap={0.6} sx={{ mb: 2, flex: 1 }}>
                    {workflow.steps.map((step, index) => (
                      <Typography key={step} sx={{ fontSize: 11.5, color: colors.textDim }}>
                        <Box component="span" sx={{ color: colors.accent, fontWeight: 800, mr: 0.8 }}>{index + 1}.</Box>{step}
                      </Typography>
                    ))}
                  </Stack>
                  <Button size="small" variant={installed ? "outlined" : "contained"} disabled={installed} onClick={() => addWorkflow(workflow)}>
                    {installed ? "Added to playbooks" : "Add to playbooks"}
                  </Button>
                </Box>
              </Grid>
            );
          })}
        </Grid>
        <Typography sx={{ mt: 1.5, fontSize: 11, color: colors.textFaint }}>
          Library workflows are added in this browser and run as local simulations; connect a SOAR service to execute them remotely.
        </Typography>
      </Panel>
      <Panel title="Recent Run History" meta={`${runHistory.length} recorded runs`} sx={{ mt: 2.5 }}>
        <Stack gap={1}>
          {runHistory.slice(0, 12).map(run => (
            <Box key={run.runId} sx={{ display: "grid", gridTemplateColumns: { xs: "1fr", sm: "minmax(150px,1.3fr) minmax(100px,0.7fr) minmax(180px,1fr)" }, gap: 1, p: 1.2, border: `1px solid ${colors.panelBorder}`, borderRadius: "9px" }}>
              <Box>
                <Typography sx={{ fontSize: 12.5, fontWeight: 700 }}>{run.name}</Typography>
                <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>Run {run.runId}</Typography>
              </Box>
              <Chip size="small" label={run.status === "failed" ? "Failed" : "Simulated"} color={run.status === "failed" ? "error" : "warning"} sx={{ justifySelf: "start" }} />
              <Box>
                <Typography sx={{ fontSize: 11.5, color: colors.textDim }}>{run.error || `${run.steps?.length || 0} steps · ${run.source === "local" ? "browser-only" : "demo API"}`}</Typography>
                {run.endedAt && <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{new Date(run.endedAt).toLocaleString()}</Typography>}
              </Box>
            </Box>
          ))}
          {!runHistory.length && <Typography sx={{ py: 2, textAlign: "center", fontSize: 12, color: colors.textFaint }}>No playbook runs recorded yet.</Typography>}
        </Stack>
      </Panel>
    <Runner key={active?.id || "closed"} pb={active} onClose={() => setActive(null)} onRun={finish} onFailure={recordFailure} />
    </Layout>
  );
}
