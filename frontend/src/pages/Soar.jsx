import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Alert, Button, Checkbox, Chip, CircularProgress, Dialog, DialogActions, DialogContent, DialogTitle,
  Divider, FormControl, FormControlLabel, Grid, MenuItem, Select, Stack, Switch, TextField, Typography
} from "@mui/material";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import { api } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

const statusColor = status => status === "completed" || status === "approved" ? "success"
  : ["failed", "denied", "rejected", "expired"].includes(status) ? "error"
    : status === "dry_run" ? "info" : "warning";

function SectionTitle({ children, detail }) {
  return <Stack direction="row" justifyContent="space-between" alignItems="baseline" sx={{ mb: 1.4 }}>
    <Typography sx={{ fontSize: 14, fontWeight: 700 }}>{children}</Typography>
    {detail && <Typography sx={{ fontSize: 11, color: colors.textFaint }}>{detail}</Typography>}
  </Stack>;
}

export default function Soar({ onOpenPalette }) {
  const { connected } = useLiveConnection();
  const navigate = useNavigate();
  const [workflows, setWorkflows] = useState([]);
  const [executions, setExecutions] = useState([]);
  const [approvals, setApprovals] = useState([]);
  const [actions, setActions] = useState([]);
  const [protectedAssets, setProtectedAssets] = useState([]);
  const [controls, setControls] = useState(null);
  const [approvalAccess, setApprovalAccess] = useState(true);
  const [approvalLoadError, setApprovalLoadError] = useState("");
  const [pauseReason, setPauseReason] = useState("Paused from the SOAR safety console");
  const [asset, setAsset] = useState({ kind: "ip", value: "", label: "", reason: "" });
  const [comments, setComments] = useState({});
  const [approvalToConfirm, setApprovalToConfirm] = useState(null);
  const [approvalAcknowledged, setApprovalAcknowledged] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);
  const loadingRef = useRef(false);
  const duplicateAsset = protectedAssets.some(item => item.active && item.kind === asset.kind
    && item.value.trim().toLocaleLowerCase() === asset.value.trim().toLocaleLowerCase());

  async function load() {
    if (loadingRef.current) return;
    loadingRef.current = true;
    setRefreshing(true);
    const [wf, ex, approvalResult, actionResult, controlResult, assetResult] = await Promise.allSettled([
      api.soarWorkflows(), api.soarExecutions(), api.soarApprovals(), api.soarResponseActions(),
      api.soarSafetyControls(), api.soarProtectedAssets()
    ]);
    const results = [wf, ex, approvalResult, actionResult, controlResult, assetResult];
    const approvalForbidden = approvalResult.status === "rejected"
      && /failed:\s*403\b/.test(approvalResult.reason instanceof Error ? approvalResult.reason.message : "");
    const failures = results.filter((result, index) =>
      result.status === "rejected" && !(index === 2 && approvalForbidden)
    );
    if (wf.status === "fulfilled") setWorkflows(wf.value);
    if (ex.status === "fulfilled") setExecutions(ex.value);
    if (approvalResult.status === "fulfilled") {
      setApprovals(approvalResult.value);
      setApprovalAccess(true);
      setApprovalLoadError("");
    } else {
      const approvalMessage = approvalResult.reason instanceof Error
        ? approvalResult.reason.message
        : "Could not load pending approvals.";
      if (/failed:\s*403\b/.test(approvalMessage)) {
        setApprovals([]);
        setApprovalAccess(false);
        setApprovalLoadError("");
      } else {
        setApprovalAccess(true);
        setApprovalLoadError(approvalMessage);
      }
    }
    if (actionResult.status === "fulfilled") setActions(actionResult.value);
    if (controlResult.status === "fulfilled") setControls(controlResult.value);
    if (assetResult.status === "fulfilled") setProtectedAssets(assetResult.value);
    setError(failures.length ? "Some SOAR data could not be refreshed. Existing data is retained where possible." : "");
    setLastUpdated(new Date());
    loadingRef.current = false;
    setRefreshing(false);
  }

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => {
      if (!document.hidden) void load();
    }, 30000);
    return () => window.clearInterval(timer);
  }, []);

  async function withBusy(work, successMessage) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await work();
      if (successMessage) setNotice(successMessage);
      await load();
      return true;
    } catch (e) {
      setError(e instanceof Error ? e.message : "SOAR request failed.");
      return false;
    } finally {
      setBusy(false);
    }
  }

  function updateControl(body) {
    return withBusy(async () => {
      const next = await api.updateSoarSafetyControls(body);
      setControls(next);
    }, "Safety controls updated.");
  }

  function decide(requestId, approve) {
    return withBusy(() => api.decideSoarApproval(requestId, approve, comments[requestId] || ""),
      approve ? "Approval recorded and action queued." : "Request denied.");
  }

  async function confirmApproval() {
    if (!approvalToConfirm || !approvalAcknowledged) return;
    const succeeded = await decide(approvalToConfirm.request_id, true);
    if (succeeded) {
      setApprovalToConfirm(null);
      setApprovalAcknowledged(false);
    }
  }

  function addAsset() {
    return withBusy(async () => {
      await api.addSoarProtectedAsset(asset);
      setAsset({ ...asset, value: "", label: "", reason: "" });
    }, "Protected asset added.");
  }

  function deleteAsset(id) {
    return withBusy(() => api.deleteSoarProtectedAsset(id), "Protected asset removed.");
  }

  return (
    <Layout
      title="SOAR Operations"
      subtitle="Approvals, response safety, and execution monitoring"
      connected={connected}
      onOpenPalette={onOpenPalette}
      topRight={<Stack direction="row" spacing={1} alignItems="center">
        {lastUpdated && <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
          Updated {lastUpdated.toLocaleTimeString()}
        </Typography>}
        <Button size="small" variant="outlined" startIcon={refreshing ? <CircularProgress size={14} /> : <RefreshIcon />}
          disabled={refreshing || busy} onClick={() => void load()}>
          Refresh
        </Button>
      </Stack>}
    >
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
      {notice && <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice("")}>{notice}</Alert>}

      <Grid container spacing={2}>
        <Grid item xs={12}>
          <Panel>
            <SectionTitle detail="These controls are enforced by the backend for every request.">Safety controls</SectionTitle>
            {controls ? <Stack direction={{ xs: "column", sm: "row" }} gap={2} alignItems={{ sm: "center" }}>
              <FormControlLabel control={<Switch checked={Boolean(controls.automation_paused)} disabled={busy}
                onChange={(_, checked) => updateControl({ automation_paused: checked, pause_reason: checked ? pauseReason : undefined })} />}
                label="Pause all automation" />
              <FormControlLabel control={<Switch checked={Boolean(controls.global_dry_run)} disabled={busy}
                onChange={(_, checked) => updateControl({ global_dry_run: checked })} />}
                label="Global dry-run" />
              {controls.automation_paused && <Chip size="small" color="error" label={controls.pause_reason || "Paused"} />}
              <TextField size="small" label="Pause reason" value={pauseReason} onChange={e => setPauseReason(e.target.value)} sx={{ minWidth: 260 }} />
            </Stack> : <Typography sx={{ fontSize: 12, color: colors.textFaint }}>Safety controls are unavailable for this account or the API is not responding.</Typography>}
          </Panel>
        </Grid>

        <Grid item xs={12} lg={7}>
          <Panel>
            <SectionTitle detail={`${approvals.length} pending`}>Approvals inbox</SectionTitle>
            {!approvalAccess
              ? <Alert severity="info">This account needs the approver or admin role to review response requests.</Alert>
              : approvals.length === 0
                ? approvalLoadError
                  ? <Alert severity="error">{approvalLoadError}</Alert>
                  : <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No pending approvals.</Typography>
                : <Stack spacing={1.2}>{approvals.map(item => <Stack key={item.request_id} spacing={0.8} sx={{ p: 1.3, border: `1px solid ${colors.border}`, borderRadius: 1 }}>
                  <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" gap={1}>
                    <Typography sx={{ fontSize: 13, fontWeight: 700, textTransform: "capitalize" }}>{item.action.replaceAll("_", " ")} · {item.target}</Typography>
                    <Typography sx={{ fontSize: 11, color: colors.textFaint }}>Requested by {item.requested_by_username} · {new Date(item.requested_at).toLocaleString()}</Typography>
                  </Stack>
                  <Typography sx={{ fontSize: 12, color: colors.textDim }}>{item.reason}</Typography>
                  <Typography sx={{ fontSize: 10.5, color: colors.textFaint, overflowWrap: "anywhere" }}>Request {item.request_id} · expires {new Date(item.expires_at).toLocaleString()}</Typography>
                  <Stack direction={{ xs: "column", sm: "row" }} gap={1}>
                    <TextField size="small" fullWidth label="Decision comment (optional)" value={comments[item.request_id] || ""}
                      onChange={e => setComments(prev => ({ ...prev, [item.request_id]: e.target.value }))} />
                    <Button color="success" variant="contained" disabled={busy} onClick={() => {
                      setApprovalAcknowledged(false);
                      setApprovalToConfirm(item);
                    }}>Review & approve</Button>
                    <Button color="error" variant="outlined" disabled={busy} onClick={() => decide(item.request_id, false)}>Deny</Button>
                  </Stack>
                </Stack>)}</Stack>}
          </Panel>
        </Grid>

        <Grid item xs={12} lg={5}>
          <Panel>
            <SectionTitle detail="Admin role required to change this list">Protected assets</SectionTitle>
            <Stack spacing={1}>
              <FormControl size="small" fullWidth>
                <Select value={asset.kind} onChange={e => setAsset(prev => ({ ...prev, kind: e.target.value }))}>
                  <MenuItem value="ip">IP address</MenuItem><MenuItem value="cidr">CIDR range</MenuItem>
                  <MenuItem value="hostname">Hostname</MenuItem><MenuItem value="agent_id">Agent ID</MenuItem>
                </Select>
              </FormControl>
              <TextField size="small" label="Value" value={asset.value} onChange={e => setAsset(prev => ({ ...prev, value: e.target.value }))} />
              <TextField size="small" label="Label" value={asset.label} onChange={e => setAsset(prev => ({ ...prev, label: e.target.value }))} />
              <TextField size="small" label="Reason (optional)" value={asset.reason} onChange={e => setAsset(prev => ({ ...prev, reason: e.target.value }))} />
              {duplicateAsset && <Alert severity="info">That asset is already protected. Remove the existing entry first if you need to change its label.</Alert>}
              <Button variant="outlined" disabled={busy || duplicateAsset || !asset.value.trim() || !asset.label.trim()} onClick={addAsset}>Protect asset</Button>
            </Stack>
            <Divider sx={{ my: 1.5, borderColor: colors.panelBorder }} />
            <Stack spacing={0.7}>
              {protectedAssets.filter(item => item.active).map(item => <Stack key={item.id} direction="row" justifyContent="space-between" alignItems="center" gap={1} sx={{ p: 0.8, border: `1px solid ${colors.border}`, borderRadius: 1 }}>
                <div><Typography sx={{ fontSize: 12, fontWeight: 700 }}>{item.label}</Typography><Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{item.kind}: {item.value}</Typography></div>
                <Button size="small" color="error" disabled={busy} onClick={() => deleteAsset(item.id)}>Remove</Button>
              </Stack>)}
              {!protectedAssets.some(item => item.active) && <Typography sx={{ fontSize: 11, color: colors.textFaint }}>No protected assets configured.</Typography>}
            </Stack>
          </Panel>
        </Grid>

        <Grid item xs={12}>
          <Panel>
            <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" alignItems={{ sm: "center" }} gap={1}>
              <div>
                <SectionTitle detail={`${workflows.length} configured`}>Workflow definitions</SectionTitle>
                <Typography sx={{ fontSize: 12, color: colors.textFaint }}>Create, edit, connect, and test native workflows in the visual builder.</Typography>
              </div>
              <Button variant="contained" onClick={() => navigate("/workflow-builder")}>Open workflow builder</Button>
            </Stack>
            {workflows.length > 0 && <Stack spacing={0.7} sx={{ mt: 1.4 }}>
              {workflows.slice(0, 5).map(workflow => <Stack key={workflow.id} direction="row" justifyContent="space-between" alignItems="center" gap={1} sx={{ p: 0.9, border: `1px solid ${colors.border}`, borderRadius: 1 }}>
                <div><Typography sx={{ fontSize: 12, fontWeight: 700 }}>{workflow.name}</Typography><Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>Version {workflow.version || 1} · {workflow.enabled ? "enabled" : "disabled"} · {workflow.dry_run_default ? "dry-run by default" : "live mode available"}</Typography></div>
                <Chip size="small" label={workflow.mode || "native"} />
              </Stack>)}
            </Stack>}
          </Panel>
        </Grid>

        <Grid item xs={12}>
          <Panel>
            <SectionTitle detail={`${actions.length} most recent`}>Response action history</SectionTitle>
            <Stack spacing={0.8}>
              {actions.map(action => <Stack key={action.request_id} direction={{ xs: "column", sm: "row" }} justifyContent="space-between" gap={1} sx={{ p: 1, border: `1px solid ${colors.border}`, borderRadius: 1 }}>
                <div><Typography sx={{ fontSize: 12, fontWeight: 700, textTransform: "capitalize" }}>{action.action.replaceAll("_", " ")} · {action.target}</Typography>
                  <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>Request {action.request_id}{action.expires_at ? ` · expires ${new Date(action.expires_at).toLocaleString()}` : ""}{action.verified_at ? ` · verified ${new Date(action.verified_at).toLocaleString()}` : ""}</Typography></div>
                <Chip size="small" color={statusColor(action.status)} label={`${action.dry_run ? "dry run · " : ""}${action.status.replaceAll("_", " ")}`} />
              </Stack>)}
              {!actions.length && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No response actions recorded.</Typography>}
            </Stack>
          </Panel>
        </Grid>

        <Grid item xs={12}>
          <Panel>
            <SectionTitle>Recent executions</SectionTitle>
            <Stack spacing={1}>
              {executions.map(ex => <Stack key={ex.id} sx={{ p: 1, border: `1px solid ${colors.border}`, borderRadius: 1 }}>
                <Stack direction="row" justifyContent="space-between"><Typography sx={{ fontSize: 12, fontWeight: 700 }}>Execution #{ex.id}</Typography><Chip size="small" color={statusColor(ex.status)} label={ex.status?.replaceAll("_", " ")} /></Stack>
                <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{ex.started_at ? new Date(ex.started_at).toLocaleString() : "Not started"}{ex.finished_at ? ` · finished ${new Date(ex.finished_at).toLocaleString()}` : ""}</Typography>
                {ex.result && <ExecutionDetails value={ex.result} />}
              </Stack>)}
              {!executions.length && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No executions yet.</Typography>}
            </Stack>
          </Panel>
        </Grid>
      </Grid>
      <Dialog
        open={Boolean(approvalToConfirm)}
        onClose={() => {
          if (busy) return;
          setApprovalToConfirm(null);
          setApprovalAcknowledged(false);
        }}
        fullWidth
        maxWidth="sm"
      >
        <DialogTitle>Review response approval</DialogTitle>
        <DialogContent>
          {approvalToConfirm && <Stack spacing={1.5} sx={{ mt: 1 }}>
            <Alert severity="warning">
              Approving queues this action for execution. Confirm the target and justification before authorizing it.
              {controls?.global_dry_run && " Global dry-run is enabled; the action will be simulated."}
              {controls?.automation_paused && " Automation is paused; the backend will enforce the pause."}
            </Alert>
            <Typography sx={{ fontSize: 13, fontWeight: 700, textTransform: "capitalize" }}>
              {approvalToConfirm.action.replaceAll("_", " ")} · {approvalToConfirm.target}
            </Typography>
            <Typography sx={{ fontSize: 12, color: colors.textDim }}>
              {approvalToConfirm.reason}
            </Typography>
            <Typography sx={{ fontSize: 11, color: colors.textFaint }}>
              Requested by {approvalToConfirm.requested_by_username} · expires {new Date(approvalToConfirm.expires_at).toLocaleString()}
            </Typography>
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint, overflowWrap: "anywhere" }}>
              Request {approvalToConfirm.request_id}
            </Typography>
            <FormControlLabel
              control={<Checkbox checked={approvalAcknowledged} onChange={event => setApprovalAcknowledged(event.target.checked)} />}
              label="I reviewed the target and reason, and authorize this response action."
            />
          </Stack>}
        </DialogContent>
        <DialogActions sx={{ p: 2, pt: 0 }}>
          <Button disabled={busy} onClick={() => {
            setApprovalToConfirm(null);
            setApprovalAcknowledged(false);
          }}>Cancel</Button>
          <Button color="success" variant="contained" disabled={busy || !approvalAcknowledged} onClick={confirmApproval}>
            Approve and queue action
          </Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}

function ExecutionDetails({ value }) {
  const steps = Array.isArray(value.results) ? value.results : [];
  return <Stack spacing={0.6} sx={{ mt: 0.8 }}>
    {steps.map((step, index) => <Stack key={step.step_id || index} direction="row" alignItems="center" gap={1} sx={{ p: 0.7, borderLeft: `2px solid ${colors.accent}`, bgcolor: colors.bg }}>
      <Chip size="small" color={statusColor(step.status)} label={step.status?.replaceAll("_", " ") || "unknown"} />
      <Typography sx={{ fontSize: 11.5, fontWeight: 700 }}>{step.step_id || `Step ${index + 1}`}</Typography>
      {(step.message || step.error || step.request_id) && <Typography sx={{ fontSize: 10.5, color: colors.textFaint, overflowWrap: "anywhere" }}>{step.error || step.message || `Request ${step.request_id}`}</Typography>}
    </Stack>)}
    <details>
      <summary style={{ cursor: "pointer", color: colors.textFaint, fontSize: 10.5 }}>Execution details</summary>
      <Typography component="pre" sx={{ mt: 0.7, mb: 0, p: 1, maxHeight: 220, overflow: "auto", whiteSpace: "pre-wrap", overflowWrap: "anywhere", fontSize: 10.5, color: colors.textDim, bgcolor: colors.bg, borderRadius: 1 }}>
        {JSON.stringify(value, null, 2)}
      </Typography>
    </details>
  </Stack>;
}
