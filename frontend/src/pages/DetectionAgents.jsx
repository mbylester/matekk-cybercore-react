import { useCallback, useEffect, useState } from "react";
import { Alert, Box, Button, Chip, CircularProgress, Dialog, DialogActions, DialogContent, DialogTitle, Stack, TextField, Typography } from "@mui/material";
import RefreshIcon from "@mui/icons-material/RefreshOutlined";
import Layout from "../components/Layout.jsx";
import AgentOwner from "../components/AgentOwner.jsx";
import Panel from "../components/Panel.jsx";
import { detectionAgentApi } from "../api/client.js";
import { stackedRows } from "../lib/stackedRows.js";
import { colors } from "../theme.js";
import DetectionCenterTabs from "../components/DetectionCenterTabs.jsx";

function severity(level) {
  if (level >= 12) return { label: "critical", color: "error" };
  if (level >= 8) return { label: "high", color: "warning" };
  if (level >= 5) return { label: "medium", color: "info" };
  return { label: "low", color: "success" };
}

function formatTime(timestamp) {
  if (!timestamp) return "Never";
  const date = new Date(typeof timestamp === "number" ? timestamp * 1000 : timestamp);
  return Number.isNaN(date.getTime()) ? "Unknown" : date.toLocaleString();
}

function downloadEnrollment(agent) {
  const file = new Blob([JSON.stringify(agent, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(file);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${agent.agent_id}-enrollment.json`;
  link.click();
  URL.revokeObjectURL(url);
}

async function downloadPkiBundle(agent) {
  const blob = await detectionAgentApi.pkiBundle(agent);
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${agent.agent_id}-pki.zip`;
  link.click();
  URL.revokeObjectURL(url);
}

export default function DetectionAgents({ onOpenPalette, activeTab = "agents", onTabChange }) {
  const [agents, setAgents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [connected, setConnected] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [addOpen, setAddOpen] = useState(false);
  const [newHostname, setNewHostname] = useState("");
  const [enrollmentCount, setEnrollmentCount] = useState(1);
  const [owner, setOwner] = useState("");
  const [enrollment, setEnrollment] = useState(null);
  const [busy, setBusy] = useState(false);
  const [selectedAgent, setSelectedAgent] = useState(null);
  const [agentOverview, setAgentOverview] = useState(null);
  const [agentOverviewError, setAgentOverviewError] = useState("");

  const load = useCallback(async (showLoading = true) => {
    if (showLoading) setLoading(true);
    setError("");
    try {
      const [health, agentList, alertList] = await Promise.all([
        detectionAgentApi.readiness(),
        detectionAgentApi.agents(),
        detectionAgentApi.alerts()
      ]);
      setConnected(health.ready === true);
      setAgents(agentList);
      setAlerts(alertList);
    } catch (err) {
      setConnected(false);
      setError(err instanceof Error ? err.message : "Could not load detection agent data.");
    } finally {
      if (showLoading) setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
    const interval = setInterval(() => load(false), 5000);
    return () => clearInterval(interval);
  }, [load]);

  useEffect(() => {
    if (!selectedAgent) { setAgentOverview(null); setAgentOverviewError(""); return; }
    let active = true;
    setAgentOverview(null);
    setAgentOverviewError("");
    detectionAgentApi.agentOverview(selectedAgent.agent_id)
      .then(value => { if (active) setAgentOverview(value); })
      .catch(err => { if (active) setAgentOverviewError(err.message || "Agent details unavailable."); });
    return () => { active = false; };
  }, [selectedAgent?.agent_id]);

  return (
    <Layout
      title="Detection Center"
      subtitle="Agents on your computers and what they detected. Updates every 5 seconds."
      connected={connected}
      onOpenPalette={onOpenPalette}
      topRight={<Button size="small" onClick={load} startIcon={<RefreshIcon />} disabled={loading}>Refresh</Button>}
    >
      <Box sx={{ mb: 2 }}>
        <DetectionCenterTabs value={activeTab} onChange={onTabChange} />
      </Box>
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}

      <Stack gap={2}>
        <Panel title="Agents" meta={loading && !agents.length ? "Loading agents…" : `${agents.length} registered`} action={<Button size="small" variant="contained" onClick={() => { setEnrollment(null); setAddOpen(true); }}>Add agent</Button>}>
          {loading && agents.length === 0 ? (
            <CircularProgress size={22} />
          ) : agents.length === 0 ? (
            <Typography sx={{ color: colors.textFaint, fontSize: 13 }}>No agents have reported yet.</Typography>
          ) : (
            <Stack gap={1}>
              <Box sx={{ overflowX: "auto" }}>
                <Box sx={{ minWidth: { md: 880 }, ...stackedRows }}>
                  <Box className="stack-head" sx={{ display: "grid", gridTemplateColumns: "1.2fr 1fr 1fr 1fr 1.2fr 1.2fr auto", gap: 1.5, pb: 1, color: colors.textFaint, fontSize: 10, fontWeight: 700, textTransform: "uppercase" }}>
                    <span>Host / Agent</span><span>IP</span><span>OS</span><span>Collector</span><span>Last event</span><span>Last check-in</span><span>Status</span>
                  </Box>
                  {agents.map(agent => (
                    <Box key={agent.agent_id} className="stack-row" onClick={() => setSelectedAgent(agent)} sx={{ display: "grid", gridTemplateColumns: "1.2fr 1fr 1fr 1fr 1.2fr 1.2fr auto", alignItems: "center", gap: 1.5, py: 1, borderTop: `1px solid ${colors.panelBorder}`, cursor: "pointer" }}>
                      <Box><Typography sx={{ fontSize: 12.5, fontWeight: 700 }}>{agent.hostname}</Typography><Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{agent.agent_id} · Owner: {agent.owner_user_id || "Unassigned"}</Typography></Box>
                      <Typography data-label="IP" sx={{ fontSize: 11.5, color: colors.textDim }}>{agent.last_ip || "—"}</Typography>
                      <Typography data-label="OS" sx={{ fontSize: 11.5, color: colors.textDim }}>{agent.os || "Unknown"}</Typography>
                      <Box data-label="Collector">
                        <Typography sx={{ fontSize: 11.5, color: colors.textDim }}>{agent.collector_host || "Unknown"}</Typography>
                        <Typography sx={{ fontSize: 10, color: colors.textFaint }}>{agent.version || "Unknown version"}</Typography>
                      </Box>
                      <Typography data-label="Last event" sx={{ fontSize: 11, color: colors.textFaint }}>{formatTime(agent.last_event_at)}</Typography>
                      <Typography data-label="Last check-in" sx={{ fontSize: 11, color: colors.textFaint }}>{formatTime(agent.last_heartbeat_at)}</Typography>
                      <Stack data-label="Status" direction="row" gap={0.5} alignItems="center"><Chip size="small" label={agent.status} color={agent.status === "active" ? "success" : "default"} />{agent.status !== "disabled" && <Button size="small" color="error" onClick={async event => { event.stopPropagation(); await detectionAgentApi.disable(agent.agent_id); await load(false); }}>Disable</Button>}</Stack>
                    </Box>
                  ))}
                </Box>
              </Box>
            </Stack>
          )}
        </Panel>

        <Panel title="Detection alerts" meta={`${alerts.length} most recent`}>
          {loading && alerts.length === 0 ? (
            <CircularProgress size={22} />
          ) : alerts.length === 0 ? (
            <Typography sx={{ color: colors.textFaint, fontSize: 13 }}>No detections have been raised yet.</Typography>
          ) : (
            <Box sx={{ overflowX: "auto" }}>
              <Box sx={{ minWidth: { md: 760 }, ...stackedRows }}>
                <Box className="stack-head" sx={{
                  display: "grid", gridTemplateColumns: "70px minmax(200px, 2fr) minmax(120px, 1fr) 100px 90px 170px",
                  gap: 1, pb: 1, borderBottom: `1px solid ${colors.panelBorder}`,
                  color: colors.textFaint, fontSize: 10, fontWeight: 700, textTransform: "uppercase"
                }}>
                  <span>Rule</span><span>Detection</span><span>Agent</span><span>Level</span><span>Source IP</span><span>Time</span>
                </Box>
                {alerts.map(alert => {
                  const level = severity(alert.level);
                  return (
                    <Box key={alert.id} className="stack-row" sx={{
                      display: "grid", gridTemplateColumns: "70px minmax(200px, 2fr) minmax(120px, 1fr) 100px 90px 170px",
                      alignItems: "center", gap: 1, py: 1.2, borderBottom: `1px solid ${colors.panelBorder}`
                    }}>
                      <Typography data-label="Rule" sx={{ fontSize: 12 }}>#{alert.rule_id}</Typography>
                      <Box>
                        <Typography sx={{ fontSize: 12.5, fontWeight: 700 }}>{alert.description}</Typography>
                        <Typography title={alert.log} noWrap sx={{ maxWidth: 340, fontSize: 11, color: colors.textFaint }}>{alert.log}</Typography>
                      </Box>
                      <Typography data-label="Agent" sx={{ fontSize: 12 }}>{alert.hostname}</Typography>
                      <Box data-label="Level"><Chip size="small" label={`${level.label} · ${alert.level}`} color={level.color} /></Box>
                      <Typography data-label="Source IP" sx={{ fontSize: 12 }}>{alert.source_ip || "—"}</Typography>
                      <Typography data-label="Time" sx={{ fontSize: 11.5, color: colors.textDim }}>{formatTime(alert.ts)}</Typography>
                    </Box>
                  );
                })}
              </Box>
            </Box>
          )}
        </Panel>
      </Stack>
      <Dialog open={addOpen} onClose={() => !busy && setAddOpen(false)} fullWidth maxWidth="sm">
        <DialogTitle>{enrollment ? "Agent enrolled" : "Add agent"}</DialogTitle>
        <DialogContent>
          {enrollment ? <Stack gap={1.5} sx={{ pt: 1 }}><Alert severity="warning">Download each enrollment file now. Each contains a one-time key and is shown only once.</Alert>{enrollment.agents.map(agent => <Stack key={agent.agent_id} direction={{ xs: "column", sm: "row" }} gap={1} alignItems={{ sm: "center" }} sx={{ p: 1, border: `1px solid ${colors.panelBorder}`, borderRadius: 1 }}><Box sx={{ flex: 1 }}><Typography sx={{ fontSize: 12, fontWeight: 700 }}>{agent.hostname}</Typography><Typography sx={{ fontSize: 10, color: colors.textFaint }}>{agent.agent_id}</Typography><Typography sx={{ fontSize: 10, color: colors.textDim, overflowWrap: "anywhere" }}>{agent.enrollment_key}</Typography></Box><Button size="small" onClick={() => downloadEnrollment(agent)}>Download enrollment JSON</Button></Stack>)}<Button onClick={() => navigator.clipboard.writeText(JSON.stringify(enrollment.agents, null, 2))}>Copy all configs</Button><Typography variant="caption">On each VM, use only its matching JSON file and installer. See collector/AGENT_INSTALL.md.</Typography></Stack> : <Stack gap={2} sx={{ pt: 1 }}><TextField autoFocus label="Hostname prefix" value={newHostname} onChange={event => setNewHostname(event.target.value)} required helperText="Hosts are named with a numeric suffix, such as workstation-01." /><TextField label="Number of agents" type="number" value={enrollmentCount} onChange={event => setEnrollmentCount(Math.max(1, Math.min(50, Number(event.target.value) || 1)))} inputProps={{ min: 1, max: 50 }} /><TextField label="Owner user ID (optional)" value={owner} onChange={event => setOwner(event.target.value)} helperText="Assign these VMs to an operator." /></Stack>}
        </DialogContent>
        <DialogActions>
          {enrollment && <Button
            disabled={busy}
            variant="outlined"
            onClick={async () => {
              setBusy(true);
              setError("");
              try {
                for (const agent of enrollment.agents) await downloadPkiBundle(agent);
              } catch (err) {
                setError(err.message || "PKI bundle download failed.");
              } finally {
                setBusy(false);
              }
            }}
          >
            Download all PKI ZIPs
          </Button>}
          <Button onClick={() => setAddOpen(false)}>{enrollment ? "Done" : "Cancel"}</Button>
          {!enrollment && <Button disabled={!newHostname.trim() || busy} variant="contained" onClick={async () => { setBusy(true); setError(""); try { setEnrollment(await detectionAgentApi.enrollBulk({ hostname_prefix: newHostname.trim(), count: enrollmentCount, owner_user_id: owner.trim() || null })); await load(false); } catch (err) { setError(err.message || "Enrollment failed"); } finally { setBusy(false); } }}>Create {enrollmentCount} agent{enrollmentCount === 1 ? "" : "s"}</Button>}
        </DialogActions>
      </Dialog>
      <Dialog open={Boolean(selectedAgent)} onClose={() => setSelectedAgent(null)} fullWidth maxWidth="md">
        <DialogTitle>{selectedAgent?.hostname || "Agent details"}</DialogTitle>
        <DialogContent>
          {agentOverviewError && <Alert severity="error" sx={{ mt: 1 }}>{agentOverviewError}</Alert>}
          {!agentOverview && !agentOverviewError && <CircularProgress size={22} sx={{ mt: 2 }} />}
          {agentOverview && <Stack gap={2} sx={{ pt: 1 }}>
            <Box>
              <AgentOwner
                key={selectedAgent.agent_id}
                agent={selectedAgent}
                onChanged={ownerUserId => {
                  setSelectedAgent(current => current && { ...current, owner_user_id: ownerUserId });
                  load(false);
                }}
              />
              <Typography>Status: {agentOverview.health.status} · IP: {selectedAgent.last_ip || "Unknown"} · OS/version: {selectedAgent.os || "Unknown"} / {selectedAgent.version || "Unknown"}</Typography>
              <Typography>Collector: {selectedAgent.collector_host || "Unknown (not reported yet)"}</Typography>
              <Typography>Last heartbeat: {formatTime(agentOverview.health.last_heartbeat_at)} · Last event: {formatTime(agentOverview.health.last_event_at)}</Typography>
              <Typography sx={{ fontSize: 11, color: colors.textFaint }}>Agent ID: {selectedAgent.agent_id}</Typography>
            </Box>
            <Box>
              <Typography sx={{ fontWeight: 700, mb: 0.5 }}>Source status</Typography>
              {agentOverview.sources.length ? agentOverview.sources.map(source => <Typography key={source.source_type} sx={{ fontSize: 12 }}>{source.source_type}: {source.status} · {source.event_count} recent event(s) · {formatTime(source.last_event_at)}</Typography>) : <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No events have been received from this agent.</Typography>}
            </Box>
            <Box>
              <Typography sx={{ fontWeight: 700, mb: 0.5 }}>Recent events</Typography>
              {agentOverview.events.length ? agentOverview.events.slice(0, 10).map((event, index) => <Typography key={event.id || `${event.event_time}-${index}`} noWrap title={event.normalized_event?.message || event.message || ""} sx={{ fontSize: 11.5 }}>{formatTime(event.event_time)} · {event.source_type || "unknown source"} · {event.normalized_event?.message || event.message || event.event_id || "Event"}</Typography>) : <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No recent events.</Typography>}
            </Box>
            <Box>
              <Typography sx={{ fontWeight: 700, mb: 0.5 }}>Recent alerts</Typography>
              {agentOverview.alerts.length ? agentOverview.alerts.slice(0, 10).map(alert => <Typography key={alert.id} noWrap sx={{ fontSize: 11.5 }}>{formatTime(alert.ts)} · Level {alert.level} · {alert.description}</Typography>) : <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No recent alerts.</Typography>}
            </Box>
          </Stack>}
        </DialogContent>
        <DialogActions><Button onClick={() => setSelectedAgent(null)}>Close</Button></DialogActions>
      </Dialog>
    </Layout>
  );
}
