import { useCallback, useEffect, useState } from "react";
import { Alert, Box, Button, Chip, CircularProgress, Stack, Typography } from "@mui/material";
import RefreshIcon from "@mui/icons-material/RefreshOutlined";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import { detectionAgentApi } from "../api/client.js";
import { colors } from "../theme.js";
import DetectionCenterTabs from "../components/DetectionCenterTabs.jsx";

function severity(level) {
  if (level >= 12) return { label: "critical", color: "error" };
  if (level >= 8) return { label: "high", color: "warning" };
  if (level >= 5) return { label: "medium", color: "info" };
  return { label: "low", color: "success" };
}

function formatTime(timestamp) {
  const date = new Date(typeof timestamp === "number" ? timestamp * 1000 : timestamp);
  return Number.isNaN(date.getTime()) ? "Unknown" : date.toLocaleString();
}

export default function DetectionAgents({ onOpenPalette, activeTab = "agents", onTabChange }) {
  const [agents, setAgents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [connected, setConnected] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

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

  return (
    <Layout
      title="Detection Center"
      subtitle="FastAPI endpoint agents and rule-based detections · refreshes every 5 seconds"
      connected={connected}
      onOpenPalette={onOpenPalette}
      topRight={<Button size="small" onClick={load} startIcon={<RefreshIcon />} disabled={loading}>Refresh</Button>}
    >
      <Box sx={{ mb: 2 }}>
        <DetectionCenterTabs value={activeTab} onChange={onTabChange} />
      </Box>
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}

      <Stack gap={2}>
        <Panel title="Agents" meta={`${agents.length} registered`}>
          {loading && agents.length === 0 ? (
            <CircularProgress size={22} />
          ) : agents.length === 0 ? (
            <Typography sx={{ color: colors.textFaint, fontSize: 13 }}>No agents have reported yet.</Typography>
          ) : (
            <Stack gap={1}>
              {agents.map(agent => (
                <Box key={agent.agent_id} sx={{
                  display: "grid", gridTemplateColumns: "minmax(120px, 1fr) minmax(120px, 1fr) auto auto",
                  alignItems: "center", gap: 2, py: 1, borderBottom: `1px solid ${colors.panelBorder}`
                }}>
                  <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{agent.hostname}</Typography>
                  <Typography sx={{ fontSize: 12, color: colors.textDim }}>{agent.agent_id}</Typography>
                  <Typography sx={{ fontSize: 12, color: colors.textFaint }}>{formatTime(agent.last_seen)}</Typography>
                  <Chip size="small" label={agent.status} color={agent.status === "active" ? "success" : "default"} />
                </Box>
              ))}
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
              <Box sx={{ minWidth: 760 }}>
                <Box sx={{
                  display: "grid", gridTemplateColumns: "70px minmax(200px, 2fr) minmax(120px, 1fr) 100px 90px 170px",
                  gap: 1, pb: 1, borderBottom: `1px solid ${colors.panelBorder}`,
                  color: colors.textFaint, fontSize: 10, fontWeight: 700, textTransform: "uppercase"
                }}>
                  <span>Rule</span><span>Detection</span><span>Agent</span><span>Level</span><span>Source IP</span><span>Time</span>
                </Box>
                {alerts.map(alert => {
                  const level = severity(alert.level);
                  return (
                    <Box key={alert.id} sx={{
                      display: "grid", gridTemplateColumns: "70px minmax(200px, 2fr) minmax(120px, 1fr) 100px 90px 170px",
                      alignItems: "center", gap: 1, py: 1.2, borderBottom: `1px solid ${colors.panelBorder}`
                    }}>
                      <Typography sx={{ fontSize: 12 }}>#{alert.rule_id}</Typography>
                      <Box>
                        <Typography sx={{ fontSize: 12.5, fontWeight: 700 }}>{alert.description}</Typography>
                        <Typography title={alert.log} noWrap sx={{ maxWidth: 340, fontSize: 11, color: colors.textFaint }}>{alert.log}</Typography>
                      </Box>
                      <Typography sx={{ fontSize: 12 }}>{alert.hostname}</Typography>
                      <Chip size="small" label={`${level.label} · ${alert.level}`} color={level.color} />
                      <Typography sx={{ fontSize: 12 }}>{alert.source_ip || "—"}</Typography>
                      <Typography sx={{ fontSize: 11.5, color: colors.textDim }}>{formatTime(alert.ts)}</Typography>
                    </Box>
                  );
                })}
              </Box>
            </Box>
          )}
        </Panel>
      </Stack>
    </Layout>
  );
}
