import { useCallback, useEffect, useState } from "react";
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Grid,
  Paper,
  Stack,
  Typography
} from "@mui/material";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import OpenInNewIcon from "@mui/icons-material/OpenInNewRounded";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import { detectionAgentApi } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

const MONITORING_HOST =
  typeof window !== "undefined" ? window.location.hostname : "localhost";

const MONITORING_LINKS = [
  { name: "Grafana dashboard", description: "API, queue, ingest, search, and evidence panels", href: `http://${MONITORING_HOST}:3000/d/matekk-operations/matekk-cybercore-operations` },
  { name: "Prometheus", description: "Scrape targets, live metrics, and alert rules", href: `http://${MONITORING_HOST}:9090` },
  { name: "Loki logs", description: "Open Grafana Explore and select the Loki data source", href: `http://${MONITORING_HOST}:3000/explore` },
  { name: "Tempo traces", description: "Open Grafana Explore and select the Tempo data source", href: `http://${MONITORING_HOST}:3000/explore` },
  { name: "SeaweedFS S3 endpoint", description: `Private evidence object storage on ${MONITORING_HOST}:8333`, href: `http://${MONITORING_HOST}:8333` }
];

function ServiceStatus({ label, ready, detail }) {
  const tone = ready === true ? colors.ok : ready === false ? colors.crit : colors.textFaint;
  return (
    <Box sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 2, py: 1.1, borderBottom: `1px solid ${colors.panelBorder}` }}>
      <Box sx={{ display: "flex", alignItems: "center", gap: 1 }}>
        <Box component="span" sx={{ width: 8, height: 8, borderRadius: "50%", bgcolor: tone, boxShadow: ready === true ? `0 0 10px ${tone}` : "none" }} />
        <Typography sx={{ fontSize: 13, fontWeight: 600 }}>{label}</Typography>
      </Box>
      <Typography sx={{ fontSize: 12, color: tone, textAlign: "right" }}>{detail}</Typography>
    </Box>
  );
}

export default function Operations({ onOpenPalette }) {
  const [health, setHealth] = useState(null);
  const [readiness, setReadiness] = useState(null);
  const [error, setError] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [updatedAt, setUpdatedAt] = useState(null);
  const { connected } = useLiveConnection();

  const refresh = useCallback(async () => {
    setRefreshing(true);
    const [healthResult, readinessResult] = await Promise.allSettled([
      detectionAgentApi.health(),
      detectionAgentApi.readiness()
    ]);
    if (healthResult.status === "fulfilled") setHealth(healthResult.value);
    if (readinessResult.status === "fulfilled") setReadiness(readinessResult.value);
    const failures = [healthResult, readinessResult].filter(result => result.status === "rejected");
    setError(failures.length ? "One or more health checks could not reach the API." : "");
    setUpdatedAt(new Date());
    setRefreshing(false);
  }, []);

  useEffect(() => {
    refresh();
    const timer = window.setInterval(refresh, 15000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const queue = health?.queue;
  const dependencies = [
    { label: "FastAPI", ready: health?.ok === true, detail: health?.ok ? "Responding" : health ? "Unavailable" : "Checking" },
    { label: "PostgreSQL", ready: health?.database_available, detail: health?.database_available ? "Available" : health ? "Unavailable" : "Checking" },
    ...(queue ? [
      { label: "Redis", ready: queue.redis_available, detail: queue.redis_available ? "Available" : "Unavailable" },
      { label: "Queue worker", ready: queue.worker_alive, detail: queue.worker_alive ? "Heartbeat seen" : "No recent heartbeat" }
    ] : [])
  ];

  return (
    <Layout
      title="Operations"
      subtitle="Live dependency readiness and local observability links"
      connected={connected}
      onOpenPalette={onOpenPalette}
      topRight={(
        <Button size="small" onClick={refresh} disabled={refreshing} startIcon={refreshing ? <CircularProgress size={14} /> : <RefreshIcon />}>
          Refresh
        </Button>
      )}
    >
      <Grid container spacing={1.5}>
        <Grid item xs={12} lg={5}>
          <Panel source="live" title="Service readiness" meta={updatedAt ? `Updated ${updatedAt.toLocaleTimeString()}` : "Checking"}>
            {error && <Alert severity="warning" sx={{ mb: 1.5 }}>{error}</Alert>}
            {dependencies.map(service => <ServiceStatus key={service.label} {...service} />)}
            {queue && <Typography sx={{ mt: 1.2, fontSize: 11, color: colors.textFaint }}>Redis event backlog: {queue.events_queue_length}</Typography>}
            <Typography sx={{ mt: 1.5, fontSize: 11, color: colors.textFaint }}>
              API readiness returns HTTP {readiness?.httpStatus ?? "—"}. OpenSearch readiness is intentionally deferred.
            </Typography>
          </Panel>
        </Grid>
        <Grid item xs={12} lg={7}>
          <Panel source="live" title="Monitoring tools" meta="Local Compose profile">
            <Stack gap={1}>
              {MONITORING_LINKS.map(link => (
                <Paper
                  key={link.name}
                  component="a"
                  href={link.href}
                  target="_blank"
                  rel="noreferrer"
                  sx={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 1.5,
                    p: 1.4,
                    color: "inherit",
                    textDecoration: "none",
                    bgcolor: colors.bgSoft
                  }}
                >
                  <Box>
                    <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{link.name}</Typography>
                    <Typography sx={{ fontSize: 11, color: colors.textFaint }}>{link.description}</Typography>
                  </Box>
                  <OpenInNewIcon sx={{ color: colors.accent, fontSize: 18, flex: "none" }} />
                </Paper>
              ))}
            </Stack>
          </Panel>
        </Grid>
      </Grid>
    </Layout>
  );
}
