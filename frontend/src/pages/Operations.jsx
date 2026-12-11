import { useCallback, useEffect, useRef, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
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
import { api, detectionAgentApi } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

const SOURCE_STATUSES = {
  healthy: { label: "Receiving", color: "success" },
  delayed: { label: "Ingestion delayed", color: "warning" },
  degraded: { label: "Field quality degraded", color: "warning" },
  stale: { label: "Stale", color: "warning" },
  silent: { label: "No events in window", color: "default" },
  unverified_sample_limit: { label: "Unverified sample", color: "info" }
};

const MONITORING_HOST =
  typeof window !== "undefined" ? window.location.hostname : "localhost";

const MONITORING_LINKS = [
  { name: "Grafana dashboard", description: "API, queue, ingest, search, and evidence panels", href: `http://${MONITORING_HOST}:3000/d/matekk-operations/matekk-cybercore-operations` },
  { name: "Prometheus", description: "Scrape targets, live metrics, and alert rules", href: `http://${MONITORING_HOST}:9090` },
  { name: "Loki logs", description: "Open Grafana Explore and select the Loki data source", href: `http://${MONITORING_HOST}:3000/explore` },
  { name: "Tempo traces", description: "Open Grafana Explore and select the Tempo data source", href: `http://${MONITORING_HOST}:3000/explore` },
  { name: "SeaweedFS S3 endpoint", description: `Private evidence object storage on ${MONITORING_HOST}:8333`, href: `http://${MONITORING_HOST}:8333` }
];

function formatAge(seconds) {
  if (!Number.isFinite(seconds)) return "No event observed in sample";
  if (seconds < 60) return "Just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function formatLatency(milliseconds) {
  if (!Number.isFinite(milliseconds)) return "No timestamp sample";
  return milliseconds < 1000
    ? `${Math.round(milliseconds)} ms`
    : `${(milliseconds / 1000).toFixed(1)} s`;
}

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
  const [operations, setOperations] = useState(null);
  const [error, setError] = useState("");
  const [sourceError, setSourceError] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [updatedAt, setUpdatedAt] = useState(null);
  const { connected } = useLiveConnection();
  const refreshInFlight = useRef(false);

  const refresh = useCallback(async () => {
    if (refreshInFlight.current) return;
    refreshInFlight.current = true;
    setRefreshing(true);
    try {
      const [healthResult, readinessResult, operationsResult] = await Promise.allSettled([
        detectionAgentApi.health(),
        detectionAgentApi.readiness(),
        api.detectionOperations()
      ]);
      if (healthResult.status === "fulfilled") setHealth(healthResult.value);
      if (readinessResult.status === "fulfilled") setReadiness(readinessResult.value);
      if (operationsResult.status === "fulfilled") {
        setOperations(operationsResult.value);
        setSourceError("");
      } else {
        setSourceError("Telemetry source health could not be refreshed.");
      }
      const failures = [healthResult, readinessResult].filter(result => result.status === "rejected");
      setError(failures.length ? "One or more health checks could not reach the API." : "");
      setUpdatedAt(new Date());
    } finally {
      refreshInFlight.current = false;
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    refresh();
    const timer = window.setInterval(refresh, 15000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const queue = health?.queue;
  const sourceHealth = operations?.sources;
  const sourceAlerts = operations?.source_alerts;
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
        <Grid item xs={12}>
          <Panel
            source="live"
            title="Telemetry source health"
            meta={sourceHealth
              ? `${sourceHealth.sampled_events.toLocaleString()} / ${sourceHealth.total_events.toLocaleString()} events sampled`
              : "Waiting for API"}
          >
            {sourceError && <Alert severity="warning" sx={{ mb: 1.5 }}>{sourceError}</Alert>}
            {!sourceHealth && !sourceError && (
              <Typography sx={{ color: colors.textFaint, fontSize: 13 }}>Loading telemetry source health…</Typography>
            )}
            {sourceHealth && (
              <>
                <Alert severity={sourceHealth.sample_truncated ? "warning" : "info"} sx={{ mb: 1.5 }}>
                  {sourceHealth.note} Status is inferred from backend event receipt, not a direct collector heartbeat.
                  {" "}Synthetic-flagged events are excluded; provenance uses the submitted event flag, not an independently verified endpoint identity.
                  {" "}Ingestion delay compares event time with backend receipt time; negative clock-skew samples are excluded from percentiles.
                  {sourceHealth.sample_truncated
                    && " A source missing from this sample is unverified, not confirmed silent."}
                </Alert>
                {sourceAlerts?.active?.length > 0 && (
                  <Stack gap={1} sx={{ mb: 1.5 }}>
                    {sourceAlerts.active.map(alert => (
                      <Alert key={alert.source_id} severity={alert.severity}>
                        <Typography sx={{ fontSize: 13, fontWeight: 700 }}>
                          {sourceHealth.sources.find(source => source.source_id === alert.source_id)?.label || alert.source_id}
                          {" — "}
                          {SOURCE_STATUSES[alert.status]?.label || alert.status}
                        </Typography>
                        <Typography sx={{ fontSize: 11 }}>
                          Active since {new Date(alert.status_since).toLocaleString()}. Last evaluated {new Date(alert.last_evaluated_at).toLocaleString()}.
                        </Typography>
                        {alert.status === "silent" && (
                          <Typography sx={{ fontSize: 11 }}>
                            No non-synthetic events were observed in the 24-hour window.
                          </Typography>
                        )}
                        {alert.status === "stale" && (
                          <Typography sx={{ fontSize: 11 }}>
                            Last event was {formatAge(alert.details.last_seen_age_seconds)}; stale threshold is {alert.details.stale_after_minutes} minutes.
                          </Typography>
                        )}
                        {alert.status === "degraded" && (
                          <Typography sx={{ fontSize: 11 }}>
                            Required-field completeness is below {Math.round(sourceHealth.min_field_completeness * 100)}% in a sample of at least {sourceHealth.min_field_sample_count} events.
                          </Typography>
                        )}
                        {alert.status === "delayed" && (
                          <Typography sx={{ fontSize: 11 }}>
                            Sample p95 ingestion delay is {formatLatency(alert.details.ingestion_delay_p95_ms)}; warning threshold is {alert.details.delay_warning_seconds}s.
                          </Typography>
                        )}
                      </Alert>
                    ))}
                  </Stack>
                )}
                {sourceAlerts && sourceAlerts.active.length === 0 && (
                  <Alert
                    severity={sourceHealth.sources.some(source => source.status !== "healthy") ? "info" : "success"}
                    sx={{ mb: 1.5 }}
                  >
                    {sourceHealth.sources.some(source => source.status !== "healthy")
                      ? "No source alert was raised for unverified telemetry. Health will be evaluated again by the scheduled monitor."
                      : "All configured sources are currently within health thresholds."}
                  </Alert>
                )}
                <Stack gap={1.25}>
                  {sourceHealth.sources.map(source => {
                    const status = SOURCE_STATUSES[source.status] || {
                      label: source.status || "Unknown",
                      color: "default"
                    };
                    const completeness = source.field_completeness_sampled || {};
                    return (
                      <Box
                        key={source.source_id}
                        sx={{ p: 1.5, border: `1px solid ${colors.panelBorder}`, borderRadius: "10px" }}
                      >
                        <Stack
                          direction={{ xs: "column", sm: "row" }}
                          alignItems={{ sm: "center" }}
                          justifyContent="space-between"
                          gap={1}
                        >
                          <Box>
                            <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{source.label}</Typography>
                            <Typography sx={{ fontSize: 11, color: colors.textFaint }}>{source.source_id}</Typography>
                          </Box>
                          <Chip size="small" label={status.label} color={status.color} />
                        </Stack>
                        <Stack direction="row" gap={2} flexWrap="wrap" sx={{ mt: 1 }}>
                          <Typography sx={{ fontSize: 11.5, color: colors.textDim }}>
                            {source.events_sampled_24h.toLocaleString()} events in 24h sample
                          </Typography>
                          <Typography sx={{ fontSize: 11.5, color: colors.textDim }}>
                            {source.events_last_hour_sampled.toLocaleString()} in last hour
                          </Typography>
                          <Typography sx={{ fontSize: 11.5, color: colors.textDim }}>
                            {source.hosts_sampled_24h.toLocaleString()} reporting hosts sampled
                          </Typography>
                          <Typography sx={{ fontSize: 11.5, color: colors.textDim }}>
                            Last received: {formatAge(source.last_seen_age_seconds)}
                          </Typography>
                          <Typography sx={{ fontSize: 11.5, color: source.status === "delayed" ? colors.warn : colors.textDim }}>
                            Ingestion p50 / p95: {formatLatency(source.ingestion_delay_p50_ms)} / {formatLatency(source.ingestion_delay_p95_ms)}
                          </Typography>
                        </Stack>
                        {source.clock_skew_events_sampled > 0 && (
                          <Chip
                            size="small"
                            variant="outlined"
                            color="warning"
                            sx={{ mt: 0.8 }}
                            label={`${source.clock_skew_events_sampled.toLocaleString()} clock-skew samples excluded`}
                          />
                        )}
                        <Typography sx={{ mt: 1, mb: 0.6, fontSize: 10.5, color: colors.textFaint }}>
                          Required-field completeness in sample
                        </Typography>
                        <Stack direction="row" gap={0.75} flexWrap="wrap">
                          {source.required_fields.map(field => {
                            const value = completeness[field];
                            const hasSample = Number.isFinite(value);
                            return (
                              <Chip
                                key={field}
                                size="small"
                                variant="outlined"
                                color={!hasSample ? "default" : value >= 1 ? "success" : "warning"}
                                label={`${field}: ${hasSample ? `${Math.round(value * 100)}%` : "no sample"}`}
                              />
                            );
                          })}
                        </Stack>
                      </Box>
                    );
                  })}
                </Stack>
                {sourceAlerts?.history?.length > 0 && (
                  <Box sx={{ mt: 2 }}>
                    <Typography sx={{ mb: 0.75, fontSize: 12, fontWeight: 700 }}>
                      Recent source-health transitions
                    </Typography>
                    <Stack gap={0.5}>
                      {sourceAlerts.history.slice(0, 10).map(event => (
                        <Typography key={event.id} sx={{ fontSize: 11, color: colors.textDim }}>
                          {new Date(event.occurred_at).toLocaleString()} ·{" "}
                          {sourceHealth.sources.find(source => source.source_id === event.source_id)?.label || event.source_id}
                          {" — "}
                          {event.event_type === "recovered"
                            ? "recovered"
                            : `${event.event_type}: ${SOURCE_STATUSES[event.status]?.label || event.status}`}
                        </Typography>
                      ))}
                    </Stack>
                  </Box>
                )}
              </>
            )}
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
