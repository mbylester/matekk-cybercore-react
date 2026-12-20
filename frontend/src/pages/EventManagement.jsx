import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Divider,
  IconButton,
  Paper,
  Stack,
  TextField,
  Typography
} from "@mui/material";
import ExpandMoreIcon from "@mui/icons-material/ExpandMoreRounded";
import RefreshIcon from "@mui/icons-material/RefreshOutlined";
import TimelineIcon from "@mui/icons-material/TimelineOutlined";
import Layout from "../components/Layout.jsx";
import { detectionAgentApi } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

function formatTime(value) {
  if (!value) return "Not recorded";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

function pretty(value) {
  if (typeof value === "string") return value;
  if (value == null) return "";
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function severityName(level) {
  if (level >= 12) return "Critical";
  if (level >= 8) return "High";
  if (level >= 5) return "Medium";
  return "Low";
}

function eventTime(event) {
  return event.event_time || event.ts || event.timestamp || event.time;
}

function eventTitle(event) {
  return String(event.summary || event.message || event.action || event.description
    || event.event_type || event.event_id || "Recorded event context");
}

function responseItems(payload) {
  if (Array.isArray(payload)) return payload;
  if (Array.isArray(payload?.items)) return payload.items;
  return [];
}

export default function EventManagement({ onOpenPalette }) {
  const { connected } = useLiveConnection();
  const [params, setParams] = useSearchParams();
  const selectedId = params.get("alertId") || "";
  const [alerts, setAlerts] = useState([]);
  const [alertsLoading, setAlertsLoading] = useState(true);
  const [alertsError, setAlertsError] = useState("");
  const [filter, setFilter] = useState("");
  const [detail, setDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState("");
  const [detailRetry, setDetailRetry] = useState(0);
  const [correlation, setCorrelation] = useState(null);
  const [correlationLoading, setCorrelationLoading] = useState(false);
  const [correlationError, setCorrelationError] = useState("");
  const correlationRequest = useRef(0);

  const loadAlerts = useCallback(async () => {
    setAlertsLoading(true);
    setAlertsError("");
    try {
      setAlerts(responseItems(await detectionAgentApi.alerts({ limit: 1000 })));
    } catch (error) {
      setAlertsError(error instanceof Error ? error.message : "Could not load alerts.");
      setAlerts([]);
    } finally {
      setAlertsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAlerts();
  }, [loadAlerts]);

  useEffect(() => {
    correlationRequest.current += 1;
    setCorrelation(null);
    setCorrelationError("");
    setCorrelationLoading(false);
    if (!selectedId) {
      setDetail(null);
      setDetailError("");
      setDetailLoading(false);
      return undefined;
    }

    let active = true;
    setDetail(null);
    setDetailError("");
    setDetailLoading(true);
    detectionAgentApi.alert(selectedId)
      .then(result => {
        if (active) setDetail(result);
      })
      .catch(error => {
        if (active) setDetailError(error instanceof Error ? error.message : "Could not load alert evidence.");
      })
      .finally(() => {
        if (active) setDetailLoading(false);
      });
    return () => { active = false; };
  }, [detailRetry, selectedId]);

  const visibleAlerts = useMemo(() => {
    const query = filter.trim().toLowerCase();
    if (!query) return alerts;
    return alerts.filter(alert => [
      alert.id,
      alert.description,
      alert.hostname,
      alert.source_ip,
      alert.status,
      alert.rule_id
    ].some(value => String(value ?? "").toLowerCase().includes(query)));
  }, [alerts, filter]);

  const timeline = useMemo(() => {
    const matchedEvents = Array.isArray(detail?.matched_events) ? detail.matched_events : [];
    return matchedEvents.map((event, index) => {
      const record = event && typeof event === "object" ? event : { event };
      const time = eventTime(record);
      const timestamp = Date.parse(time);
      return { record, index, time, timestamp: Number.isFinite(timestamp) ? timestamp : null };
    })
      .sort((left, right) => {
        if (left.timestamp == null) return right.timestamp == null ? left.index - right.index : 1;
        if (right.timestamp == null) return -1;
        return left.timestamp - right.timestamp || left.index - right.index;
      });
  }, [detail]);

  function selectAlert(id) {
    const next = new URLSearchParams(params);
    if (id) next.set("alertId", String(id));
    else next.delete("alertId");
    next.delete("alertIds");
    setParams(next);
  }

  async function loadCorrelation() {
    if (!selectedId || correlationLoading) return;
    const requestId = correlationRequest.current + 1;
    correlationRequest.current = requestId;
    setCorrelationLoading(true);
    setCorrelationError("");
    try {
      const result = await detectionAgentApi.processCorrelation(selectedId);
      if (correlationRequest.current === requestId) setCorrelation(result);
    } catch (error) {
      if (correlationRequest.current === requestId) {
        setCorrelationError(error instanceof Error ? error.message : "Could not load endpoint correlation.");
      }
    } finally {
      if (correlationRequest.current === requestId) setCorrelationLoading(false);
    }
  }

  const selectedSummary = alerts.find(alert => String(alert.id) === selectedId);
  const occurrenceCount = Math.max(1, Number(detail?.occurrence_count) || 1);

  return (
    <Layout
      title="Event Management"
      subtitle="Inspect event context, evidence, and endpoint correlation for a selected alert."
      connected={connected}
      onOpenPalette={onOpenPalette}
    >
      <Stack direction={{ xs: "column", lg: "row" }} spacing={2} alignItems="stretch">
        <Paper sx={{ width: { xs: "100%", lg: 350 }, flexShrink: 0, p: 2, borderRadius: "14px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
          <Stack direction="row" alignItems="center" justifyContent="space-between" sx={{ mb: 1.5 }}>
            <Box>
              <Typography sx={{ fontSize: 14, fontWeight: 700 }}>Alerts</Typography>
              <Typography sx={{ fontSize: 11, color: colors.textFaint }}>Select an alert to inspect its event data.</Typography>
            </Box>
            <Stack direction="row" gap={0.5} alignItems="center">
              <Chip size="small" label={`${alerts.length}`} />
              <IconButton aria-label="Refresh alert list" size="small" onClick={() => void loadAlerts()}>
                <RefreshIcon fontSize="small" />
              </IconButton>
            </Stack>
          </Stack>
          <TextField
            fullWidth
            size="small"
            label="Filter alerts"
            value={filter}
            onChange={event => setFilter(event.target.value)}
            sx={{ mb: 1.5 }}
          />
          {alertsError && <Alert severity="error" sx={{ mb: 1.5 }}>{alertsError}</Alert>}
          <Stack spacing={0.7} sx={{ maxHeight: { lg: "calc(100vh - 330px)" }, overflowY: "auto", pr: 0.4 }}>
            {alertsLoading ? (
              <Box sx={{ py: 3, textAlign: "center" }}><CircularProgress size={22} /></Box>
            ) : visibleAlerts.length ? visibleAlerts.map(alert => {
              const isSelected = String(alert.id) === selectedId;
              return (
                <Button
                  key={alert.id}
                  fullWidth
                  variant="text"
                  aria-pressed={isSelected}
                  onClick={() => selectAlert(alert.id)}
                  sx={{
                    display: "block",
                    px: 1.2,
                    py: 1,
                    textAlign: "left",
                    textTransform: "none",
                    border: `1px solid ${isSelected ? colors.accent : colors.panelBorder}`,
                    bgcolor: isSelected ? "rgba(var(--accent-rgb),0.1)" : colors.bgSoft,
                    color: colors.text,
                    "&:hover": { bgcolor: colors.panel }
                  }}
                >
                  <Stack direction="row" justifyContent="space-between" gap={1} alignItems="center">
                    <Typography sx={{ fontSize: 11, fontWeight: 700 }}>Alert #{alert.id}</Typography>
                    <Chip size="small" label={`${Math.max(1, Number(alert.occurrence_count) || 1)} firings`} />
                  </Stack>
                  <Typography sx={{ mt: 0.45, fontSize: 11.5, lineHeight: 1.35, overflowWrap: "anywhere" }}>
                    {alert.description || "Detection rule match"}
                  </Typography>
                  <Typography sx={{ mt: 0.4, fontSize: 10, color: colors.textFaint }}>
                    {alert.hostname || "Host not recorded"} · {alert.status || "new"} · {formatTime(alert.last_seen || alert.ts)}
                  </Typography>
                </Button>
              );
            }) : (
              <Typography role="status" sx={{ py: 3, textAlign: "center", fontSize: 12, color: colors.textFaint }}>
                {alerts.length ? "No alerts match this filter." : "No alerts available."}
              </Typography>
            )}
          </Stack>
        </Paper>

        <Paper sx={{ flex: 1, minWidth: 0, p: { xs: 2, sm: 2.5 }, borderRadius: "14px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
          {!selectedId ? (
            <Stack alignItems="center" justifyContent="center" spacing={1} sx={{ minHeight: 280, textAlign: "center" }}>
              <TimelineIcon sx={{ fontSize: 34, color: colors.accent }} />
              <Typography sx={{ fontSize: 15, fontWeight: 700 }}>Select an alert</Typography>
              <Typography sx={{ maxWidth: 440, fontSize: 12, color: colors.textFaint }}>
                Event records and raw evidence are kept separate from the Alerts list. Choose an alert here or open this page from an alert’s details.
              </Typography>
            </Stack>
          ) : detailLoading ? (
            <Box role="status" sx={{ py: 6, textAlign: "center" }}><CircularProgress size={25} /></Box>
          ) : detailError ? (
            <Alert severity="error" action={<Button color="inherit" size="small" onClick={() => setDetailRetry(value => value + 1)}>Retry</Button>}>
              {detailError}
            </Alert>
          ) : detail ? (
            <Stack spacing={2}>
              <Box>
                <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" gap={1} alignItems={{ sm: "flex-start" }}>
                  <Box>
                    <Typography sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700, letterSpacing: "0.08em" }}>
                      EVENT RECORDS FOR ALERT #{detail.id}
                    </Typography>
                    <Typography sx={{ mt: 0.45, fontSize: 19, fontWeight: 750, lineHeight: 1.3 }}>
                      {detail.description || "Detection rule match"}
                    </Typography>
                  </Box>
                  <Stack direction="row" gap={0.7} flexWrap="wrap">
                    <Chip size="small" label={severityName(Number(detail.level) || 0)} />
                    <Chip size="small" label={detail.status || "new"} />
                    <Chip size="small" variant="outlined" label={`${occurrenceCount} firings`} />
                  </Stack>
                </Stack>
                <Typography sx={{ mt: 0.6, fontSize: 11, color: colors.textDim }}>
                  {detail.hostname || "Host not recorded"} · Source {detail.source_ip || "not recorded"} · Target {detail.target_ip || "not recorded"}
                </Typography>
                <Typography sx={{ mt: 0.35, fontSize: 10.5, color: colors.textFaint }}>
                  First seen {formatTime(detail.first_seen)} · Last seen {formatTime(detail.last_seen || detail.ts)}
                </Typography>
                {!selectedSummary && (
                  <Typography sx={{ mt: 0.6, fontSize: 10, color: colors.textFaint }}>
                    This alert was opened by ID and is not in the currently loaded alert list.
                  </Typography>
                )}
              </Box>

              <Divider sx={{ borderColor: colors.panelBorder }} />
              <Box>
                <Stack direction="row" justifyContent="space-between" gap={1} alignItems="center" sx={{ mb: 1 }}>
                  <Typography sx={{ fontSize: 13, fontWeight: 700 }}>Event timeline</Typography>
                  <Chip size="small" variant="outlined" label={`${timeline.length} stored record${timeline.length === 1 ? "" : "s"}`} />
                </Stack>
                {timeline.length ? (
                  <Stack spacing={1} sx={{ maxHeight: 540, overflowY: "auto", pr: 0.5 }}>
                    {timeline.map(({ record, index, time }) => (
                      <Box key={`${record.event_id || record.id || index}-${index}`} sx={{ position: "relative", pl: 2, borderLeft: `2px solid ${colors.panelBorder}` }}>
                        <Box sx={{ position: "absolute", left: -6, top: 5, width: 10, height: 10, borderRadius: "50%", bgcolor: colors.accent, boxShadow: `0 0 0 3px ${colors.panel}` }} />
                        <Paper sx={{ p: 1.2, bgcolor: colors.bgSoft, border: `1px solid ${colors.panelBorder}`, borderRadius: "9px" }}>
                          <Stack direction="row" justifyContent="space-between" gap={1} flexWrap="wrap">
                            <Typography sx={{ fontSize: 11, fontWeight: 700 }}>{formatTime(time)}</Typography>
                            <Stack direction="row" gap={0.5} flexWrap="wrap">
                              {record.source_type || record.source ? <Chip size="small" label={record.source_type || record.source} /> : null}
                              {record.event_id ? <Chip size="small" variant="outlined" label={`Event ${record.event_id}`} /> : null}
                            </Stack>
                          </Stack>
                          <Typography sx={{ mt: 0.55, fontSize: 11.5, overflowWrap: "anywhere" }}>{eventTitle(record)}</Typography>
                          <Typography sx={{ mt: 0.35, fontSize: 10, color: colors.textFaint }}>
                            {[record.hostname || record.host, record.source_ip || record.src_ip, record.target_ip || record.destination_ip].filter(Boolean).join(" · ") || "No host or IP context recorded"}
                          </Typography>
                          <Accordion disableGutters elevation={0} sx={{ mt: 0.8, bgcolor: "transparent", color: colors.text, "&:before": { display: "none" } }}>
                            <AccordionSummary expandIcon={<ExpandMoreIcon sx={{ color: colors.textFaint }} />} sx={{ minHeight: 32, px: 0, "& .MuiAccordionSummary-content": { my: 0.5 } }}>
                              <Typography sx={{ fontSize: 10.5, color: colors.textDim }}>View event fields</Typography>
                            </AccordionSummary>
                            <AccordionDetails sx={{ px: 0, pt: 0 }}>
                              <Box component="pre" sx={{ m: 0, p: 1, maxHeight: 280, overflow: "auto", whiteSpace: "pre-wrap", overflowWrap: "anywhere", borderRadius: "7px", bgcolor: colors.panel, color: colors.terminalText, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 10.5 }}>
                                {pretty(record)}
                              </Box>
                            </AccordionDetails>
                          </Accordion>
                        </Paper>
                      </Box>
                    ))}
                  </Stack>
                ) : (
                  <Alert severity="info">
                    No event-by-event context is stored for this alert. The firing count and first/last-seen range above are the available aggregate timeline.
                  </Alert>
                )}
              </Box>

              {detail.matched_fields && Object.keys(detail.matched_fields).length > 0 && (
                <Accordion disableGutters sx={{ bgcolor: colors.bgSoft, color: colors.text, border: `1px solid ${colors.panelBorder}`, "&:before": { display: "none" } }}>
                  <AccordionSummary expandIcon={<ExpandMoreIcon sx={{ color: colors.textFaint }} />}>
                    <Typography sx={{ fontSize: 12, fontWeight: 700 }}>Matched detection fields</Typography>
                  </AccordionSummary>
                  <AccordionDetails sx={{ pt: 0 }}>
                    <Box component="pre" sx={{ m: 0, p: 1.2, maxHeight: 320, overflow: "auto", whiteSpace: "pre-wrap", overflowWrap: "anywhere", borderRadius: "7px", bgcolor: colors.panel, color: colors.terminalText, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 10.5 }}>
                      {pretty(detail.matched_fields)}
                    </Box>
                  </AccordionDetails>
                </Accordion>
              )}

              <Accordion disableGutters sx={{ bgcolor: colors.bgSoft, color: colors.text, border: `1px solid ${colors.panelBorder}`, "&:before": { display: "none" } }}>
                <AccordionSummary expandIcon={<ExpandMoreIcon sx={{ color: colors.textFaint }} />}>
                  <Typography sx={{ fontSize: 12, fontWeight: 700 }}>Raw alert evidence</Typography>
                </AccordionSummary>
                <AccordionDetails sx={{ pt: 0 }}>
                  {detail.log ? (
                    <Box component="pre" sx={{ m: 0, p: 1.2, maxHeight: 420, overflow: "auto", whiteSpace: "pre-wrap", overflowWrap: "anywhere", borderRadius: "7px", bgcolor: colors.panel, color: colors.terminalText, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 10.5, lineHeight: 1.5 }}>
                      {pretty(detail.log)}
                    </Box>
                  ) : (
                    <Typography sx={{ fontSize: 11, color: colors.textFaint }}>No raw log evidence is stored for this alert.</Typography>
                  )}
                </AccordionDetails>
              </Accordion>

              <Box>
                <Stack direction="row" justifyContent="space-between" gap={1} alignItems="center" sx={{ mb: 0.8 }}>
                  <Typography sx={{ fontSize: 13, fontWeight: 700 }}>Endpoint correlation</Typography>
                  <Button size="small" variant="outlined" onClick={() => void loadCorrelation()} disabled={correlationLoading}>
                    {correlationLoading ? <CircularProgress size={16} /> : correlation ? "Refresh correlation" : "Load correlation"}
                  </Button>
                </Stack>
                {correlationError && <Alert severity="error" sx={{ mb: 1 }}>{correlationError}</Alert>}
                {correlation && (
                  <Stack spacing={0.8}>
                    <Typography sx={{ fontSize: 11, color: colors.textDim }}>{correlation.message || "Correlation results"}</Typography>
                    {(correlation.matches || []).map((match, index) => (
                      <Paper key={`${match.network_event?.event_id || index}-${index}`} sx={{ p: 1.2, bgcolor: colors.bgSoft, border: `1px solid ${colors.panelBorder}` }}>
                        <Stack direction="row" gap={0.6} flexWrap="wrap" alignItems="center">
                          <Chip size="small" label={match.strength === "network_and_process" ? "Network + process match" : "Network match"} />
                          <Typography sx={{ fontSize: 10, color: colors.textFaint }}>
                            {match.delta_seconds != null ? `${match.delta_seconds}s from alert` : "Time delta unavailable"}
                          </Typography>
                        </Stack>
                        <Box component="pre" sx={{ mt: 0.6, mb: 0, p: 0.8, overflow: "auto", whiteSpace: "pre-wrap", overflowWrap: "anywhere", bgcolor: colors.panel, borderRadius: "6px", fontSize: 10, color: colors.terminalText }}>
                          {pretty(match.network_event)}
                        </Box>
                        {match.process_event && (
                          <Typography component="pre" sx={{ mt: 0.6, mb: 0, p: 0.8, overflow: "auto", whiteSpace: "pre-wrap", overflowWrap: "anywhere", bgcolor: colors.panel, borderRadius: "6px", fontSize: 10, color: colors.terminalText }}>
                            {pretty(match.process_event)}
                          </Typography>
                        )}
                      </Paper>
                    ))}
                    {!correlation.matches?.length && <Typography sx={{ fontSize: 11, color: colors.textFaint }}>No matching endpoint events were returned.</Typography>}
                  </Stack>
                )}
              </Box>
            </Stack>
          ) : null}
        </Paper>
      </Stack>
    </Layout>
  );
}
