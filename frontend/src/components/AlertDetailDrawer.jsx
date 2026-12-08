import { useEffect, useState } from "react";
import { Accordion, AccordionDetails, AccordionSummary, Drawer, Box, Typography, Chip, Stack, Button, IconButton, Divider, CircularProgress, MenuItem, TextField } from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import ExpandMoreIcon from "@mui/icons-material/ExpandMore";
import EntityLink from "./EntityLink.jsx";
import { detectionAgentApi } from "../api/client.js";
import { colors } from "../theme.js";
import { severityColor, statusColor } from "../lib/badges.js";
import { getToolAttribution } from "../utils/toolAttribution.js";

function getCorrelationSummary(evidence = "") {
  const count = evidence.match(/(?:^|;\s*)Count=(\d+)/i)?.[1];
  const distinctField = evidence.match(/(?:^|;\s*)DistinctField=([^;]+)/i)?.[1]?.trim();
  const distinctCount = evidence.match(/(?:^|;\s*)DistinctCount=(\d+)/i)?.[1];
  const distinctValues = evidence.match(/(?:^|;\s*)DistinctValues=([^;]+)/i)?.[1]
    ?.split(",")
    .map(value => value.trim())
    .filter(Boolean);

  if (!count && !distinctField && !distinctCount) return null;
  return { count, distinctField, distinctCount, distinctValues: distinctValues || [] };
}

function displayValue(value) {
  if (value == null || value === "") return "—";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function confidenceColor(level) {
  if (level === "high") return "success";
  if (level === "medium") return "info";
  if (level === "low") return "warning";
  return "default";
}

function findTelemetrySource(alert, sources) {
  const sourceType = String(alert.sourceType || "").toLowerCase();
  const channel = String(alert.channel || "").toLowerCase();
  let sourceId = null;
  if (channel.includes("sysmon")) sourceId = "windows-sysmon";
  else if (channel === "security") sourceId = "windows-security";
  else if (channel.includes("powershell")) sourceId = "windows-powershell";
  else if (channel === "system") sourceId = "windows-system";
  else if (channel === "setup" || channel === "application") sourceId = "windows-events";
  else if (sourceType === "auditd" || channel.includes("auditd")) sourceId = "linux-auditd";
  else if (sourceType === "syslog" || ["auth", "authpriv", "linux-auth"].includes(channel)) sourceId = "linux-auth";
  return sources.find(source => source.source_id === sourceId) || null;
}

const externalToolUrl = (envName, fallback) => {
  const value = import.meta.env[envName];
  return typeof value === "string" && value.trim() ? value.trim().replace(/\/$/, "") : fallback;
};

function graylogPivotUrl(alert) {
  const base = externalToolUrl("VITE_GRAYLOG_URL", "http://localhost:9000");
  const terms = [];
  if (alert?.hostname) terms.push(`hostname:"${String(alert.hostname).replace(/"/g, '\\"')}"`);
  if (alert?.sourceIp) terms.push(`"${String(alert.sourceIp).replace(/"/g, '\\"')}"`);
  const q = terms.length ? terms.join(" AND ") : "*";
  return `${base}/search?q=${encodeURIComponent(q)}&rangetype=relative&relative=86400`;
}

function velociraptorPivotUrl(alert) {
  const base = externalToolUrl("VITE_VELOCIRAPTOR_URL", "https://localhost:8889");
  const host = alert?.hostname ? encodeURIComponent(alert.hostname) : "";
  return host ? `${base}/app/index.html#/search/${host}` : `${base}/app/index.html#/dashboard`;
}

export default function AlertDetailDrawer({
  alert,
  onClose,
  onStatusChange,
  onCaseChange,
  onCreateCase,
  telemetrySources = [],
  relatedAlerts = [],
  onOpenRelatedAlert,
  caseOptions = [],
  toolAttributionError = "",
  history = [],
  historyError = "",
  feedback = null,
  feedbackReason = "",
  feedbackError = "",
  saving = false,
  savingCase = false,
  creatingCase = false,
  savingFeedback = false,
  savingToolAttribution = false,
  onFeedbackReasonChange,
  onFeedback,
  onReportToolAttribution,
  readOnly = false
}) {
  const [processCorrelation, setProcessCorrelation] = useState(null);
  const [processCorrelationError, setProcessCorrelationError] = useState("");
  const [processCorrelationLoading, setProcessCorrelationLoading] = useState(false);
  const [reportedToolDraft, setReportedToolDraft] = useState("Burp Suite");
  const webAlertId = alert?.sourceType === "web_server"
    ? alert.id
    : alert?.groupedAlerts?.find(event => event.sourceType === "web_server")?.id || null;

  useEffect(() => {
    if (!webAlertId) {
      setProcessCorrelation(null);
      setProcessCorrelationError("");
      setProcessCorrelationLoading(false);
      return undefined;
    }

    let active = true;
    setProcessCorrelation(null);
    setProcessCorrelationError("");
    setProcessCorrelationLoading(true);
    detectionAgentApi.processCorrelation(webAlertId)
      .then(result => {
        if (active) setProcessCorrelation(result);
      })
      .catch(error => {
        if (active) setProcessCorrelationError(error.message);
      })
      .finally(() => {
        if (active) setProcessCorrelationLoading(false);
      });

    return () => {
      active = false;
    };
  }, [webAlertId]);

  useEffect(() => {
    setReportedToolDraft(alert?.reportedToolAttribution?.reported_tool || "Burp Suite");
  }, [alert?.id, alert?.reportedToolAttribution?.reported_tool]);

  if (!alert) return null;

  const isClosed = alert.status === "closed";
  const telemetrySource = findTelemetrySource(alert, telemetrySources);
  const hostnameCompleteness = telemetrySource?.field_completeness_sampled?.hostname;
  const matchedFields = Object.entries(alert.matchedFields || {})
    .filter(([key]) => !/^(?:log|message|raw|raw_event)$/i.test(key));
  const correlation = getCorrelationSummary(alert.evidence);
  const toolAttribution = getToolAttribution(alert);

  return (
    <Drawer anchor="right" open={!!alert} onClose={onClose}
      PaperProps={{ sx: { width: { xs: "100vw", sm: 460 }, bgcolor: colors.bgSoft, color: colors.text, borderLeft: `1px solid ${colors.panelBorder}`, p: { xs: 2.2, sm: 3 }, overflowY: "auto" } }}
    >
      <Stack direction="row" justifyContent="space-between" alignItems="flex-start" sx={{ mb: 2 }}>
        <Box>
          <Typography sx={{ fontSize: 11, letterSpacing: "0.1em", color: colors.textFaint, fontWeight: 700, mb: 0.5 }}>
            DETECTION #{alert.id}
          </Typography>
          <Typography sx={{ fontSize: 19, fontWeight: 750, lineHeight: 1.3 }}>{alert.attackType || alert.title}</Typography>
          <Typography sx={{ fontSize: 12, color: colors.textDim, mt: 0.5 }}>
            {[alert.title, alert.attackTool].filter(Boolean).join(" · ")}
          </Typography>
        </Box>
        <IconButton aria-label="Close alert details" size="small" onClick={onClose} sx={{ color: colors.textDim, bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
          <CloseIcon fontSize="small" />
        </IconButton>
      </Stack>

      <Stack direction="row" gap={1} sx={{ mb: 2.5 }}>
        <Chip size="small" label={`${alert.severity} · ${alert.level ?? "—"}`} color={severityColor(alert.severity)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
        <Chip size="small" label={alert.status} color={statusColor(alert.status)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
        {alert.synthetic && <Chip size="small" color="info" label="Synthetic test" />}
        {alert.attackTool && <Chip size="small" variant="outlined" label={alert.attackTool} />}
        {alert.occurrenceCount > 1 && <Chip size="small" variant="outlined" label={`${alert.occurrenceCount} similar events`} />}
      </Stack>
      <Typography sx={{ fontSize: 11.5, color: colors.textDim, mb: 2 }}>
        This is a rule match, not proof of the named technique. The attack type is derived from the rule and event evidence; verify it before attributing an attack.
      </Typography>
      {alert.occurrenceCount > 1 && (
        <Typography sx={{ fontSize: 12, color: colors.textDim, mb: 2 }}>
          {alert.groupedByTechnique
            ? `Grouped detections in ATT&CK technique family ${alert.techniqueFamily} for this host, user, and source IP.`
            : "Grouped repeated matches for this rule, host, user, and source IP."}{" "}
          First seen {new Date(alert.firstSeen).toLocaleString()}; latest event shown below.
        </Typography>
      )}

      <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 2, mb: 2.5 }}>
        <Field label="Attack type" value={alert.attackType || "—"} />
        <Field label="Detection rule" value={alert.ruleId ? `#${alert.ruleId}` : alert.classification} />
        {alert.attackTool && <Field label="Tool / signature" value={alert.attackTool} />}
        <Field label="Agent ID" value={alert.agentId || "—"} />
        <Field label="Event source" value={alert.sourceType || "Not recorded"} />
        <Field label="Event ID" value={alert.eventId || "Not recorded"} />
        <Field label="Observed source IP" value={alert.sourceIp ? <EntityLink value={alert.sourceIp} entityType="ip" /> : "Not present in event"} />
        <Field label={alert.targetIpIsEndpoint ? "Endpoint host IP" : "Destination / target IP"} value={alert.targetIp ? <EntityLink value={alert.targetIp} entityType="ip" /> : "Not present in event"} />
        <Field label="Host" value={alert.hostname ? <EntityLink value={alert.hostname} entityType="host" /> : "Unknown"} />
        {(alert.userName || alert.user_name) && (
          <Field label="User" value={<EntityLink value={alert.userName || alert.user_name} entityType="user" />} />
        )}
        <Field label="Event time" value={alert.time ? new Date(alert.time).toLocaleString() : "—"} />
        {alert.confidence && <Field label="Detection rule confidence" value={<Chip size="small" variant="outlined" label={alert.confidence} sx={{ textTransform: "capitalize" }} />} />}
        {alert.mitreTechnique && <Field label="ATT&CK technique" value={alert.mitreTechnique} />}
      </Box>
      <Box sx={{ mb: 2.5, p: 1.2, borderRadius: "8px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
        <Typography sx={{ fontSize: 10.5, fontWeight: 750, mb: 0.6 }}>Tool attribution</Typography>
        <Stack direction="row" gap={0.7} flexWrap="wrap" sx={{ mb: 0.8 }}>
          <Chip
            size="small"
            color={toolAttribution.status === "named" ? "warning" : toolAttribution.status === "client" ? "info" : "default"}
            label={toolAttribution.status === "named" ? "Named tool indicator" : toolAttribution.status === "client" ? "Client fingerprint only" : "Behavior only"}
          />
          <Chip
            size="small"
            variant="outlined"
            color={confidenceColor(toolAttribution.confidence.level)}
            label={toolAttribution.status === "behavior"
              ? "Tool confidence: unavailable"
              : `${toolAttribution.confidence.label} attribution confidence`}
          />
        </Stack>
        {toolAttribution.reportedToolAttribution && (
          <Box sx={{ mb: 0.8, p: 0.8, borderRadius: "7px", bgcolor: colors.bgSoft }}>
            <Stack direction="row" gap={0.7} flexWrap="wrap" alignItems="center">
              <Chip size="small" color="info" label={`Reported: ${toolAttribution.reportedToolAttribution.reported_tool}`} />
              <Chip size="small" variant="outlined" color="warning" label="User-reported · unverified" />
            </Stack>
            <Typography sx={{ mt: 0.45, fontSize: 10, color: colors.textFaint }}>
              Reported by {toolAttribution.reportedToolAttribution.reported_by || "analyst"}
              {toolAttribution.reportedToolAttribution.reported_at
                ? ` · ${new Date(toolAttribution.reportedToolAttribution.reported_at).toLocaleString()}`
                : ""}
            </Typography>
          </Box>
        )}
        {toolAttribution.tools.length ? (
          <Stack spacing={0.8}>
            {toolAttribution.tools.map(tool => (
              <Box key={`${tool.name}-${tool.ruleId}-${tool.mitreTechnique}`} sx={{ p: 0.8, borderRadius: "7px", bgcolor: colors.bgSoft }}>
                <Stack direction="row" gap={0.7} flexWrap="wrap" alignItems="center">
                  <Chip size="small" color="warning" label={tool.name} />
                  <Chip size="small" variant="outlined" color={confidenceColor(tool.confidence.level)} label={`${tool.confidence.label} confidence`} />
                  <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
                    {tool.basis === "event" ? "Matched event indicator" : "Rule / alert label"}
                    {tool.alertId ? ` · Alert #${tool.alertId}` : ""}
                    {tool.ruleId != null ? ` · Rule #${tool.ruleId}` : ""}
                  </Typography>
                </Stack>
                <Typography sx={{ mt: 0.45, fontSize: 10.5, color: colors.textDim, overflowWrap: "anywhere" }}>
                  {tool.source}{tool.value ? `: ${tool.value}` : ""}
                  {tool.mitreTechnique ? ` · ATT&CK ${tool.mitreTechnique}` : ""}
                </Typography>
                <Typography sx={{ mt: 0.35, fontSize: 10, color: colors.textFaint }}>
                  {tool.confidence.explanation}
                </Typography>
              </Box>
            ))}
            {toolAttribution.clients.map((client, index) => (
              <Box key={`${client.value}-${index}`} sx={{ p: 0.8, borderRadius: "7px", bgcolor: colors.bgSoft }}>
                <Stack direction="row" gap={0.7} flexWrap="wrap" alignItems="center">
                  <Chip size="small" color="info" label={`Client: ${client.name}`} />
                  <Chip size="small" variant="outlined" color={confidenceColor(client.confidence.level)} label={`${client.confidence.label} confidence`} />
                </Stack>
                <Typography sx={{ mt: 0.45, fontSize: 10.5, color: colors.textDim, overflowWrap: "anywhere" }}>
                  {client.source}: {client.value}
                </Typography>
                <Typography sx={{ mt: 0.35, fontSize: 10, color: colors.textFaint }}>
                  {client.confidence.explanation}
                </Typography>
              </Box>
            ))}
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
              Confidence is a categorical evidence-strength rating, not a calibrated probability. {toolAttribution.note}
            </Typography>
          </Stack>
        ) : (
          <Stack spacing={0.4}>
            <Typography sx={{ fontSize: 11, color: colors.textDim }}>
              No named tool fingerprint · Behavior pattern: {toolAttribution.behavior}
            </Typography>
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint, overflowWrap: "anywhere" }}>
              {toolAttribution.behaviorEvidence.source}: {toolAttribution.behaviorEvidence.value}
            </Typography>
            {toolAttribution.clients.map((client, index) => (
              <Typography key={`${client.value}-${index}`} sx={{ fontSize: 10.5, color: colors.textFaint, overflowWrap: "anywhere" }}>
                Observed client {index + 1}: {client.name} · {client.source} · {client.confidence.label} confidence: {client.value}
              </Typography>
            ))}
            <Typography sx={{ fontSize: 10, color: colors.textFaint }}>
              {toolAttribution.confidence.explanation}
            </Typography>
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{toolAttribution.note}</Typography>
          </Stack>
        )}
        {!readOnly && (
          <>
            <Divider sx={{ borderColor: colors.panelBorder, my: 1 }} />
            <Typography sx={{ fontSize: 10.5, fontWeight: 700, mb: 0.35 }}>
              Add a user-reported tool
            </Typography>
            <Typography sx={{ fontSize: 10, color: colors.textFaint, mb: 0.8 }}>
              This annotation is unverified and will not replace the captured User-Agent or endpoint evidence.
            </Typography>
            <Stack direction="row" gap={0.8} alignItems="flex-start">
              <TextField
                size="small"
                label="Reported tool"
                value={reportedToolDraft}
                onChange={event => setReportedToolDraft(event.target.value)}
                inputProps={{ maxLength: 100 }}
                sx={{ flex: 1 }}
              />
              <Button
                variant="outlined"
                disabled={savingToolAttribution || alert.synthetic || reportedToolDraft.trim().length < 2}
                onClick={() => onReportToolAttribution?.(alert.id, reportedToolDraft)}
                sx={{ minHeight: 40, whiteSpace: "nowrap" }}
              >
                {savingToolAttribution ? <CircularProgress size={17} /> : "Save report"}
              </Button>
            </Stack>
            {toolAttributionError && (
              <Typography role="alert" sx={{ mt: 0.6, fontSize: 11, color: colors.crit }}>
                {toolAttributionError}
              </Typography>
            )}
          </>
        )}
      </Box>
      {webAlertId && (
        <Box sx={{ mb: 2.5, p: 1.2, borderRadius: "8px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
          <Typography sx={{ fontSize: 10.5, fontWeight: 750, mb: 0.6 }}>
            Sysmon / process correlation
          </Typography>
          <Typography sx={{ fontSize: 10, color: colors.textFaint, mb: 0.8 }}>
            Correlates the web client IP and event time with Sysmon Event ID 3 on the same endpoint agent; ProcessGuid can join Event ID 1.
          </Typography>
          {processCorrelationLoading && <CircularProgress size={16} />}
          {processCorrelationError && (
            <Typography role="alert" sx={{ fontSize: 11, color: colors.crit }}>
              Could not load endpoint correlation: {processCorrelationError}
            </Typography>
          )}
          {processCorrelation && (
            <Stack spacing={0.8}>
              <Typography sx={{ fontSize: 10.5, color: colors.textDim }}>
                {processCorrelation.message}
              </Typography>
              {processCorrelation.matches.map((match, index) => (
                <Box key={`${match.network_event.event_id}-${index}`} sx={{ p: 0.8, borderRadius: "7px", bgcolor: colors.bgSoft }}>
                  <Stack direction="row" gap={0.7} flexWrap="wrap" alignItems="center">
                    <Chip size="small" color={match.strength === "network_and_process" ? "success" : "info"} label={match.strength === "network_and_process" ? "Network + process match" : "Network match"} />
                    <Typography sx={{ fontSize: 10, color: colors.textFaint }}>
                      Sysmon Event ID 3 · {match.delta_seconds}s from web event
                    </Typography>
                  </Stack>
                  <Typography sx={{ mt: 0.45, fontSize: 10.5, color: colors.textDim, overflowWrap: "anywhere" }}>
                    {match.network_event.source_ip} → {match.network_event.destination_ip || "destination not recorded"}
                    {match.network_event.destination_port ? `:${match.network_event.destination_port}` : ""}
                    {match.network_event.image ? ` · ${match.network_event.image}` : ""}
                  </Typography>
                  {match.process_event && (
                    <Box sx={{ mt: 0.6 }}>
                      <Typography sx={{ fontSize: 10.5, color: colors.textDim, overflowWrap: "anywhere" }}>
                        Sysmon Event ID 1 · {match.process_event.image || "Image not recorded"}
                      </Typography>
                      {match.process_event.command_line && (
                        <Typography sx={{ mt: 0.25, fontSize: 10, color: colors.textFaint, overflowWrap: "anywhere" }}>
                          Command line: {match.process_event.command_line}
                        </Typography>
                      )}
                      {match.process_event.parent_image && (
                        <Typography sx={{ mt: 0.25, fontSize: 10, color: colors.textFaint, overflowWrap: "anywhere" }}>
                          Parent: {match.process_event.parent_image}
                        </Typography>
                      )}
                    </Box>
                  )}
                </Box>
              ))}
            </Stack>
          )}
        </Box>
      )}
      {alert.groupedByTechnique && (
        <Box sx={{ mb: 2.5, p: 1.2, borderRadius: "8px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
          <Typography sx={{ fontSize: 10.5, fontWeight: 750, mb: 0.5 }}>Grouped detections</Typography>
          <Stack spacing={0.45}>
            {alert.groupedDetections.map(detection => (
              <Typography key={`${detection.ruleId}-${detection.mitreTechnique}`} sx={{ fontSize: 11, color: colors.textDim }}>
                {detection.ruleId != null ? `Rule #${detection.ruleId}` : "Rule not recorded"}
                {detection.mitreTechnique ? ` · ATT&CK ${detection.mitreTechnique}` : ""}
                {detection.title ? ` · ${detection.title}` : ""}
              </Typography>
            ))}
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
              Alert records: {alert.groupedAlertIds.join(", ")}
            </Typography>
          </Stack>
        </Box>
      )}
      <Typography sx={{ fontSize: 11.5, color: colors.textDim, mb: 2 }}>
        The observed source IP is the address recorded by the sensor. NAT, VPNs, or proxies can hide the originating device; a device's private IP cannot be inferred from this event.
      </Typography>
      <Box sx={{ mb: 2.5, p: 1.2, borderRadius: "8px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
        <Typography sx={{ fontSize: 10.5, fontWeight: 750, mb: 0.5 }}>Telemetry context</Typography>
        {telemetrySource ? (
          <>
            <Typography sx={{ fontSize: 11, color: colors.textDim }}>
              {telemetrySource.label}: {String(telemetrySource.status || "unknown").replaceAll("_", " ")} · last event {Number.isFinite(telemetrySource.last_seen_age_seconds) ? `${Math.floor(telemetrySource.last_seen_age_seconds / 60)}m ago` : "not observed in the current sample"} · {telemetrySource.events_sampled_24h} sampled events in 24h.
            </Typography>
            {!alert.hostname && Number.isFinite(hostnameCompleteness) && (
              <Typography sx={{ mt: 0.45, fontSize: 10.5, color: colors.textFaint }}>
                Host is missing from this event; hostname was present in {Math.round(hostnameCompleteness * 100)}% of this source family’s sampled events. This aggregate signal does not establish why this event lacks a host.
              </Typography>
            )}
          </>
        ) : (
          <Typography sx={{ fontSize: 11, color: colors.textDim }}>No matching source-family health record is available for this event. Missing fields describe the stored event only.</Typography>
        )}
        {(!alert.sourceIp || !alert.targetIp) && (
          <Typography sx={{ mt: 0.45, fontSize: 10.5, color: colors.textFaint }}>
            {!alert.sourceIp && !alert.targetIp ? "Source and destination IPs are" : !alert.sourceIp ? "Source IP is" : "Destination IP is"} not recorded in this event. Current source-health metrics do not measure IP-field completeness, so collector loss cannot be confirmed here.
          </Typography>
        )}
      </Box>

      <Divider sx={{ borderColor: colors.panelBorder, mb: 2 }} />
      <Typography sx={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 1 }}>
        Detection evidence
      </Typography>
      <Stack spacing={1.2} sx={{ mb: 2.5 }}>
        {correlation && (
          <Box sx={{ p: 1.5, borderRadius: "10px", bgcolor: "rgba(var(--accent-rgb),0.07)", border: `1px solid ${colors.panelBorder}` }}>
            <Stack direction="row" gap={1} flexWrap="wrap" alignItems="center">
              {correlation.count && <Chip size="small" color="primary" label={`${correlation.count} matching events`} />}
              {correlation.distinctCount && (
                <Chip size="small" variant="outlined" label={`${correlation.distinctCount} unique ${correlation.distinctField || "values"}`} />
              )}
            </Stack>
            {correlation.distinctValues.length > 0 && (
              <Stack direction="row" gap={0.6} flexWrap="wrap" sx={{ mt: 1 }}>
                {correlation.distinctValues.map(value => (
                  <Chip key={value} size="small" variant="outlined" label={value} sx={{ fontFamily: "ui-monospace, Consolas, monospace" }} />
                ))}
              </Stack>
            )}
          </Box>
        )}
        {matchedFields.length > 0 ? (
          <Box sx={{ border: `1px solid ${colors.panelBorder}`, borderRadius: "10px", overflow: "hidden" }}>
            <Typography sx={{ px: 1.4, py: 1, fontSize: 11, fontWeight: 700, color: colors.textDim, bgcolor: colors.panel }}>
              MATCHED FIELDS
            </Typography>
            <Stack divider={<Divider flexItem sx={{ borderColor: colors.panelBorder }} />}>
              {matchedFields.map(([key, value]) => (
                <Stack key={key} direction="row" justifyContent="space-between" gap={1.5} sx={{ px: 1.4, py: 0.9 }}>
                  <Typography sx={{ fontSize: 12, color: colors.textFaint }}>{key}</Typography>
                  <Typography sx={{ fontSize: 12, color: colors.text, fontWeight: 600, textAlign: "right", overflowWrap: "anywhere" }}>
                    {displayValue(value)}
                  </Typography>
                </Stack>
              ))}
            </Stack>
          </Box>
        ) : (
          <Typography sx={{ fontSize: 12, color: colors.textFaint }}>
            No concise matched fields were recorded. Full event text is available below.
          </Typography>
        )}
      </Stack>
      {Array.isArray(alert.matchedEvents) && alert.matchedEvents.length > 0 && (
        <Box sx={{ mb: 2 }}>
          <Typography sx={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 0.6 }}>Matched event context ({alert.matchedEvents.length})</Typography>
          <Stack spacing={0.6}>
            {alert.matchedEvents.slice(0, 5).map((ev, i) => (
              <Stack key={i} direction="row" gap={1} flexWrap="wrap" sx={{ p: 1, borderRadius: "7px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                {Object.entries(typeof ev === "object" && ev !== null ? ev : { event: ev }).map(([key, value]) => (
                  <Typography key={key} sx={{ fontSize: 11, color: colors.textDim }}>
                    <strong>{key.replaceAll("_", " ")}:</strong> {displayValue(value)}
                  </Typography>
                ))}
              </Stack>
            ))}
          </Stack>
        </Box>
      )}
      {alert.evidence && (
        <Accordion
          disableGutters
          elevation={0}
          sx={{
            mb: 2.5,
            bgcolor: colors.panel,
            color: colors.text,
            border: `1px solid ${colors.panelBorder}`,
            borderRadius: "9px !important",
            "&:before": { display: "none" }
          }}
        >
          <AccordionSummary expandIcon={<ExpandMoreIcon sx={{ color: colors.textDim }} />} sx={{ minHeight: 42, "& .MuiAccordionSummary-content": { my: 1 } }}>
            <Typography sx={{ fontSize: 12, fontWeight: 650 }}>Raw event evidence</Typography>
          </AccordionSummary>
          <AccordionDetails sx={{ pt: 0 }}>
            <Box component="pre" sx={{ m: 0, p: 1.2, borderRadius: "7px", bgcolor: colors.terminal, border: `1px solid ${colors.panelBorder}`, color: colors.terminalText, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 11, lineHeight: 1.5, whiteSpace: "pre-wrap", overflowWrap: "anywhere", maxHeight: 320, overflow: "auto" }}>
              {alert.evidence}
            </Box>
          </AccordionDetails>
        </Accordion>
      )}
      {alert.groupedByTechnique && alert.groupedAlerts?.some(event => event.evidence) && (
        <Accordion
          disableGutters
          elevation={0}
          sx={{
            mb: 2.5,
            bgcolor: colors.panel,
            color: colors.text,
            border: `1px solid ${colors.panelBorder}`,
            borderRadius: "9px !important",
            "&:before": { display: "none" }
          }}
        >
          <AccordionSummary expandIcon={<ExpandMoreIcon sx={{ color: colors.textDim }} />} sx={{ minHeight: 42, "& .MuiAccordionSummary-content": { my: 1 } }}>
            <Typography sx={{ fontSize: 12, fontWeight: 650 }}>Evidence from all {alert.groupedAlerts.length} grouped alerts</Typography>
          </AccordionSummary>
          <AccordionDetails sx={{ pt: 0 }}>
            <Stack spacing={1}>
              {alert.groupedAlerts.filter(event => event.evidence).map(event => (
                <Box key={event.id} sx={{ p: 1, borderRadius: "7px", bgcolor: colors.terminal, border: `1px solid ${colors.panelBorder}` }}>
                  <Typography sx={{ mb: 0.6, fontSize: 10.5, color: colors.textDim }}>
                    Alert #{event.id} · Rule #{event.ruleId ?? event.rule_id ?? "not recorded"}
                    {(event.mitreTechnique || event.mitre_technique) ? ` · ATT&CK ${event.mitreTechnique || event.mitre_technique}` : ""}
                    {event.time ? ` · ${new Date(event.time).toLocaleString()}` : ""}
                  </Typography>
                  <Box component="pre" sx={{ m: 0, color: colors.terminalText, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 10.5, lineHeight: 1.45, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
                    {event.evidence}
                  </Box>
                </Box>
              ))}
            </Stack>
          </AccordionDetails>
        </Accordion>
      )}

      {!readOnly && <>
        <Divider sx={{ borderColor: colors.panelBorder, mb: 1.5 }} />
        <Typography sx={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 0.5 }}>
          Potentially related alerts
        </Typography>
        <Typography sx={{ fontSize: 11, color: colors.textFaint, mb: 1 }}>
          Suggestions share recorded host, IP, or rule fields within 30 minutes. Review these links; they do not confirm a common attack.
        </Typography>
        <Stack gap={0.8} sx={{ mb: 2 }}>
          {relatedAlerts.map(item => (
            <Box key={item.id} sx={{ p: 1, borderRadius: "7px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
              <Stack direction="row" justifyContent="space-between" alignItems="flex-start" gap={1}>
                <Box sx={{ minWidth: 0 }}>
                  <Typography sx={{ fontSize: 11.5, fontWeight: 700 }}>Alert #{item.id} · {item.title || "Detection rule match"}</Typography>
                  <Typography sx={{ mt: 0.3, fontSize: 10, color: colors.textFaint }}>{item.hostname || "Host not recorded"} · {item.severity} · {item.minutesApart} min apart</Typography>
                </Box>
                <Button size="small" onClick={() => onOpenRelatedAlert?.(item)} sx={{ flexShrink: 0, minWidth: 0 }}>Open</Button>
              </Stack>
              <Stack direction="row" gap={0.5} flexWrap="wrap" sx={{ mt: 0.7 }}>
                {item.relatedReasons.map(reason => <Chip key={reason} size="small" variant="outlined" label={reason} sx={{ fontSize: 9.5, height: 22 }} />)}
              </Stack>
            </Box>
          ))}
          {!relatedAlerts.length && <Typography sx={{ fontSize: 11, color: colors.textFaint }}>No other loaded alerts share these fields in the 30-minute window.</Typography>}
        </Stack>
      </>}

      {!readOnly && (
        <>
          <Divider sx={{ borderColor: colors.panelBorder, mb: 2 }} />
          <Typography sx={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 1 }}>
            External pivots
          </Typography>
          <Stack direction="row" gap={1} flexWrap="wrap" sx={{ mb: 1 }}>
            <Button size="small" variant="outlined" href={graylogPivotUrl(alert)} target="_blank" rel="noreferrer">
              Pivot to Graylog
            </Button>
            <Button size="small" variant="outlined" href={velociraptorPivotUrl(alert)} target="_blank" rel="noreferrer">
              Open Velociraptor
            </Button>
          </Stack>
          <Typography sx={{ mb: 2, fontSize: 11, color: colors.textFaint }}>
            Graylog pivots by host/IP over the last 24h. Velociraptor opens the client/host search.
          </Typography>

          <Divider sx={{ borderColor: colors.panelBorder, mb: 2 }} />
          <Typography sx={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 1 }}>
            Linked case
          </Typography>
          <TextField
            select
            fullWidth
            size="small"
            label="Case"
            value={alert.caseId || ""}
            disabled={savingCase}
            onChange={event => onCaseChange?.(alert.id, event.target.value || null)}
            sx={{ mb: 2 }}
          >
            <MenuItem value="">No case</MenuItem>
            {caseOptions.map(item => (
              <MenuItem key={item.id} value={item.id}>{item.id} · {item.title}</MenuItem>
            ))}
          </TextField>
          {savingCase && <CircularProgress size={17} sx={{ mb: 2 }} />}
          {!alert.caseId && <Button fullWidth variant="outlined" disabled={savingCase || creatingCase} onClick={() => onCreateCase?.(alert)} sx={{ mb: 2 }}>
            {creatingCase ? <CircularProgress size={17} /> : "Create case from this alert"}
          </Button>}
          {alert.caseId && <Typography sx={{ mb: 2, fontSize: 11, color: colors.textFaint }}>This alert is already linked to {alert.caseId}. Use the selector above to move it to another case.</Typography>}
          <Divider sx={{ borderColor: colors.panelBorder, mb: 2 }} />
          <Typography sx={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 1 }}>
            Analyst disposition
          </Typography>
          <Stack gap={1}>
            {alert.status === "new" && <Button variant="outlined" disabled={saving} onClick={() => onStatusChange(alert.id, "acknowledged")}>Acknowledge</Button>}
            {!isClosed && <Button variant="contained" disabled={saving || alert.status === "investigating"} onClick={() => onStatusChange(alert.id, "investigating")}>{saving ? <CircularProgress size={17} /> : "Mark investigating"}</Button>}
            {!isClosed && <Button variant="outlined" color="inherit" disabled={saving} onClick={() => onStatusChange(alert.id, "closed")}>Close alert</Button>}
            {isClosed && <Typography sx={{ color: colors.textFaint, fontSize: 12 }}>This alert is closed. Reopening is not available from this screen.</Typography>}
          </Stack>
          <Divider sx={{ borderColor: colors.panelBorder, my: 2 }} />
          <Typography sx={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 1 }}>
            Rule feedback · tuning queue
          </Typography>
          {alert.synthetic ? (
            <Typography sx={{ color: colors.textFaint, fontSize: 12 }}>
              Synthetic/test alerts are excluded from analyst feedback and production metrics.
            </Typography>
          ) : (
            <>
              {feedback && (
                <Typography sx={{ color: colors.textDim, fontSize: 11.5, mb: 1 }}>
                  Current disposition: {feedback.verdict.replaceAll("_", " ")} · {feedback.review_status}
                  {feedback.actor_username ? ` · submitted by ${feedback.actor_username}` : ""}
                </Typography>
              )}
              <TextField
                fullWidth
                multiline
                minRows={2}
                maxRows={5}
                size="small"
                label="Reason (required)"
                value={feedbackReason}
                onChange={event => onFeedbackReasonChange?.(event.target.value)}
                inputProps={{ maxLength: 2000 }}
                helperText={`${feedbackReason.trim().length}/2000 characters · explain why the rule was or was not correct`}
                sx={{ mb: 1.2 }}
              />
              {feedbackError && <Typography role="alert" sx={{ color: colors.crit, fontSize: 12, mb: 1 }}>{feedbackError}</Typography>}
              <Stack direction={{ xs: "column", sm: "row" }} gap={1}>
                <Button
                  fullWidth
                  variant="outlined"
                  disabled={savingFeedback || feedbackReason.trim().length < 10}
                  onClick={() => onFeedback?.("false_positive")}
                >
                  {savingFeedback ? <CircularProgress size={17} /> : "Mark false positive"}
                </Button>
                <Button
                  fullWidth
                  variant="outlined"
                  disabled={savingFeedback || feedbackReason.trim().length < 10}
                  onClick={() => onFeedback?.("true_positive")}
                >
                  {savingFeedback ? <CircularProgress size={17} /> : "Mark true positive"}
                </Button>
              </Stack>
            </>
          )}
        </>
      )}
      <Divider sx={{ borderColor: colors.panelBorder, my: 2 }} />
      <Typography sx={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 1 }}>
        Status & audit history
      </Typography>
      {historyError && <Typography role="alert" sx={{ fontSize: 12, color: colors.crit, mb: 1 }}>{historyError}</Typography>}
      <Stack gap={0.8}>
        {history.map(item => (
          <Box key={item.id} sx={{ p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
            <Typography sx={{ fontSize: 12, fontWeight: 600 }}>{item.action.replaceAll("_", " ")}</Typography>
            {item.action === "status_changed" && <Typography sx={{ fontSize: 11.5 }}>{item.details.from} → {item.details.to}</Typography>}
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.4 }}>{item.actorUsername} · {new Date(item.createdAt).toLocaleString()}</Typography>
          </Box>
        ))}
        {!history.length && !historyError && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No history yet.</Typography>}
      </Stack>
    </Drawer>
  );
}

function Field({ label, value }) {
  return (
    <Box sx={{ minWidth: 0 }}>
      <Typography sx={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.07em", color: colors.textFaint, fontWeight: 700, mb: 0.4 }}>
        {label}
      </Typography>
      <Typography component="div" sx={{ fontSize: 13, color: colors.text, overflowWrap: "anywhere" }}>{value}</Typography>
    </Box>
  );
}
