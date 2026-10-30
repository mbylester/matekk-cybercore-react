import { Drawer, Box, Typography, Chip, Stack, Button, IconButton, Divider, CircularProgress, Paper } from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import EntityLink from "./EntityLink.jsx";
import { colors } from "../theme.js";
import { severityColor, statusColor } from "../lib/badges.js";

const RULE_GUIDANCE = {
  1001: {
    explanation: "The event matched a failed SSH password-authentication pattern.",
    attack: "T1110.001 · Password Guessing",
    response: "Review nearby authentication events, verify the account owner, and check whether rate limiting or lockout policy behaved as expected."
  },
  1002: {
    explanation: "The event reported an SSH login attempt using an account name the host does not recognize.",
    attack: "T1110 · Brute Force",
    response: "Check for repeated usernames or source addresses and confirm the account list is current."
  },
  1003: {
    explanation: "The event matched a successful SSH login directly to the root account.",
    attack: "T1078 · Valid Accounts",
    response: "Confirm the login was authorized, then review the session's commands and authentication method."
  },
  1100: {
    explanation: "Five or more SSH authentication failures from one source were correlated within the rule's 60-second window.",
    attack: "T1110.001 · Password Guessing",
    response: "Review the correlated authentication records, check for any successful login, and follow your credential-compromise procedure if warranted."
  },
  2001: {
    explanation: "The event recorded a command launched through sudo.",
    attack: "T1548.003 · Sudo and Sudo Caching",
    response: "Verify the user, command, and change window against expected administrator activity."
  },
  2002: {
    explanation: "The event matched a sudo authentication failure.",
    attack: "T1548.003 · Sudo and Sudo Caching",
    response: "Review surrounding authentication failures and validate whether the user was expected to request elevated access."
  },
  3001: {
    explanation: "A file-integrity event reported a change to a monitored file.",
    response: "Compare the change with approved maintenance and inspect trusted file-integrity records before taking action."
  },
  3002: {
    explanation: "A file-integrity event reported a change to a critical authentication or system configuration file.",
    response: "Validate the change against an approved change record and inspect a trusted backup or file diff."
  },
  4001: {
    explanation: "The process command line matched a pattern commonly associated with a reverse shell.",
    attack: "T1059 · Command and Scripting Interpreter",
    response: "Review the process tree and endpoint telemetry. Treat the captured command as evidence; do not execute it."
  },
  4002: {
    explanation: "The process command line matched a download piped directly into a shell.",
    attack: "T1105 · Ingress Tool Transfer",
    response: "Check process ancestry and network telemetry, and validate the download source without running the payload."
  },
  4003: {
    explanation: "The process name matched a known cryptocurrency-mining utility.",
    attack: "T1496 · Resource Hijacking",
    response: "Review process ownership and resource usage, then validate the binary against approved software inventory."
  },
  4004: {
    explanation: "The process command line matched a chmod operation that sets a SUID permission bit.",
    attack: "T1548.001 · Setuid and Setgid",
    response: "Confirm whether the permission change was approved and inspect the affected file's ownership and integrity."
  }
};

export default function AlertDetailDrawer({ alert, relatedAlerts = [], onClose, onStatusChange, saving = false, readOnly = false }) {
  if (!alert) return null;

  const isClosed = alert.status === "closed";
  const guidance = RULE_GUIDANCE[alert.ruleId] || {
    explanation: "This alert was raised by a configured detection rule matching the recorded event.",
    response: "Validate the evidence against expected activity and review related events before changing host or account state."
  };
  const targetIp = alert.targetIp
    || alert.evidence?.match(/Target:\s*PC-06\s*\(([\d.]+)\)/i)?.[1];
  const isSimulation = alert.evidence?.includes("SIMULATION ONLY");

  return (
    <Drawer anchor="right" open={!!alert} onClose={onClose}
      PaperProps={{ sx: { width: { xs: "100vw", sm: 460 }, bgcolor: colors.bgSoft, borderLeft: `1px solid ${colors.panelBorder}`, p: { xs: 2.2, sm: 3 }, overflowY: "auto" } }}
    >
      <Stack direction="row" justifyContent="space-between" alignItems="flex-start" sx={{ mb: 2 }}>
        <Box>
          <Typography sx={{ fontSize: 11, letterSpacing: "0.1em", color: colors.textFaint, fontWeight: 700, mb: 0.5 }}>
            DETECTION #{alert.id}
          </Typography>
          <Typography sx={{ fontSize: 19, fontWeight: 750, lineHeight: 1.3 }}>{alert.title}</Typography>
        </Box>
        <IconButton aria-label="Close alert details" size="small" onClick={onClose} sx={{ color: colors.textDim, bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
          <CloseIcon fontSize="small" />
        </IconButton>
      </Stack>

      <Stack direction="row" gap={1} sx={{ mb: 2.5 }}>
        <Chip size="small" label={`${alert.severity} · ${alert.level ?? "—"}`} color={severityColor(alert.severity)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
        <Chip size="small" label={alert.status} color={statusColor(alert.status)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
        {alert.synthetic && <Chip size="small" color="info" label="Synthetic test" />}
      </Stack>

      <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 2, mb: 2.5 }}>
        <Field label="Detection rule" value={alert.ruleId ? `#${alert.ruleId}` : alert.classification} />
        <Field label="Agent ID" value={alert.agentId || "—"} />
        <Field label="Source IP" value={alert.sourceIp ? <EntityLink value={alert.sourceIp} /> : "Not identified"} />
        <Field label="Target IP" value={targetIp ? <EntityLink value={targetIp} /> : "Not recorded"} />
        <Field label="Host" value={alert.hostname ? <EntityLink value={alert.hostname} /> : "Unknown"} />
        <Field label="Detection source" value={isSimulation ? "SIMULATION ONLY · Synthetic event" : alert.source || "Backend rule engine"} />
        <Field label="Event time" value={alert.time ? new Date(alert.time).toLocaleString() : "—"} />
      </Box>

      <Divider sx={{ borderColor: colors.panelBorder, mb: 2 }} />
      <Typography sx={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 1 }}>
        Matched event evidence
      </Typography>
      <Box component="pre" sx={{ m: 0, mb: 2.5, p: 1.5, borderRadius: "9px", bgcolor: colors.terminal, border: `1px solid ${colors.panelBorder}`, color: colors.text, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 12, lineHeight: 1.55, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
        {alert.evidence || "No event evidence was recorded for this detection."}
      </Box>

      <Paper variant="outlined" sx={{ p: 1.6, mb: 2.5, borderColor: colors.panelBorder, bgcolor: "rgba(var(--accent-rgb),0.035)" }}>
        <Typography sx={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 1 }}>
          Detection explanation
        </Typography>
        <Typography sx={{ fontSize: 13, lineHeight: 1.55, mb: 1.2 }}>{guidance.explanation}</Typography>
        <Field label="Severity rationale" value={`${alert.severity} priority · rule level ${alert.level ?? "not reported"}. Severity reflects the configured rule, not proof of compromise.`} />
        {guidance.attack && <Field label="Related ATT&CK technique" value={guidance.attack} />}
        <Box sx={{ mt: 1.2 }}>
          <Field label="Recommended analyst checks" value={isSimulation
            ? "SIMULATION ONLY: this synthetic record is for validating detections and does not indicate a real attack. " + guidance.response
            : guidance.response} />
        </Box>
      </Paper>

      {relatedAlerts.length > 0 && (
        <Box sx={{ mb: 2.5 }}>
          <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 1 }}>
            <Typography sx={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700 }}>
              Related alert timeline · ±30 minutes
            </Typography>
            <Chip size="small" label={`${relatedAlerts.length} related`} />
          </Stack>
          <Stack gap={0.8}>
            {relatedAlerts.map(related => (
              <Box key={related.id} sx={{ display: "grid", gridTemplateColumns: "105px minmax(0,1fr)", gap: 1, p: 1, borderLeft: `2px solid ${colors.accent}`, bgcolor: colors.panel, borderRadius: "0 8px 8px 0" }}>
                <Typography sx={{ fontSize: 11, color: colors.textFaint }}>
                  {new Date(related.time).toLocaleTimeString()}
                </Typography>
                <Box>
                  <Typography sx={{ fontSize: 12, fontWeight: 650 }}>{related.title}</Typography>
                  <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
                    Rule #{related.ruleId} · {related.severity} · {related.status}
                  </Typography>
                </Box>
              </Box>
            ))}
          </Stack>
        </Box>
      )}

      {!readOnly && (
        <>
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
        </>
      )}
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
