import { useEffect, useState } from "react";
import { Accordion, AccordionDetails, AccordionSummary, Alert, Box, CircularProgress, Stack, Typography } from "@mui/material";
import ExpandMoreIcon from "@mui/icons-material/ExpandMoreRounded";
import { detectionAgentApi } from "../api/client.js";
import { colors } from "../theme.js";

function display(value) {
  if (value === null || value === undefined || value === "") return "Not recorded";
  return typeof value === "string" ? value : JSON.stringify(value);
}

function EvidenceFields({ title, values }) {
  const entries = values && typeof values === "object" ? Object.entries(values) : [];
  if (!entries.length) return <Typography sx={{ fontSize: 11, color: colors.textFaint }}>No fields recorded.</Typography>;
  return (
    <Box sx={{ border: `1px solid ${colors.panelBorder}`, borderRadius: 1, overflow: "hidden" }}>
      <Typography sx={{ px: 1, py: 0.7, fontSize: 9.5, fontWeight: 800, letterSpacing: "0.06em", color: colors.textFaint, bgcolor: colors.panel }}>{title}</Typography>
      <Stack divider={<Box sx={{ borderTop: `1px solid ${colors.panelBorder}` }} />}>
        {entries.map(([key, value]) => (
          <Stack key={key} direction="row" justifyContent="space-between" gap={1} sx={{ px: 1, py: 0.65 }}>
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint, overflowWrap: "anywhere" }}>{key}</Typography>
            <Typography sx={{ fontSize: 10.5, color: colors.text, textAlign: "right", overflowWrap: "anywhere" }}>{display(value)}</Typography>
          </Stack>
        ))}
      </Stack>
    </Box>
  );
}

export default function CaseAlertEvidence({ alertId }) {
  const [expanded, setExpanded] = useState(false);
  const [alert, setAlert] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!expanded || alert) return undefined;
    let active = true;
    setLoading(true);
    setError("");
    detectionAgentApi.alert(alertId)
      .then(record => { if (active) setAlert(record); })
      .catch(reason => { if (active) setError(reason instanceof Error ? reason.message : "Could not load the stored alert evidence."); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [expanded, alertId]);

  return (
    <Accordion
      expanded={expanded}
      onChange={(_, next) => setExpanded(next)}
      disableGutters
      elevation={0}
      sx={{ mt: 0.8, bgcolor: "transparent", color: colors.text, border: `1px solid ${colors.panelBorder}`, borderRadius: "7px !important", "&:before": { display: "none" } }}
    >
      <AccordionSummary expandIcon={<ExpandMoreIcon sx={{ color: colors.textDim }} />} sx={{ minHeight: 36, px: 1, "& .MuiAccordionSummary-content": { my: 0.8 } }}>
        <Typography sx={{ fontSize: 10.5, fontWeight: 700 }}>View original event and detection evidence</Typography>
      </AccordionSummary>
      <AccordionDetails sx={{ pt: 0, px: 1, pb: 1 }}>
        <Alert severity="info" sx={{ mb: 1, py: 0, "& .MuiAlert-message": { fontSize: 10.5 } }}>
          The rule and ATT&amp;CK mapping identify what matched; they do not prove malicious intent.
        </Alert>
        {loading && <Stack direction="row" alignItems="center" gap={1} sx={{ py: 1 }}><CircularProgress size={16} /><Typography sx={{ fontSize: 11, color: colors.textFaint }}>Loading stored event evidence…</Typography></Stack>}
        {error && <Alert severity="error" sx={{ mb: 1 }}>{error}</Alert>}
        {alert && (
          <Stack gap={0.9}>
            <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 0.8 }}>
              {[
                ["Detection rule", alert.rule_id ? `#${alert.rule_id} · ${alert.description || "Rule match"}` : "Not recorded"],
                ["ATT&CK mapping", alert.mitre_technique || "Not mapped"],
                ["Event source", alert.source || "Not recorded"],
                ["Event ID", alert.event_id || "Not recorded"],
                ["Hostname", alert.hostname || "Not recorded"],
                ["Source IP", alert.source_ip || "Not recorded"],
                ["Target IP", alert.target_ip || "Not recorded"],
                ["Event time", alert.matched_events?.at(-1)?.event_time || alert.ts || "Not recorded"]
              ].map(([label, value]) => <Box key={label} sx={{ p: 0.8, borderRadius: 1, bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                <Typography sx={{ fontSize: 9, color: colors.textFaint, textTransform: "uppercase", fontWeight: 800 }}>{label}</Typography>
                <Typography sx={{ mt: 0.3, fontSize: 10.5, overflowWrap: "anywhere" }}>{display(value)}</Typography>
              </Box>)}
            </Box>
            <EvidenceFields title="MATCHED EVENT FIELDS" values={alert.matched_fields} />
            {Array.isArray(alert.matched_events) && alert.matched_events.slice(0, 5).map((event, index) => (
              <EvidenceFields key={`${alert.event_id || alertId}-${index}`} title={`EVENT CONTEXT ${index + 1}`} values={event} />
            ))}
            <Box>
              <Typography sx={{ mb: 0.5, fontSize: 9.5, fontWeight: 800, letterSpacing: "0.06em", color: colors.textFaint }}>ORIGINAL LOG EVIDENCE</Typography>
              <Box component="pre" sx={{ m: 0, p: 1, borderRadius: 1, bgcolor: colors.terminal, border: `1px solid ${colors.panelBorder}`, color: colors.terminalText, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 10, lineHeight: 1.45, whiteSpace: "pre-wrap", overflowWrap: "anywhere", maxHeight: 220, overflow: "auto" }}>
                {alert.log || "No raw log text was stored with this alert."}
              </Box>
            </Box>
          </Stack>
        )}
      </AccordionDetails>
    </Accordion>
  );
}
