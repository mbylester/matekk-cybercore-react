import { useEffect, useMemo, useState } from "react";
import {
  Alert as MuiAlert, Box, Button, Checkbox, Chip, Divider, Drawer,
  IconButton, Stack, TextField, Tooltip, Typography
} from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import ContentCopyIcon from "@mui/icons-material/ContentCopyOutlined";
import EntityLink from "./EntityLink.jsx";
import DataSourceBadge from "./DataSourceBadge.jsx";
import { colors } from "../theme.js";
import { severityColor, statusColor } from "../lib/badges.js";

const CHECKLIST = ["Confirm scope and impacted assets", "Review evidence and related events", "Notify incident owner", "Document containment decision"];
const TECHNIQUE_BY_CLASS = {
  "credential access": ["T1110", "Brute Force"],
  "command & control": ["T1071", "Application Layer Protocol"],
  "lateral movement": ["T1021", "Remote Services"],
  reconnaissance: ["T1046", "Network Service Scanning"],
  "web application attack": ["T1190", "Exploit Public-Facing Application"]
};

export default function AlertDetailDrawer({ alert, alerts = [], relatedCases = [], source = "demo", onClose, onSelectRelated, onOpenCase, onCreateCase, onStatusChange, onCloseRequest, onAssign, onSaveNotes, onSaveChecklist }) {
  const [notes, setNotes] = useState("");
  const [checklist, setChecklist] = useState({});
  const [copyError, setCopyError] = useState("");

  useEffect(() => {
    setNotes(alert?.notes || "");
    setChecklist(alert?.checklist || {});
    setCopyError("");
  }, [alert?.id]);

  const related = useMemo(() => alert
    ? alerts.filter(item => item.id !== alert.id && item.attacker && item.attacker === alert.attacker)
    : [], [alert, alerts]);

  if (!alert) return null;

  const technique = alert.mitreTechnique
    ? [alert.mitreTechnique, alert.mitreName || "ATT&CK technique"]
    : TECHNIQUE_BY_CLASS[String(alert.classification || "").toLowerCase()];
  const evidence = Object.entries(alert.evidence || {
    Classification: alert.classification,
    Attacker: alert.attacker,
    Target: alert.target,
    "Event time": alert.time
  }).filter(([, value]) => value !== undefined && value !== null)
    .map(([label, value]) => [label, Array.isArray(value) ? value.join(", ") : typeof value === "object" ? JSON.stringify(value) : String(value)]);
  const timeline = Array.isArray(alert.timeline) ? alert.timeline : [
    { time: alert.time, text: "Alert observed" },
    ...(alert.assignee ? [{ time: alert.assignedAt || alert.time, text: `Assigned to ${alert.assignee} (demo)` }] : []),
    ...(alert.closeReason ? [{ time: alert.closedAt || alert.time, text: `Closed: ${alert.closeReason} (demo)` }] : []),
    { time: alert.updatedAt || alert.time, text: `Current status: ${alert.status}` }
  ];
  const indicators = [...new Set(`${alert.attacker || ""} ${alert.target || ""} ${alert.title || ""}`.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[a-fA-F0-9]{32,64}\b/g) || [])];

  async function copyIndicator(value) {
    try {
      await navigator.clipboard.writeText(value);
      setCopyError("");
    } catch (error) {
      setCopyError(`Could not copy indicator: ${error.message}`);
    }
  }

  function changeChecklist(item, checked) {
    const next = { ...checklist, [item]: checked };
    setChecklist(next);
    void onSaveChecklist?.(alert.id, next);
  }

  return (
    <Drawer anchor="right" open={!!alert} onClose={onClose}
      PaperProps={{ sx: { width: { xs: "100vw", sm: 480 }, bgcolor: colors.bgSoft, borderLeft: `1px solid ${colors.panelBorder}`, p: { xs: 2, sm: "24px" }, overflowY: "auto" } }}>
      <Stack direction="row" justifyContent="space-between" alignItems="flex-start" sx={{ mb: 1 }}>
        <Box>
          <Typography sx={{ fontSize: 11, letterSpacing: "0.04em", color: colors.textFaint, fontWeight: 700, mb: 0.5 }}>Alert #{alert.id}</Typography>
          <Typography sx={{ fontSize: 17, fontWeight: 700, lineHeight: 1.35 }}>{alert.title}</Typography>
        </Box>
        <IconButton size="small" onClick={onClose} aria-label="Close alert details" sx={{ color: colors.textDim, bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}><CloseIcon fontSize="small" /></IconButton>
      </Stack>

      <Stack direction="row" gap={0.8} alignItems="center" flexWrap="wrap" sx={{ mb: 2 }}>
        <Chip size="small" label={alert.severity} color={severityColor(alert.severity)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
        <Chip size="small" label={alert.status} color={statusColor(alert.status)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
        <DataSourceBadge type={source} />
        {alert.localOnly && <Typography sx={{ color: colors.warn, fontSize: 10, fontWeight: 800 }}>Local only</Typography>}
      </Stack>

      <Section title="Evidence">
        <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1.5 }}>
          {evidence.map(([label, value]) => <Field key={label} label={label} value={value} />)}
            {alert.assignee && <Field label="Assigned to" value={`${alert.assignee} · demo`} />}
            {alert.closeReason && <Field label="Close reason" value={`${alert.closeReason} · demo`} />}
        </Box>
        {!!indicators.length && <Stack direction="row" gap={0.8} flexWrap="wrap" sx={{ mt: 1.5 }}>
          {indicators.map(value => <Chip key={value} size="small" variant="outlined" label={value} onDelete={() => void copyIndicator(value)} deleteIcon={<ContentCopyIcon />} />)}
        </Stack>}
        {copyError && <MuiAlert severity="error" sx={{ mt: 1 }}>{copyError}</MuiAlert>}
      </Section>

      {technique && <Section title="MITRE ATT&CK"><Chip size="small" color="primary" label={`${technique[0]} · ${technique[1]}`} /></Section>}

      <Section title="Timeline">
        <Stack gap={1} sx={{ borderLeft: `2px solid ${colors.panelBorder}`, pl: 1.8 }}>
          {timeline.map((item, index) => (
            <Box key={`${item.time}-${index}`} sx={{ position: "relative" }}>
              <Box sx={{ position: "absolute", left: -23, top: 4, width: 8, height: 8, borderRadius: "50%", bgcolor: colors.accent }} />
              <Typography sx={{ fontSize: 12.5 }}>{item.text || item.action || "Event"}</Typography>
              {item.time && <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{new Date(item.time).toLocaleString()}</Typography>}
            </Box>
          ))}
        </Stack>
      </Section>

      <Section title="Case management">
        {relatedCases.length
          ? <Stack direction="row" gap={0.8} flexWrap="wrap">
              {relatedCases.map(item => <Button key={item.id} size="small" variant="outlined" onClick={() => onOpenCase?.(item)}>Open case {item.id}</Button>)}
            </Stack>
          : <Stack gap={0.8} alignItems="flex-start">
              <Typography sx={{ fontSize: 12, color: colors.textDim }}>No case is linked to this alert yet.</Typography>
              <Button size="small" variant="contained" onClick={() => onCreateCase?.(alert)}>Create linked case</Button>
            </Stack>}
      </Section>

      <Section title={`Related alerts from ${alert.attacker || "same IP"}`}>
        {related.length
        ? related.slice(0, 6).map(item => <Box key={item.id} onClick={() => onSelectRelated?.(item)} sx={{ p: 0.8, mb: 0.5, borderRadius: 1, cursor: "pointer", "&:hover": { bgcolor: colors.panel } }}>
            <Typography sx={{ fontSize: 12, fontWeight: 600 }}>#{item.id} · {item.title}</Typography>
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{item.severity} · {new Date(item.time).toLocaleString()}</Typography>
          </Box>)
          : <Typography sx={{ color: colors.textFaint, fontSize: 12 }}>No other alerts from this IP.</Typography>}
      </Section>

      <Section title="Analyst notes">
        <Typography sx={{ color: colors.warn, fontSize: 10, fontWeight: 800, mb: 0.5 }}>Demo API · resets when the backend restarts</Typography>
        <TextField fullWidth multiline minRows={3} value={notes} onChange={event => setNotes(event.target.value)} onBlur={() => void onSaveNotes?.(alert.id, notes)} placeholder="Add investigation notes…" />
      </Section>

      <Section title="Response checklist">
        <Typography sx={{ color: colors.warn, fontSize: 10, fontWeight: 800, mb: 0.5 }}>Demo API · resets when the backend restarts</Typography>
        <Stack>{CHECKLIST.map(item => <Stack key={item} direction="row" alignItems="center"><Checkbox size="small" checked={Boolean(checklist[item])} onChange={event => changeChecklist(item, event.target.checked)} /><Typography sx={{ fontSize: 12 }}>{item}</Typography></Stack>)}</Stack>
      </Section>

      <Divider sx={{ borderColor: colors.panelBorder, mb: 1.5 }} />
      <Stack direction="row" gap={1} flexWrap="wrap">
        <Button variant="contained" onClick={() => onStatusChange?.("investigating")}>Acknowledge</Button>
        {onAssign && <Button variant="outlined" onClick={() => onAssign(alert)}>Assign</Button>}
        {onCloseRequest && <Button variant="outlined" color="error" onClick={() => onCloseRequest(alert)}>Close…</Button>}
      </Stack>
    </Drawer>
  );
}

function Section({ title, children }) {
  return <Box sx={{ mb: 2.3 }}><Typography sx={{ fontSize: 11, letterSpacing: "0.03em", color: colors.textFaint, fontWeight: 800, mb: 1.1 }}>{title}</Typography>{children}</Box>;
}

function Field({ label, value }) {
  const looksLikeIndicator = /\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[a-fA-F0-9]{32,64}\b/.test(value);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
    } catch (error) {
      console.error("Could not copy alert indicator:", error);
    }
  }
  return <Box>
    <Typography sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700, mb: 0.35 }}>{label}</Typography>
    <Stack direction="row" alignItems="center" gap={0.3}>
      <Typography sx={{ fontSize: 12.5, overflowWrap: "anywhere" }}>{looksLikeIndicator ? <EntityLink value={value} /> : value}</Typography>
      {looksLikeIndicator && <Tooltip title="Copy indicator"><IconButton size="small" onClick={() => void copy()}><ContentCopyIcon sx={{ fontSize: 14 }} /></IconButton></Tooltip>}
    </Stack>
  </Box>;
}
