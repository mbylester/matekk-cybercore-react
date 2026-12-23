import { useCallback, useEffect, useMemo, useState } from "react";
import { Accordion, AccordionDetails, AccordionSummary, Alert, Box, Button, Chip, CircularProgress, Divider, Drawer, FormControl, FormControlLabel, Grid, IconButton, InputLabel, MenuItem, Select, Stack, Switch, TextField, ToggleButton, ToggleButtonGroup, Typography } from "@mui/material";
import RadarIcon from "@mui/icons-material/RadarOutlined";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import SecurityIcon from "@mui/icons-material/SecurityOutlined";
import WarningIcon from "@mui/icons-material/WarningAmberOutlined";
import DownloadIcon from "@mui/icons-material/FileDownloadOutlined";
import DataObjectIcon from "@mui/icons-material/DataObjectOutlined";
import ExpandMoreIcon from "@mui/icons-material/ExpandMoreRounded";
import GroupsIcon from "@mui/icons-material/GroupsOutlined";
import ListIcon from "@mui/icons-material/ViewListOutlined";
import HistoryIcon from "@mui/icons-material/HistoryOutlined";
import CloseIcon from "@mui/icons-material/CloseRounded";
import PrintIcon from "@mui/icons-material/PrintOutlined";
import Layout from "../components/Layout.jsx";
import { canWrite } from "../auth/roles.js";
import { useAuth } from "../context/AuthContext.jsx";
import DataGrid, { Pill } from "../components/DataGrid.jsx";
import Panel from "../components/Panel.jsx";
import StatCard from "../components/StatCard.jsx";
import EntityLink from "../components/EntityLink.jsx";
import { useLive } from "../context/LiveContext.jsx";
import { api } from "../api/client.js";
import { colors } from "../theme.js";
import { getMitigationSteps, mitigationStatuses, MITIGATION_PHASES } from "../lib/mitigations.js";
import DetectionCenterTabs from "../components/DetectionCenterTabs.jsx";

const severityColor = severity => ({
  critical: colors.crit,
  high: colors.crit,
  medium: colors.warn,
  low: colors.ok
}[severity] || colors.textFaint);

const mono = { fontFamily: "ui-monospace, Consolas, monospace", fontSize: 12.5 };
const allMitigationSteps = getMitigationSteps([
  "Brute Force",
  "Web Application Attack",
  "Command and Control",
  "Lateral Movement",
  "Reconnaissance"
]);
const formatDate = value => {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
};

function downloadFile(name, content, type) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

function csvCell(value) {
  const text = String(value ?? "");
  const safe = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
  return `"${safe.replace(/"/g, '""')}"`;
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, character => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[character]);
}

function responseEventPresentation(event) {
  const details = event.details ?? {};
  switch (event.kind) {
    case "finding_detected":
      return {
        title: `Finding detected: ${details.attackType ?? "Suspicious activity"}`,
        detail: `${details.severity ?? "Unknown"} severity · Target: ${details.target ?? "Unknown"} · ${details.evidence ?? "No alert evidence"}`
      };
    case "finding_updated":
      return {
        title: `Finding updated: ${details.attackType ?? "Suspicious activity"}`,
        detail: `Severity ${details.previousSeverity ?? "unknown"} → ${details.severity ?? "unknown"}${details.target ? ` · Target: ${details.target}` : ""}`
      };
    case "mitigation_updated": {
      const step = allMitigationSteps
        .find(item => item.id === details.stepId);
      return {
        title: `Mitigation ${step?.title ?? details.stepId ?? "step"}: ${details.previousStatus ?? "not_started"} → ${details.status ?? "unknown"}`,
        detail: step
          ? `${MITIGATION_PHASES.find(phase => phase.id === step.phase)?.label}: ${step.detail}`
          : "Mitigation checklist status updated."
      };
    }
    case "approval_requested":
      return {
        title: `IP block approval requested by ${details.requestedBy ?? "analyst"}`,
        detail: `${details.reason ?? "No reason provided"} No block action was performed.`
      };
    case "approval_reviewed":
      return {
        title: `IP block request ${details.decision ?? "reviewed"} by ${details.reviewedBy ?? "reviewer"}`,
        detail: `${details.reviewNote || "No review note"} No block action was performed.`
      };
    default:
      return { title: "Response event", detail: "" };
  }
}

function responseTimelineFor(history, attacker) {
  const events = history?.events ?? [];
  return events.filter(event => attacker.sourceIp
    ? event.sourceIp === attacker.sourceIp
    : !event.sourceIp && event.source === attacker.source
  ).sort((a, b) => String(a.occurredAt ?? a.recordedAt).localeCompare(String(b.occurredAt ?? b.recordedAt)));
}

function ResponseTimeline({ events, sourceIp }) {
  if (!events.length) {
    return <Typography sx={{ py: 2, color: colors.textFaint }}>No response events have been recorded for this attacker yet.</Typography>;
  }

  return (
    <Stack spacing={0} sx={{ borderLeft: `2px solid ${colors.panelBorder}`, ml: 0.8 }}>
      {events.map(event => {
        const presentation = responseEventPresentation(event);
        return (
          <Box key={event.id} sx={{ position: "relative", pl: 2.2, pb: 2 }}>
            <Box sx={{
              position: "absolute",
              left: -6,
              top: 4,
              width: 10,
              height: 10,
              borderRadius: "50%",
              bgcolor: event.kind === "finding_detected" || event.kind === "finding_updated"
                ? colors.crit
                : event.kind.startsWith("approval_") ? colors.warn : colors.accent
            }} />
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
              {formatDate(event.occurredAt ?? event.recordedAt)}
              {sourceIp && event.kind.startsWith("approval_") ? ` · ${sourceIp}` : ""}
              {event.recordedAt && event.occurredAt && event.recordedAt !== event.occurredAt ? " · Recorded" : ""}
            </Typography>
            <Typography sx={{ mt: 0.3, fontSize: 12.5, fontWeight: 700 }}>{presentation.title}</Typography>
            {presentation.detail && (
              <Typography sx={{ mt: 0.35, fontSize: 11.5, color: colors.textDim, overflowWrap: "anywhere" }}>
                {presentation.detail}
              </Typography>
            )}
          </Box>
        );
      })}
    </Stack>
  );
}

function openPrintableReport(attacks, sourceIp, source, mitigations = [], approvals = [], timeline = []) {
  const reportWindow = window.open("", "_blank");
  if (!reportWindow) return false;

  const title = sourceIp || `Unknown source (${source})`;
  const firstSeen = attacks.map(attack => attack.detectedAt ?? attack.recordedAt).filter(Boolean).sort()[0];
  const lastSeen = attacks.map(attack => attack.detectedAt ?? attack.recordedAt).filter(Boolean).sort().at(-1);
  const severityCounts = ["critical", "high", "medium", "low"].map(level => ({
    level,
    count: attacks.filter(attack => attack.severity === level).length
  })).filter(item => item.count > 0);
  const rows = [...attacks]
    .sort((a, b) => String(a.detectedAt ?? a.recordedAt).localeCompare(String(b.detectedAt ?? b.recordedAt)))
    .map(attack => `<tr>
      <td>${escapeHtml(formatDate(attack.detectedAt))}</td>
      <td>${escapeHtml(attack.attackType)}</td>
      <td>${escapeHtml(attack.severity)}</td>
      <td>${escapeHtml(attack.target)}</td>
      <td>${escapeHtml(attack.evidence)}</td>
      <td>${escapeHtml(attack.alertId)}</td>
    </tr>`).join("");
  const mitigationRows = MITIGATION_PHASES.map(phase => {
    const steps = mitigations.filter(item => item.phase === phase.id);
    if (!steps.length) return "";
    return `<h3>${escapeHtml(phase.label)}</h3><ul>${steps.map(item => `<li>
      <strong>${escapeHtml(item.title)}</strong> — ${escapeHtml(item.statusLabel)}
      <div class="muted">${escapeHtml(item.detail)}</div>
    </li>`).join("")}</ul>`;
  }).join("");
  const approvalRows = approvals.map(approval => `<tr>
      <td>${escapeHtml(approval.sourceIp ?? sourceIp)}</td>
      <td>${escapeHtml(approval.action)}</td>
      <td>${escapeHtml(approval.status)}</td>
      <td>${escapeHtml(approval.requestedBy)}<br>${escapeHtml(formatDate(approval.requestedAt))}</td>
      <td>${escapeHtml(approval.reviewedBy ?? "—")}<br>${escapeHtml(approval.reviewedAt ? formatDate(approval.reviewedAt) : "—")}</td>
      <td>${escapeHtml(approval.reason)}${approval.reviewNote ? `<br>Review: ${escapeHtml(approval.reviewNote)}` : ""}</td>
    </tr>`).join("");
  const timelineRows = [...timeline]
    .sort((a, b) => String(a.occurredAt ?? a.recordedAt).localeCompare(String(b.occurredAt ?? b.recordedAt)))
    .map(event => {
      const presentation = responseEventPresentation(event);
      return `<tr>
        <td>${escapeHtml(formatDate(event.occurredAt ?? event.recordedAt))}</td>
        <td>${escapeHtml(presentation.title)}</td>
        <td>${escapeHtml(presentation.detail)}</td>
      </tr>`;
    }).join("");
  const summary = severityCounts.map(item =>
    `<span class="badge">${escapeHtml(item.level)}: ${item.count}</span>`
  ).join(" ");

  reportWindow.document.open();
  reportWindow.document.write(`<!doctype html>
    <html lang="en">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Attacker Activity Report - ${escapeHtml(title)}</title>
        <style>
          * { box-sizing: border-box; }
          body { margin: 0; padding: 36px; color: #172033; font: 14px/1.5 Arial, sans-serif; }
          h1 { margin: 0 0 6px; font-size: 24px; }
          h2 { margin: 28px 0 10px; font-size: 16px; }
          .muted { color: #596579; }
          .summary { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin: 24px 0 16px; }
          .summary > div { padding: 12px; border: 1px solid #d5dbe5; border-radius: 6px; }
          .label { display: block; margin-bottom: 4px; color: #596579; font-size: 11px; text-transform: uppercase; }
          .badge { display: inline-block; margin: 2px 6px 2px 0; padding: 3px 8px; border: 1px solid #c8d0dd; border-radius: 12px; font-size: 12px; }
          table { width: 100%; border-collapse: collapse; font-size: 11px; }
          th, td { padding: 8px; border: 1px solid #d5dbe5; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
          th { background: #f0f3f8; }
          li { margin: 0 0 12px; }
          @media print { body { padding: 0; } tr { break-inside: avoid; } }
          @media (max-width: 700px) { body { padding: 16px; } .summary { grid-template-columns: 1fr; } }
        </style>
      </head>
      <body>
        <h1>Attacker Activity Report</h1>
        <div class="muted">Generated ${escapeHtml(formatDate(new Date().toISOString()))}</div>
        <div class="summary">
          <div><span class="label">Attacker IP / source</span><strong>${escapeHtml(title)}</strong></div>
          <div><span class="label">Recorded attacks</span><strong>${attacks.length}</strong></div>
          <div><span class="label">First seen / last seen</span><strong>${escapeHtml(formatDate(firstSeen))}<br>${escapeHtml(formatDate(lastSeen))}</strong></div>
        </div>
        <div>${summary || "No severity data"}</div>
        <h2>Mitigation checklist</h2>
        ${mitigationRows || "<p>No mitigation checklist available</p>"}
        ${approvals.length ? `<h2>Response action approval log</h2>
        <p>Approval records do not indicate that a response action was executed.</p>
        <table><thead><tr><th>Attacker IP</th><th>Action</th><th>Status</th><th>Requested by / at</th><th>Reviewed by / at</th><th>Reason / note</th></tr></thead><tbody>${approvalRows}</tbody></table>` : ""}
        <h2>Attack timeline and evidence</h2>
        <table>
          <thead><tr><th>Attack time</th><th>Attack type</th><th>Severity</th><th>Target</th><th>Evidence</th><th>Alert ID</th></tr></thead>
          <tbody>${rows || '<tr><td colspan="6">No attack records</td></tr>'}</tbody>
        </table>
        <h2>Complete response timeline</h2>
        <table>
          <thead><tr><th>Time</th><th>Event</th><th>Details</th></tr></thead>
          <tbody>${timelineRows || '<tr><td colspan="3">No response events recorded</td></tr>'}</tbody>
        </table>
      </body>
    </html>`);
  reportWindow.document.close();
  reportWindow.setTimeout(() => reportWindow.print(), 300);
  return true;
}

function makeReport(attacks, history) {
  const groups = new Map();
  for (const attack of attacks) {
    const key = attack.sourceIp ?? "";
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(attack);
  }
  return {
    generatedAt: new Date().toISOString(),
    totalAttacks: attacks.length,
    attackers: [...groups.entries()].map(([sourceIp, records]) => {
      const mitigationPlan = getMitigationSteps([...new Set(records.map(record => record.attackType))])
        .map(step => ({
          ...step,
          status: history?.mitigations?.[sourceIp]?.[step.id]?.status ?? "not_started",
          updatedAt: history?.mitigations?.[sourceIp]?.[step.id]?.updatedAt ?? null
        }));
      return {
        sourceIp: sourceIp || null,
        source: records[0]?.source ?? "Unknown source",
        attackCount: records.length,
        attacks: records,
        mitigationPlan,
        approvals: history?.approvals?.[sourceIp] ?? [],
        responseTimeline: (history?.events ?? []).filter(event => sourceIp
          ? event.sourceIp === sourceIp
          : !event.sourceIp && event.source === records[0]?.source)
      };
    }),
    responseTimeline: history?.events ?? []
  };
}

function mitigationsFor(attacker, history) {
  const savedSteps = attacker.sourceIp ? history?.mitigations?.[attacker.sourceIp] : null;
  return getMitigationSteps([...new Set(attacker.records.map(record => record.attackType))])
    .map(step => ({
      ...step,
      status: savedSteps?.[step.id]?.status ?? "not_started",
      updatedAt: savedSteps?.[step.id]?.updatedAt ?? null
    }));
}

function MitigationChecklist({
  attacker, history, savingMitigation, onUpdate, approvalForm,
  savingApproval, onApprovalField, onRequestApproval, onReviewApproval
}) {
  const steps = mitigationsFor(attacker, history);
  const completeCount = steps.filter(step => step.status === "done").length;
  const approvals = attacker.sourceIp ? history?.approvals?.[attacker.sourceIp] ?? [] : [];
  const pendingApproval = approvals.find(approval => approval.status === "pending");

  return (
    <Box>
      {!attacker.sourceIp && (
        <Alert severity="warning" sx={{ mb: 1.5 }}>
          Mitigation progress cannot be saved because this finding has no validated source IP.
        </Alert>
      )}
      <Stack direction="row" justifyContent="space-between" sx={{ mb: 1 }}>
        <Typography sx={{ fontSize: 11, color: colors.textFaint }}>
          {completeCount} of {steps.length} steps complete
        </Typography>
      </Stack>
      {MITIGATION_PHASES.map(phase => {
        const phaseSteps = steps.filter(step => step.phase === phase.id);
        if (!phaseSteps.length) return null;
        return (
          <Box key={phase.id} sx={{ mb: 2 }}>
            <Typography sx={{ mb: 0.8, fontSize: 10.5, fontWeight: 800, letterSpacing: "0.07em", color: colors.accent }}>
              {phase.label.toUpperCase()}
            </Typography>
            <Stack spacing={1}>
              {phaseSteps.map(step => {
                const requestKey = `${attacker.sourceIp}:${step.id}`;
                return (
                  <Box key={step.id} sx={{ p: 1.4, bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}`, borderRadius: 2 }}>
                    <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" gap={1} alignItems={{ sm: "center" }}>
                      <Box sx={{ flex: 1 }}>
                        <Typography sx={{ fontSize: 12.5, fontWeight: 700 }}>{step.title}</Typography>
                        <Typography sx={{ mt: 0.5, fontSize: 11.5, color: colors.textDim }}>{step.detail}</Typography>
                        {step.updatedAt && (
                          <Typography sx={{ mt: 0.5, fontSize: 10, color: colors.textFaint }}>
                            Updated {formatDate(step.updatedAt)}
                          </Typography>
                        )}
                      </Box>
                      <FormControl size="small" sx={{ minWidth: 140 }}>
                        <InputLabel id={`mitigation-${attacker.key}-${step.id}-label`}>Status</InputLabel>
                        <Select
                          labelId={`mitigation-${attacker.key}-${step.id}-label`}
                          label="Status"
                          value={step.status}
                          disabled={!attacker.sourceIp || savingMitigation === requestKey}
                          onChange={event => onUpdate(attacker.sourceIp, step.id, event.target.value)}
                        >
                          {mitigationStatuses.map(status => (
                            <MenuItem key={status.value} value={status.value}>{status.label}</MenuItem>
                          ))}
                        </Select>
                      </FormControl>
                    </Stack>
                  </Box>
                );
              })}
            </Stack>
          </Box>
        );
      })}

      <Divider sx={{ my: 2, borderColor: colors.panelBorder }} />
      <Typography sx={{ mb: 0.5, fontSize: 12.5, fontWeight: 800 }}>Approval gate: block attacker IP</Typography>
      <Typography sx={{ mb: 1.2, fontSize: 11, color: colors.textFaint }}>
        Requester and reviewer identities come from the authenticated account. Approval only records the decision; it never applies a firewall rule.
      </Typography>
      {!pendingApproval && attacker.sourceIp && (
        <Stack direction={{ xs: "column", sm: "row" }} gap={1} alignItems="flex-start">
          <TextField
            size="small"
            label="Reason for block request"
            value={approvalForm?.reason ?? ""}
            onChange={event => onApprovalField(attacker.sourceIp, "reason", event.target.value)}
            sx={{ flex: 1, width: { xs: "100%", sm: "auto" } }}
          />
          <Button
            variant="outlined"
            disabled={savingApproval === attacker.sourceIp || !approvalForm?.reason?.trim()}
            onClick={() => onRequestApproval(attacker.sourceIp)}
          >
            Request approval
          </Button>
        </Stack>
      )}
      {pendingApproval && (
        <Alert severity="warning" sx={{ mt: 1 }}>
          Block request pending review by someone other than {pendingApproval.requestedBy}.
        </Alert>
      )}
      {approvals.length > 0 && (
        <Stack spacing={1} sx={{ mt: 1.2 }}>
          {approvals.map(approval => (
            <Box key={approval.id} sx={{ p: 1.2, border: `1px solid ${colors.panelBorder}`, borderRadius: 2, bgcolor: colors.panel }}>
              <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" gap={0.8}>
                <Box>
                  <Stack direction="row" alignItems="center" gap={0.8}>
                    <Pill
                      label={approval.status}
                      color={approval.status === "approved" ? colors.ok : approval.status === "declined" ? colors.crit : colors.warn}
                    />
                    <Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>
                      Requested by {approval.requestedBy} · {formatDate(approval.requestedAt)}
                    </Typography>
                  </Stack>
                  <Typography sx={{ mt: 0.7, fontSize: 12 }}>{approval.reason}</Typography>
                  {approval.reviewedBy && (
                    <Typography sx={{ mt: 0.5, fontSize: 11, color: colors.textFaint }}>
                      Reviewed by {approval.reviewedBy} · {approval.reviewNote || "No review note"}
                    </Typography>
                  )}
                  {approval.status === "approved" && (
                    <Typography sx={{ mt: 0.5, fontSize: 11, fontWeight: 700, color: colors.warn }}>
                      Approved for manual action only — no firewall rule was applied.
                    </Typography>
                  )}
                </Box>
              </Stack>
              {approval.status === "pending" && (
                <Stack direction={{ xs: "column", sm: "row" }} gap={1} sx={{ mt: 1.2 }}>
                  <TextField
                    size="small"
                    label="Review note"
                    value={approvalForm?.reviewNote ?? ""}
                    onChange={event => onApprovalField(attacker.sourceIp, "reviewNote", event.target.value)}
                    sx={{ flex: 1 }}
                  />
                  <Button
                    color="success"
                    variant="outlined"
                    disabled={savingApproval === approval.id}
                    onClick={() => onReviewApproval(attacker.sourceIp, approval.id, "approved")}
                  >
                    Approve
                  </Button>
                  <Button
                    color="error"
                    variant="outlined"
                    disabled={savingApproval === approval.id}
                    onClick={() => onReviewApproval(attacker.sourceIp, approval.id, "declined")}
                  >
                    Decline
                  </Button>
                </Stack>
              )}
            </Box>
          ))}
        </Stack>
      )}
    </Box>
  );
}

export default function AttackerDetection({ onOpenPalette, activeTab = "attackers", onTabChange }) {
  const [scan, setScan] = useState(null);
  const [history, setHistory] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [showSynthetic, setShowSynthetic] = useState(false);
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("all");
  const [view, setView] = useState("attackers");
  const [selectedAttacker, setSelectedAttacker] = useState(null);
  const [savingMitigation, setSavingMitigation] = useState("");
  const [savingApproval, setSavingApproval] = useState("");
  const [approvalForms, setApprovalForms] = useState({});
  const { connected } = useLive();
  const canScan = canWrite(useAuth().roles);

  const runScan = useCallback(async (includeSynthetic = showSynthetic) => {
    setLoading(true);
    setError("");
    try {
      const result = await api.runAttackerDetection(includeSynthetic);
      setScan(result);
      setHistory(result.history);
    } catch (requestError) {
      setError(requestError.message || "The detection scan failed.");
    } finally {
      setLoading(false);
    }
  }, [showSynthetic]);

  useEffect(() => {
    let active = true;

    async function loadHistoryAndScan() {
      setLoading(true);
      setError("");
      try {
        const savedHistory = await api.attackerHistory(showSynthetic);
        if (!active) return;
        setHistory(savedHistory);
        // A scan records its findings, so read-only accounts see saved history only.
        if (!canScan) return;

        const result = await api.runAttackerDetection(showSynthetic);
        if (!active) return;
        setScan(result);
        setHistory(result.history);
      } catch (requestError) {
        if (active) setError(requestError.message || "Unable to load attacker history.");
      } finally {
        if (active) setLoading(false);
      }
    }

    loadHistoryAndScan();
    return () => { active = false; };
  }, [showSynthetic, canScan]);

  const attacks = history?.attacks ?? [];
  const attackers = history?.attackers ?? 0;
  const highSeverity = attacks.filter(attack => ["critical", "high"].includes(attack.severity)).length;
  const shown = useMemo(() => attacks
    .filter(attack => severity === "all" || attack.severity === severity)
    .filter(attack => `${attack.sourceIp ?? ""} ${attack.source ?? ""} ${attack.attackType} ${attack.target} ${attack.evidence}`
      .toLowerCase().includes(query.toLowerCase()))
    .sort((a, b) => String(b.detectedAt ?? b.recordedAt).localeCompare(String(a.detectedAt ?? a.recordedAt))),
  [attacks, query, severity]);
  const groupedAttackers = useMemo(() => {
    const groups = new Map();
    for (const attack of shown) {
      const key = attack.sourceIp || `unknown:${attack.source ?? "unknown"}`;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(attack);
    }

    return [...groups.entries()]
      .map(([key, records]) => ({
        key,
        sourceIp: records[0]?.sourceIp ?? null,
        source: records[0]?.source ?? "Unknown source",
        records,
        lastSeen: records.reduce((latest, record) => {
          const timestamp = record.detectedAt ?? record.recordedAt;
          return timestamp > latest ? timestamp : latest;
        }, "")
      }))
      .sort((a, b) => b.lastSeen.localeCompare(a.lastSeen));
  }, [shown]);
  const pendingMitigations = groupedAttackers.reduce((count, attacker) => {
    if (!attacker.sourceIp) return count;
    return count + mitigationsFor(attacker, history).filter(step => step.status !== "done").length;
  }, 0);
  const pendingApprovals = groupedAttackers.reduce((count, attacker) => {
    if (!attacker.sourceIp) return count;
    return count + (history?.approvals?.[attacker.sourceIp] ?? [])
      .filter(approval => approval.status === "pending").length;
  }, 0);
  const selectedAttackerDetails = useMemo(() => {
    if (!selectedAttacker) return null;
    return groupedAttackers.find(group => group.key === selectedAttacker) ?? null;
  }, [groupedAttackers, selectedAttacker]);
  const selectedSeverityCounts = selectedAttackerDetails
    ? ["critical", "high", "medium", "low"].map(level => ({
      level,
      count: selectedAttackerDetails.records.filter(record => record.severity === level).length
    }))
    : [];
  const selectedTargets = selectedAttackerDetails
    ? [...new Set(selectedAttackerDetails.records.map(record => record.target).filter(Boolean))]
    : [];
  const selectedMitigations = selectedAttackerDetails
    ? mitigationsFor(selectedAttackerDetails, history)
    : [];

  const columns = [
    {
      key: "sourceIp",
      label: "Attacker IP",
      w: "minmax(170px,1.2fr)",
      render: attack => attack.sourceIp
        ? <span style={mono}><EntityLink value={attack.sourceIp} /></span>
        : <Typography component="span" sx={{ fontSize: 12, color: colors.textFaint }}>{`Unavailable (${attack.source ?? "unknown source"})`}</Typography>
    },
    { key: "attackType", label: "Attack type", w: "minmax(180px,1.4fr)" },
    {
      key: "severity",
      label: "Severity",
      w: "110px",
      render: attack => <Pill label={attack.severity} color={severityColor(attack.severity)} />
    },
    { key: "target", label: "Target", w: "minmax(130px,1fr)" },
    { key: "evidence", label: "Evidence", w: "minmax(280px,2fr)" },
    {
      key: "detectedAt",
      label: "Attack time",
      w: "165px",
      render: attack => formatDate(attack.detectedAt)
    },
    {
      key: "recordedAt",
      label: "Saved at",
      w: "165px",
      render: attack => formatDate(attack.recordedAt)
    }
  ];
  const attackColumns = columns.slice(1);

  function exportJson() {
    const report = makeReport(attacks, history);
    downloadFile(
      `attacker-report-${new Date().toISOString().slice(0, 10)}.json`,
      `${JSON.stringify(report, null, 2)}\n`,
      "application/json"
    );
  }

  function exportCsv() {
    const fields = ["sourceIp", "source", "attackType", "severity", "severitySource", "target", "detectedAt", "recordedAt", "alertId", "evidence"];
    const csv = [
      fields.join(","),
      ...attacks.map(attack => fields.map(field => csvCell(attack[field])).join(","))
    ].join("\r\n");
    downloadFile(
      `attacker-report-${new Date().toISOString().slice(0, 10)}.csv`,
      `\uFEFF${csv}`,
      "text/csv;charset=utf-8"
    );
  }

  function printAttackerReport(attacker) {
    const steps = (attacker.mitigationSteps ?? getMitigationSteps([...new Set(attacker.records.map(record => record.attackType))]))
      .map(step => ({
        ...step,
        statusLabel: mitigationStatuses.find(status => status.value === step.status)?.label ?? "Not started"
      }));
    const approvals = history?.approvals?.[attacker.sourceIp] ?? [];
      const timeline = responseTimelineFor(history, attacker);
      const opened = openPrintableReport(attacker.records, attacker.sourceIp, attacker.source, steps, approvals, timeline);
    if (!opened) setError("The report could not open. Allow pop-ups for this site and try again.");
  }

  async function updateMitigation(sourceIp, stepId, status) {
    const key = `${sourceIp}:${stepId}`;
    setSavingMitigation(key);
    setError("");
    try {
      setHistory(await api.updateAttackerMitigation(sourceIp, stepId, status));
    } catch (requestError) {
      setError(requestError.message || "Unable to update mitigation status.");
    } finally {
      setSavingMitigation("");
    }
  }

  function updateApprovalField(sourceIp, field, value) {
    setApprovalForms(previous => ({
      ...previous,
      [sourceIp]: { ...previous[sourceIp], [field]: value }
    }));
  }

  async function requestApproval(sourceIp) {
    const form = approvalForms[sourceIp] ?? {};
    setSavingApproval(sourceIp);
    setError("");
    try {
      setHistory(await api.requestAttackerApproval(sourceIp, {
        action: "block_ip",
        reason: form.reason
      }));
      setApprovalForms(previous => ({
        ...previous,
        [sourceIp]: { ...previous[sourceIp], reason: "" }
      }));
    } catch (requestError) {
      setError(requestError.message || "Unable to submit the approval request.");
    } finally {
      setSavingApproval("");
    }
  }

  async function reviewApproval(sourceIp, approvalId, decision) {
    const form = approvalForms[sourceIp] ?? {};
    setSavingApproval(approvalId);
    setError("");
    try {
      setHistory(await api.reviewAttackerApproval(sourceIp, approvalId, {
        decision,
        reviewNote: form.reviewNote ?? ""
      }));
      setApprovalForms(previous => ({
        ...previous,
        [sourceIp]: { ...previous[sourceIp], reviewNote: "" }
      }));
    } catch (requestError) {
      setError(requestError.message || "Unable to record the approval decision.");
    } finally {
      setSavingApproval("");
    }
  }

  function printAllReport() {
    const groups = new Map();
    for (const attack of attacks) {
      if (!attack.sourceIp) continue;
      if (!groups.has(attack.sourceIp)) groups.set(attack.sourceIp, []);
      groups.get(attack.sourceIp).push(attack);
    }
    const checklist = [...groups.entries()].flatMap(([sourceIp, records]) =>
      getMitigationSteps([...new Set(records.map(record => record.attackType))]).map(step => ({
        ...step,
        title: `${sourceIp} — ${step.title}`,
        statusLabel: mitigationStatuses.find(status => status.value === history?.mitigations?.[sourceIp]?.[step.id]?.status)?.label ?? "Not started"
      }))
    );
    const approvals = [...groups.keys()].flatMap(sourceIp =>
      (history?.approvals?.[sourceIp] ?? []).map(approval => ({ ...approval, sourceIp }))
    );
    const opened = openPrintableReport(
      attacks,
      "All tracked attackers",
      "All sources",
      checklist,
      approvals,
      history?.events ?? []
    );
    if (!opened) setError("The report could not open. Allow pop-ups for this site and try again.");
  }

  return (
    <Layout
      title="Detection Center"
      subtitle="Persistent incident history grouped by attacker, with exportable reports"
      connected={connected}
      onOpenPalette={onOpenPalette}
      topRight={
        <Stack direction="row" spacing={1}>
          <FormControlLabel
            control={
              <Switch
                size="small"
                checked={showSynthetic}
                onChange={event => setShowSynthetic(event.target.checked)}
              />
            }
            label="Include test data"
          />
          <Button
            variant="outlined"
            size="small"
            startIcon={<DataObjectIcon />}
            disabled={!attacks.length}
            onClick={exportJson}
          >
            JSON report
          </Button>
          <Button
            variant="outlined"
            size="small"
            startIcon={<DownloadIcon />}
            disabled={!attacks.length}
            onClick={exportCsv}
          >
            CSV report
          </Button>
          <Button
            variant="outlined"
            size="small"
            startIcon={<PrintIcon />}
            disabled={!attacks.length}
            onClick={printAllReport}
          >
            Print report
          </Button>
          <Button
            variant="contained"
            size="small"
            startIcon={loading ? <CircularProgress size={14} color="inherit" /> : <RefreshIcon />}
            disabled={loading || !canScan}
            onClick={runScan}
          >
            {loading ? "Scanning…" : "Scan alerts"}
          </Button>
        </Stack>
      }
    >
      <Box sx={{ mb: 2 }}>
        <DetectionCenterTabs value={activeTab} onChange={onTabChange} />
      </Box>
      <Alert severity="info" sx={{ mb: 2.5 }}>
        Findings and response history are saved. Re-running a scan does not add duplicate report entries. Source IPs are validated; if an alert has no valid address, its IP is shown as unavailable rather than guessed.
      </Alert>
      {showSynthetic && (
        <Alert severity="warning" sx={{ mb: 2.5 }}>
          Test data is included. These findings are simulated and are not real attackers.
        </Alert>
      )}

      {error && <Alert severity="error" sx={{ mb: 2.5 }}>{error}</Alert>}

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={4}>
          <StatCard label="Attackers tracked" value={history ? attackers : "—"} hint="unique validated source IPs" icon={<SecurityIcon sx={{ fontSize: 17 }} />} tone={colors.accent} />
        </Grid>
        <Grid item xs={12} sm={4}>
          <StatCard label="Attack records" value={history ? history.totalAttacks : "—"} hint="saved alert-backed findings" icon={<RadarIcon sx={{ fontSize: 17 }} />} tone={colors.accent2} />
        </Grid>
        <Grid item xs={12} sm={4}>
          <StatCard label="High / critical" value={history ? highSeverity : "—"} hint="saved findings for priority review" icon={<WarningIcon sx={{ fontSize: 17 }} />} tone={colors.crit} />
        </Grid>
      </Grid>

      <Panel
        title={view === "mitigation" ? "Mitigation Center" : view === "response" ? "Complete Response Timeline" : "Attacker Activity History"}
        meta={history
          ? view === "mitigation"
            ? `${pendingMitigations} steps remain · ${pendingApprovals} approvals awaiting review`
            : view === "response"
              ? `${history.events?.length ?? 0} recorded events across ${groupedAttackers.length} attackers`
            : `${groupedAttackers.length} sources · ${shown.length} of ${history.totalAttacks} attacks · history updated ${formatDate(history.updatedAt)}`
          : scan ? `${scan.alertsScanned ?? 0} alerts scanned` : "Loading saved history"}
      >
        <Stack direction={{ xs: "column", sm: "row" }} flexWrap={{ sm: "wrap" }} gap={1.5} sx={{ mb: 2 }} alignItems={{ sm: "center" }}>
          <ToggleButtonGroup
            exclusive
            size="small"
            value={view}
            onChange={(_, nextView) => nextView && setView(nextView)}
            aria-label="Attacker history view"
            sx={{ flexWrap: "wrap", "& .MuiToggleButton-root": { flex: { xs: "1 1 45%", sm: "none" }, whiteSpace: "nowrap" } }}
          >
            <ToggleButton value="attackers" aria-label="Group by attacker">
              <GroupsIcon sx={{ mr: 0.7, fontSize: 17 }} /> Attackers
            </ToggleButton>
            <ToggleButton value="timeline" aria-label="Show full attack timeline">
              <ListIcon sx={{ mr: 0.7, fontSize: 17 }} /> Timeline
            </ToggleButton>
            <ToggleButton value="response" aria-label="Show complete response timeline">
              <HistoryIcon sx={{ mr: 0.7, fontSize: 17 }} /> Response timeline
            </ToggleButton>
            <ToggleButton value="mitigation" aria-label="Open mitigation checklist">
              <SecurityIcon sx={{ mr: 0.7, fontSize: 17 }} /> Mitigation
              {pendingMitigations > 0 && (
                <Chip
                  size="small"
                  label={`${pendingMitigations} steps`}
                  sx={{ ml: 0.8, height: 19, fontSize: 10, bgcolor: "rgba(var(--accent-rgb),0.12)" }}
                />
              )}
              {pendingApprovals > 0 && (
                <Chip
                  size="small"
                  color="warning"
                  label={`${pendingApprovals} approvals`}
                  sx={{ ml: 0.5, height: 19, fontSize: 10 }}
                />
              )}
            </ToggleButton>
          </ToggleButtonGroup>
          <Stack direction="row" gap={0.8} flexWrap="wrap">
            {["all", "critical", "high", "medium", "low"].map(level => (
              <Chip
                key={level}
                label={level === "all" ? "All severities" : level}
                onClick={() => setSeverity(level)}
                color={severity === level ? "primary" : "default"}
                variant={severity === level ? "filled" : "outlined"}
                size="small"
                sx={{ textTransform: "capitalize" }}
              />
            ))}
          </Stack>
          <TextField
            size="small"
            placeholder="Search IP, attack, target or evidence…"
            value={query}
            onChange={event => setQuery(event.target.value)}
            sx={{ flex: 1, maxWidth: 420 }}
          />
        </Stack>
        {history && attacks.length === 0 && (
          <Box sx={{ py: 3, textAlign: "center" }}>
            <Typography sx={{ color: colors.textFaint }}>No attack history has been recorded yet.</Typography>
          </Box>
        )}
        {history && attacks.length > 0 && shown.length === 0 && (
          <Box sx={{ py: 3, textAlign: "center" }}>
            <Typography sx={{ color: colors.textFaint }}>No saved attacks match these filters.</Typography>
          </Box>
        )}
        {history && shown.length > 0 && view === "attackers" && (
          <Stack spacing={1}>
            {groupedAttackers.map(group => {
              const highCount = group.records.filter(record => ["high", "critical"].includes(record.severity)).length;
              const attackTypes = [...new Set(group.records.map(record => record.attackType))];
              return (
                <Accordion
                  key={group.key}
                  disableGutters
                  sx={{
                    bgcolor: colors.panel,
                    border: `1px solid ${colors.panelBorder}`,
                    borderRadius: "10px !important",
                    "&:before": { display: "none" },
                    "&.Mui-expanded": { my: 0 }
                  }}
                >
                  <AccordionSummary expandIcon={<ExpandMoreIcon />} sx={{ px: 2, minHeight: 64, "& .MuiAccordionSummary-content": { my: 1.2 } }}>
                    <Stack
                      direction={{ xs: "column", md: "row" }}
                      alignItems={{ md: "center" }}
                      justifyContent="space-between"
                      gap={1}
                      sx={{ width: "100%", pr: 1 }}
                    >
                      <Stack direction="row" alignItems="center" gap={1.2} flexWrap="wrap">
                        <Typography sx={{ fontWeight: 800, ...mono }}>
                          {group.sourceIp
                            ? <EntityLink value={group.sourceIp} />
                            : <span style={{ color: colors.textDim }}>{`Unknown IP (${group.source})`}</span>}
                        </Typography>
                        <Pill label={`${group.records.length} ${group.records.length === 1 ? "attack" : "attacks"}`} color={colors.accent} />
                        {highCount > 0 && <Pill label={`${highCount} high / critical`} color={colors.crit} />}
                      </Stack>
                      <Stack direction="row" alignItems="center" gap={0.7} flexWrap="wrap">
                        {attackTypes.map(type => <Chip key={type} size="small" variant="outlined" label={type} sx={{ fontSize: 10.5, height: 23 }} />)}
                        <Typography sx={{ fontSize: 11, color: colors.textFaint, whiteSpace: "nowrap" }}>
                          Last seen {formatDate(group.lastSeen)}
                        </Typography>
                      </Stack>
                    </Stack>
                  </AccordionSummary>
                  <AccordionDetails sx={{ pt: 0, px: { xs: 0.5, sm: 1.5 }, pb: 1.5 }}>
                    <Stack direction="row" justifyContent="flex-end" sx={{ px: 1, pb: 1 }}>
                      <Button size="small" variant="outlined" onClick={() => setSelectedAttacker(group.key)}>
                        View attacker details
                      </Button>
                    </Stack>
                    <DataGrid cols={attackColumns} rows={group.records} minW={1120} />
                  </AccordionDetails>
                </Accordion>
              );
            })}
          </Stack>
        )}
        {history && shown.length > 0 && view === "mitigation" && (
          <Stack spacing={1.5}>
            <Alert severity="info">
              Follow each attack-specific plan through triage, containment, eradication, recovery, and lessons learned. Request a separate analyst review before proposing an IP block. Names are self-reported in this prototype, and no response action runs automatically.
            </Alert>
            {groupedAttackers.map(attacker => (
              <Box
                key={attacker.key}
                sx={{
                  p: { xs: 1.5, sm: 2 },
                  bgcolor: colors.panel,
                  border: `1px solid ${colors.panelBorder}`,
                  borderRadius: 2
                }}
              >
                <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" gap={1} sx={{ mb: 1.5 }}>
                  <Box>
                    <Typography sx={{ fontWeight: 800, ...mono }}>
                      {attacker.sourceIp || `Unknown IP (${attacker.source})`}
                    </Typography>
                    <Typography sx={{ mt: 0.4, fontSize: 11.5, color: colors.textFaint }}>
                      {attacker.records.length} related {attacker.records.length === 1 ? "attack" : "attacks"} · {formatDate(attacker.lastSeen)}
                    </Typography>
                  </Box>
                  <Stack direction="row" gap={0.7} flexWrap="wrap">
                    {[...new Set(attacker.records.map(record => record.attackType))].map(type => (
                      <Chip key={type} size="small" variant="outlined" label={type} sx={{ fontSize: 10.5, height: 23 }} />
                    ))}
                  </Stack>
                </Stack>
                <MitigationChecklist
                  attacker={attacker}
                  history={history}
                  savingMitigation={savingMitigation}
                  onUpdate={updateMitigation}
                  approvalForm={approvalForms[attacker.sourceIp] ?? {}}
                  savingApproval={savingApproval}
                  onApprovalField={updateApprovalField}
                  onRequestApproval={requestApproval}
                  onReviewApproval={reviewApproval}
                />
              </Box>
            ))}
          </Stack>
        )}
        {history && shown.length > 0 && view === "timeline" && (
          <DataGrid cols={columns} rows={shown} minW={1320} />
        )}
        {history && shown.length > 0 && view === "response" && (
          <Stack spacing={1.5}>
            <Alert severity="info">
              Chronological record of detections, finding changes, mitigation progress, and approval requests or decisions. It records actions in this prototype; it does not mean an approved response was executed.
            </Alert>
            {groupedAttackers.map(attacker => (
              <Box
                key={attacker.key}
                sx={{
                  p: { xs: 1.5, sm: 2 },
                  bgcolor: colors.panel,
                  border: `1px solid ${colors.panelBorder}`,
                  borderRadius: 2
                }}
              >
                <Stack direction="row" justifyContent="space-between" gap={1} flexWrap="wrap" sx={{ mb: 1.2 }}>
                  <Typography sx={{ fontWeight: 800, ...mono }}>
                    {attacker.sourceIp || `Unknown IP (${attacker.source})`}
                  </Typography>
                  <Typography sx={{ fontSize: 11, color: colors.textFaint }}>
                    {responseTimelineFor(history, attacker).length} events
                  </Typography>
                </Stack>
                <ResponseTimeline events={responseTimelineFor(history, attacker)} sourceIp={attacker.sourceIp} />
              </Box>
            ))}
          </Stack>
        )}
        {!history && !loading && !error && (
          <Typography sx={{ py: 3, textAlign: "center", color: colors.textFaint }}>No saved history is available.</Typography>
        )}
      </Panel>
      <Drawer
        anchor="right"
        open={Boolean(selectedAttackerDetails)}
        onClose={() => setSelectedAttacker(null)}
        PaperProps={{
          sx: {
            width: { xs: "100vw", sm: 580 },
            bgcolor: colors.bgSoft,
            borderLeft: `1px solid ${colors.panelBorder}`,
            p: { xs: 2, sm: 3 },
            overflowY: "auto"
          }
        }}
      >
        {selectedAttackerDetails && (
          <>
            <Stack direction="row" justifyContent="space-between" alignItems="flex-start" gap={1} sx={{ mb: 2.5 }}>
              <Box sx={{ minWidth: 0 }}>
                <Typography sx={{ fontSize: 10.5, color: colors.accent, fontWeight: 800, letterSpacing: "0.08em" }}>
                  ATTACKER INVESTIGATION
                </Typography>
                <Typography sx={{ mt: 0.5, fontSize: 21, fontWeight: 800, overflowWrap: "anywhere", ...mono }}>
                  {selectedAttackerDetails.sourceIp ?? `Unknown IP (${selectedAttackerDetails.source})`}
                </Typography>
              </Box>
              <IconButton aria-label="Close attacker details" onClick={() => setSelectedAttacker(null)}>
                <CloseIcon />
              </IconButton>
            </Stack>

            <Stack direction="row" gap={1} flexWrap="wrap" sx={{ mb: 2 }}>
              <Button
                variant="contained"
                size="small"
                startIcon={<PrintIcon />}
                onClick={() => printAttackerReport({
                  ...selectedAttackerDetails,
                  mitigationSteps: selectedMitigations
                })}
              >
                Print attacker report
              </Button>
            </Stack>

            <Grid container spacing={1.2} sx={{ mb: 2.5 }}>
              <Grid item xs={6}>
                <Box sx={{ p: 1.5, border: `1px solid ${colors.panelBorder}`, borderRadius: 2, bgcolor: colors.panel }}>
                  <Typography sx={{ fontSize: 10, color: colors.textFaint, textTransform: "uppercase" }}>Attacks</Typography>
                  <Typography sx={{ mt: 0.4, fontSize: 22, fontWeight: 800 }}>{selectedAttackerDetails.records.length}</Typography>
                </Box>
              </Grid>
              <Grid item xs={6}>
                <Box sx={{ p: 1.5, border: `1px solid ${colors.panelBorder}`, borderRadius: 2, bgcolor: colors.panel }}>
                  <Typography sx={{ fontSize: 10, color: colors.textFaint, textTransform: "uppercase" }}>Targets</Typography>
                  <Typography sx={{ mt: 0.4, fontSize: 22, fontWeight: 800 }}>{selectedTargets.length}</Typography>
                </Box>
              </Grid>
              <Grid item xs={12}>
                <Box sx={{ p: 1.5, border: `1px solid ${colors.panelBorder}`, borderRadius: 2, bgcolor: colors.panel }}>
                  <Typography sx={{ mb: 0.6, fontSize: 10, color: colors.textFaint, textTransform: "uppercase" }}>First seen · Last seen</Typography>
                  <Typography sx={{ fontSize: 12.5, fontWeight: 600 }}>
                    {formatDate(selectedAttackerDetails.records.map(record => record.detectedAt ?? record.recordedAt).filter(Boolean).sort()[0])}
                    {" · "}
                    {formatDate(selectedAttackerDetails.lastSeen)}
                  </Typography>
                </Box>
              </Grid>
            </Grid>

            <Typography sx={{ mb: 1, fontSize: 10.5, fontWeight: 800, color: colors.textFaint, letterSpacing: "0.07em" }}>
              SEVERITY BREAKDOWN
            </Typography>
            <Stack direction="row" gap={0.8} flexWrap="wrap" sx={{ mb: 2.5 }}>
              {selectedSeverityCounts.filter(item => item.count > 0).map(item => (
                <Pill key={item.level} label={`${item.level}: ${item.count}`} color={severityColor(item.level)} />
              ))}
            </Stack>

            <Typography sx={{ mb: 1, fontSize: 10.5, fontWeight: 800, color: colors.textFaint, letterSpacing: "0.07em" }}>
              TARGETS
            </Typography>
            <Stack direction="row" gap={0.7} flexWrap="wrap" sx={{ mb: 2.5 }}>
              {selectedTargets.map(target => (
                <Chip key={target} size="small" label={target} variant="outlined" sx={{ fontFamily: mono.fontFamily }} />
              ))}
            </Stack>

            <Divider sx={{ mb: 2, borderColor: colors.panelBorder }} />
            <Typography sx={{ mb: 0.6, fontSize: 14, fontWeight: 700 }}>Mitigation checklist</Typography>
            <Typography sx={{ mb: 1.5, fontSize: 11.5, color: colors.textFaint }}>
              Recommended analyst actions only. No containment actions are run automatically.
            </Typography>
            <MitigationChecklist
              attacker={selectedAttackerDetails}
              history={history}
              savingMitigation={savingMitigation}
              onUpdate={updateMitigation}
              approvalForm={approvalForms[selectedAttackerDetails.sourceIp] ?? {}}
              savingApproval={savingApproval}
              onApprovalField={updateApprovalField}
              onRequestApproval={requestApproval}
              onReviewApproval={reviewApproval}
            />
            <Typography sx={{ mt: 1, fontSize: 10.5, color: colors.textFaint }}>
              Checklist updates are saved with the attacker history and included in printed reports.
            </Typography>

            <Divider sx={{ my: 2, borderColor: colors.panelBorder }} />
            <Typography sx={{ mb: 1.5, fontSize: 14, fontWeight: 700 }}>Complete response timeline</Typography>
            <ResponseTimeline
              events={responseTimelineFor(history, selectedAttackerDetails)}
              sourceIp={selectedAttackerDetails.sourceIp}
            />

            <Divider sx={{ my: 2, borderColor: colors.panelBorder }} />
            <Typography sx={{ mb: 1.5, fontSize: 14, fontWeight: 700 }}>Attack timeline and evidence</Typography>
            <Stack spacing={1.2}>
              {[...selectedAttackerDetails.records]
                .sort((a, b) => String(b.detectedAt ?? b.recordedAt).localeCompare(String(a.detectedAt ?? a.recordedAt)))
                .map(attack => (
                  <Box key={attack.id} sx={{ p: 1.5, bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}`, borderRadius: 2 }}>
                    <Stack direction="row" justifyContent="space-between" alignItems="flex-start" gap={1}>
                      <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{attack.attackType}</Typography>
                      <Pill label={attack.severity} color={severityColor(attack.severity)} />
                    </Stack>
                    <Typography sx={{ mt: 0.6, fontSize: 11.5, color: colors.textFaint }}>
                      {formatDate(attack.detectedAt)} · Target: {attack.target || "Unknown"}
                    </Typography>
                    <Typography sx={{ mt: 1, fontSize: 12.5, color: colors.textDim, overflowWrap: "anywhere" }}>
                      {attack.evidence || "No supporting alert evidence"}
                    </Typography>
                    <Typography sx={{ mt: 0.6, fontSize: 10.5, color: colors.textFaint }}>
                      Alert #{attack.alertId ?? attack.id}
                    </Typography>
                  </Box>
                ))}
            </Stack>
          </>
        )}
      </Drawer>
    </Layout>
  );
}
