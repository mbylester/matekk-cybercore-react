import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link as RouterLink, useSearchParams } from "react-router-dom";
import { Alert, Grid, Chip, Drawer, Box, Typography, Button, Stack, TextField, MenuItem, Dialog, DialogTitle, DialogContent, DialogActions, Checkbox, IconButton, Divider, CircularProgress, Skeleton } from "@mui/material";
import AddIcon from "@mui/icons-material/AddRounded";
import DownloadIcon from "@mui/icons-material/DownloadRounded";
import DeleteIcon from "@mui/icons-material/DeleteOutlineRounded";
import LinkIcon from "@mui/icons-material/LinkRounded";
import AttachFileIcon from "@mui/icons-material/AttachFileRounded";
import CasesIcon from "@mui/icons-material/FolderOpenOutlined";
import CriticalIcon from "@mui/icons-material/WarningAmberOutlined";
import ActiveIcon from "@mui/icons-material/ManageSearchRounded";
import ClosedIcon from "@mui/icons-material/TaskAltRounded";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import CollapsibleFilters from "../components/CollapsibleFilters.jsx";
import Layout from "../components/Layout.jsx";
import CasesTable from "../components/CasesTable.jsx";
import StatCard from "../components/StatCard.jsx";
import Panel from "../components/Panel.jsx";
import { api, detectionAgentApi } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";
import { severityColor, statusColor } from "../lib/badges.js";
import { getMitigationSteps, getMitreMitigationSteps, mitigationStatuses, MITIGATION_PHASES } from "../lib/mitigations.js";
import { useToast } from "../context/Toast.jsx";
import CaseEvidenceFiles from "../components/CaseEvidenceFiles.jsx";
import CaseAlertEvidence from "../components/CaseAlertEvidence.jsx";
import CaseAssigneeField from "../components/CaseAssigneeField.jsx";
import CaseTasks from "../components/CaseTasks.jsx";
import CaseDetectionEffectivenessPanel from "../components/CaseDetectionEffectivenessPanel.jsx";
import ReportExportButton from "../components/ReportExportButton.jsx";
import { DEFAULT_CASE_SLA_POLICY, formatCaseDuration, getCaseSla } from "../lib/caseSla.js";
import { CASE_CLOSURE_OUTCOMES, getCaseClosureMetrics } from "../lib/caseClosureMetrics.js";
import { getCaseDetectionFollowUp } from "../lib/caseDetectionFollowUp.js";
import { matchesCaseSearch } from "../lib/caseSearch.js";
import { getCaseAssignmentRequest, getCaseAssignmentValue, matchesCaseQueue } from "../lib/caseAssignment.js";
import { getIdentity } from "../auth/keycloak.js";

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, character => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "\"": "&quot;",
    "'": "&#39;"
  })[character]);
}

function reportDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? escapeHtml(value) : escapeHtml(date.toLocaleString());
}

function hasRequiredCaseClosureReview(review) {
  return Boolean(review?.outcome && review.resolution?.trim());
}

function caseClosureReviewPayload(review = {}) {
  const draft = review || {};
  return {
    outcome: draft.outcome || null,
    rootCause: draft.rootCause || null,
    impact: draft.impact || null,
    resolution: draft.resolution || null,
    lessonsLearned: draft.lessonsLearned || null
  };
}

function hasCaseClosureReviewContent(review) {
  return Boolean(
    review?.outcome
    || review?.rootCause?.trim()
    || review?.impact?.trim()
    || review?.resolution?.trim()
    || review?.lessonsLearned?.trim()
  );
}

export default function Cases({ onOpenPalette }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const requestedCaseId = searchParams.get("case");
  const [cases, setCases] = useState([]);
  const [casesLoading, setCasesLoading] = useState(true);
  const [refreshingCases, setRefreshingCases] = useState(false);
  const [assignmentDirectory, setAssignmentDirectory] = useState({ users: [], teams: [] });
  const [assignmentDirectoryLoading, setAssignmentDirectoryLoading] = useState(true);
  const [assignmentDirectoryError, setAssignmentDirectoryError] = useState("");
  const [selected, setSelected] = useState(null);
  const [closureDraft, setClosureDraft] = useState(null);
  const [query, setQuery] = useState("");
  const [queueFilter, setQueueFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [slaFilter, setSlaFilter] = useState("all");
  const [clockNow, setClockNow] = useState(() => Date.now());
  const [createOpen, setCreateOpen] = useState(false);
  const [draft, setDraft] = useState({ title: "", summary: "", severity: "medium", assignment: "team:Tier%201%20Analyst" });
  const [note, setNote] = useState("");
  const [history, setHistory] = useState([]);
  const [timelineFilter, setTimelineFilter] = useState("all");
  const [timelineQuery, setTimelineQuery] = useState("");
  const [historyError, setHistoryError] = useState("");
  const [historyLoading, setHistoryLoading] = useState(false);
  const [alertHistory, setAlertHistory] = useState({});
  const [alertHistoryError, setAlertHistoryError] = useState("");
  const [alertHistoryLoading, setAlertHistoryLoading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [evidenceDraft, setEvidenceDraft] = useState({ title: "", uri: "", description: "" });
  const [saving, setSaving] = useState(false);
  const [exportingReport, setExportingReport] = useState(false);
  const [alerts, setAlerts] = useState([]);
  const [coverage, setCoverage] = useState(null);
  const [coverageError, setCoverageError] = useState("");
  const [slaPolicy, setSlaPolicy] = useState(DEFAULT_CASE_SLA_POLICY);
  const [slaPolicyError, setSlaPolicyError] = useState("");
  const [recoveryConfirmOpen, setRecoveryConfirmOpen] = useState(false);
  const [alertToLink, setAlertToLink] = useState("");
  const attachmentInput = useRef(null);
  const { connected } = useLiveConnection();
  const toast = useToast();
  const identity = getIdentity();
  const [severityFilter, setSeverityFilter] = useState("all");
  const linkedAlertIds = (selected?.alerts || []).map(alert => String(alert.id)).join(",");

  useEffect(() => {
    setClosureDraft(selected?.closureReview ? { ...selected.closureReview } : {});
  }, [selected?.id, selected?.closureReview?.updatedAt, selected?.closureReview?.closedAt]);

  const refreshCases = useCallback(async () => {
    setRefreshingCases(true);
    setLoadError("");
    try {
      setCases(await api.cases());
    } catch (error) {
      setLoadError(error instanceof Error ? error.message : "Could not load cases.");
    } finally {
      setCasesLoading(false);
      setRefreshingCases(false);
    }
  }, []);

  async function refreshCaseHistory(caseId) {
    try {
      setHistory(await api.getCaseHistory(caseId));
      setHistoryError("");
    } catch (error) {
      setHistoryError(error instanceof Error ? error.message : "Could not load case history.");
    }
  }

  const refreshAssignmentDirectory = useCallback(async () => {
    setAssignmentDirectoryLoading(true);
    setAssignmentDirectoryError("");
    try {
      setAssignmentDirectory(await api.caseAssignees());
    } catch (error) {
      setAssignmentDirectoryError(error instanceof Error ? error.message : "Could not load case assignees.");
    } finally {
      setAssignmentDirectoryLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = setInterval(() => setClockNow(Date.now()), 60000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    let active = true;
    api.caseSlaPolicy()
      .then(policy => {
        if (!active) return;
        setSlaPolicy(policy);
        setSlaPolicyError("");
      })
      .catch(error => {
        if (active) {
          setSlaPolicyError(error instanceof Error ? error.message : "Could not load SLA policy.");
        }
      });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    refreshCases();
    refreshAssignmentDirectory();
    api.alerts()
      .then(setAlerts)
      .catch(() => setAlerts([]));
    api.detectionCoverage()
      .then(setCoverage)
      .catch(error => setCoverageError(
        error instanceof Error ? error.message : "Could not load mapped ATT&CK rules."
      ));
  }, [refreshAssignmentDirectory, refreshCases]);

  useEffect(() => {
    if (!requestedCaseId || !cases.length) return;
    const requestedCase = cases.find(item => item.id === requestedCaseId);
    if (!requestedCase) return;
    setSelected(requestedCase);
    const nextParams = new URLSearchParams(searchParams);
    nextParams.delete("case");
    setSearchParams(nextParams, { replace: true });
  }, [cases, requestedCaseId, searchParams, setSearchParams]);

  useEffect(() => {
    if (!selected) {
      setHistory([]);
      setHistoryError("");
      setHistoryLoading(false);
      return;
    }
    let active = true;
    setHistoryLoading(true);
    setHistoryError("");
    api.getCaseHistory(selected.id)
      .then(items => { if (active) setHistory(items); })
      .catch(error => {
        if (active) setHistoryError(error instanceof Error ? error.message : "Could not load case history.");
      })
      .finally(() => { if (active) setHistoryLoading(false); });
    return () => { active = false; };
  }, [selected?.id, linkedAlertIds]);

  useEffect(() => {
    if (!selected || !linkedAlertIds) {
      setAlertHistory({});
      setAlertHistoryError("");
      setAlertHistoryLoading(false);
      return undefined;
    }
    let active = true;
    const alertIds = linkedAlertIds.split(",").slice(0, 25);
    setAlertHistoryLoading(true);
    setAlertHistoryError("");
    Promise.all(alertIds.map(async alertId => {
      try {
        return [alertId, await api.getAlertHistory(alertId)];
      } catch (error) {
        return [alertId, null, error];
      }
    })).then(results => {
      if (!active) return;
      setAlertHistory(Object.fromEntries(results.filter(([, entries]) => Array.isArray(entries))));
      if (results.some(([, entries]) => entries === null)) {
        setAlertHistoryError("Some alert audit details could not be loaded; recorded detection events remain visible.");
      }
      setAlertHistoryLoading(false);
    });
    return () => { active = false; };
  }, [selected?.id, linkedAlertIds]);

  const filtered = useMemo(() => cases.filter(item => {
    const sla = getCaseSla(item, clockNow, slaPolicy);
    return (statusFilter === "all" || item.status === statusFilter)
      && (severityFilter === "all" || item.severity === severityFilter)
      && (slaFilter === "all"
        || (slaFilter === "overdue" && sla.overdue)
        || (slaFilter === "due_soon" && sla.dueSoon)
        || (slaFilter === "responded" && sla.state === "in_progress")
        || (slaFilter === "resolved" && sla.state === "resolved"))
      && matchesCaseQueue(item, queueFilter, identity.sub)
      && matchesCaseSearch(item, query);
  }), [cases, clockNow, identity.sub, query, queueFilter, severityFilter, slaFilter, slaPolicy, statusFilter]);
  const ruleMappings = useMemo(() => {
    const mappings = new Map();
    for (const technique of coverage?.techniques || []) {
      for (const rule of technique.rules || []) {
        const key = String(rule.id);
        const entries = mappings.get(key) || [];
        if (!entries.some(entry => entry.techniqueId === technique.id)) {
          entries.push({
            techniqueId: technique.id,
            techniqueName: technique.name,
            technique,
            rule
          });
        }
        mappings.set(key, entries);
      }
    }
    return mappings;
  }, [coverage]);
  const caseTechniques = useMemo(() => {
    const techniques = new Map();
    const techniquesById = new Map((coverage?.techniques || []).map(item => [item.id, item]));
    for (const alert of selected?.alerts || []) {
      const directTechnique = techniquesById.get(alert.mitre_technique);
      if (directTechnique) techniques.set(directTechnique.id, directTechnique);
      if (alert.rule_id == null) continue;
      for (const mapping of ruleMappings.get(String(alert.rule_id)) || []) {
        techniques.set(mapping.techniqueId, mapping.technique);
      }
    }
    return [...techniques.values()];
  }, [coverage, ruleMappings, selected]);
  const detectionFollowUp = useMemo(() => {
    if (selected?.closureReview?.outcome !== "confirmed_incident") return null;
    if (!coverage) {
      return {
        available: false,
        loading: !coverageError,
        error: coverageError,
        operationalAlertCount: (selected.alerts || []).filter(alert => !alert.synthetic).length,
        gaps: []
      };
    }
    return {
      available: true,
      ...getCaseDetectionFollowUp(selected.alerts || [], coverage.techniques || [])
    };
  }, [coverage, selected]);
  const timeline = useMemo(() => {
    if (!selected) return [];
    const items = [];
    const push = (item) => {
      const timestamp = item.timestamp ? Date.parse(item.timestamp) : NaN;
      items.push({ ...item, timestamp: Number.isFinite(timestamp) ? timestamp : null });
    };
    (selected.alerts || []).forEach(alert => push({
      id: `alert-${alert.id}`, kind: "alert", category: "alerts", title: `Alert #${alert.id} recorded`,
      description: `${alert.title || "Detection rule matched"} · ${alert.severity || "Severity not recorded"} · ${alert.status || "Status not recorded"}`,
      timestamp: alert.createdAt, alertId: alert.id, actor: "Detection pipeline", linkedAlert: alert
    }));
    history.forEach(item => {
      const details = item.details || {};
      const taskChanges = details.changes
        ? Object.entries(details.changes)
          .map(([field, change]) => `${field.replaceAll("_", " ")}: ${change.from ?? "—"} → ${change.to ?? "—"}`)
          .join(" · ")
        : "";
      const change = taskChanges
        || (details.from !== undefined || details.to !== undefined
          ? `${details.from ?? "—"} → ${details.to ?? "—"}`
          : details.task_id
            ? `Task #${details.task_id}${details.title ? ` · ${details.title}` : ""}${details.assignee ? ` · ${details.assignee}` : ""}`
            : details.note || details.title || details.owner || "Recorded case activity");
      const isTaskActivity = item.action.startsWith("task_");
      push({ id: `case-history-${item.id}`, kind: "case", category: isTaskActivity ? "tasks" : "analyst", title: item.action.replaceAll("_", " "), description: change, timestamp: item.createdAt, actor: item.actorUsername || "Analyst" });
    });
    Object.entries(alertHistory).forEach(([alertId, entries]) => entries.forEach(item => {
      const details = item.details || {};
      const change = details.from !== undefined || details.to !== undefined ? `${details.from ?? "—"} → ${details.to ?? "—"}` : details.toCaseId || details.reason || "Recorded alert activity";
      push({ id: `alert-history-${item.id}`, kind: "alert", category: "analyst", title: `Alert #${alertId} · ${item.action.replaceAll("_", " ")}`, description: change, timestamp: item.createdAt, actor: item.actorUsername || "System", alertId });
    }));
    (selected.notes || []).forEach((item, index) => push({
      id: `note-${item.id ?? index}`, kind: "note", category: "notes", title: "Investigation note added",
      description: item.body ?? item.text, timestamp: item.createdAt ?? item.created,
      actor: item.author || "Analyst"
    }));
    (selected.evidence || []).forEach(item => push({
      id: `evidence-${item.id}`, kind: "evidence", category: "evidence", title: `Evidence reference added · ${item.title}`,
      description: item.description || item.uri, timestamp: item.createdAt,
      actor: item.createdBy || "Analyst", href: item.uri
    }));
    return items.sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0)).slice(0, 200);
  }, [selected, history, alertHistory]);
  const visibleTimeline = useMemo(() => {
    const query = timelineQuery.trim().toLowerCase();
    return timeline.filter(item => (timelineFilter === "all" || item.category === timelineFilter)
      && (!query || `${item.title} ${item.description || ""} ${item.actor || ""} ${item.alertId || ""}`.toLowerCase().includes(query)));
  }, [timeline, timelineFilter, timelineQuery]);

  function buildRecoveryChecklist() {
    const stepsById = new Map();
    const sources = caseTechniques.length
      ? caseTechniques.map(technique => ({
        techniqueId: technique.id,
        steps: getMitreMitigationSteps(technique)
      }))
      : [{ techniqueId: null, steps: getMitigationSteps([]) }];

    for (const source of sources) {
      for (const step of source.steps) {
        const existing = stepsById.get(step.id);
        if (existing) {
          if (source.techniqueId && !existing.technique_ids.includes(source.techniqueId)) {
            existing.technique_ids.push(source.techniqueId);
          }
          continue;
        }
        stepsById.set(step.id, {
          ...step,
          technique_ids: source.techniqueId ? [source.techniqueId] : [],
          status: "not_started"
        });
      }
    }
    return [...stepsById.values()];
  }

  async function saveRecoveryChecklist(steps) {
    if (!selected || saving) return;
    setSaving(true);
    try {
      const updated = await api.updateCaseMitigationChecklist(selected.id, { steps });
      setCases(previous => previous.map(item => item.id === updated.id ? updated : item));
      setSelected(updated);
      api.getCaseHistory(updated.id)
        .then(setHistory)
        .catch(error => setHistoryError(error instanceof Error ? error.message : "Could not load case history."));
      toast("Mitigation checklist saved");
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not save mitigation checklist", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function generateRecoveryChecklist() {
    const previousSteps = new Map((selected?.recoveryChecklist || []).map(step => [step.id, step]));
    const steps = buildRecoveryChecklist().map(step => ({
      ...step,
      status: previousSteps.get(step.id)?.status || step.status
    }));
    await saveRecoveryChecklist(steps);
  }

  async function updateRecoveryStep(stepId, status) {
    const steps = (selected?.recoveryChecklist || []).map(step =>
      step.id === stepId ? { ...step, status } : step
    );
    await saveRecoveryChecklist(steps);
  }

  async function confirmCaseRecovered() {
    if (!selected || saving) return;
    setSaving(true);
    try {
      const updated = await api.markCaseRecovered(selected.id, {
        confirmed: true,
        closureReview: caseClosureReviewPayload(closureDraft)
      });
      setCases(previous => previous.map(item => item.id === updated.id ? updated : item));
      setSelected(updated);
      setRecoveryConfirmOpen(false);
      api.getCaseHistory(updated.id)
        .then(setHistory)
        .catch(error => setHistoryError(error instanceof Error ? error.message : "Could not load case history."));
      toast(`${updated.id} marked fully recovered`);
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not mark case fully recovered", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function updateSelected(changes) {
    if (!selected || saving) return;
    setSaving(true);
    try {
      const updated = changes.note
        ? await api.addCaseNote(selected.id, { author: "Analyst", body: changes.note })
        : await api.updateCase(selected.id, changes);
      setCases(prev => prev.map(item => item.id === updated.id ? updated : item));
      setSelected(updated);
      api.getCaseHistory(updated.id)
        .then(setHistory)
        .catch(error => setHistoryError(error instanceof Error ? error.message : "Could not load case history."));
      if (changes.note) setNote("");
      toast(changes.note
        ? "Case note added"
        : changes.closureReview
          ? "Post-incident review saved"
          : "Case updated");
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not update case", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  function updateClosureReviewDraft(field, value) {
    setClosureDraft(current => ({
      ...(current || {}),
      [field]: value
    }));
  }

  function saveClosureReview() {
    if (!selected || saving || !hasCaseClosureReviewContent(closureDraft)) return;
    updateSelected({
      closureReview: caseClosureReviewPayload(closureDraft)
    });
  }

  async function updateAssignment(value) {
    if (!selected || saving) return;
    setSaving(true);
    try {
      const updated = await api.assignCase(
        selected.id,
        getCaseAssignmentRequest(value)
      );
      setCases(previous => previous.map(item => item.id === updated.id ? updated : item));
      setSelected(updated);
      api.getCaseHistory(updated.id)
        .then(setHistory)
        .catch(error => setHistoryError(error instanceof Error ? error.message : "Could not load case history."));
      toast(`Case assigned to ${updated.owner}`);
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not update case assignment", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function addEvidence() {
    if (!selected || !evidenceDraft.title.trim() || !evidenceDraft.uri.trim() || saving) return;
    setSaving(true);
    try {
      const evidence = await api.addCaseEvidence(selected.id, {
        ...evidenceDraft,
        title: evidenceDraft.title.trim(),
        uri: evidenceDraft.uri.trim(),
        description: evidenceDraft.description.trim() || null
      });
      const updated = { ...selected, evidence: [evidence, ...(selected.evidence || [])] };
      setSelected(updated);
      setCases(previous => previous.map(item => item.id === updated.id ? updated : item));
      setEvidenceDraft({ title: "", uri: "", description: "" });
      api.getCaseHistory(updated.id)
        .then(setHistory)
        .catch(error => setHistoryError(error instanceof Error ? error.message : "Could not load case history."));
      toast("Evidence reference added");
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not add evidence reference", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function linkAlert() {
    if (!selected || !alertToLink || saving) return;
    setSaving(true);
    try {
      await api.linkAlertToCase(alertToLink, selected.id);
      const [freshCase, freshCases, freshAlerts] = await Promise.all([
        api.case(selected.id),
        api.cases(),
        api.alerts()
      ]);
      setSelected(freshCase);
      setCases(freshCases);
      setAlerts(freshAlerts);
      setAlertToLink("");
      toast(`Alert #${alertToLink} linked to ${selected.id}`);
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not link alert", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function unlinkAlert(alertId) {
    if (!selected || saving) return;
    setSaving(true);
    try {
      await api.linkAlertToCase(alertId, null);
      const [freshCase, freshCases, freshAlerts] = await Promise.all([
        api.case(selected.id),
        api.cases(),
        api.alerts()
      ]);
      setSelected(freshCase);
      setCases(freshCases);
      setAlerts(freshAlerts);
      toast(`Alert #${alertId} unlinked`);
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not unlink alert", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function createCase() {
    if (!draft.title.trim() || saving) return;
    setSaving(true);
    try {
      const { assignment, ...caseDetails } = draft;
      const created = await api.createCase({
        ...caseDetails,
        ...getCaseAssignmentRequest(assignment),
        title: draft.title.trim(),
        summary: draft.summary.trim() || draft.title.trim()
      });
      setCases(prev => [created, ...prev]);
      setSelected(created);
      setCreateOpen(false);
      setDraft({ title: "", summary: "", severity: "medium", assignment: "team:Tier%201%20Analyst" });
      toast(`${created.id} created`);
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not create case", { severity: "error" });
    } finally {
      setSaving(false);
    }
  }

  async function exportCaseReport() {
    if (!selected || exportingReport) return;
    setExportingReport(true);
    try {
      const linkedAlerts = selected.alerts || [];
      const detailedAlerts = [];
      for (let index = 0; index < linkedAlerts.length; index += 8) {
        const batch = linkedAlerts.slice(index, index + 8);
        const records = await Promise.all(batch.map(async linked => {
          const local = alerts.find(alert => String(alert.id) === String(linked.id));
          if (local?.matchedFields || local?.matched_fields || local?.evidence) return { ...linked, ...local };
          try { return { ...linked, ...(await detectionAgentApi.alert(linked.id)) }; }
          catch { return { ...linked, detailUnavailable: true }; }
        }));
        detailedAlerts.push(...records);
      }

      const auditEvents = [...history.map(item => ({ ...item, scope: "Case" }))];
      for (let index = 0; index < linkedAlerts.length; index += 8) {
        const batch = linkedAlerts.slice(index, index + 8);
        const records = await Promise.all(batch.map(async linked => {
          try { return await api.getAlertHistory(linked.id); }
          catch { return []; }
        }));
        records.flat().forEach(item => auditEvents.push({ ...item, scope: `Alert #${item.entityId || ""}` }));
      }
      const [historyResult, evidenceFilesResult] = await Promise.all([
        api.getCaseHistory(selected.id).then(items => ({ items, failed: false })).catch(() => ({ items: history, failed: true })),
        api.caseEvidenceFiles(selected.id).then(files => ({ files, failed: false })).catch(() => ({ files: [], failed: true }))
      ]);
      const latestHistory = historyResult.items;
      if (!historyResult.failed) {
        auditEvents.splice(0, auditEvents.length, ...latestHistory.map(item => ({ ...item, scope: "Case" })), ...auditEvents.filter(item => item.scope !== "Case"));
      }

      const rows = (items, columns, emptyMessage, renderRow) => items.length
        ? items.map(renderRow).join("")
        : `<tr><td colspan="${columns}" class="empty">${escapeHtml(emptyMessage)}</td></tr>`;
      const reportSla = getCaseSla(selected, Date.now(), slaPolicy);
      const closureReview = selected.closureReview;
      const closureReviewRows = closureReview ? [
        ["Outcome", CASE_CLOSURE_OUTCOMES.find(([value]) => value === closureReview.outcome)?.[1] || closureReview.outcome],
        ["Root cause", closureReview.rootCause],
        ["Impact", closureReview.impact],
        ["Resolution", closureReview.resolution],
        ["Lessons learned", closureReview.lessonsLearned]
      ] : [];
      const json = value => escapeHtml(JSON.stringify(value ?? {}, null, 2));
      const alertTime = alert => alert.time || alert.ts || alert.createdAt || "Not recorded";
      const prettyAction = value => String(value || "activity").replaceAll("_", " ");
      const auditSummary = item => {
        const details = item.details || {};
        if (details.from !== undefined || details.to !== undefined) return `${details.from ?? "—"} → ${details.to ?? "—"}`;
        return JSON.stringify(details);
      };
      const timelineEntries = [
        ...detailedAlerts.map(alert => ({ scope: "Detection", title: `Alert #${alert.id} recorded · ${alert.description || alert.title || "Rule match"}`, actor: "Detection pipeline", createdAt: alertTime(alert), details: `${alert.severity || "Severity not recorded"} · ${alert.status || "Status not recorded"}` })),
        ...auditEvents.map(item => ({ scope: item.scope, title: prettyAction(item.action), actor: item.actorUsername || item.actor_username || "System", createdAt: item.createdAt || item.created_at, details: auditSummary(item) })),
        ...(selected.notes || []).map(item => ({ scope: "Note", title: "Investigation note added", actor: item.author || "Analyst", createdAt: item.createdAt || item.created, details: item.body ?? item.text ?? "" })),
        ...(selected.evidence || []).map(item => ({ scope: "Evidence", title: `Reference added · ${item.title}`, actor: item.createdBy || "Analyst", createdAt: item.createdAt, details: item.description || item.uri || "" }))
      ].sort((a, b) => (Date.parse(b.createdAt || "") || 0) - (Date.parse(a.createdAt || "") || 0));
      const report = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(selected.id)} - ${escapeHtml(selected.title)}</title>
  <style>
    :root { color-scheme: light; font-family: "Segoe UI", Arial, sans-serif; color: #172334; }
    body { max-width: 980px; margin: 36px auto; padding: 0 24px 48px; line-height: 1.5; }
    header { border-bottom: 3px solid #087f8c; padding-bottom: 18px; margin-bottom: 26px; }
    h1 { margin: 0 0 8px; font-size: 28px; }
    h2 { font-size: 17px; margin: 28px 0 10px; border-bottom: 1px solid #d3deeb; padding-bottom: 6px; }
    .meta { display: flex; flex-wrap: wrap; gap: 8px 24px; color: #44607c; font-size: 13px; }
    .summary { white-space: pre-wrap; background: #f4f8fc; border: 1px solid #d3deeb; border-radius: 8px; padding: 14px; }
    table { border-collapse: collapse; width: 100%; font-size: 13px; }
    th, td { text-align: left; vertical-align: top; border-bottom: 1px solid #e1e8f0; padding: 9px 8px; }
    th { color: #44607c; font-size: 11px; text-transform: uppercase; letter-spacing: .04em; }
    .empty { color: #6f86a0; text-align: center; padding: 16px; }
    pre { white-space: pre-wrap; overflow-wrap: anywhere; background: #f4f8fc; border: 1px solid #d3deeb; border-radius: 6px; padding: 12px; font: 11px/1.5 Consolas, monospace; }
    .notice { background: #fff9e8; border: 1px solid #e7cf86; border-radius: 8px; padding: 12px; color: #594a22; }
    .badge { display: inline-block; border: 1px solid #c5d2df; border-radius: 12px; padding: 1px 8px; text-transform: capitalize; }
    footer { margin-top: 36px; color: #6f86a0; font-size: 11px; }
    @media print { body { margin: 0; padding: 0; } @page { margin: 18mm; } }
  </style>
</head>
<body>
  <header>
    <h1>${escapeHtml(selected.title)}</h1>
    <div class="meta">
      <span><strong>Case:</strong> ${escapeHtml(selected.id)}</span>
      <span><strong>Status:</strong> ${escapeHtml(selected.status === "recovered" ? "Fully recovered" : selected.status)}</span>
      <span><strong>Severity:</strong> ${escapeHtml(selected.severity)}</span>
      <span><strong>Owner:</strong> ${escapeHtml(selected.owner)}</span>
      <span><strong>Opened:</strong> ${reportDate(selected.openedAt || selected.opened)}</span>
      ${closureReview?.closedAt ? `<span><strong>Closed:</strong> ${reportDate(closureReview.closedAt)} by ${escapeHtml(closureReview.closedBy || "Not recorded")}</span>` : ""}
      <span><strong>Response target:</strong> ${escapeHtml(reportSla.target)} · ${escapeHtml(reportSla.label)}</span>
      <span><strong>Generated:</strong> ${reportDate(new Date().toISOString())}</span>
    </div>
  </header>
  <p class="notice">This report preserves recorded alert and audit evidence. A rule match or ATT&amp;CK mapping is an investigation lead, not confirmation of malicious activity. Missing fields are left unspecified.</p>
  <h2>Case summary</h2>
  <div class="summary">${escapeHtml(selected.summary || selected.title)}</div>
  <h2>Post-incident review</h2>
  ${closureReview ? `<p><strong>Last reviewed:</strong> ${reportDate(closureReview.updatedAt)} by ${escapeHtml(closureReview.updatedBy || "Not recorded")}</p>` : ""}
  <table><tbody>
    ${rows(closureReviewRows, 2, "No closure review recorded.", ([label, value]) => `<tr><th>${escapeHtml(label)}</th><td>${escapeHtml(value || "Not recorded")}</td></tr>`)}
  </tbody></table>
  <h2>Mitigation checklist (${(selected.recoveryChecklist || []).length})</h2>
  <table><thead><tr><th>Phase</th><th>Step</th><th>Status</th></tr></thead><tbody>
    ${rows(selected.recoveryChecklist || [], 3, "No mitigation checklist generated.", step => `<tr><td>${escapeHtml(step.phase)}</td><td>${escapeHtml(step.title)}</td><td>${escapeHtml(String(step.status || "unknown").replaceAll("_", " "))}</td></tr>`)}
  </tbody></table>
  <h2>Linked alerts (${linkedAlerts.length})</h2>
  <table><thead><tr><th>ID</th><th>Rule match</th><th>Severity / status</th><th>Host / IP evidence</th><th>ATT&amp;CK</th><th>Event time</th></tr></thead><tbody>
    ${rows(detailedAlerts, 6, "No alerts linked.", alert => `<tr><td>#${escapeHtml(alert.id)}</td><td>${escapeHtml(alert.description || alert.title || "Alert details unavailable")}<br>Rule ${escapeHtml(alert.rule_id || alert.ruleId || "not recorded")}</td><td>${escapeHtml(alert.severity || "—")} / ${escapeHtml(alert.status || "—")}${alert.synthetic ? `<br><span class="badge">Synthetic test</span>` : ""}</td><td>Host: ${escapeHtml(alert.hostname || "not recorded")}<br>Source IP: ${escapeHtml(alert.source_ip || alert.sourceIp || "not recorded")}<br>Target IP: ${escapeHtml(alert.target_ip || alert.targetIp || "not recorded")}</td><td>${escapeHtml(alert.mitre_technique || alert.mitreTechnique || "Not mapped")}</td><td>${reportDate(alertTime(alert))}</td></tr>`)}
  </tbody></table>
  ${detailedAlerts.map((alert, index) => `<h3>Alert #${escapeHtml(alert.id)} · stored event evidence</h3>
    ${alert.detailUnavailable ? `<p>Detailed event evidence could not be loaded. Open the alert in the application to review the source record.</p>` : `<p><strong>Event source:</strong> ${escapeHtml(alert.source || alert.sourceType || "Not recorded")} · <strong>Event ID:</strong> ${escapeHtml(alert.event_id || alert.eventId || "Not recorded")} · <strong>Agent:</strong> ${escapeHtml(alert.agent_id || alert.agentId || "Not recorded")}</p>
    <h4>Matched fields</h4><pre>${json(alert.matched_fields || alert.matchedFields)}</pre>
    <h4>Matched event context (${(alert.matched_events || alert.matchedEvents || []).length})</h4><pre>${json(alert.matched_events || alert.matchedEvents)}</pre>
    <h4>Original log</h4><pre>${escapeHtml(alert.log || alert.evidence || "No raw log was stored with this alert.")}</pre>`}`).join("")}
  <h2>Activity timeline (${timelineEntries.length})</h2>
  <table><thead><tr><th>Type</th><th>Event</th><th>Details</th><th>Actor</th><th>Time</th></tr></thead><tbody>
    ${rows(timelineEntries, 5, "No activity recorded.", event => `<tr><td>${escapeHtml(event.scope)}</td><td>${escapeHtml(event.title)}</td><td>${escapeHtml(event.details)}</td><td>${escapeHtml(event.actor)}</td><td>${reportDate(event.createdAt)}</td></tr>`)}
  </tbody></table>
  <h2>Investigation notes (${(selected.notes || []).length})</h2>
  <table><thead><tr><th>Note</th><th>Author</th><th>Created</th></tr></thead><tbody>
    ${rows(selected.notes || [], 3, "No investigation notes.", item => `<tr><td>${escapeHtml(item.body ?? item.text)}</td><td>${escapeHtml(item.author)}</td><td>${reportDate(item.created ?? item.createdAt)}</td></tr>`)}
  </tbody></table>
  <h2>Evidence references (${(selected.evidence || []).length})</h2>
  <table><thead><tr><th>Reference</th><th>Description</th><th>Added by</th><th>Created</th></tr></thead><tbody>
    ${rows(selected.evidence || [], 4, "No evidence references recorded.", item => `<tr><td>${escapeHtml(item.title)}<br>${escapeHtml(item.uri)}</td><td>${escapeHtml(item.description || "—")}</td><td>${escapeHtml(item.createdBy || "—")}</td><td>${reportDate(item.createdAt)}</td></tr>`)}
  </tbody></table>
  <h2>Evidence files (${evidenceFilesResult.files.length})</h2>
  <table><thead><tr><th>File</th><th>Type</th><th>Size</th><th>SHA-256</th><th>Uploaded</th></tr></thead><tbody>
    ${rows(evidenceFilesResult.files, 5, evidenceFilesResult.failed ? "File manifest could not be loaded. Open case evidence in the application." : "No evidence files attached.", item => `<tr><td>${escapeHtml(item.filename)}</td><td>${escapeHtml(item.content_type || "Unknown")}</td><td>${(Number(item.size_bytes || 0) / 1024).toFixed(1)} KB</td><td><code>${escapeHtml(item.sha256)}</code></td><td>${reportDate(item.created_at)}</td></tr>`)}
  </tbody></table>
  <footer>Generated by MATEKK CYBERCORE. Evidence file contents are not embedded; the report includes their identifiers and SHA-256 hashes. Retrieve the original files from the case Evidence section. Exported audit history reflects the records available at generation time.</footer>
</body>
</html>`;
      const url = URL.createObjectURL(new Blob([report], { type: "text/html;charset=utf-8" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = `${selected.id}-investigation-report.html`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast("Evidence report downloaded");
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not create the case report", { severity: "error" });
    } finally {
      setExportingReport(false);
    }
  }

  const openCases = cases.filter(item => !["closed", "recovered"].includes(item.status));
  const criticalCases = openCases.filter(item => item.severity === "critical" || item.severity === "high");
  const investigating = cases.filter(item => item.status === "investigating");
  const closureMetrics = getCaseClosureMetrics(cases);
  const overdueCases = openCases.filter(item => getCaseSla(item, clockNow, slaPolicy).overdue);
  const casesPending = casesLoading && !cases.length;
  const dueSoonLabel = `Due within ${slaPolicy.caseDueSoonHours || 1}h`;

  return (
    <Layout title="Cases" subtitle="Incident case management — mirrors an IRIS-style workflow"
      connected={connected} onOpenPalette={onOpenPalette}
      topRight={(
        <Stack direction="row" gap={1}>
          <Button
            size="small"
            onClick={() => { refreshCases(); refreshAssignmentDirectory(); }}
            disabled={refreshingCases || assignmentDirectoryLoading}
            startIcon={refreshingCases || assignmentDirectoryLoading ? <CircularProgress size={14} /> : <RefreshIcon />}
          >
            Refresh
          </Button>
          <Button size="small" variant="contained" startIcon={<AddIcon />} onClick={() => setCreateOpen(true)}>New case</Button>
        </Stack>
      )}
    >
      <Grid container spacing={1.5} sx={{ mb: 2.5 }}>
        <Grid item xs={6} md={3}><StatCard source="live" loading={casesPending} label="Open cases" value={openCases.length} hint="active response queue" icon={<CasesIcon sx={{ fontSize: 16 }} />} tone={colors.accent} /></Grid>
        <Grid item xs={6} md={3}><StatCard source="live" loading={casesPending} label="High priority" value={criticalCases.length} hint="critical and high severity" icon={<CriticalIcon sx={{ fontSize: 16 }} />} tone={colors.crit} /></Grid>
        <Grid item xs={6} md={3}><StatCard source="live" loading={casesPending} label="Investigating" value={investigating.length} hint="actively being worked" icon={<ActiveIcon sx={{ fontSize: 16 }} />} tone={colors.warn} /></Grid>
        <Grid item xs={6} md={3}><StatCard source="live" loading={casesPending} label="Overdue response" value={overdueCases.length} hint="open cases past suggested target" icon={<CriticalIcon sx={{ fontSize: 16 }} />} tone={overdueCases.length ? colors.crit : colors.ok} /></Grid>
      </Grid>
      <Panel source="live" title="Closure outcomes &amp; resolution time" meta={casesPending ? "Loading cases…" : `${closureMetrics.reviewedClosures} reviewed closures`} sx={{ mb: 2.5 }}>
        {casesPending ? <Skeleton variant="rounded" height={110} aria-label="Loading closure outcomes" /> : <>
        <Grid container spacing={1.5} sx={{ mb: 1.5 }}>
          <Grid item xs={12} sm={4}>
            <Typography sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700 }}>MEAN RESOLUTION TIME</Typography>
            <Typography sx={{ fontSize: 22, fontWeight: 800, color: colors.accent }}>
              {closureMetrics.meanResolutionMs === null ? "—" : formatCaseDuration(closureMetrics.meanResolutionMs)}
            </Typography>
            <Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>
              {closureMetrics.durationSamples} closures with valid timestamps
            </Typography>
          </Grid>
          <Grid item xs={12} sm={4}>
            <Typography sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700 }}>MEDIAN RESOLUTION TIME</Typography>
            <Typography sx={{ fontSize: 22, fontWeight: 800, color: colors.accent2 }}>
              {closureMetrics.medianResolutionMs === null ? "—" : formatCaseDuration(closureMetrics.medianResolutionMs)}
            </Typography>
            <Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>From case creation to closure</Typography>
          </Grid>
          <Grid item xs={12} sm={4}>
            <Typography sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700 }}>CLOSED WITHOUT REVIEW</Typography>
            <Typography sx={{ fontSize: 22, fontWeight: 800, color: closureMetrics.closuresWithoutReview ? colors.warn : colors.ok }}>
              {closureMetrics.closuresWithoutReview}
            </Typography>
            <Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>
              {closureMetrics.totalClosed} total closed or recovered
            </Typography>
          </Grid>
        </Grid>
        <Stack direction="row" gap={1} flexWrap="wrap" aria-label="Closure outcomes">
          {CASE_CLOSURE_OUTCOMES.map(([outcome, label]) => (
            <Chip
              key={outcome}
              size="small"
              variant="outlined"
              label={`${label}: ${closureMetrics.outcomeCounts[outcome]}`}
              sx={{ color: colors.textDim, borderColor: colors.panelBorder }}
            />
          ))}
        </Stack>
        </>}
      </Panel>
      <CaseDetectionEffectivenessPanel />
      {loadError && <Typography role="alert" sx={{ color: colors.crit, mb: 1.5 }}>{loadError}</Typography>}
      {slaPolicyError && <Alert severity="warning" sx={{ mb: 1.5 }} role="alert">SLA policy could not be loaded: {slaPolicyError}. Showing default targets.</Alert>}
      {assignmentDirectoryError && <Alert severity="warning" sx={{ mb: 1.5 }} role="alert">Analyst and team assignments are unavailable: {assignmentDirectoryError}. Refresh to try again.</Alert>}
      <Panel source="live" title="Case Queue" meta={casesLoading && !cases.length ? "Loading cases…" : `${filtered.length} of ${cases.length} cases`}>
        <Stack direction={{ xs: "column", md: "row" }} gap={1.2} sx={{ mb: 1.5 }}>
          <TextField size="small" value={query} onChange={event => setQuery(event.target.value)} placeholder="Search cases, hosts, IPs, rules or ATT&CK IDs" inputProps={{ "aria-label": "Search cases, hosts, IP addresses, rules, or ATT&CK IDs" }} sx={{ flex: 1 }} />
        </Stack>
        <Box sx={{ mb: 1.5 }}>
        <CollapsibleFilters activeCount={[statusFilter, severityFilter, slaFilter, queueFilter].filter(value => value !== "all").length}>
        <Stack direction={{ xs: "column", md: "row" }} flexWrap={{ md: "wrap" }} gap={1.2}>
          <TextField select size="small" label="Status" value={statusFilter} onChange={event => setStatusFilter(event.target.value)} sx={{ minWidth: { xs: "100%", md: 180 } }}>
            {["all", "open", "investigating", "recovered", "closed"].map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value === "all" ? "All statuses" : value === "recovered" ? "Fully recovered" : value}</MenuItem>)}
          </TextField>
          <TextField select size="small" label="Severity" value={severityFilter} onChange={event => setSeverityFilter(event.target.value)} sx={{ minWidth: { xs: "100%", md: 160 } }}>
            {["all", "critical", "high", "medium", "low"].map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value === "all" ? "All severities" : value}</MenuItem>)}
          </TextField>
          <TextField select size="small" label="Response SLA" value={slaFilter} onChange={event => setSlaFilter(event.target.value)} sx={{ minWidth: { xs: "100%", md: 190 } }}>
            {[ ["all", "All response states"], ["overdue", "Overdue"], ["due_soon", dueSoonLabel], ["responded", "Response recorded"], ["resolved", "Resolved"] ].map(([value, label]) => <MenuItem key={value} value={value}>{label}</MenuItem>)}
          </TextField>
        <TextField
          select
          size="small"
          label="Ownership queue"
          value={queueFilter}
          onChange={event => setQueueFilter(event.target.value)}
          sx={{ width: { xs: "100%", md: 270 } }}
        >
          <MenuItem value="all">All cases</MenuItem>
          <MenuItem value="mine">Mine · {identity.username}</MenuItem>
          <MenuItem value="unassigned">Unassigned</MenuItem>
          {assignmentDirectory.teams.map(team => (
            <MenuItem key={team} value={`team:${encodeURIComponent(team)}`}>{team} queue</MenuItem>
          ))}
        </TextField>
        </Stack>
        </CollapsibleFilters>
        </Box>
        <Alert severity="info" sx={{ mb: 1.2, py: 0, "& .MuiAlert-message": { fontSize: 11.5 } }}>
          Suggested first-response targets: Critical 1h · High 4h · Medium 24h · Low 72h. Marking a case Investigating records a response; these targets do not trigger automatic escalation.
        </Alert>
        {casesLoading && !cases.length ? (
          <Stack direction="row" gap={1} alignItems="center" justifyContent="center" sx={{ py: 3 }}>
            <CircularProgress size={18} />
            <Typography sx={{ fontSize: 13, color: colors.textFaint }}>Loading cases…</Typography>
          </Stack>
        ) : filtered.length ? (
          <Box sx={{ overflowX: "auto" }}><Box sx={{ minWidth: { md: 900 } }}><CasesTable data={filtered} onRowClick={setSelected} now={clockNow} slaPolicy={slaPolicy} /></Box></Box>
        ) : cases.length ? (
          <Typography sx={{ py: 2, fontSize: 13, textAlign: "center", color: colors.textFaint }}>No cases match the current filters.</Typography>
        ) : !loadError ? (
          <Stack gap={1} alignItems="center" sx={{ py: 3 }}>
            <Typography sx={{ fontSize: 15, fontWeight: 700 }}>No cases have been recorded yet</Typography>
            <Typography sx={{ fontSize: 12, color: colors.textFaint, textAlign: "center" }}>
              Create a case here, or create one from selected alerts to keep SIEM evidence linked to the investigation.
            </Typography>
            <Button size="small" variant="outlined" startIcon={<AddIcon />} onClick={() => setCreateOpen(true)}>Create your first case</Button>
          </Stack>
        ) : null}
      </Panel>

      <Drawer anchor="right" open={!!selected} onClose={() => setSelected(null)}
        PaperProps={{ sx: { width: { xs: "100vw", sm: 420 }, bgcolor: colors.bgSoft, borderLeft: `1px solid ${colors.panelBorder}`, p: "26px" } }}>
        {selected && (
          <>
            <Stack direction="row" alignItems="flex-start" justifyContent="space-between" gap={1} sx={{ mb: 2 }}>
              <Box sx={{ minWidth: 0 }}>
                <Typography sx={{ fontSize: 11, letterSpacing: "0.1em", color: colors.textFaint, fontWeight: 700, mb: 0.5 }}>CASE {selected.id}</Typography>
                <Typography sx={{ fontSize: 17, fontWeight: 700 }}>{selected.title}</Typography>
              </Box>
              <Stack direction="row" gap={0.75} alignItems="center" flexWrap="wrap" justifyContent="flex-end">
                <ReportExportButton
                  reportType="cases"
                  filename="cybercore-cases-report.pdf"
                  label="Cases PDF"
                  options={{ title: "CyberCore cases report", filters: { limit: 100 } }}
                />
                <Button size="small" aria-label="Download evidence report" disabled={exportingReport} startIcon={exportingReport ? <CircularProgress size={15} /> : <DownloadIcon />} onClick={exportCaseReport} sx={{ flexShrink: 0 }}>{exportingReport ? "Preparing…" : "Evidence report"}</Button>
              </Stack>
            </Stack>
            <Stack direction="row" gap={1} sx={{ mb: 2.5 }}>
              <Chip size="small" label={selected.severity} color={severityColor(selected.severity)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
              <Chip size="small" label={selected.status === "recovered" ? "Fully recovered" : selected.status} color={statusColor(selected.status)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
            </Stack>
            <TextField
              fullWidth
              size="small"
              label="Case title"
              value={selected.title}
              onChange={event => setSelected(item => ({ ...item, title: event.target.value }))}
              onBlur={() => selected.title.trim() && updateSelected({ title: selected.title.trim() })}
              disabled={saving}
              sx={{ mb: 2 }}
            />
            <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1.8, mb: 3 }}>
              <CaseAssigneeField
                label="Assigned to"
                value={getCaseAssignmentValue(selected)}
                onChange={updateAssignment}
                users={assignmentDirectory.users}
                teams={assignmentDirectory.teams}
                currentUserSub={identity.sub}
                disabled={saving || assignmentDirectoryLoading || Boolean(assignmentDirectoryError)}
              />
              <Box><Typography sx={{ fontSize: 10.5, color: colors.textFaint, fontWeight: 700, mb: 0.4 }}>OPENED</Typography><Typography sx={{ fontSize: 13 }}>{selected.openedAt ? new Date(selected.openedAt).toLocaleString() : selected.opened}</Typography></Box>
            </Box>
            <TextField select fullWidth size="small" label="Severity" value={selected.severity} onChange={event => updateSelected({ severity: event.target.value })} disabled={saving} sx={{ mb: 2 }}>
              {["low", "medium", "high", "critical"].map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value}</MenuItem>)}
            </TextField>
            <TextField
              select
              size="small"
              label="Case status"
              value={selected.status}
              onChange={event => {
                const status = event.target.value;
                if (status === "closed" && !hasRequiredCaseClosureReview(closureDraft)) {
                  toast("Record a closure outcome and resolution before closing the case.", { severity: "warning" });
                  return;
                }
                updateSelected(status === "closed"
                  ? { status, closureReview: caseClosureReviewPayload(closureDraft) }
                  : { status });
              }}
              disabled={saving}
              sx={{ mb: 2 }}
            >
              {["open", "investigating", "closed"].map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value}</MenuItem>)}
              {selected.status === "recovered" && <MenuItem value="recovered" disabled>Fully recovered (checklist confirmed)</MenuItem>}
            </TextField>
            <TextField
              fullWidth
              multiline
              minRows={3}
              label="Case summary"
              value={selected.summary || ""}
              onChange={event => setSelected(item => ({ ...item, summary: event.target.value }))}
              onBlur={() => selected.summary?.trim() && updateSelected({ summary: selected.summary.trim() })}
              disabled={saving}
              sx={{ mb: 2 }}
            />
            <Divider sx={{ my: 1, borderColor: colors.panelBorder }} />
            <Typography sx={{ mt: 1, mb: 0.8, fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700 }}>
              POST-INCIDENT REVIEW
            </Typography>
            <Alert severity="info" sx={{ mb: 1.2 }}>
              An outcome and resolution are required to close or mark the case recovered. Other review fields are optional.
            </Alert>
            <TextField
              select
              fullWidth
              size="small"
              label="Closure outcome"
              value={closureDraft?.outcome || ""}
              onChange={event => updateClosureReviewDraft("outcome", event.target.value || null)}
              disabled={saving}
              sx={{ mb: 1.2 }}
            >
              <MenuItem value="">Select an outcome</MenuItem>
              {CASE_CLOSURE_OUTCOMES.map(([value, label]) => (
                <MenuItem key={value} value={value}>{label}</MenuItem>
              ))}
            </TextField>
            <TextField
              fullWidth
              multiline
              minRows={2}
              label="Root cause"
              value={closureDraft?.rootCause || ""}
              onChange={event => updateClosureReviewDraft("rootCause", event.target.value)}
              disabled={saving}
              sx={{ mb: 1.2 }}
            />
            <TextField
              fullWidth
              multiline
              minRows={2}
              label="Impact"
              value={closureDraft?.impact || ""}
              onChange={event => updateClosureReviewDraft("impact", event.target.value)}
              disabled={saving}
              sx={{ mb: 1.2 }}
            />
            <TextField
              fullWidth
              required
              multiline
              minRows={3}
              label="Resolution"
              value={closureDraft?.resolution || ""}
              onChange={event => updateClosureReviewDraft("resolution", event.target.value)}
              disabled={saving}
              sx={{ mb: 1.2 }}
            />
            <TextField
              fullWidth
              multiline
              minRows={2}
              label="Lessons learned"
              value={closureDraft?.lessonsLearned || ""}
              onChange={event => updateClosureReviewDraft("lessonsLearned", event.target.value)}
              disabled={saving}
              sx={{ mb: 1.2 }}
            />
            {selected.closureReview?.updatedAt && (
              <Typography sx={{ mb: 1, fontSize: 10.5, color: colors.textFaint }}>
                Last reviewed by {selected.closureReview.updatedBy || "Analyst"} on {new Date(selected.closureReview.updatedAt).toLocaleString()}
              </Typography>
            )}
            <Button
              variant="outlined"
              fullWidth
              onClick={saveClosureReview}
              disabled={saving || !hasCaseClosureReviewContent(closureDraft)}
              sx={{ mb: 2 }}
            >
              Save post-incident review
            </Button>
            <CaseTasks
              key={selected.id}
              caseId={selected.id}
              users={assignmentDirectory.users}
              teams={assignmentDirectory.teams}
              currentUserSub={identity.sub}
              assignmentDisabled={assignmentDirectoryLoading || Boolean(assignmentDirectoryError)}
              detectionFollowUp={detectionFollowUp}
              caseTitle={selected.title}
              onChanged={() => refreshCaseHistory(selected.id)}
            />
            <Stack direction="row" alignItems="center" justifyContent="space-between" sx={{ mb: 0.8 }}>
              <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700 }}>INVESTIGATION TIMELINE</Typography>
              <Chip size="small" variant="outlined" label={`${visibleTimeline.length} / ${timeline.length} shown`} />
            </Stack>
            <Typography sx={{ fontSize: 11, color: colors.textFaint, mb: 1 }}>Recorded detections, case changes, analyst notes, and evidence in time order.</Typography>
            <Stack direction={{ xs: "column", sm: "row" }} gap={0.8} sx={{ mb: 1.2 }}>
              <TextField select size="small" label="Activity type" value={timelineFilter} onChange={event => setTimelineFilter(event.target.value)} sx={{ minWidth: 145 }}>
                {[["all", "All activity"], ["alerts", "Alerts"], ["analyst", "Analyst actions"], ["tasks", "Tasks"], ["notes", "Notes"], ["evidence", "Evidence"]].map(([value, label]) => <MenuItem key={value} value={value}>{label}</MenuItem>)}
              </TextField>
              <TextField size="small" value={timelineQuery} onChange={event => setTimelineQuery(event.target.value)} placeholder="Search this timeline" inputProps={{ "aria-label": "Search this case timeline" }} fullWidth />
            </Stack>
            {historyError && <Alert severity="warning" sx={{ mb: 1 }}>{historyError}</Alert>}
            {alertHistoryError && <Alert severity="warning" sx={{ mb: 1 }}>{alertHistoryError}</Alert>}
            <Stack gap={0.8} sx={{ mb: 2.5, maxHeight: 340, overflowY: "auto", pr: 0.4 }}>
              {visibleTimeline.map(item => {
                const accent = item.kind === "alert" ? colors.crit : item.kind === "evidence" ? colors.accent2 : item.kind === "note" ? colors.warn : colors.accent;
                return (
                  <Box key={item.id} sx={{ p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}`, borderLeft: `3px solid ${accent}` }}>
                    <Stack direction="row" justifyContent="space-between" alignItems="flex-start" gap={1}>
                      <Box sx={{ minWidth: 0 }}>
                        <Typography sx={{ fontSize: 12, fontWeight: 700, textTransform: "capitalize" }}>{item.title}</Typography>
                        {item.description && <Typography sx={{ mt: 0.35, fontSize: 11, color: colors.textDim, overflowWrap: "anywhere" }}>{item.description}</Typography>}
                        {item.linkedAlert && (
                          <Stack direction="row" gap={0.6} flexWrap="wrap" sx={{ mt: 0.65 }}>
                            <Chip size="small" variant="outlined" label={`Host · ${item.linkedAlert.hostname || "Not recorded"}`} />
                            <Chip size="small" variant="outlined" label={`Source · ${item.linkedAlert.source_ip || "Not recorded"}`} />
                            <Chip size="small" variant="outlined" label={`Target · ${item.linkedAlert.target_ip || "Not recorded"}`} />
                            <Chip size="small" variant="outlined" color="info" label={`ATT&CK · ${item.linkedAlert.mitre_technique || "Not mapped"}`} />
                            {item.linkedAlert.event_id && <Chip size="small" variant="outlined" label={`Event · ${item.linkedAlert.event_id}`} />}
                          </Stack>
                        )}
                        <Typography sx={{ mt: 0.45, fontSize: 10, color: colors.textFaint }}>{item.actor} · {item.timestamp ? new Date(item.timestamp).toLocaleString() : "Time not recorded"}</Typography>
                      </Box>
                      {item.alertId && <Button component={RouterLink} to={`/alerts?id=${encodeURIComponent(item.alertId)}`} size="small" sx={{ flexShrink: 0, minWidth: 0 }}>Open alert</Button>}
                      {item.href && <Button component="a" href={item.href} target="_blank" rel="noreferrer" size="small" sx={{ flexShrink: 0, minWidth: 0 }}>Open reference</Button>}
                    </Stack>
                    {item.id === `alert-${item.alertId}` && <CaseAlertEvidence alertId={item.alertId} />}
                  </Box>
                );
              })}
              {!timeline.length && (historyLoading || alertHistoryLoading)
                ? <Typography sx={{ py: 2, fontSize: 12, color: colors.textFaint }}>Loading recorded investigation events…</Typography>
                : !timeline.length && <Typography sx={{ py: 2, fontSize: 12, color: colors.textFaint }}>No timeline entries have been recorded for this case yet.</Typography>}
              {!!timeline.length && !visibleTimeline.length && <Typography sx={{ py: 2, fontSize: 12, color: colors.textFaint }}>No events match this filter or search.</Typography>}
            </Stack>
            <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 0.8 }}>CASE NOTES</Typography>
            <Stack gap={0.8} sx={{ mb: 1.5, maxHeight: 180, overflowY: "auto" }}>
              {(selected.notes || []).map((item, index) => <Box key={item.id ?? `${item.created}-${index}`} sx={{ p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                <Typography sx={{ fontSize: 12, whiteSpace: "pre-wrap" }}>{item.body ?? item.text}</Typography>
                <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.5 }}>{item.author} · {new Date(item.created ?? item.createdAt).toLocaleString()}</Typography>
              </Box>)}
              {!selected.notes?.length && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No notes yet.</Typography>}
            </Stack>
            <TextField multiline minRows={2} maxRows={5} value={note} onChange={event => setNote(event.target.value)} placeholder="Add an investigation note" inputProps={{ "aria-label": "Add a case note" }} sx={{ mb: 1.2 }} />
            <Stack gap={1}>
              <Button variant="contained" disabled={!note.trim() || saving} onClick={() => updateSelected({ note })}>Add note</Button>
            </Stack>
            <Typography sx={{ mt: 2.5, fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 0.8 }}>LINKED ALERTS</Typography>
            <Stack gap={0.8} sx={{ mb: 1.5 }}>
              {(selected.alerts || []).map(alert => (
                <Box key={alert.id} sx={{ display: "flex", alignItems: "center", gap: 1, p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                  <Box sx={{ flex: 1, minWidth: 0 }}>
                    <Typography sx={{ fontSize: 12, fontWeight: 600 }}>Alert #{alert.id} · {alert.title}</Typography>
                    <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.4 }}>Status: {alert.status} · Severity: {alert.severity}</Typography>
                  </Box>
                  <IconButton
                    size="small"
                    aria-label={`Unlink alert ${alert.id}`}
                    disabled={saving}
                    onClick={() => unlinkAlert(alert.id)}
                    sx={{ color: colors.crit }}
                  >
                    <LinkIcon sx={{ transform: "rotate(45deg)", fontSize: 16 }} />
                  </IconButton>
                </Box>
              ))}
              {!selected.alerts?.length && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No alerts linked to this case.</Typography>}
            </Stack>
            <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 0.8 }}>MAPPED DETECTION RULES</Typography>
            {coverageError && <Alert severity="warning" sx={{ mb: 1 }}>{coverageError}</Alert>}
            <Stack gap={0.8} sx={{ mb: 1.5 }}>
              {(selected.alerts || []).map(alert => {
                const mappings = alert.rule_id == null
                  ? []
                  : ruleMappings.get(String(alert.rule_id)) || [];
                return (
                  <Box key={alert.id} sx={{ p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                    <Typography sx={{ fontSize: 12, fontWeight: 600 }}>
                      Alert #{alert.id} · Rule {alert.rule_id == null ? "not recorded" : `#${alert.rule_id}`}
                    </Typography>
                    {mappings.length ? mappings.map(mapping => (
                      <Typography key={`${alert.id}-${mapping.techniqueId}`} sx={{ fontSize: 11, color: colors.textDim, mt: 0.4 }}>
                        {mapping.rule.description || alert.title} · {mapping.techniqueId} {mapping.techniqueName}
                      </Typography>
                    )) : (
                      <Typography sx={{ fontSize: 11, color: colors.textFaint, mt: 0.4 }}>
                        {alert.rule_id == null
                          ? "This alert has no recorded rule ID."
                          : coverage
                            ? "This rule has no ATT&CK technique mapping in the current coverage catalog."
                            : "Loading rule mappings…"}
                      </Typography>
                    )}
                  </Box>
                );
              })}
              {!selected.alerts?.length && (
                <Typography sx={{ fontSize: 12, color: colors.textFaint }}>
                  Link an alert to this case to see its mapped detection rules.
                </Typography>
              )}
            </Stack>
            <Divider sx={{ my: 2, borderColor: colors.panelBorder }} />
            <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 0.8 }}>MITIGATION CHECKLIST</Typography>
            <Alert severity="info" sx={{ mb: 1.2 }}>
              Guidance only: no host, account, or network actions run automatically. An analyst must complete every item and confirm recovery.
            </Alert>
            {caseTechniques.length
              ? <Typography sx={{ fontSize: 11.5, color: colors.textDim, mb: 1 }}>Tailored to {caseTechniques.length} mapped ATT&amp;CK technique{caseTechniques.length === 1 ? "" : "s"}.</Typography>
              : <Typography sx={{ fontSize: 11.5, color: colors.textDim, mb: 1 }}>No mapped technique is available; generating a general incident-response checklist.</Typography>}
            <Button
              variant="outlined"
              size="small"
              disabled={saving || selected.status === "recovered" || (!coverage && !coverageError)}
              onClick={generateRecoveryChecklist}
              sx={{ mb: 1.2 }}
            >
              {selected.recoveryChecklist?.length ? "Refresh checklist" : "Generate mitigation checklist"}
            </Button>
            {(selected.recoveryChecklist || []).length > 0 && (
              <>
                <Typography sx={{ fontSize: 11.5, color: colors.textDim, mb: 1 }}>
                  {(selected.recoveryChecklist || []).filter(step => step.status === "done").length} of {(selected.recoveryChecklist || []).length} steps complete
                </Typography>
                <Stack gap={1.2} sx={{ mb: 1.5 }}>
                  {(selected.recoveryChecklist || []).map(step => (
                    <Box key={step.id} sx={{ p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                      <Stack direction="row" alignItems="flex-start" gap={1}>
                        <Box sx={{ flex: 1, minWidth: 0 }}>
                          <Typography sx={{ fontSize: 10, color: colors.textFaint, textTransform: "uppercase", fontWeight: 700 }}>
                            {MITIGATION_PHASES.find(phase => phase.id === step.phase)?.label || step.phase}
                          </Typography>
                          <Typography sx={{ fontSize: 12, fontWeight: 600, mt: 0.3 }}>{step.title}</Typography>
                          <Typography sx={{ fontSize: 11, color: colors.textDim, mt: 0.4 }}>{step.detail}</Typography>
                          {step.technique_ids?.length > 0 && (
                            <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.4 }}>
                              ATT&amp;CK: {step.technique_ids.join(", ")}
                            </Typography>
                          )}
                        </Box>
                        <TextField
                          select
                          size="small"
                          aria-label={`Status for ${step.title}`}
                          value={step.status}
                          onChange={event => updateRecoveryStep(step.id, event.target.value)}
                          disabled={saving || selected.status === "recovered"}
                          sx={{ width: 125, flexShrink: 0 }}
                        >
                          {mitigationStatuses.map(status => <MenuItem key={status.value} value={status.value}>{status.label}</MenuItem>)}
                        </TextField>
                      </Stack>
                    </Box>
                  ))}
                </Stack>
                {selected.status !== "recovered" && (
                  <Button
                    variant="contained"
                    color="success"
                    fullWidth
                    disabled={saving || !(selected.recoveryChecklist || []).every(step => step.status === "done")}
                    onClick={() => setRecoveryConfirmOpen(true)}
                    sx={{ mb: 2 }}
                  >
                    Mark fully recovered
                  </Button>
                )}
              </>
            )}
            <Stack direction="row" gap={1} sx={{ mb: 2.5 }}>
              <TextField
                select
                fullWidth
                size="small"
                label="Available alert"
                value={alertToLink}
                onChange={event => setAlertToLink(event.target.value)}
                disabled={saving}
              >
                {alerts
                  .filter(alert => !alert.caseId && !(selected.alerts || []).some(linked => linked.id === alert.id))
                  .map(alert => (
                    <MenuItem key={alert.id} value={alert.id}>
                      #{alert.id} · {alert.title}
                    </MenuItem>
                  ))}
                {!alerts.filter(alert => !alert.caseId).length && (
                  <MenuItem disabled value="">No unlinked alerts</MenuItem>
                )}
              </TextField>
              <Button
                variant="outlined"
                startIcon={<LinkIcon />}
                disabled={!alertToLink || saving}
                onClick={linkAlert}
                sx={{ flexShrink: 0 }}
              >
                Link
              </Button>
            </Stack>
            <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700, mb: 0.8 }}>EVIDENCE REFERENCES</Typography>
            <Stack gap={0.8} sx={{ mb: 1.2 }}>
              {(selected.evidence || []).map(item => (
                <Box key={item.id} sx={{ p: 1, borderRadius: "6px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                  <Typography component="a" href={item.uri} target="_blank" rel="noreferrer" sx={{ fontSize: 12, color: colors.accent, overflowWrap: "anywhere" }}>{item.title}</Typography>
                  {item.description && <Typography sx={{ fontSize: 11.5, mt: 0.4 }}>{item.description}</Typography>}
                  <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.4 }}>{item.createdBy} · {new Date(item.createdAt).toLocaleString()}</Typography>
                </Box>
              ))}
              {!selected.evidence?.length && <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No evidence references yet.</Typography>}
            </Stack>
            <Stack gap={1} sx={{ mb: 2.5 }}>
              <TextField size="small" label="Evidence title" value={evidenceDraft.title} onChange={event => setEvidenceDraft(prev => ({ ...prev, title: event.target.value }))} />
              <TextField size="small" type="url" label="Evidence URL" value={evidenceDraft.uri} onChange={event => setEvidenceDraft(prev => ({ ...prev, uri: event.target.value }))} />
              <TextField size="small" multiline minRows={2} label="Description (optional)" value={evidenceDraft.description} onChange={event => setEvidenceDraft(prev => ({ ...prev, description: event.target.value }))} />
              <Button variant="outlined" disabled={!evidenceDraft.title.trim() || !evidenceDraft.uri.trim() || saving} onClick={addEvidence}>Add evidence reference</Button>
            </Stack>
            <CaseEvidenceFiles caseId={selected.id} />
          </>
        )}
      </Drawer>

      <Dialog open={createOpen} onClose={() => setCreateOpen(false)} fullWidth maxWidth="xs">
        <DialogTitle>New case</DialogTitle>
        <DialogContent>
          <Stack gap={1.5} sx={{ pt: 1 }}>
            <TextField autoFocus label="Case title" value={draft.title} onChange={event => setDraft(prev => ({ ...prev, title: event.target.value }))} inputProps={{ "aria-label": "Case title" }} />
            <TextField multiline minRows={2} label="Summary" value={draft.summary} onChange={event => setDraft(prev => ({ ...prev, summary: event.target.value }))} />
            <TextField select label="Severity" value={draft.severity} onChange={event => setDraft(prev => ({ ...prev, severity: event.target.value }))}>
              {["low", "medium", "high", "critical"].map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value}</MenuItem>)}
            </TextField>
            <CaseAssigneeField
              label="Assign to"
              value={draft.assignment}
              onChange={assignment => setDraft(prev => ({ ...prev, assignment }))}
              users={assignmentDirectory.users}
              teams={assignmentDirectory.teams}
              currentUserSub={identity.sub}
              disabled={assignmentDirectoryLoading || Boolean(assignmentDirectoryError)}
            />
          </Stack>
        </DialogContent>
        <DialogActions sx={{ p: 2 }}>
          <Button onClick={() => setCreateOpen(false)}>Cancel</Button>
          <Button variant="contained" disabled={!draft.title.trim() || saving || assignmentDirectoryLoading || Boolean(assignmentDirectoryError)} onClick={createCase}>Create case</Button>
        </DialogActions>
      </Dialog>
      <Dialog open={recoveryConfirmOpen} onClose={() => !saving && setRecoveryConfirmOpen(false)} fullWidth maxWidth="xs">
        <DialogTitle>Confirm full recovery</DialogTitle>
        <DialogContent>
          <Typography sx={{ fontSize: 13 }}>
            This will mark {selected?.id} as fully recovered after your confirmation. No mitigation or containment actions will be executed. Confirm that every checklist item is complete and the affected systems have been verified.
          </Typography>
          <Typography sx={{ mt: 1.2, fontSize: 12, color: colors.textDim }}>
            Complete the post-incident outcome and resolution in the case details before confirming recovery.
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setRecoveryConfirmOpen(false)} disabled={saving}>Cancel</Button>
          <Button
            onClick={confirmCaseRecovered}
            variant="contained"
            color="success"
            disabled={saving || !hasRequiredCaseClosureReview(closureDraft)}
          >
            Confirm fully recovered
          </Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}
