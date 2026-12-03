import { useCallback, useEffect, useState } from "react";
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Grid,
  MenuItem,
  Stack,
  TextField,
  Typography
} from "@mui/material";
import FileDownloadIcon from "@mui/icons-material/FileDownloadRounded";
import ExpandMoreIcon from "@mui/icons-material/ExpandMoreRounded";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import { api } from "../api/client.js";
import Panel from "./Panel.jsx";
import { colors } from "../theme.js";
import { formatCaseDuration } from "../lib/caseSla.js";

const REGRESSION_PAGE_SIZE = 10;
const MAX_SAVED_PRESETS = 20;

function dateBoundary(value, isEnd) {
  if (!value) return undefined;
  return new Date(`${value}T${isEnd ? "23:59:59.999" : "00:00:00"}`).toISOString();
}

function percentage(value) {
  return Number.isFinite(value) ? `${(value * 100).toFixed(1)}%` : "—";
}

function percentagePointDelta(value) {
  if (!Number.isFinite(value)) return "—";
  const points = value * 100;
  return `${points > 0 ? "+" : ""}${points.toFixed(1)} pp`;
}

function coverageDelta(before, after) {
  if (!Number.isFinite(before) || !Number.isFinite(after)) return "—";
  return percentagePointDelta(after - before);
}

function metricValue(metrics, name) {
  const values = (metrics || []).map(item => item.metrics?.[name]?.delta)
    .filter(Number.isFinite);
  if (!values.length) return null;
  return values.reduce((total, value) => total + value, 0) / values.length;
}

function targetCoverageLabel(coverage) {
  if (!coverage) return "No linked targets";
  return `${coverage.qualified_targets}/${coverage.target_count} targets met sample thresholds (${percentage(coverage.percentage)})`;
}

function regressionEventLabel(regression) {
  if (regression.metric === "unavailable") {
    return `Sample evidence unavailable: ${regression.reason}`;
  }
  const change = Number.isFinite(regression.change_percentage_points)
    ? `${regression.change_percentage_points > 0 ? "+" : ""}${regression.change_percentage_points.toFixed(1)} pp`
    : "regressed";
  const comparison = Number.isFinite(regression.baseline) && Number.isFinite(regression.follow_up)
    ? ` (${percentage(regression.baseline)} → ${percentage(regression.follow_up)})`
    : "";
  const limit = Number.isFinite(regression.limit_percentage_points)
    ? ` · limit ${regression.limit_percentage_points.toFixed(1)} pp`
    : "";
  return `${regression.dimension} ${regression.identifier} · ${regression.metric} ${change}${comparison}${limit}`;
}

function RegressionEvent({ event }) {
  const outcome = {
    blocked: { label: "Awaiting revalidation", color: "warning" },
    remediated: { label: "Revalidated clean", color: "success" },
    overridden: { label: "Admin override", color: "warning" }
  }[event.outcome] || { label: event.outcome, color: "default" };
  const blockedAt = new Date(event.blocked_at);

  return (
    <Accordion
      disableGutters
      elevation={0}
      sx={{ bgcolor: "transparent", borderBottom: `1px solid ${colors.border}` }}
    >
      <AccordionSummary expandIcon={<ExpandMoreIcon />}>
        <Stack
          direction={{ xs: "column", md: "row" }}
          justifyContent="space-between"
          alignItems={{ xs: "flex-start", md: "center" }}
          gap={0.6}
          sx={{ width: "100%", pr: 1 }}
        >
          <Box>
            <Typography sx={{ fontSize: 12, fontWeight: 800 }}>
              {event.case_identifier} · {event.case_title}
            </Typography>
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
              Blocked {Number.isNaN(blockedAt.getTime()) ? "at an unknown time" : blockedAt.toLocaleString()}
              {event.owner_username ? ` · owner ${event.owner_username}` : ""}
              {event.due_at ? ` · due ${new Date(event.due_at).toLocaleString()}` : ""}
            </Typography>
          </Box>
          <Chip size="small" color={outcome.color} variant="outlined" label={outcome.label} />
        </Stack>
      </AccordionSummary>
      <AccordionDetails sx={{ pt: 0 }}>
        <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
          Baseline #{event.baseline_run_id} {event.baseline_run?.run_name || "unavailable"}
          {" → "}failed run #{event.failed_run_id} {event.failed_run?.run_name || "unavailable"}
          {event.failed_run
            ? ` · ${event.failed_run.dataset_name} (${event.failed_run.dataset_kind})`
            : ""}
        </Typography>
        <Stack direction="row" gap={0.5} flexWrap="wrap" sx={{ mt: 0.6 }}>
          {event.regressions.map((regression, index) => (
            <Chip
              key={`${regression.dimension}-${regression.identifier}-${regression.metric}-${index}`}
              size="small"
              color="warning"
              variant="outlined"
              label={regressionEventLabel(regression)}
            />
          ))}
        </Stack>
        {event.outcome === "remediated" && (
          <Alert severity="success" sx={{ mt: 0.7 }}>
            Clean revalidation {event.resolution_run?.id ? `#${event.resolution_run.id}` : ""}
            {event.resolution_seconds != null
              ? ` completed in ${formatCaseDuration(event.resolution_seconds * 1000)}`
              : " passed the regression gate."}
            {event.resolution_at ? ` at ${new Date(event.resolution_at).toLocaleString()}.` : "."}
          </Alert>
        )}
        {event.outcome === "overridden" && (
          <Alert severity="warning" sx={{ mt: 0.7 }}>
            Administrator override{event.resolution_actor ? ` by ${event.resolution_actor}` : ""}
            {event.override_reason ? `: ${event.override_reason}` : ""}
            {event.resolution_at ? ` · ${new Date(event.resolution_at).toLocaleString()}` : ""}
          </Alert>
        )}
        {event.outcome === "blocked" && (
          <Alert severity="warning" sx={{ mt: 0.7 }}>
            Action status: {event.current_action_status?.replaceAll("_", " ") || "blocked"}.
            {" "}Submit a passing verified run after remediation.
          </Alert>
        )}
        <Stack direction="row" gap={1.2} flexWrap="wrap" sx={{ mt: 0.7, fontSize: 10.5 }}>
          {event.case_identifier && (
            <a href={`/cases?case=${encodeURIComponent(event.case_identifier)}`} style={{ color: "inherit" }}>
              Open case
            </a>
          )}
          {[event.baseline_run, event.failed_run, event.resolution_run]
            .filter(Boolean)
            .map(run => (
              <a key={`${event.audit_id}-run-${run.id}`} href={`/validation?run=${run.id}`} style={{ color: "inherit" }}>
                Open evaluation #{run.id}
              </a>
            ))}
        </Stack>
      </AccordionDetails>
    </Accordion>
  );
}

function ActionComparison({ action }) {
  const baseline = action.baseline_run;
  const followUp = action.follow_up_run;
  const coverageBefore = action.target_metric_coverage_before;
  const coverageAfter = action.target_metric_coverage_after;

  return (
    <Accordion
      disableGutters
      elevation={0}
      sx={{ bgcolor: "transparent", borderBottom: `1px solid ${colors.border}` }}
    >
      <AccordionSummary expandIcon={<ExpandMoreIcon />}>
        <Stack
          direction={{ xs: "column", md: "row" }}
          justifyContent="space-between"
          alignItems={{ xs: "flex-start", md: "center" }}
          gap={0.6}
          sx={{ width: "100%", pr: 1 }}
        >
          <Box>
            <Typography sx={{ fontSize: 12, fontWeight: 800 }}>
              {action.case_identifier} · {action.case_title}
            </Typography>
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
              {action.disposition.replaceAll("_", " ")} · completed {new Date(action.completed_at).toLocaleString()}
            </Typography>
          </Box>
          <Stack direction="row" gap={0.6} flexWrap="wrap">
            <Chip
              size="small"
              variant="outlined"
              label={`Time ${formatCaseDuration(action.completion_seconds * 1000)}`}
            />
            <Chip
              size="small"
              color={action.subsequent_confirmed_incidents.length ? "warning" : "default"}
              variant="outlined"
              label={`${action.subsequent_confirmed_incidents.length} subsequent linked incidents`}
            />
          </Stack>
        </Stack>
      </AccordionSummary>
      <AccordionDetails sx={{ pt: 0 }}>
        <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
          Baseline #{baseline?.id} {baseline?.run_name || "unavailable"} → verified follow-up
          {" "}#{followUp?.id} {followUp?.run_name || "unavailable"}
          {baseline && followUp
            ? ` · ${baseline.dataset_name} (${baseline.dataset_kind}) · test status ${baseline.validation_status || "unknown"} → ${followUp.validation_status || "unknown"}`
            : ""}
        </Typography>
        <Grid container spacing={1} sx={{ mt: 0.3 }}>
          <Grid item xs={12} sm={6}>
            <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.textFaint }}>
              TARGET TEST COVERAGE
            </Typography>
            <Typography sx={{ fontSize: 11, color: colors.textDim }}>
              Before: {targetCoverageLabel(coverageBefore)}
            </Typography>
            <Typography sx={{ fontSize: 11, color: colors.textDim }}>
              After: {targetCoverageLabel(coverageAfter)}
            </Typography>
            <Typography sx={{ fontSize: 11, color: colors.textDim }}>
              Sample-qualified target coverage change: {coverageDelta(
                coverageBefore?.percentage,
                coverageAfter?.percentage
              )}
            </Typography>
            {action.verified_technique_coverage_before !== null && (
              <Typography sx={{ fontSize: 11, color: colors.textDim }}>
                Admin-verified technique coverage: {percentage(action.verified_technique_coverage_before)}
                {" → "}{percentage(action.verified_technique_coverage_after)}
                {" ("}{coverageDelta(
                  action.verified_technique_coverage_before,
                  action.verified_technique_coverage_after
                )}{")"}
              </Typography>
            )}
          </Grid>
          <Grid item xs={12} sm={6}>
            <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.textFaint }}>
              MEAN METRIC CHANGE
            </Typography>
            <Stack direction="row" gap={0.6} flexWrap="wrap" sx={{ mt: 0.3 }}>
              {["precision", "recall", "detection_rate", "false_positive_rate"].map(name => (
                <Chip
                  key={name}
                  size="small"
                  variant="outlined"
                  label={`${name.replaceAll("_", " ")} ${percentagePointDelta(metricValue(action.target_metrics, name))}`}
                />
              ))}
            </Stack>
          </Grid>
        </Grid>
        {action.target_metrics.length > 0 ? (
          <Stack gap={0.5} sx={{ mt: 1 }}>
            {action.target_metrics.map(target => (
              <Box
                key={`${target.dimension}:${target.identifier}`}
                sx={{ p: 0.7, borderRadius: "6px", bgcolor: colors.bgSoft }}
              >
                <Typography sx={{ fontSize: 10.5, fontWeight: 700 }}>
                  {target.dimension} {target.identifier}
                </Typography>
                <Stack direction="row" gap={0.5} flexWrap="wrap" sx={{ mt: 0.3 }}>
                  {Object.entries(target.metrics).map(([name, values]) => (
                    <Chip
                      key={name}
                      size="small"
                      variant="outlined"
                      label={`${name.replaceAll("_", " ")} ${percentagePointDelta(values.delta)} (${percentage(values.before)} → ${percentage(values.after)})`}
                    />
                  ))}
                  <Chip
                    size="small"
                    color={target.follow_up_sample_thresholds_met ? "success" : "default"}
                    label={target.follow_up_sample_thresholds_met
                      ? "follow-up sample threshold met"
                      : "follow-up sample threshold not met"}
                  />
                </Stack>
              </Box>
            ))}
          </Stack>
        ) : (
          <Alert severity="warning" sx={{ mt: 0.8 }}>
            No linked rule or technique has comparable metrics in both runs.
          </Alert>
        )}
        {action.subsequent_confirmed_incidents.length > 0 && (
          <Box sx={{ mt: 0.8 }}>
            <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.warn }}>
              SUBSEQUENT CONFIRMED CASES WITH SHARED TARGETS
            </Typography>
            {action.subsequent_confirmed_incidents.map(incident => (
              <Typography key={incident.case_identifier} sx={{ fontSize: 10.5, color: colors.textDim }}>
                {incident.case_identifier}
                {incident.shared_rule_ids.length ? ` · rules ${incident.shared_rule_ids.join(", ")}` : ""}
                {incident.shared_technique_ids.length ? ` · techniques ${incident.shared_technique_ids.join(", ")}` : ""}
              </Typography>
            ))}
          </Box>
        )}
      </AccordionDetails>
    </Accordion>
  );
}

export default function CaseDetectionEffectivenessPanel() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState("");
  const [startDateDraft, setStartDateDraft] = useState("");
  const [endDateDraft, setEndDateDraft] = useState("");
  const [targetDraft, setTargetDraft] = useState("");
  const [outcomeDraft, setOutcomeDraft] = useState("");
  const [savedPresets, setSavedPresets] = useState([]);
  const [teamGroups, setTeamGroups] = useState([]);
  const [canManageShared, setCanManageShared] = useState(false);
  const [presetBusy, setPresetBusy] = useState(true);
  const [selectedPresetId, setSelectedPresetId] = useState("");
  const [saveDialogOpen, setSaveDialogOpen] = useState(false);
  const [presetNameDraft, setPresetNameDraft] = useState("");
  const [presetScopeDraft, setPresetScopeDraft] = useState("personal");
  const [presetTeamDraft, setPresetTeamDraft] = useState("");
  const [presetEditingId, setPresetEditingId] = useState("");
  const [presetError, setPresetError] = useState("");
  const [filters, setFilters] = useState({
    startDate: "",
    endDate: "",
    target: "",
    outcome: ""
  });
  const [offset, setOffset] = useState(0);

  useEffect(() => {
    let cancelled = false;
    async function loadPresets() {
      try {
        const result = await api.regressionFilterPresets();
        if (!cancelled) {
          setSavedPresets(result.presets);
          setTeamGroups(result.teamGroups || []);
          setCanManageShared(Boolean(result.canManageShared));
        }
      } catch (loadError) {
        if (!cancelled) {
          setPresetError(loadError instanceof Error
            ? `Could not load saved filters: ${loadError.message}`
            : "Could not load saved filters.");
        }
      } finally {
        if (!cancelled) setPresetBusy(false);
      }
    }
    loadPresets();
    return () => {
      cancelled = true;
    };
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setData(await api.caseDetectionActionEffectiveness({
        start_at: dateBoundary(filters.startDate, false),
        end_at: dateBoundary(filters.endDate, true),
        target: filters.target.trim(),
        outcome: filters.outcome,
        offset,
        limit: REGRESSION_PAGE_SIZE
      }));
    } catch (loadError) {
      setError(loadError instanceof Error
        ? loadError.message
        : "Could not load detection-improvement effectiveness.");
    } finally {
      setLoading(false);
    }
  }, [filters, offset]);

  const exportHistory = useCallback(async () => {
    setExporting(true);
    setError("");
    try {
      const file = await api.exportCaseDetectionActionEffectiveness({
        start_at: dateBoundary(filters.startDate, false),
        end_at: dateBoundary(filters.endDate, true),
        target: filters.target.trim(),
        outcome: filters.outcome
      });
      const url = URL.createObjectURL(file);
      const link = document.createElement("a");
      link.href = url;
      link.download = `regression-history-${new Date().toISOString().slice(0, 10)}.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 0);
    } catch (exportError) {
      setError(exportError instanceof Error
        ? exportError.message
        : "Could not export regression history.");
    } finally {
      setExporting(false);
    }
  }, [filters]);

  function applySavedPreset() {
    const preset = savedPresets.find(item => item.id === selectedPresetId);
    if (!preset) return;
    setStartDateDraft(preset.filters.startDate);
    setEndDateDraft(preset.filters.endDate);
    setTargetDraft(preset.filters.target);
    setOutcomeDraft(preset.filters.outcome);
    setFilters({ ...preset.filters });
    setOffset(0);
    setPresetError("");
  }

  async function saveCurrentPreset() {
    const name = presetNameDraft.trim();
    const team = presetScopeDraft === "team" ? presetTeamDraft : null;
    if (!name) {
      setPresetError("Enter a name for this saved filter.");
      return;
    }
    if (name.length > 50) {
      setPresetError("Saved filter names must be 50 characters or fewer.");
      return;
    }
    if (presetScopeDraft === "team" && !team) {
      setPresetError("Select a Keycloak group for this team preset.");
      return;
    }
    const presetsInScope = savedPresets.filter(preset => (
      preset.scope === presetScopeDraft
      && (presetScopeDraft === "personal" || preset.team === team)
    ));
    if (presetsInScope.some(preset => preset.name.toLowerCase() === name.toLowerCase())) {
      setPresetError("A saved filter with that name already exists.");
      return;
    }
    if (presetsInScope.length >= MAX_SAVED_PRESETS) {
      setPresetError(`You can save up to ${MAX_SAVED_PRESETS} presets in this scope.`);
      return;
    }
    setPresetBusy(true);
    setPresetError("");
    try {
      const preset = presetEditingId
        ? await api.updateRegressionFilterPreset(presetEditingId, {
            name,
            filters: { ...filters }
          })
        : await api.createRegressionFilterPreset({
            name,
            filters: { ...filters },
            scope: presetScopeDraft,
            team
          });
      setSavedPresets(current => presetEditingId
        ? current.map(item => item.id === presetEditingId ? preset : item)
        : [...current, preset]);
      setSelectedPresetId(preset.id);
      setPresetNameDraft("");
      setPresetEditingId("");
      setSaveDialogOpen(false);
    } catch (saveError) {
      setPresetError(saveError instanceof Error
        ? `Could not save filter preset: ${saveError.message}`
        : "Could not save filter preset.");
    } finally {
      setPresetBusy(false);
    }
  }

  async function copySelectedPresetToPersonal() {
    const preset = savedPresets.find(item => item.id === selectedPresetId);
    if (!preset) return;
    const baseName = preset.scope === "team"
      ? `${preset.name} personal`
      : `${preset.name} copy`;
    let name = baseName.slice(0, 50);
    let suffix = 2;
    while (savedPresets.some(item =>
      item.scope === "personal"
      && item.name.toLowerCase() === name.toLowerCase()
    )) {
      name = `${baseName.slice(0, 42)} ${suffix}`.slice(0, 50);
      suffix += 1;
    }
    setPresetBusy(true);
    setPresetError("");
    try {
      const copied = await api.createRegressionFilterPreset({
        name,
        filters: { ...preset.filters },
        scope: "personal",
        team: null
      });
      setSavedPresets(current => [...current, copied]);
      setSelectedPresetId(copied.id);
    } catch (copyError) {
      setPresetError(copyError instanceof Error
        ? `Could not copy filter preset: ${copyError.message}`
        : "Could not copy filter preset.");
    } finally {
      setPresetBusy(false);
    }
  }

  async function deleteSelectedPreset() {
    if (!selectedPresetId) return;
    const presetId = selectedPresetId;
    setPresetBusy(true);
    setPresetError("");
    try {
      await api.deleteRegressionFilterPreset(presetId);
      setSavedPresets(current => current.filter(preset => preset.id !== presetId));
      setSelectedPresetId("");
    } catch (deleteError) {
      setPresetError(deleteError instanceof Error
        ? `Could not delete filter preset: ${deleteError.message}`
        : "Could not delete filter preset.");
    } finally {
      setPresetBusy(false);
    }
  }

  useEffect(() => {
    load();
  }, [load]);

  const meanDeltas = data?.mean_metric_deltas || {};
  const regressionPolicy = data?.regression_policy || {};
  const regressionRemediation = data?.regression_remediation || {};
  const repeatFailureTargets = regressionRemediation.repeat_failure_targets || [];
  const recentRegressionEvents = regressionRemediation.recent_events || [];
  const totalRegressionEvents = regressionRemediation.total_events ?? recentRegressionEvents.length;
  const personalPresetCount = savedPresets.filter(preset => preset.scope === "personal").length;
  const selectedPreset = savedPresets.find(preset => preset.id === selectedPresetId);
  const hasAvailableTeamPresetSlot = canManageShared && teamGroups.some(team => (
    savedPresets.filter(preset => preset.scope === "team" && preset.team === team).length
      < MAX_SAVED_PRESETS
  ));
  const canSavePreset = personalPresetCount < MAX_SAVED_PRESETS || hasAvailableTeamPresetSlot;
  const invalidDateRange = Boolean(startDateDraft && endDateDraft && startDateDraft > endDateDraft);
  const hasAppliedFilters = Boolean(
    filters.startDate || filters.endDate || filters.target || filters.outcome
  );
  const filtersDirty = startDateDraft !== filters.startDate
    || endDateDraft !== filters.endDate
    || targetDraft.trim() !== filters.target
    || outcomeDraft !== filters.outcome;

  return (
    <Panel
      source="live"
      title="Detection Improvement Effectiveness"
      meta={`${data?.completed_actions ?? 0} completed actions`}
      sx={{ mb: 2.5 }}
      action={(
        <Button
          size="small"
          onClick={load}
          disabled={loading}
          startIcon={loading ? <CircularProgress size={14} /> : <RefreshIcon />}
        >
          Refresh
        </Button>
      )}
    >
      {error && <Alert severity="error" sx={{ mb: 1.2 }}>{error}</Alert>}
      {loading && !data ? (
        <Stack direction="row" alignItems="center" gap={1}>
          <CircularProgress size={18} />
          <Typography sx={{ fontSize: 12, color: colors.textFaint }}>
            Loading action effectiveness…
          </Typography>
        </Stack>
      ) : data ? (
        <>
          <Grid container spacing={1.2} sx={{ mb: 1.2 }}>
            <Grid item xs={6} md={2.4}>
              <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.textFaint }}>COMPLETED</Typography>
              <Typography sx={{ fontSize: 20, fontWeight: 800 }}>{data.completed_actions}</Typography>
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{data.active_actions} active actions</Typography>
            </Grid>
            <Grid item xs={6} md={2.4}>
              <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.textFaint }}>OVERDUE</Typography>
              <Typography sx={{ fontSize: 20, fontWeight: 800, color: data.overdue_actions ? colors.crit : colors.ok }}>
                {data.overdue_actions}
              </Typography>
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>active actions past due</Typography>
            </Grid>
            <Grid item xs={6} md={2.4}>
              <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.textFaint }}>MEAN COMPLETION TIME</Typography>
              <Typography sx={{ fontSize: 20, fontWeight: 800 }}>
                {data.mean_completion_seconds === null
                  ? "—"
                  : formatCaseDuration(data.mean_completion_seconds * 1000)}
              </Typography>
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>from assignment creation</Typography>
            </Grid>
            <Grid item xs={6} md={2.4}>
              <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.textFaint }}>PAIRED EVALUATIONS</Typography>
              <Typography sx={{ fontSize: 20, fontWeight: 800 }}>{data.paired_actions}</Typography>
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>comparable baseline/follow-up</Typography>
            </Grid>
            <Grid item xs={6} md={2.4}>
              <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.textFaint }}>REPEAT CASE REFERENCES</Typography>
              <Typography sx={{ fontSize: 20, fontWeight: 800, color: data.repeat_incident_references ? colors.warn : colors.ok }}>
                {data.repeat_incident_references}
              </Typography>
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>shared rules or techniques</Typography>
            </Grid>
          </Grid>
          <Typography sx={{ mb: 0.6, fontSize: 10, fontWeight: 800, letterSpacing: ".06em", color: colors.textFaint }}>
            REGRESSION REMEDIATION
          </Typography>
          <Stack
            direction={{ xs: "column", md: "row" }}
            gap={0.8}
            alignItems={{ md: "center" }}
            sx={{ mb: 1 }}
          >
            <TextField
              size="small"
              type="date"
              label="From"
              value={startDateDraft}
              onChange={event => setStartDateDraft(event.target.value)}
              InputLabelProps={{ shrink: true }}
              inputProps={{ "aria-label": "Regression history start date" }}
            />
            <TextField
              size="small"
              type="date"
              label="To"
              value={endDateDraft}
              onChange={event => setEndDateDraft(event.target.value)}
              InputLabelProps={{ shrink: true }}
              inputProps={{ "aria-label": "Regression history end date" }}
            />
            <TextField
              size="small"
              label="Rule or technique"
              placeholder="e.g. 1001 or T1059.001"
              value={targetDraft}
              onChange={event => setTargetDraft(event.target.value)}
              inputProps={{ "aria-label": "Filter by rule or technique" }}
              sx={{ minWidth: { md: 230 }, flex: 1 }}
            />
            <TextField
              select
              size="small"
              label="Outcome"
              value={outcomeDraft}
              onChange={event => setOutcomeDraft(event.target.value)}
              inputProps={{ "aria-label": "Filter by regression outcome" }}
              sx={{ minWidth: { md: 185 } }}
            >
              <MenuItem value="">All outcomes</MenuItem>
              <MenuItem value="blocked">Awaiting revalidation</MenuItem>
              <MenuItem value="remediated">Revalidated clean</MenuItem>
              <MenuItem value="overridden">Admin override</MenuItem>
            </TextField>
            <Button
              size="small"
              variant="contained"
              disabled={loading || invalidDateRange}
              onClick={() => {
                setOffset(0);
                setSelectedPresetId("");
                setFilters({
                  startDate: startDateDraft,
                  endDate: endDateDraft,
                  target: targetDraft.trim(),
                  outcome: outcomeDraft
                });
              }}
            >
              Apply
            </Button>
            <Button
              size="small"
              disabled={loading}
              onClick={() => {
                setStartDateDraft("");
                setEndDateDraft("");
                setTargetDraft("");
                setOutcomeDraft("");
                setSelectedPresetId("");
                setOffset(0);
                setFilters({
                  startDate: "",
                  endDate: "",
                  target: "",
                  outcome: ""
                });
              }}
            >
              Clear
            </Button>
            <Button
              size="small"
              disabled={loading || exporting || filtersDirty}
              onClick={exportHistory}
              title={filtersDirty
                ? "Apply edited filters before exporting."
                : "Exports all matching events, not just this page."}
              startIcon={exporting
                ? <CircularProgress size={14} />
                : <FileDownloadIcon />}
            >
              Export CSV
            </Button>
          </Stack>
          <Stack
            direction={{ xs: "column", md: "row" }}
            gap={0.8}
            alignItems={{ md: "center" }}
            sx={{ mb: 1 }}
          >
            <TextField
              select
              size="small"
              label="Saved filters"
              value={selectedPresetId}
              disabled={presetBusy || !savedPresets.length}
              onChange={event => setSelectedPresetId(event.target.value)}
              inputProps={{ "aria-label": "Select a saved regression filter" }}
              sx={{ minWidth: { md: 230 }, flex: 1 }}
            >
              <MenuItem value="">Select a saved filter</MenuItem>
              {savedPresets.map(preset => (
                <MenuItem key={preset.id} value={preset.id}>
                  {preset.scope === "team"
                    ? `${preset.team} · ${preset.name}`
                    : `Personal · ${preset.name}`}
                </MenuItem>
              ))}
            </TextField>
            <Button
              size="small"
              disabled={!selectedPresetId || loading || presetBusy}
              onClick={applySavedPreset}
            >
              Apply saved
            </Button>
            <Button
              size="small"
              disabled={loading || presetBusy || filtersDirty || !canSavePreset}
              onClick={() => {
                setPresetNameDraft("");
                setPresetError("");
                setPresetEditingId("");
                setPresetScopeDraft(
                  personalPresetCount < MAX_SAVED_PRESETS ? "personal" : "team"
                );
                setPresetTeamDraft(teamGroups[0] || "");
                setSaveDialogOpen(true);
              }}
            >
              Save current
            </Button>
            {selectedPreset?.scope === "team" && (
              <Button
                size="small"
                disabled={!selectedPresetId || loading || presetBusy}
                onClick={copySelectedPresetToPersonal}
              >
                Copy personal
              </Button>
            )}
            {selectedPreset?.scope === "team" && selectedPreset.canManage && (
              <Button
                size="small"
                disabled={!selectedPresetId || loading || presetBusy || filtersDirty}
                onClick={() => {
                  setPresetNameDraft(selectedPreset.name);
                  setPresetScopeDraft("team");
                  setPresetTeamDraft(selectedPreset.team);
                  setPresetEditingId(selectedPreset.id);
                  setStartDateDraft(selectedPreset.filters.startDate);
                  setEndDateDraft(selectedPreset.filters.endDate);
                  setTargetDraft(selectedPreset.filters.target);
                  setOutcomeDraft(selectedPreset.filters.outcome);
                  setPresetError("");
                  setSaveDialogOpen(true);
                }}
              >
                Edit shared
              </Button>
            )}
            <Button
              size="small"
              disabled={!selectedPresetId || loading || presetBusy || !selectedPreset?.canManage}
              onClick={deleteSelectedPreset}
            >
              Delete
            </Button>
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
              Personal {personalPresetCount}/{MAX_SAVED_PRESETS} · {teamGroups.length} Keycloak groups
            </Typography>
          </Stack>
          {presetError && !saveDialogOpen && (
            <Alert severity="error" sx={{ mb: 1 }}>{presetError}</Alert>
          )}
          {canManageShared && !teamGroups.length && (
            <Alert severity="info" sx={{ mb: 1 }}>
              Team presets require Keycloak group paths in the access token&apos;s groups claim.
            </Alert>
          )}
          {invalidDateRange && (
            <Alert severity="warning" sx={{ mb: 1 }}>
              The start date must be on or before the end date.
            </Alert>
          )}
          <Grid container spacing={1.2} sx={{ mb: 1.2 }}>
            <Grid item xs={6} md={3}>
              <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.textFaint }}>BLOCKED NOW</Typography>
              <Typography sx={{ fontSize: 20, fontWeight: 800, color: regressionRemediation.blocked_actions ? colors.warn : colors.ok }}>
                {regressionRemediation.blocked_actions ?? 0}
              </Typography>
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>assigned actions awaiting revalidation</Typography>
            </Grid>
            <Grid item xs={6} md={3}>
              <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.textFaint }}>REGRESSION BLOCKS</Typography>
              <Typography sx={{ fontSize: 20, fontWeight: 800 }}>{regressionRemediation.block_events ?? 0}</Typography>
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>gate failures recorded</Typography>
            </Grid>
            <Grid item xs={6} md={3}>
              <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.textFaint }}>MEAN TIME TO PASS</Typography>
              <Typography sx={{ fontSize: 20, fontWeight: 800 }}>
                {regressionRemediation.mean_resolution_seconds == null
                  ? "—"
                  : formatCaseDuration(regressionRemediation.mean_resolution_seconds * 1000)}
              </Typography>
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
                {regressionRemediation.resolved_count ?? 0} clean revalidations
              </Typography>
            </Grid>
            <Grid item xs={6} md={3}>
              <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.textFaint }}>REPEAT TARGETS</Typography>
              <Typography sx={{ fontSize: 20, fontWeight: 800, color: repeatFailureTargets.length ? colors.warn : colors.ok }}>
                {repeatFailureTargets.length}
              </Typography>
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>rules or techniques blocked more than once</Typography>
            </Grid>
          </Grid>
          {repeatFailureTargets.length > 0 ? (
            <Stack gap={0.4} sx={{ mb: 1 }}>
              <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.textFaint }}>
                REPEATED REGRESSION TARGETS
              </Typography>
              <Stack direction="row" gap={0.6} flexWrap="wrap">
                {repeatFailureTargets.map(target => (
                  <Chip
                    key={`${target.dimension}:${target.identifier}`}
                    size="small"
                    color="warning"
                    variant="outlined"
                    label={`${target.dimension} ${target.identifier} · ${target.failure_count} blocks`}
                  />
                ))}
              </Stack>
            </Stack>
          ) : (
            <Typography sx={{ mb: 1, fontSize: 10.5, color: colors.textFaint }}>
              No rule or technique has repeated regression blocks.
            </Typography>
          )}
          <Typography sx={{ mb: 0.4, fontSize: 10, fontWeight: 800, letterSpacing: ".06em", color: colors.textFaint }}>
            REGRESSION HISTORY · {totalRegressionEvents}
          </Typography>
          {recentRegressionEvents.length ? (
            <Box sx={{ mb: 1 }}>
              {recentRegressionEvents.map(event => (
                <RegressionEvent key={event.audit_id} event={event} />
              ))}
            </Box>
          ) : (
            <Typography sx={{ mb: 1, fontSize: 10.5, color: colors.textFaint }}>
              {hasAppliedFilters
                ? "No regression events match these filters."
                : "No regression events have been recorded."}
            </Typography>
          )}
          <Stack
            direction="row"
            justifyContent="flex-end"
            alignItems="center"
            gap={0.8}
            sx={{ mb: 1 }}
          >
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
              {totalRegressionEvents
                ? `${offset + 1}–${Math.min(offset + recentRegressionEvents.length, totalRegressionEvents)} of ${totalRegressionEvents}`
                : "0 events"}
            </Typography>
            <Button
              size="small"
              disabled={loading || offset === 0}
              onClick={() => setOffset(Math.max(0, offset - REGRESSION_PAGE_SIZE))}
            >
              Previous
            </Button>
            <Button
              size="small"
              disabled={loading || !regressionRemediation.has_more}
              onClick={() => setOffset(offset + REGRESSION_PAGE_SIZE)}
            >
              Next
            </Button>
          </Stack>
          <Stack direction="row" gap={0.6} flexWrap="wrap" sx={{ mb: 1 }}>
            {["precision", "recall", "detection_rate", "false_positive_rate"].map(name => (
              <Chip
                key={name}
                size="small"
                variant="outlined"
                label={`Mean ${name.replaceAll("_", " ")} Δ ${percentagePointDelta(meanDeltas[name])}`}
              />
            ))}
          </Stack>
          <Alert severity="info" sx={{ mb: 0.8 }}>{data.interpretation_note}</Alert>
          <Alert severity="warning" sx={{ mb: 0.8 }}>
            Completion is blocked for precision/recall drops over
            {" "}{regressionPolicy.max_precision_recall_drop_percentage_points ?? 5} percentage points,
            false-positive-rate increases over
            {" "}{regressionPolicy.max_false_positive_rate_increase_percentage_points ?? 2} points,
            or when no matched metrics meet sample thresholds.
            Admin overrides require a documented reason.
          </Alert>
          {data.recent_completed_actions.length ? (
            <Box>
              {data.recent_completed_actions.map(action => (
                <ActionComparison key={action.feedback_id} action={action} />
              ))}
            </Box>
          ) : (
            <Typography sx={{ fontSize: 12, color: colors.textFaint }}>
              No completed detection-improvement actions yet. A comparable baseline and verified follow-up are required for completion.
            </Typography>
          )}
          <Dialog
            open={saveDialogOpen}
            onClose={() => {
              if (!presetBusy) setSaveDialogOpen(false);
            }}
            fullWidth
            maxWidth="xs"
          >
            <DialogTitle>Save regression filters</DialogTitle>
            <DialogContent>
              {presetError && <Alert severity="error" sx={{ mb: 1 }}>{presetError}</Alert>}
              {canManageShared && teamGroups.length > 0 && !presetEditingId && (
                <>
                  <TextField
                    select
                    fullWidth
                    margin="dense"
                    label="Preset scope"
                    value={presetScopeDraft}
                    onChange={event => setPresetScopeDraft(event.target.value)}
                  >
                    <MenuItem value="personal">Personal — only you</MenuItem>
                    <MenuItem value="team">Team-shared</MenuItem>
                  </TextField>
                  {presetScopeDraft === "team" && (
                    <TextField
                      select
                      fullWidth
                      margin="dense"
                      label="Keycloak group"
                      value={presetTeamDraft}
                      onChange={event => setPresetTeamDraft(event.target.value)}
                    >
                      {teamGroups.map(team => (
                        <MenuItem key={team} value={team}>{team}</MenuItem>
                      ))}
                    </TextField>
                  )}
                  {presetScopeDraft === "team" && (
                    <Typography sx={{ mt: 0.5, fontSize: 11, color: colors.textFaint }}>
                      Group members can apply this preset; only admins can delete it.
                    </Typography>
                  )}
                </>
              )}
              <TextField
                autoFocus
                fullWidth
                margin="dense"
                label="Preset name"
                value={presetNameDraft}
                onChange={event => setPresetNameDraft(event.target.value)}
                inputProps={{ maxLength: 50, "aria-label": "Saved filter preset name" }}
                onKeyDown={event => {
                  if (event.key === "Enter" && presetNameDraft.trim()) saveCurrentPreset();
                }}
              />
            </DialogContent>
            <DialogActions>
              <Button disabled={presetBusy} onClick={() => setSaveDialogOpen(false)}>Cancel</Button>
              <Button
                variant="contained"
                disabled={!presetNameDraft.trim() || presetBusy}
                onClick={saveCurrentPreset}
              >
                Save preset
              </Button>
            </DialogActions>
          </Dialog>
        </>
      ) : null}
    </Panel>
  );
}
