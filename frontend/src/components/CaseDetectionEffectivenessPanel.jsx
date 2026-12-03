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
  Grid,
  Stack,
  Typography
} from "@mui/material";
import ExpandMoreIcon from "@mui/icons-material/ExpandMoreRounded";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import { api } from "../api/client.js";
import Panel from "./Panel.jsx";
import { colors } from "../theme.js";
import { formatCaseDuration } from "../lib/caseSla.js";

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
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setData(await api.caseDetectionActionEffectiveness());
    } catch (loadError) {
      setError(loadError instanceof Error
        ? loadError.message
        : "Could not load detection-improvement effectiveness.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const meanDeltas = data?.mean_metric_deltas || {};
  const regressionPolicy = data?.regression_policy || {};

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
        </>
      ) : null}
    </Panel>
  );
}
