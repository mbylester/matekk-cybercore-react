import { Fragment, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Stack,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Tooltip
} from "@mui/material";
import { colors, tint } from "../theme.js";
import { lifecycleColor, severityColor } from "../lib/badges.js";
import ResourceState from "./ResourceState.jsx";

const TUNING_INPUTS = {
  threshold: { label: "Threshold", type: "number", min: 2 },
  window_seconds: { label: "Window (seconds)", type: "number", min: 1, max: 86400 },
  min_confidence: { label: "Minimum confidence (%)", type: "number", min: 0, max: 100 },
  allowlist: { label: "Allowlist (JSON)", multiline: true }
};

function displayTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function tuningSummary(rule) {
  const tuning = rule.tuning || {};
  const fields = rule.tuning_fields || [];
  const summary = fields.flatMap(field => {
    if (field === "allowlist") {
      const entries = Object.keys(tuning.allowlist || {});
      return entries.length ? [`Allowlist: ${entries.join(", ")}`] : [];
    }
    return tuning[field] === undefined || tuning[field] === null
      ? []
      : [`${TUNING_INPUTS[field]?.label || field}: ${tuning[field]}`];
  });
  return summary.length ? summary.join(" · ") : "Defaults";
}

export default function RuleTable({
  rules = [],
  suppressions = [],
  loading = false,
  error = null,
  errorCode = null,
  source = "recorded",
  onRetry,
  emptyMessage,
  onToggle,
  updatingId = null,
  canAdmin = false,
  editingRuleId = null,
  tuningDraft = {},
  onStartTuning,
  onChangeTuning,
  onSaveTuning,
  onCancelTuning,
  onAddSuppression,
  onRevokeSuppression,
  suppressionsEditable = canAdmin,
  onHistory,
  onTest
}) {
  const [actionError, setActionError] = useState("");

  async function toggle(rule, enabled) {
    setActionError("");
    try {
      const result = await onToggle?.(rule, enabled);
      if (result?.ok === false || result?.applied === false || result?.error) {
        setActionError(result.error || "The server did not apply this change.");
      }
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : String(caught));
    }
  }

  return (
    <ResourceState
      loading={loading}
      error={error}
      errorCode={errorCode}
      source={source}
      onRetry={onRetry}
      empty={!rules.length}
      emptyMessage={emptyMessage || "No detection rules found"}
    >
      <Box sx={{ overflowX: "auto" }}>
        {actionError && <Alert severity="error" sx={{ mb: 1 }}>{actionError}</Alert>}
        <Table size="small" aria-label="Detection rules" sx={{ minWidth: 1300 }}>
          <TableHead>
            <TableRow>
              <TableCell>Rule ID / title</TableCell>
              <TableCell>Severity</TableCell>
              <TableCell>Lifecycle</TableCell>
              <TableCell>Source</TableCell>
              <TableCell>Platform</TableCell>
              <TableCell>Enabled</TableCell>
              <TableCell>Tuning</TableCell>
              <TableCell>Last fired</TableCell>
              <TableCell>Hits¹</TableCell>
              <TableCell>Suppressions</TableCell>
              <TableCell>Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {rules.map(rule => {
              const id = rule.rule_id ?? rule.id;
              const ruleSuppressions = suppressions.filter(item => String(item.rule_id) === String(id));
              const techniqueIds = rule.technique_ids || [];
              const isUpdating = String(updatingId) === String(id);
              const isEditing = String(editingRuleId) === String(id);
              return (
                <Fragment key={id}>
                  <TableRow hover>
                    <TableCell sx={{ minWidth: 190 }}>
                      <Box sx={{ color: colors.textFaint, fontFamily: "monospace", fontSize: 11 }}>{id}</Box>
                      <Box sx={{ fontWeight: 700 }}>{rule.title || rule.desc || `Rule ${id}`}</Box>
                    </TableCell>
                    <TableCell>
                      {rule.severity
                        ? <Chip size="small" label={rule.severity} color={severityColor(rule.severity)} title={rule.severity === "varies" ? "Set by the confidence of the matched indicator" : undefined} sx={{ textTransform: "capitalize" }} />
                        : "—"}
                    </TableCell>
                    <TableCell>
                      {rule.status
                        ? <Chip size="small" variant="outlined" label={rule.status} color={lifecycleColor(rule.status)} sx={{ textTransform: "capitalize" }} />
                        : "—"}
                    </TableCell>
                    <TableCell>{rule.source || "—"}</TableCell>
                    <TableCell>{rule.platform || "—"}</TableCell>
                    <TableCell>
                      <Tooltip title={canAdmin ? "Toggle this rule" : "Rule changes require an admin role"}>
                        <span>
                          <Switch
                            size="small"
                            checked={Boolean(rule.enabled)}
                            disabled={!onToggle || !canAdmin || source === "demo" || isUpdating}
                            onChange={event => void toggle(rule, event.target.checked)}
                            inputProps={{ "aria-label": `${rule.enabled ? "Disable" : "Enable"} rule ${id}` }}
                          />
                        </span>
                      </Tooltip>
                    </TableCell>
                    <TableCell sx={{ minWidth: 210, maxWidth: 300, whiteSpace: "normal" }}>
                      {tuningSummary(rule)}
                    </TableCell>
                    <TableCell sx={{ whiteSpace: "nowrap" }}>{displayTime(rule.last_fired)}</TableCell>
                    <TableCell>{rule.hit_count ?? "—"}</TableCell>
                    <TableCell sx={{ minWidth: 220 }}>
                      <Stack direction="row" gap={0.5} flexWrap="wrap" alignItems="center">
                        {ruleSuppressions.map(suppression => {
                          const active = suppression.active !== false && !suppression.expired;
                          const label = `${suppression.hostname || "host"} · ${suppression.user_name || "user"}${active ? "" : " · inactive"}`;
                          return (
                            <Tooltip key={suppression.id} title={suppression.reason || "No reason recorded"}>
                              <Chip
                                size="small"
                                label={label}
                                onDelete={active && suppressionsEditable && onRevokeSuppression
                                  ? () => onRevokeSuppression(suppression)
                                  : undefined}
                                disabled={!active}
                              />
                            </Tooltip>
                          );
                        })}
                        {onAddSuppression && (
                          <Button
                            size="small"
                            disabled={!suppressionsEditable || source === "demo"}
                            title={!canAdmin
                              ? "Suppression changes require an admin role"
                              : !suppressionsEditable
                                ? "Suppression changes are unavailable while the backend is disconnected"
                                : undefined}
                            onClick={() => onAddSuppression(rule)}
                          >
                            Add
                          </Button>
                        )}
                        {!ruleSuppressions.length && !onAddSuppression && "—"}
                      </Stack>
                    </TableCell>
                    <TableCell sx={{ minWidth: 185 }}>
                      <Stack direction="row" gap={0.25} flexWrap="wrap">
                        <Button
                          size="small"
                          disabled={!canAdmin || source === "demo" || !onStartTuning}
                          onClick={() => onStartTuning(rule)}
                        >
                          Tune
                        </Button>
                        <Tooltip title={techniqueIds.length
                          ? `Test mapped technique ${techniqueIds[0]}`
                          : "No ATT&CK technique is mapped to this rule"}
                        >
                          <span>
                            <Button
                              size="small"
                              disabled={!techniqueIds.length || !onTest}
                              onClick={() => onTest(rule, techniqueIds[0])}
                            >
                              Test
                            </Button>
                          </span>
                        </Tooltip>
                        <Button
                          size="small"
                          disabled={!canAdmin || !onHistory}
                          title={canAdmin ? undefined : "Rule history requires an admin role"}
                          onClick={() => onHistory(rule)}
                        >
                          History
                        </Button>
                      </Stack>
                    </TableCell>
                  </TableRow>
                  {isEditing && (
                    <TableRow>
                      <TableCell colSpan={11} sx={{ bgcolor: tint(colors.accent, 5) }}>
                        <Stack spacing={1.5}>
                          <Box sx={{ fontSize: 12, fontWeight: 700 }}>Edit tuning · rule {id}</Box>
                          <Stack direction={{ xs: "column", md: "row" }} gap={1.25} flexWrap="wrap">
                            {(rule.tuning_fields || []).map(field => {
                              const input = TUNING_INPUTS[field];
                              if (!input) return null;
                              return (
                                <TextField
                                  key={field}
                                  size="small"
                                  label={input.label}
                                  type={input.type || "text"}
                                  value={tuningDraft[field] ?? ""}
                                  onChange={event => onChangeTuning(field, event.target.value)}
                                  multiline={input.multiline}
                                  minRows={input.multiline ? 3 : undefined}
                                  inputProps={input.type === "number" ? {
                                    min: input.min,
                                    max: input.max,
                                    step: 1
                                  } : undefined}
                                  sx={{ minWidth: input.multiline ? "min(100%, 460px)" : 170, flex: input.multiline ? 1 : "0 0 auto" }}
                                />
                              );
                            })}
                          </Stack>
                          <Stack direction="row" spacing={1} justifyContent="flex-end">
                            <Button size="small" onClick={onCancelTuning}>Cancel</Button>
                            <Button size="small" variant="contained" onClick={() => onSaveTuning(rule)}>
                              Save tuning
                            </Button>
                          </Stack>
                        </Stack>
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              );
            })}
          </TableBody>
        </Table>
        <Alert severity="info" sx={{ mt: 1 }}>
          ¹ Hits and last-fired time are calculated from the latest 1,000 non-synthetic alerts returned by the API.
        </Alert>
      </Box>
    </ResourceState>
  );
}
