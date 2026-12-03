import { useCallback, useEffect, useState } from "react";
import { Link as RouterLink } from "react-router-dom";
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Divider,
  MenuItem,
  Stack,
  TextField,
  Typography
} from "@mui/material";
import CaseAssigneeField from "./CaseAssigneeField.jsx";
import { api } from "../api/client.js";
import { useToast } from "../context/Toast.jsx";
import { colors } from "../theme.js";
import {
  getCaseAssignmentRequest,
  getCaseAssignmentValue
} from "../lib/caseAssignment.js";
import { getEligibleDetectionEvaluationRuns } from "../lib/caseDetectionFollowUp.js";

const TASK_STATUSES = [
  ["not_started", "Not started"],
  ["in_progress", "In progress"],
  ["blocked", "Blocked"],
  ["done", "Done"]
];

function toLocalDateTime(value) {
  if (!value) return "";
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return "";
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
}

function sortTasks(tasks) {
  return [...tasks].sort((left, right) => {
    if (!left.dueAt && !right.dueAt) return left.id - right.id;
    if (!left.dueAt) return 1;
    if (!right.dueAt) return -1;
    return Date.parse(left.dueAt) - Date.parse(right.dueAt);
  });
}

function hasValidatedFollowUpEvidence(task, evaluationRuns) {
  const followUp = task.detectionFollowUp;
  if (!followUp?.validationRunId || (followUp.reviewNote || "").trim().length < 10) return false;
  if (!followUp.reviewedBy || !followUp.reviewedAt) return false;
  return getEligibleDetectionEvaluationRuns(
    evaluationRuns,
    followUp.techniqueIds || []
  ).some(run => String(run.id) === String(followUp.validationRunId));
}

export default function CaseTasks({
  caseId,
  users,
  teams,
  currentUserSub,
  assignmentDisabled = false,
  detectionFollowUp = null,
  caseTitle = "",
  onChanged
}) {
  const [tasks, setTasks] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [savingTaskId, setSavingTaskId] = useState(null);
  const [creating, setCreating] = useState(false);
  const [creatingFollowUp, setCreatingFollowUp] = useState(false);
  const [evaluationRuns, setEvaluationRuns] = useState([]);
  const [evaluationRunsLoading, setEvaluationRunsLoading] = useState(false);
  const [evaluationRunsError, setEvaluationRunsError] = useState("");
  const [validationRunDrafts, setValidationRunDrafts] = useState({});
  const [reviewNoteDrafts, setReviewNoteDrafts] = useState({});
  const [dueDrafts, setDueDrafts] = useState({});
  const [draft, setDraft] = useState({
    title: "",
    description: "",
    dueAt: "",
    assignment: "unassigned"
  });
  const toast = useToast();
  const hasDetectionFollowUp = tasks.some(task => task.detectionFollowUp);

  const loadTasks = useCallback(async () => {
    setLoading(true);
    setLoadError("");
    try {
      setTasks(await api.caseTasks(caseId));
    } catch (error) {
      setLoadError(error instanceof Error ? error.message : "Could not load investigation tasks.");
    } finally {
      setLoading(false);
    }
  }, [caseId]);

  useEffect(() => {
    loadTasks();
  }, [loadTasks]);

  useEffect(() => {
    if (!hasDetectionFollowUp) {
      setEvaluationRuns([]);
      setEvaluationRunsLoading(false);
      setEvaluationRunsError("");
      return undefined;
    }
    let active = true;
    setEvaluationRunsLoading(true);
    setEvaluationRuns([]);
    setEvaluationRunsError("");
    api.detectionEvaluations(100)
      .then(runs => { if (active) setEvaluationRuns(runs); })
      .catch(error => {
        if (active) setEvaluationRunsError(
          error instanceof Error ? error.message : "Could not load detection evaluation runs."
        );
      })
      .finally(() => { if (active) setEvaluationRunsLoading(false); });
    return () => { active = false; };
  }, [hasDetectionFollowUp]);

  async function createTask() {
    if (!draft.title.trim() || creating) return;
    setCreating(true);
    try {
      const created = await api.createCaseTask(caseId, {
        title: draft.title.trim(),
        description: draft.description.trim() || null,
        due_at: draft.dueAt ? new Date(draft.dueAt).toISOString() : null,
        ...getCaseAssignmentRequest(draft.assignment)
      });
      setTasks(previous => sortTasks([...previous, created]));
      setDraft({ title: "", description: "", dueAt: "", assignment: "unassigned" });
      await onChanged?.();
      toast("Investigation task added");
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not add investigation task", { severity: "error" });
    } finally {
      setCreating(false);
    }
  }

  async function updateTask(taskId, changes) {
    if (savingTaskId !== null) return;
    setSavingTaskId(taskId);
    try {
      const updated = await api.updateCaseTask(caseId, taskId, changes);
      setTasks(previous => sortTasks(
        previous.map(task => task.id === updated.id ? updated : task)
      ));
      await onChanged?.();
      toast("Investigation task updated");
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not update investigation task", { severity: "error" });
    } finally {
      setSavingTaskId(null);
    }
  }

  async function createDetectionFollowUp() {
    if (
      !detectionFollowUp?.available
      || !detectionFollowUp.gaps.length
      || creatingFollowUp
      || tasks.some(task => task.title === "Detection coverage follow-up")
    ) return;

    setCreatingFollowUp(true);
    try {
      const gapLines = detectionFollowUp.gaps.slice(0, 6).map(gap => {
        const subject = gap.techniqueId
          ? `${gap.techniqueId} ${gap.techniqueName || ""}`.trim()
          : "Unmapped alert coverage";
        const formatReferences = values => {
          const visible = values.slice(0, 5).map(id => `#${id}`).join(", ");
          return values.length > 5 ? `${visible}, +${values.length - 5} more` : visible;
        };
        const references = [
          gap.alertIds.length ? `alerts ${formatReferences(gap.alertIds)}` : "",
          gap.ruleIds.length ? `rules ${formatReferences(gap.ruleIds)}` : ""
        ].filter(Boolean).join("; ");
        return `- ${subject}${references ? ` (${references})` : ""}: ${gap.issues.join(" ")}`;
      });
      if (detectionFollowUp.gaps.length > gapLines.length) {
        gapLines.push(`- ${detectionFollowUp.gaps.length - gapLines.length} additional gap(s) need review from linked alerts and the ATT&CK coverage catalog.`);
      }
      const description = [
        `Confirmed incident case ${caseId}: ${caseTitle}`,
        ...gapLines,
        "Review rule-to-technique mappings, regression test references, and compatible telemetry. Validate in the ATT&CK coverage workflow before proposing any production rule changes."
      ].join("\n");
      if (description.length > 4000) {
        throw new Error("Detection follow-up details exceed the task size limit. Review the linked alert references and create a focused task.");
      }
      const created = await api.createCaseTask(caseId, {
        title: "Detection coverage follow-up",
        description,
        detection_follow_up: true,
        detection_technique_ids: [...new Set(
          detectionFollowUp.gaps.map(gap => gap.techniqueId).filter(Boolean)
        )]
      });
      setTasks(previous => sortTasks([...previous, created]));
      await onChanged?.();
      toast("Detection follow-up task added");
    } catch (error) {
      toast(error instanceof Error ? error.message : "Could not create the detection follow-up task", { severity: "error" });
    } finally {
      setCreatingFollowUp(false);
    }
  }

  return (
    <Box sx={{ mb: 2.5 }}>
      <Divider sx={{ my: 2, borderColor: colors.panelBorder }} />
      <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 0.6 }}>
        <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700 }}>
          INVESTIGATION TASKS
        </Typography>
        <Chip size="small" variant="outlined" label={`${tasks.filter(task => task.status !== "done").length} open`} />
      </Stack>
      <Typography sx={{ fontSize: 11, color: colors.textDim, mb: 1.2 }}>
        Track analyst work separately from the mitigation checklist.
      </Typography>
      {detectionFollowUp && (
        <Box sx={{ mb: 1.5, p: 1.2, borderRadius: "8px", border: `1px solid ${colors.panelBorder}`, bgcolor: colors.bgSoft }}>
          <Typography sx={{ fontSize: 11, letterSpacing: "0.06em", color: colors.textFaint, fontWeight: 700, mb: 0.8 }}>
            CONFIRMED-INCIDENT DETECTION FOLLOW-UP
          </Typography>
          {!detectionFollowUp.available && detectionFollowUp.loading ? (
            <Typography sx={{ fontSize: 11, color: colors.textDim }}>
              Loading detection coverage before suggesting analyst follow-up.
            </Typography>
          ) : !detectionFollowUp.available ? (
            <Alert severity="warning" sx={{ mb: 0.5 }}>
              Detection coverage is unavailable{detectionFollowUp.error ? `: ${detectionFollowUp.error}` : ""}, so no gap task can be suggested. Refresh after coverage data is restored.
            </Alert>
          ) : !detectionFollowUp.operationalAlertCount ? (
            <Typography sx={{ fontSize: 11, color: colors.textDim }}>
              Link an operational alert to review its rule and ATT&amp;CK coverage. Synthetic alerts are excluded.
            </Typography>
          ) : detectionFollowUp.gaps.length === 0 ? (
            <Alert severity="success" sx={{ mb: 0.5 }}>
              No mapping, test-reference, telemetry, or independent-validation gaps were found for the linked alerts.
            </Alert>
          ) : (
            <>
              <Alert severity="warning" sx={{ mb: 0.8 }}>
                {detectionFollowUp.gaps.length} detection coverage gap{detectionFollowUp.gaps.length === 1 ? "" : "s"} found across {detectionFollowUp.operationalAlertCount} operational alert{detectionFollowUp.operationalAlertCount === 1 ? "" : "s"}.
              </Alert>
              <Stack gap={0.45} sx={{ mb: 0.8 }}>
                {detectionFollowUp.gaps.slice(0, 5).map((gap, index) => (
                  <Typography key={`${gap.techniqueId || "alert"}-${index}`} sx={{ fontSize: 10.5, color: colors.textDim }}>
                    {gap.techniqueId ? `${gap.techniqueId} · ` : `Alert${gap.alertIds.length === 1 ? "" : "s"} ${gap.alertIds.map(id => `#${id}`).join(", ")} · `}
                    {gap.issues.join(" ")}
                  </Typography>
                ))}
                {detectionFollowUp.gaps.length > 5 && (
                  <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
                    {detectionFollowUp.gaps.length - 5} more gap(s) will be included in the task.
                  </Typography>
                )}
              </Stack>
              {tasks.some(task => task.title === "Detection coverage follow-up") ? (
                <Chip
                  size="small"
                  color="info"
                  variant="outlined"
                  label={`Follow-up task · ${tasks.find(task => task.title === "Detection coverage follow-up").status.replaceAll("_", " ")}`}
                />
              ) : (
                <Button
                  size="small"
                  variant="outlined"
                  disabled={creatingFollowUp || loading}
                  onClick={createDetectionFollowUp}
                >
                  {creatingFollowUp ? <CircularProgress size={16} /> : "Create analyst follow-up task"}
                </Button>
              )}
              <Button component={RouterLink} to="/mitre" size="small" sx={{ ml: 0.6 }}>
                Open ATT&amp;CK coverage
              </Button>
            </>
          )}
        </Box>
      )}
      {loadError && <Alert severity="warning" sx={{ mb: 1 }}>{loadError}</Alert>}
      <Stack gap={1} sx={{ mb: 1.5 }}>
        <TextField
          size="small"
          label="Task title"
          value={draft.title}
          onChange={event => setDraft(previous => ({ ...previous, title: event.target.value }))}
          inputProps={{ maxLength: 128 }}
        />
        <TextField
          size="small"
          multiline
          minRows={2}
          label="Description"
          value={draft.description}
          onChange={event => setDraft(previous => ({ ...previous, description: event.target.value }))}
          inputProps={{ maxLength: 4000 }}
        />
        <CaseAssigneeField
          label="Task owner"
          value={draft.assignment}
          onChange={assignment => setDraft(previous => ({ ...previous, assignment }))}
          users={users}
          teams={teams}
          currentUserSub={currentUserSub}
          disabled={assignmentDisabled}
        />
        <TextField
          size="small"
          type="datetime-local"
          label="Due date"
          value={draft.dueAt}
          onChange={event => setDraft(previous => ({ ...previous, dueAt: event.target.value }))}
          InputLabelProps={{ shrink: true }}
        />
        <Button
          variant="outlined"
          disabled={!draft.title.trim() || creating || loading}
          onClick={createTask}
        >
          {creating ? <CircularProgress size={16} /> : "Add investigation task"}
        </Button>
      </Stack>
      {loading ? (
        <Stack direction="row" alignItems="center" gap={1} sx={{ py: 1 }}>
          <CircularProgress size={16} />
          <Typography sx={{ fontSize: 11, color: colors.textFaint }}>Loading tasks…</Typography>
        </Stack>
      ) : !tasks.length ? (
        <Typography sx={{ fontSize: 11, color: colors.textFaint }}>
          No investigation tasks have been added to this case.
        </Typography>
      ) : (
        <Stack gap={0.9}>
          {sortTasks(tasks).map(task => {
            const isOverdue = task.dueAt
              && task.status !== "done"
              && Date.parse(task.dueAt) < Date.now();
            const isSaving = savingTaskId === task.id;
            const followUp = task.detectionFollowUp;
            const eligibleRuns = followUp
              ? getEligibleDetectionEvaluationRuns(
                evaluationRuns,
                followUp.techniqueIds || []
              )
              : [];
            const validationRunId = Object.prototype.hasOwnProperty.call(validationRunDrafts, task.id)
              ? validationRunDrafts[task.id]
              : String(followUp?.validationRunId || "");
            const reviewNote = Object.prototype.hasOwnProperty.call(reviewNoteDrafts, task.id)
              ? reviewNoteDrafts[task.id]
              : followUp?.reviewNote || "";
            const hasValidEvidence = hasValidatedFollowUpEvidence(task, evaluationRuns);
            return (
              <Box
                key={task.id}
                sx={{
                  p: 1,
                  borderRadius: "6px",
                  bgcolor: colors.panel,
                  border: `1px solid ${colors.panelBorder}`
                }}
              >
                <Stack direction="row" justifyContent="space-between" alignItems="flex-start" gap={0.8}>
                  <Box sx={{ minWidth: 0 }}>
                    <Typography sx={{ fontSize: 12, fontWeight: 700, overflowWrap: "anywhere" }}>
                      {task.title}
                    </Typography>
                    {task.description && (
                      <Typography sx={{ fontSize: 11, color: colors.textDim, mt: 0.35, whiteSpace: "pre-wrap" }}>
                        {task.description}
                      </Typography>
                    )}
                  </Box>
                  {isOverdue && <Chip size="small" color="error" label="Overdue" />}
                </Stack>
                <Stack gap={0.8} sx={{ mt: 1 }}>
                  <TextField
                    select
                    size="small"
                    label="Task status"
                    value={task.status}
                    disabled={isSaving}
                    onChange={event => updateTask(task.id, { status: event.target.value })}
                  >
                    {TASK_STATUSES.map(([value, label]) => (
                      <MenuItem
                        key={value}
                        value={value}
                        disabled={value === "done" && Boolean(followUp) && !hasValidEvidence}
                      >
                        {label}
                      </MenuItem>
                    ))}
                  </TextField>
                  <CaseAssigneeField
                    label="Task owner"
                    value={getCaseAssignmentValue({
                      owner: task.assignee,
                      ownerSub: task.assigneeSub
                    })}
                    onChange={value => updateTask(
                      task.id,
                      getCaseAssignmentRequest(value)
                    )}
                    users={users}
                    teams={teams}
                    currentUserSub={currentUserSub}
                    disabled={isSaving || assignmentDisabled}
                  />
                  <TextField
                    size="small"
                    type="datetime-local"
                    label="Due date"
                    value={Object.prototype.hasOwnProperty.call(dueDrafts, task.id)
                      ? dueDrafts[task.id]
                      : toLocalDateTime(task.dueAt)}
                    disabled={savingTaskId !== null}
                    onChange={event => setDueDrafts(previous => ({
                      ...previous,
                      [task.id]: event.target.value
                    }))}
                    onBlur={() => {
                      if (!Object.prototype.hasOwnProperty.call(dueDrafts, task.id)) return;
                      const draftDueAt = dueDrafts[task.id];
                      setDueDrafts(previous => {
                        const next = { ...previous };
                        delete next[task.id];
                        return next;
                      });
                      if (draftDueAt === toLocalDateTime(task.dueAt)) return;
                      updateTask(task.id, {
                        due_at: draftDueAt ? new Date(draftDueAt).toISOString() : null
                      });
                    }}
                    InputLabelProps={{ shrink: true }}
                  />
                </Stack>
                {followUp && (
                  <Box sx={{ mt: 1.2, p: 1, borderRadius: "6px", bgcolor: colors.bgSoft, border: `1px solid ${colors.panelBorder}` }}>
                    <Typography sx={{ fontSize: 10.5, letterSpacing: "0.05em", color: colors.textFaint, fontWeight: 700, mb: 0.8 }}>
                      VALIDATION EVIDENCE REQUIRED
                    </Typography>
                    {evaluationRunsError && <Alert severity="error" sx={{ mb: 0.8 }}>{evaluationRunsError}</Alert>}
                    {!evaluationRunsError && !evaluationRunsLoading && eligibleRuns.length === 0 && (
                      <Alert severity="warning" sx={{ mb: 0.8 }}>
                        No verified evaluation run covers all linked techniques. Create a run in Detection Validation and have an administrator verify it first.
                      </Alert>
                    )}
                    <TextField
                      select
                      fullWidth
                      size="small"
                      label="Verified detection evaluation run"
                      value={validationRunId}
                      disabled={isSaving || evaluationRunsLoading || Boolean(evaluationRunsError) || task.status === "done"}
                      onChange={event => {
                        setValidationRunDrafts(previous => ({ ...previous, [task.id]: event.target.value }));
                        setReviewNoteDrafts(previous => ({ ...previous, [task.id]: "" }));
                      }}
                      sx={{ mb: 0.8 }}
                    >
                      <MenuItem value="">Select a verified run</MenuItem>
                      {eligibleRuns.map(run => (
                        <MenuItem key={run.id} value={String(run.id)}>
                          #{run.id} · {run.run_name} · {run.verified_techniques.join(", ")}
                        </MenuItem>
                      ))}
                    </TextField>
                    <TextField
                      fullWidth
                      multiline
                      minRows={2}
                      size="small"
                      label="Analyst review note (minimum 10 characters)"
                      value={reviewNote}
                      disabled={isSaving || task.status === "done"}
                      onChange={event => setReviewNoteDrafts(previous => ({
                        ...previous,
                        [task.id]: event.target.value
                      }))}
                      inputProps={{ maxLength: 2000 }}
                      sx={{ mb: 0.8 }}
                    />
                    <Stack direction={{ xs: "column", sm: "row" }} gap={0.8} alignItems={{ sm: "center" }}>
                      <Button
                        size="small"
                        variant="outlined"
                        disabled={
                          isSaving
                          || task.status === "done"
                          || !eligibleRuns.some(run => String(run.id) === String(validationRunId))
                          || reviewNote.trim().length < 10
                        }
                        onClick={() => updateTask(task.id, {
                          validation_run_id: Number(validationRunId),
                          review_note: reviewNote
                        })}
                      >
                        {isSaving ? <CircularProgress size={16} /> : "Save validation and review"}
                      </Button>
                      <Button component={RouterLink} to="/validation" size="small">
                        Open Detection Validation
                      </Button>
                    </Stack>
                    {!hasValidEvidence && (
                      <Typography sx={{ mt: 0.7, fontSize: 10.5, color: colors.warn }}>
                        This task cannot be completed until a matching verified run and saved analyst review are linked.
                      </Typography>
                    )}
                    {followUp.reviewedBy && followUp.reviewedAt && (
                      <Typography sx={{ mt: 0.7, fontSize: 10, color: colors.textFaint }}>
                        Last reviewed by {followUp.reviewedBy} · {new Date(followUp.reviewedAt).toLocaleString()}
                      </Typography>
                    )}
                  </Box>
                )}
                <Typography sx={{ fontSize: 10, color: colors.textFaint, mt: 0.8 }}>
                  Added by {task.createdBy} · {task.dueAt ? `Due ${new Date(task.dueAt).toLocaleString()}` : "No due date"}
                </Typography>
              </Box>
            );
          })}
        </Stack>
      )}
    </Box>
  );
}
