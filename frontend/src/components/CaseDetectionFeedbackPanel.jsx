import { useEffect, useState } from "react";
import {
  Alert as InlineAlert,
  Box,
  Button,
  CircularProgress,
  MenuItem,
  Stack,
  TextField,
  Typography
} from "@mui/material";
import { api } from "../api/client.js";
import { getIdentity } from "../auth/keycloak.js";
import { colors } from "../theme.js";
import {
  CASE_FEEDBACK_DISPOSITIONS,
  dispositionCreatesAction,
  getCaseClosureCoverage,
  getEligibleCaseActionRuns,
  groupCaseClosureFeedback,
  toLocalDateTime,
  toUtcIso
} from "../lib/caseDetectionFeedback.js";

const ACTION_STATUSES = [
  ["open", "Open"],
  ["in_progress", "In progress"],
  ["blocked", "Blocked"],
  ["completed", "Completed"]
];

function dispositionLabel(value) {
  return CASE_FEEDBACK_DISPOSITIONS.find(([key]) => key === value)?.[1] || value || "Not dispositioned";
}

function ActionOwnerField({ users, value, onChange, disabled, label = "Action owner" }) {
  return (
    <TextField
      select
      fullWidth
      size="small"
      label={label}
      value={value}
      onChange={event => onChange(event.target.value)}
      disabled={disabled}
    >
      <MenuItem value="" disabled>Select an analyst</MenuItem>
      {value && !users.some(user => user.sub === value) && (
        <MenuItem value={value} disabled>Current owner is no longer available</MenuItem>
      )}
      {users.map(user => (
        <MenuItem key={user.sub} value={user.sub}>
          {user.display_name ? `${user.display_name} (${user.username})` : user.username}
        </MenuItem>
      ))}
    </TextField>
  );
}

export default function CaseDetectionFeedbackPanel({
  feedback = {},
  coverageTechniques = [],
  onRefresh,
  view = "all"
}) {
  const [assigneeUsers, setAssigneeUsers] = useState([]);
  const [assigneesLoading, setAssigneesLoading] = useState(false);
  const [assigneesError, setAssigneesError] = useState("");
  const [evaluationRuns, setEvaluationRuns] = useState([]);
  const [evaluationRunsLoading, setEvaluationRunsLoading] = useState(false);
  const [evaluationRunsError, setEvaluationRunsError] = useState("");
  const [reviewDrafts, setReviewDrafts] = useState({});
  const [actionDrafts, setActionDrafts] = useState({});
  const [savingReviewId, setSavingReviewId] = useState(null);
  const [savingActionId, setSavingActionId] = useState(null);
  const [reviewError, setReviewError] = useState("");
  const [actionError, setActionError] = useState("");
  const [regressionBlockedId, setRegressionBlockedId] = useState(null);
  const [regressionOverrideReasons, setRegressionOverrideReasons] = useState({});
  const isAdmin = getIdentity().roles.some(role => String(role).toLowerCase() === "admin");
  const pendingItems = feedback.case_closure_queue || [];
  const activeActions = feedback.case_improvement_actions || [];
  const showReviews = view !== "actions";
  const showActions = view !== "reviews";
  const hasWorkflowItems = (showReviews && pendingItems.length > 0)
    || (showActions && activeActions.length > 0);
  const pendingGroups = groupCaseClosureFeedback(pendingItems, coverageTechniques);

  useEffect(() => {
    if (!hasWorkflowItems) return undefined;
    let active = true;
    setAssigneesLoading(true);
    setAssigneesError("");
    api.caseAssignees()
      .then(result => {
        if (active) setAssigneeUsers(result.users || []);
      })
      .catch(error => {
        if (active) {
          setAssigneesError(error instanceof Error ? error.message : "Could not load analyst assignments.");
        }
      })
      .finally(() => {
        if (active) setAssigneesLoading(false);
      });
    return () => { active = false; };
  }, [hasWorkflowItems]);

  useEffect(() => {
    if (!activeActions.length) return undefined;
    let active = true;
    setEvaluationRunsLoading(true);
    setEvaluationRunsError("");
    api.detectionEvaluations(100)
      .then(result => {
        if (active) setEvaluationRuns(result);
      })
      .catch(error => {
        if (active) {
          setEvaluationRunsError(error instanceof Error ? error.message : "Could not load detection evaluation runs.");
        }
      })
      .finally(() => {
        if (active) setEvaluationRunsLoading(false);
      });
    return () => { active = false; };
  }, [activeActions.length]);

  function reviewDraft(item) {
    return reviewDrafts[item.id] || {
      disposition: "",
      review_note: "",
      action_owner_sub: "",
      action_due_at: ""
    };
  }

  function changeReviewDraft(item, field, value) {
    setReviewDrafts(previous => {
      const current = previous[item.id] || reviewDraft(item);
      const next = { ...current, [field]: value };
      if (field === "disposition" && !dispositionCreatesAction(value)) {
        next.action_owner_sub = "";
        next.action_due_at = "";
      }
      return { ...previous, [item.id]: next };
    });
  }

  async function saveDisposition(item) {
    const draft = reviewDraft(item);
    setSavingReviewId(item.id);
    setReviewError("");
    try {
      await api.reviewCaseDetectionFeedback(item.id, {
        disposition: draft.disposition,
        review_note: draft.review_note.trim(),
        action_owner_sub: dispositionCreatesAction(draft.disposition)
          ? draft.action_owner_sub
          : null,
        action_due_at: dispositionCreatesAction(draft.disposition)
          ? toUtcIso(draft.action_due_at)
          : null
      });
      setReviewDrafts(previous => {
        const next = { ...previous };
        delete next[item.id];
        return next;
      });
      await onRefresh?.();
    } catch (error) {
      setReviewError(error instanceof Error ? error.message : "Could not save the case disposition.");
    } finally {
      setSavingReviewId(null);
    }
  }

  function actionDraft(item) {
    return actionDrafts[item.id] || {
      action_status: item.action_status || "open",
      action_owner_sub: item.action_owner_sub || "",
      action_due_at: toLocalDateTime(item.action_due_at),
      baseline_run_id: item.baseline_run_id ? String(item.baseline_run_id) : "",
      validation_run_id: item.validation_run_id ? String(item.validation_run_id) : "",
      completion_note: item.completion_note || ""
    };
  }

  function changeActionDraft(item, field, value) {
    if (regressionBlockedId === item.id) {
      setRegressionBlockedId(null);
      setActionError("");
    }
    setActionDrafts(previous => {
      const current = previous[item.id] || actionDraft(item);
      const next = { ...current, [field]: value };
      if (field === "validation_run_id") next.completion_note = "";
      return { ...previous, [item.id]: next };
    });
  }

  async function saveAction(item, overrideRegression = false) {
    const draft = actionDraft(item);
    setSavingActionId(item.id);
    setActionError("");
    try {
      const request = {
        action_status: draft.action_status,
        action_owner_sub: draft.action_owner_sub,
        action_due_at: toUtcIso(draft.action_due_at),
        baseline_run_id: draft.baseline_run_id ? Number(draft.baseline_run_id) : null,
        validation_run_id: draft.action_status === "completed"
          ? Number(draft.validation_run_id)
          : null,
        completion_note: draft.action_status === "completed"
          ? draft.completion_note.trim()
          : null
      };
      if (overrideRegression) {
        request.regression_override_reason = (
          regressionOverrideReasons[item.id] || ""
        ).trim();
      }
      const update = overrideRegression
        ? api.overrideCaseDetectionAction(item.id, request)
        : api.updateCaseDetectionAction(item.id, request);
      await update;
      setActionDrafts(previous => {
        const next = { ...previous };
        delete next[item.id];
        return next;
      });
      setRegressionBlockedId(null);
      setRegressionOverrideReasons(previous => {
        const next = { ...previous };
        delete next[item.id];
        return next;
      });
      await onRefresh?.();
    } catch (error) {
      const message = error instanceof Error
        ? error.message
        : "Could not update the improvement action.";
      setActionError(message);
      if (message.toLowerCase().includes("regression gate")) {
        setRegressionBlockedId(item.id);
        setActionDrafts(previous => ({
          ...previous,
          [item.id]: {
            ...draft,
            action_status: "blocked"
          }
        }));
        try {
          await onRefresh?.();
        } catch (refreshError) {
          const refreshMessage = refreshError instanceof Error
            ? refreshError.message
            : "Could not refresh the blocked action.";
          setActionError(`${message} ${refreshMessage}`);
        }
      }
    } finally {
      setSavingActionId(null);
    }
  }

  function renderReviewItem(item) {
    const draft = reviewDraft(item);
    const needsAction = dispositionCreatesAction(draft.disposition);
    const ownerAvailable = assigneeUsers.some(user => user.sub === draft.action_owner_sub);
    const valid = Boolean(draft.disposition)
      && draft.review_note.trim().length >= 10
      && (!needsAction || (ownerAvailable && Boolean(toUtcIso(draft.action_due_at))));
    const details = getCaseClosureCoverage(item, coverageTechniques);

    return (
      <Box key={item.id} sx={{ mt: 0.9, p: 1, borderRadius: "7px", border: `1px solid ${colors.border}` }}>
        <Typography sx={{ fontSize: 11, fontWeight: 700 }}>
          {item.case_identifier} · {item.case_title} · closed by {item.submitted_by_username}
        </Typography>
        <Typography sx={{ mt: 0.25, fontSize: 10.5, color: colors.textFaint }}>
          {new Date(item.closed_at).toLocaleString()}
          {item.alert_ids.length ? ` · Alerts ${item.alert_ids.map(id => `#${id}`).join(", ")}` : " · No linked operational alerts"}
          {item.rule_ids.length ? ` · Rules ${item.rule_ids.map(id => `#${id}`).join(", ")}` : ""}
        </Typography>
        {item.root_cause && <Typography sx={{ mt: 0.5, fontSize: 11, color: colors.textDim }}>Root cause: {item.root_cause}</Typography>}
        {item.impact && <Typography sx={{ mt: 0.3, fontSize: 11, color: colors.textDim }}>Impact: {item.impact}</Typography>}
        <Typography sx={{ mt: 0.3, fontSize: 11, color: colors.textDim }}>Resolution: {item.resolution}</Typography>
        {item.lessons_learned && <Typography sx={{ mt: 0.3, fontSize: 11, color: colors.textDim }}>Lessons: {item.lessons_learned}</Typography>}
        {details.gaps.length > 0 && (
          <Typography sx={{ mt: 0.5, fontSize: 10.5, color: colors.warn }}>
            Coverage follow-up: {details.gaps.join(" · ")}
          </Typography>
        )}
        {details.unmappedAlertIds.length > 0 && (
          <Typography sx={{ mt: 0.3, fontSize: 10.5, color: colors.warn }}>
            Alerts without a direct ATT&amp;CK ID: {details.unmappedAlertIds.map(id => `#${id}`).join(", ")}
          </Typography>
        )}
        {details.techniqueIds.length > 0 && (
          <Typography sx={{ mt: 0.3, fontSize: 10.5, color: colors.textFaint }}>
            Technique coverage: {details.techniqueIds.join(", ")}
            {details.techniqueNames.length ? ` · ${details.techniqueNames.join(", ")}` : ""}
          </Typography>
        )}
        <Stack gap={0.8} sx={{ mt: 0.8 }}>
          <TextField
            select
            fullWidth
            size="small"
            label="Disposition"
            value={draft.disposition}
            onChange={event => changeReviewDraft(item, "disposition", event.target.value)}
          >
            <MenuItem value="" disabled>Select a disposition</MenuItem>
            {CASE_FEEDBACK_DISPOSITIONS.map(([value, label]) => (
              <MenuItem key={value} value={value}>{label}</MenuItem>
            ))}
          </TextField>
          {needsAction && draft.disposition && (
            <Stack direction={{ xs: "column", sm: "row" }} gap={0.8}>
              <ActionOwnerField
                users={assigneeUsers}
                value={draft.action_owner_sub}
                onChange={value => changeReviewDraft(item, "action_owner_sub", value)}
                disabled={assigneesLoading || Boolean(assigneesError)}
              />
              <TextField
                fullWidth
                size="small"
                type="datetime-local"
                label="Action due"
                value={draft.action_due_at}
                onChange={event => changeReviewDraft(item, "action_due_at", event.target.value)}
                InputLabelProps={{ shrink: true }}
              />
            </Stack>
          )}
          {needsAction && assigneesError && (
            <InlineAlert severity="error">{assigneesError}</InlineAlert>
          )}
          <TextField
            fullWidth
            size="small"
            multiline
            minRows={2}
            label="Disposition rationale (min. 10 characters)"
            value={draft.review_note}
            onChange={event => changeReviewDraft(item, "review_note", event.target.value)}
            inputProps={{ maxLength: 2000, "aria-label": `Disposition rationale for ${item.case_identifier}` }}
          />
          <Stack direction="row" gap={1} alignItems="center">
            <Button
              size="small"
              variant="outlined"
              disabled={!valid || savingReviewId === item.id || assigneesLoading}
              onClick={() => saveDisposition(item)}
            >
              {savingReviewId === item.id ? <CircularProgress size={16} /> : "Save disposition"}
            </Button>
            <Typography sx={{ fontSize: 10, color: colors.textFaint }}>
              Actions require an analyst owner and due date.
            </Typography>
          </Stack>
        </Stack>
        <Typography sx={{ mt: 0.5, fontSize: 10, color: colors.textFaint }}>
          <a href={`/cases?case=${encodeURIComponent(item.case_identifier)}`} style={{ color: "inherit" }}>Open case</a>
          {" · "}
          <a href="/validation" style={{ color: "inherit" }}>Detection validation</a>
        </Typography>
      </Box>
    );
  }

  function renderAction(item) {
    const draft = actionDraft(item);
    const eligibleRuns = getEligibleCaseActionRuns(
      evaluationRuns,
      item.technique_ids || []
    );
    const ownerAvailable = assigneeUsers.some(user => user.sub === draft.action_owner_sub);
    const completing = draft.action_status === "completed";
    const selectedRunAvailable = eligibleRuns.some(
      run => String(run.id) === String(draft.validation_run_id)
    );
    const selectedFollowUpRun = eligibleRuns.find(
      run => String(run.id) === String(draft.validation_run_id)
    );
    const baselineRuns = evaluationRuns.filter(run => (
      String(run.id) !== String(draft.validation_run_id)
      && (!selectedFollowUpRun
        || new Date(run.created_at).getTime() < new Date(selectedFollowUpRun.created_at).getTime())
    ));
    const baselineRun = baselineRuns.find(
      run => String(run.id) === String(draft.baseline_run_id)
    );
    const baselineComparable = Boolean(
      baselineRun
      && selectedFollowUpRun
      && baselineRun.dataset_name === selectedFollowUpRun.dataset_name
      && baselineRun.dataset_kind === selectedFollowUpRun.dataset_kind
    );
    const valid = ownerAvailable
      && Boolean(toUtcIso(draft.action_due_at))
      && (!completing || (
        selectedRunAvailable
        && baselineComparable
        && draft.completion_note.trim().length >= 10
        && !evaluationRunsLoading
        && !evaluationRunsError
      ));
    const details = getCaseClosureCoverage(item, coverageTechniques);
    const dueDate = item.action_due_at ? new Date(item.action_due_at) : null;
    const overdue = dueDate && Number.isFinite(dueDate.getTime()) && dueDate.getTime() < Date.now();
    const regressionDetails = Array.isArray(item.regression_details)
      ? item.regression_details
      : [];

    return (
      <Box key={item.id} sx={{ mt: 0.9, p: 1, borderRadius: "7px", border: `1px solid ${colors.border}` }}>
        <Typography sx={{ fontSize: 11, fontWeight: 700 }}>
          {item.case_identifier} · {dispositionLabel(item.disposition)}
        </Typography>
        <Typography sx={{ mt: 0.25, fontSize: 10.5, color: colors.textFaint }}>
          Status: {item.action_status.replaceAll("_", " ")} · Due {dueDate?.toLocaleString() || "not set"}
          {overdue && item.action_status !== "completed" ? " · OVERDUE" : ""}
          {item.action_owner_username ? ` · ${item.action_owner_username}` : ""}
        </Typography>
        <Typography sx={{ mt: 0.4, fontSize: 10.5, color: colors.textDim }}>
          Disposition: {item.review_note}
        </Typography>
        {details.techniqueIds.length > 0 && (
          <Typography sx={{ mt: 0.3, fontSize: 10.5, color: colors.textFaint }}>
            ATT&amp;CK techniques: {details.techniqueIds.join(", ")}
          </Typography>
        )}
        {regressionDetails.length > 0 && (
          <Stack gap={0.45} sx={{ mt: 0.8 }}>
            <InlineAlert severity="warning">
              Regression remediation required. This action stays blocked until a verified
              revalidation passes the gate.
            </InlineAlert>
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
              Comparison: baseline #{item.regression_baseline_run_id} → regressed run #
              {item.regression_validation_run_id}
            </Typography>
            {regressionDetails.map((regression, index) => (
              <Typography
                key={`${regression.dimension}-${regression.identifier}-${regression.metric}-${index}`}
                sx={{ fontSize: 10.5, color: colors.textDim }}
              >
                {regression.metric === "unavailable"
                  ? `Not measurable: ${regression.reason}`
                  : `${regression.dimension} ${regression.identifier} · ${regression.metric}: `
                    + `${regression.change_percentage_points >= 0 ? "+" : ""}`
                    + `${regression.change_percentage_points.toFixed(1)} pp `
                    + `(limit ${regression.limit_percentage_points.toFixed(1)} pp)`}
              </Typography>
            ))}
          </Stack>
        )}
        <Stack gap={0.8} sx={{ mt: 0.8 }}>
          <TextField
            select
            fullWidth
            size="small"
            label="Action status"
            value={draft.action_status}
            onChange={event => changeActionDraft(item, "action_status", event.target.value)}
          >
            {ACTION_STATUSES.map(([value, label]) => (
              <MenuItem key={value} value={value}>{label}</MenuItem>
            ))}
          </TextField>
          <Stack direction={{ xs: "column", sm: "row" }} gap={0.8}>
            <ActionOwnerField
              users={assigneeUsers}
              value={draft.action_owner_sub}
              onChange={value => changeActionDraft(item, "action_owner_sub", value)}
              disabled={assigneesLoading || Boolean(assigneesError)}
            />
            <TextField
              fullWidth
              size="small"
              type="datetime-local"
              label="Action due"
              value={draft.action_due_at}
              onChange={event => changeActionDraft(item, "action_due_at", event.target.value)}
              InputLabelProps={{ shrink: true }}
            />
          </Stack>
          {assigneesError && <InlineAlert severity="error">{assigneesError}</InlineAlert>}
          {completing && (
            <>
              <TextField
                select
                fullWidth
                size="small"
                label="Baseline detection evaluation"
                value={draft.baseline_run_id}
                onChange={event => changeActionDraft(item, "baseline_run_id", event.target.value)}
                disabled={evaluationRunsLoading || Boolean(evaluationRunsError)}
              >
                <MenuItem value="" disabled>Select the before-change baseline</MenuItem>
                {baselineRuns.map(run => (
                  <MenuItem key={run.id} value={String(run.id)}>
                    #{run.id} · {run.run_name} · {run.dataset_name}
                  </MenuItem>
                ))}
              </TextField>
              <TextField
                select
                fullWidth
                size="small"
                label="Verified detection evaluation"
                value={draft.validation_run_id}
                onChange={event => changeActionDraft(item, "validation_run_id", event.target.value)}
                disabled={evaluationRunsLoading || Boolean(evaluationRunsError)}
              >
                <MenuItem value="" disabled>Select a verified run</MenuItem>
                {eligibleRuns.map(run => (
                  <MenuItem key={run.id} value={String(run.id)}>
                    #{run.id} · {run.run_name} · {run.verified_by_username}
                  </MenuItem>
                ))}
              </TextField>
              <TextField
                fullWidth
                size="small"
                multiline
                minRows={2}
                label="Completion and verification note (min. 10 characters)"
                value={draft.completion_note}
                onChange={event => changeActionDraft(item, "completion_note", event.target.value)}
                inputProps={{ maxLength: 2000 }}
              />
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
                {evaluationRunsLoading
                  ? "Loading verified evaluation runs."
                  : evaluationRunsError
                    ? `Evaluation runs unavailable: ${evaluationRunsError}`
                    : !baselineRuns.length
                      ? "No earlier baseline run is available. Record a baseline evaluation before completing this action."
                      : !baselineComparable
                        ? "Choose baseline and verified follow-up runs from the same dataset and dataset kind."
                        : eligibleRuns.length
                          ? `Follow-up must verify ${item.technique_ids.length ? item.technique_ids.join(", ") : "at least one ATT&CK technique"} and have comparable rule/technique metrics.`
                          : "No administrator-verified evaluation run currently covers this action."}
              </Typography>
            </>
          )}
          <Button
            size="small"
            variant="outlined"
            disabled={!valid || savingActionId === item.id || assigneesLoading}
            onClick={() => saveAction(item)}
          >
            {savingActionId === item.id ? <CircularProgress size={16} /> : "Save action"}
          </Button>
          {regressionBlockedId === item.id && (
            <Stack gap={0.8}>
              <InlineAlert severity="warning">{actionError}</InlineAlert>
              {isAdmin ? (
                <>
                  <TextField
                    fullWidth
                    size="small"
                    multiline
                    minRows={2}
                    label="Administrator regression override reason (min. 10 characters)"
                    value={regressionOverrideReasons[item.id] || ""}
                    onChange={event => setRegressionOverrideReasons(previous => ({
                      ...previous,
                      [item.id]: event.target.value
                    }))}
                    inputProps={{ maxLength: 2000 }}
                  />
                  <Button
                    size="small"
                    color="warning"
                    variant="contained"
                    disabled={
                      !valid
                      || (regressionOverrideReasons[item.id] || "").trim().length < 10
                      || savingActionId === item.id
                    }
                    onClick={() => saveAction(item, true)}
                  >
                    {savingActionId === item.id
                      ? <CircularProgress size={16} />
                      : "Override and complete"}
                  </Button>
                </>
              ) : (
                <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
                  An administrator must review the comparison and record a reason to override.
                </Typography>
              )}
            </Stack>
          )}
        </Stack>
        <Typography sx={{ mt: 0.5, fontSize: 10, color: colors.textFaint }}>
          <a href={`/cases?case=${encodeURIComponent(item.case_identifier)}`} style={{ color: "inherit" }}>Open case</a>
          {" · "}
          <a href="/validation" style={{ color: "inherit" }}>Detection validation</a>
        </Typography>
      </Box>
    );
  }

  return (
    <Box sx={{ mt: 1.4 }}>
      {showReviews && (
        <>
          <Typography sx={{ mb: 0.5, fontSize: 11, fontWeight: 800, letterSpacing: ".06em", color: colors.textFaint }}>
            CASE CLOSURE FEEDBACK · {feedback.pending_case_closure_total ?? 0} PENDING
          </Typography>
          <Typography sx={{ mb: 0.8, fontSize: 10.5, color: colors.textFaint }}>
            Similar outcomes and ATT&amp;CK mappings are grouped as potentially related; disposition each case separately. Reviews never change production rules.
          </Typography>
          {pendingGroups.map(group => (
            <Box key={group.key} sx={{ mb: 1, p: 1, borderRadius: "8px", bgcolor: colors.bgSoft }}>
              <Typography sx={{ fontSize: 11, fontWeight: 700 }}>
                {group.items.length > 1 ? `${group.items.length} potentially related` : "Case feedback"}
                {" · "}{dispositionLabel(group.outcome)}
                {group.techniqueIds.length ? ` · ${group.techniqueIds.join(", ")}` : " · no ATT&CK technique mapped"}
              </Typography>
              {group.items.map(renderReviewItem)}
            </Box>
          ))}
          {pendingGroups.length === 0 && (
            <Typography sx={{ color: colors.textFaint, fontSize: 12 }}>No pending case closure reviews.</Typography>
          )}
          {reviewError && <InlineAlert severity="error" sx={{ my: 0.8 }}>{reviewError}</InlineAlert>}
          {assigneesError && pendingItems.length > 0 && (
            <InlineAlert severity="error" sx={{ my: 0.8 }}>{assigneesError}</InlineAlert>
          )}
        </>
      )}

      {showActions && (
        <>
          <Typography sx={{ mt: 1.5, mb: 0.5, fontSize: 11, fontWeight: 800, letterSpacing: ".06em", color: colors.textFaint }}>
            {view === "actions" ? "MY DETECTION ACTIONS" : "IMPROVEMENT ACTIONS"} · {feedback.active_case_action_total ?? activeActions.length} ACTIVE
          </Typography>
          {activeActions.map(renderAction)}
          {activeActions.length === 0 && (
            <Typography sx={{ color: colors.textFaint, fontSize: 12 }}>
              {view === "actions" ? "No active actions are assigned to you." : "No active detection-improvement actions."}
            </Typography>
          )}
          {actionError && regressionBlockedId === null && (
            <InlineAlert severity="error" sx={{ my: 0.8 }}>{actionError}</InlineAlert>
          )}
        </>
      )}

      {showReviews && (feedback.recent_case_closures || []).length > 0 && (
        <Box sx={{ mt: 1 }}>
          <Typography sx={{ mb: 0.5, fontSize: 10.5, fontWeight: 800, color: colors.textFaint }}>
            RECENTLY DISPOSITIONED
          </Typography>
          {feedback.recent_case_closures.map(item => (
            <Typography key={item.id} sx={{ mb: 0.4, fontSize: 10.5, color: colors.textDim }}>
              {item.case_identifier} · {dispositionLabel(item.disposition)} · {item.action_status?.replaceAll("_", " ")}
              {" · "}{item.reviewed_by_username} · {new Date(item.reviewed_at).toLocaleString()}
              {item.completion_note ? ` — ${item.completion_note}` : item.review_note ? ` — ${item.review_note}` : ""}
            </Typography>
          ))}
        </Box>
      )}
    </Box>
  );
}
