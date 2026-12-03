import { useCallback, useEffect, useState } from "react";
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

export default function CaseTasks({
  caseId,
  users,
  teams,
  currentUserSub,
  assignmentDisabled = false,
  onChanged
}) {
  const [tasks, setTasks] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [savingTaskId, setSavingTaskId] = useState(null);
  const [creating, setCreating] = useState(false);
  const [dueDrafts, setDueDrafts] = useState({});
  const [draft, setDraft] = useState({
    title: "",
    description: "",
    dueAt: "",
    assignment: "unassigned"
  });
  const toast = useToast();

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
                      <MenuItem key={value} value={value}>{label}</MenuItem>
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
