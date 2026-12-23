import { useCallback, useEffect, useRef, useState } from "react";
import { Link as RouterLink } from "react-router-dom";
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Grid,
  MenuItem,
  Paper,
  Stack,
  TablePagination,
  Tabs,
  Tab,
  TextField,
  Typography
} from "@mui/material";
import AssignmentIcon from "@mui/icons-material/AssignmentOutlined";
import GroupsIcon from "@mui/icons-material/GroupsOutlined";
import ScheduleIcon from "@mui/icons-material/ScheduleOutlined";
import WarningIcon from "@mui/icons-material/WarningAmberOutlined";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import StatCard from "../components/StatCard.jsx";
import { api } from "../api/client.js";
import { getIdentity } from "../auth/keycloak.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { useToast } from "../context/Toast.jsx";
import { colors } from "../theme.js";
import { severityColor, statusColor } from "../lib/badges.js";
import { DEFAULT_CASE_SLA_POLICY } from "../lib/caseSla.js";
import CaseDetectionFeedbackPanel from "../components/CaseDetectionFeedbackPanel.jsx";

const QUEUES = [
  ["mine", "My Tasks"],
  ["team", "Team Tasks"],
  ["due_soon", "Due Soon"],
  ["overdue", "Overdue"],
  ["all", "All Tasks"]
];
const TASK_STATUSES = [
  ["not_started", "Not started"],
  ["in_progress", "In progress"],
  ["blocked", "Blocked"],
  ["done", "Done"]
];
const ROWS_PER_PAGE = 50;

function isOverdue(task) {
  return task.status !== "done"
    && task.dueAt
    && Date.parse(task.dueAt) < Date.now();
}

function taskDueLabel(task) {
  if (!task.dueAt) return "No due date";
  const due = new Date(task.dueAt);
  if (Number.isNaN(due.getTime())) return "Invalid due date";
  return `${isOverdue(task) ? "Overdue · " : "Due · "}${due.toLocaleString()}`;
}

export default function TaskQueue({ onOpenPalette }) {
  const [queue, setQueue] = useState("mine");
  const [teamFilter, setTeamFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("open");
  const [query, setQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [page, setPage] = useState(0);
  const [taskData, setTaskData] = useState({
    items: [],
    total: 0,
    summary: null
  });
  const [actionData, setActionData] = useState({ items: [], total: 0 });
  const [actionLoading, setActionLoading] = useState(true);
  const [actionError, setActionError] = useState("");
  const [teams, setTeams] = useState([]);
  const [directoryError, setDirectoryError] = useState("");
  const [loadingDirectory, setLoadingDirectory] = useState(true);
  const [slaPolicy, setSlaPolicy] = useState(DEFAULT_CASE_SLA_POLICY);
  const [slaPolicyError, setSlaPolicyError] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [updatingTaskId, setUpdatingTaskId] = useState(null);
  const taskRequestId = useRef(0);
  const actionRequestId = useRef(0);
  const { connected } = useLiveConnection();
  const toast = useToast();
  const identity = getIdentity();

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedQuery(query.trim()), 250);
    return () => clearTimeout(timer);
  }, [query]);

  useEffect(() => {
    setPage(0);
  }, [queue, teamFilter, statusFilter, debouncedQuery]);

  useEffect(() => {
    let active = true;
    api.caseAssignees()
      .then(directory => {
        if (!active) return;
        setTeams(directory.teams || []);
        setDirectoryError("");
      })
      .catch(loadError => {
        if (active) {
          setDirectoryError(
            loadError instanceof Error ? loadError.message : "Could not load the case assignment roster."
          );
        }
      })
      .finally(() => {
        if (active) setLoadingDirectory(false);
      });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    let active = true;
    api.caseSlaPolicy()
      .then(policy => {
        if (!active) return;
        setSlaPolicy(policy);
        setSlaPolicyError("");
      })
      .catch(loadError => {
        if (active) {
          setSlaPolicyError(loadError instanceof Error ? loadError.message : "Could not load SLA policy.");
        }
      });
    return () => { active = false; };
  }, []);

  const loadTasks = useCallback(async () => {
    const requestId = taskRequestId.current + 1;
    taskRequestId.current = requestId;
    setLoading(true);
    setError("");
    try {
      const result = await api.caseTaskQueue({
        queue,
        team: queue === "team" && teamFilter !== "all" ? teamFilter : undefined,
        status: statusFilter,
        q: debouncedQuery,
        limit: ROWS_PER_PAGE,
        offset: page * ROWS_PER_PAGE
      });
      if (requestId === taskRequestId.current) setTaskData(result);
    } catch (loadError) {
      if (requestId === taskRequestId.current) {
        setError(loadError instanceof Error ? loadError.message : "Could not load the task queue.");
      }
    } finally {
      if (requestId === taskRequestId.current) setLoading(false);
    }
  }, [debouncedQuery, page, queue, statusFilter, teamFilter]);

  const loadAssignedActions = useCallback(async () => {
    const requestId = actionRequestId.current + 1;
    actionRequestId.current = requestId;
    setActionLoading(true);
    setActionError("");
    try {
      const result = await api.myCaseDetectionActions();
      if (requestId === actionRequestId.current) setActionData(result);
    } catch (loadError) {
      if (requestId === actionRequestId.current) {
        setActionError(
          loadError instanceof Error
            ? loadError.message
            : "Could not load your detection-improvement actions."
        );
      }
    } finally {
      if (requestId === actionRequestId.current) setActionLoading(false);
    }
  }, []);

  useEffect(() => {
    loadTasks();
  }, [loadTasks]);

  useEffect(() => {
    loadAssignedActions();
  }, [loadAssignedActions]);

  async function updateTaskStatus(task, status) {
    if (updatingTaskId !== null) return;
    setUpdatingTaskId(task.id);
    try {
      await api.updateCaseTask(task.caseId, task.id, { status });
      await loadTasks();
      toast(`Task status changed to ${status.replaceAll("_", " ")}`);
    } catch (updateError) {
      toast(updateError instanceof Error ? updateError.message : "Could not update task status", {
        severity: "error"
      });
    } finally {
      setUpdatingTaskId(null);
    }
  }

  const tasksPending = loading && !taskData.summary;
  const summary = taskData.summary || {};
  const teamOptions = teams.map(team => (
    <MenuItem key={team} value={team}>{team}</MenuItem>
  ));
  const refreshQueues = () => Promise.all([loadTasks(), loadAssignedActions()]);

  return (
    <Layout
      title="Task Queue"
      subtitle={`Investigation and detection-improvement work · Due Soon means the next ${slaPolicy.taskDueSoonHours || 24} hours`}
      connected={connected}
      onOpenPalette={onOpenPalette}
      topRight={(
        <Button
          size="small"
          onClick={refreshQueues}
          disabled={loading || actionLoading}
          startIcon={loading || actionLoading ? <CircularProgress size={14} /> : <RefreshIcon />}
        >
          Refresh
        </Button>
      )}
    >
      {slaPolicyError && <Alert severity="warning" sx={{ mb: 1.5 }}>SLA policy could not be loaded: {slaPolicyError}. Showing default targets.</Alert>}
      <Grid container spacing={1.5} sx={{ mb: 2.5 }}>
        <Grid item xs={6} md={3}>
          <StatCard
            source="live"
            loading={tasksPending}
            label="My open tasks"
            value={summary.mine ?? 0}
            hint={identity.username}
            icon={<AssignmentIcon sx={{ fontSize: 16 }} />}
            tone={colors.accent}
            onClick={() => setQueue("mine")}
          />
        </Grid>
        <Grid item xs={6} md={3}>
          <StatCard
            source="live"
            loading={tasksPending}
            label="Team tasks"
            value={summary.team ?? 0}
            hint="assigned to teams"
            icon={<GroupsIcon sx={{ fontSize: 16 }} />}
            tone={colors.accent2}
            onClick={() => setQueue("team")}
          />
        </Grid>
        <Grid item xs={6} md={3}>
          <StatCard
            source="live"
            loading={tasksPending}
            label={`Due within ${slaPolicy.taskDueSoonHours || 24} hours`}
            value={summary.dueSoon ?? 0}
            hint="active tasks"
            icon={<ScheduleIcon sx={{ fontSize: 16 }} />}
            tone={colors.warn}
            onClick={() => setQueue("due_soon")}
          />
        </Grid>
        <Grid item xs={6} md={3}>
          <StatCard
            source="live"
            loading={tasksPending}
            label="Overdue"
            value={summary.overdue ?? 0}
            hint="active tasks past due"
            icon={<WarningIcon sx={{ fontSize: 16 }} />}
            tone={summary.overdue ? colors.crit : colors.ok}
            onClick={() => setQueue("overdue")}
          />
        </Grid>
      </Grid>

      {directoryError && (
        <Alert severity="warning" sx={{ mb: 1.5 }}>
          Team names could not be loaded: {directoryError}
        </Alert>
      )}

      <Panel source="live" title="Investigation Tasks" meta={tasksPending ? "Loading tasks…" : `${taskData.total} tasks`}>
        <Tabs
          value={queue}
          onChange={(_, value) => setQueue(value)}
          variant="scrollable"
          allowScrollButtonsMobile
          aria-label="Task queues"
          sx={{ mb: 1.5, borderBottom: `1px solid ${colors.panelBorder}` }}
        >
          {QUEUES.map(([value, label]) => (
            <Tab key={value} value={value} label={label} />
          ))}
        </Tabs>
        <Stack direction={{ xs: "column", md: "row" }} gap={1.2} sx={{ mb: 1.5 }}>
          <TextField
            size="small"
            value={query}
            onChange={event => setQuery(event.target.value)}
            placeholder="Search task or case"
            inputProps={{ "aria-label": "Search tasks and cases" }}
            sx={{ flex: 1 }}
          />
          {queue === "team" && (
            <TextField
              select
              size="small"
              label="Team"
              value={teamFilter}
              onChange={event => setTeamFilter(event.target.value)}
              disabled={loadingDirectory || Boolean(directoryError)}
              sx={{ minWidth: { xs: "100%", md: 220 } }}
            >
              <MenuItem value="all">All teams</MenuItem>
              {teamOptions}
            </TextField>
          )}
          <TextField
            select
            size="small"
            label="Status"
            value={statusFilter}
            onChange={event => setStatusFilter(event.target.value)}
            sx={{ minWidth: { xs: "100%", md: 180 } }}
          >
            <MenuItem value="open">Active tasks</MenuItem>
            <MenuItem value="all">All statuses</MenuItem>
            {TASK_STATUSES.map(([value, label]) => (
              <MenuItem key={value} value={value}>{label}</MenuItem>
            ))}
          </TextField>
        </Stack>

        {error && (
          <Alert
            severity="error"
            action={<Button color="inherit" size="small" onClick={loadTasks}>Retry</Button>}
            sx={{ mb: 1.5 }}
          >
            {error}
          </Alert>
        )}

        {loading && !taskData.items.length ? (
          <Stack direction="row" gap={1} alignItems="center" justifyContent="center" sx={{ py: 4 }}>
            <CircularProgress size={18} />
            <Typography sx={{ fontSize: 13, color: colors.textFaint }}>Loading tasks…</Typography>
          </Stack>
        ) : taskData.items.length ? (
          <Stack gap={1}>
            {taskData.items.map(task => (
              <Paper
                key={`${task.caseId}-${task.id}`}
                sx={{
                  p: 1.4,
                  borderRadius: "10px",
                  bgcolor: colors.bgSoft,
                  border: `1px solid ${colors.panelBorder}`
                }}
              >
                <Stack
                  direction={{ xs: "column", md: "row" }}
                  alignItems={{ xs: "stretch", md: "center" }}
                  gap={1.2}
                >
                  <Box sx={{ flex: 1, minWidth: 0 }}>
                    <Typography sx={{ fontSize: 13.5, fontWeight: 700, overflowWrap: "anywhere" }}>
                      {task.title}
                    </Typography>
                    {task.description && (
                      <Typography sx={{ fontSize: 11.5, color: colors.textDim, mt: 0.35, whiteSpace: "pre-wrap" }}>
                        {task.description}
                      </Typography>
                    )}
                    <Stack direction="row" gap={0.7} flexWrap="wrap" alignItems="center" sx={{ mt: 0.8 }}>
                      <Button
                        component={RouterLink}
                        to={`/cases?case=${encodeURIComponent(task.caseId)}`}
                        size="small"
                        sx={{ p: 0, minWidth: 0, textTransform: "none" }}
                      >
                        {task.caseId} · {task.caseTitle}
                      </Button>
                      <Chip
                        size="small"
                        label={task.caseSeverity}
                        color={severityColor(task.caseSeverity)}
                        sx={{ textTransform: "capitalize" }}
                      />
                      <Chip
                        size="small"
                        label={`Case · ${task.caseStatus}`}
                        color={statusColor(task.caseStatus)}
                        variant="outlined"
                        sx={{ textTransform: "capitalize" }}
                      />
                      <Chip
                        size="small"
                        variant="outlined"
                        label={`Owner · ${task.assignee}`}
                      />
                      <Chip
                        size="small"
                        color={isOverdue(task) ? "error" : "default"}
                        variant={isOverdue(task) ? "filled" : "outlined"}
                        label={taskDueLabel(task)}
                      />
                    </Stack>
                  </Box>
                  <TextField
                    select
                    size="small"
                    label="Task status"
                    value={task.status}
                    disabled={updatingTaskId !== null}
                    onChange={event => updateTaskStatus(task, event.target.value)}
                    sx={{ minWidth: { xs: "100%", md: 160 } }}
                  >
                    {TASK_STATUSES.map(([value, label]) => (
                      <MenuItem key={value} value={value}>{label}</MenuItem>
                    ))}
                  </TextField>
                </Stack>
              </Paper>
            ))}
            <TablePagination
              component="div"
              count={taskData.total}
              page={page}
              onPageChange={(_, nextPage) => setPage(nextPage)}
              rowsPerPage={ROWS_PER_PAGE}
              rowsPerPageOptions={[ROWS_PER_PAGE]}
            />
          </Stack>
        ) : !error ? (
          <Box sx={{ py: 4, textAlign: "center" }}>
            <Typography sx={{ fontSize: 15, fontWeight: 700 }}>
              {summary.total ? "No tasks match this queue" : "No investigation tasks yet"}
            </Typography>
            <Typography sx={{ fontSize: 12, color: colors.textFaint, mt: 0.5 }}>
              {summary.total
                ? "Try another queue, status, or search term."
                : "Add tasks from a case to build the analyst work queue."}
            </Typography>
          </Box>
        ) : null}
      </Panel>
      <Panel
        source="live"
        title="My Detection Improvement Actions"
        meta={`${actionData.total} active`}
      >
        {actionError && (
          <Alert
            severity="error"
            action={<Button color="inherit" size="small" onClick={loadAssignedActions}>Retry</Button>}
            sx={{ mb: 1.5 }}
          >
            {actionError}
          </Alert>
        )}
        {actionLoading ? (
          <Stack direction="row" gap={1} alignItems="center" justifyContent="center" sx={{ py: 3 }}>
            <CircularProgress size={18} />
            <Typography sx={{ fontSize: 13, color: colors.textFaint }}>Loading assigned actions…</Typography>
          </Stack>
        ) : !actionError ? (
          <CaseDetectionFeedbackPanel
            view="actions"
            feedback={{
              active_case_action_total: actionData.total,
              case_improvement_actions: actionData.items
            }}
            onRefresh={loadAssignedActions}
          />
        ) : null}
      </Panel>
    </Layout>
  );
}
