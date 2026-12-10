import { useEffect, useState } from "react";
import { Alert, Box, Button, CircularProgress, FormControl, FormLabel, Grid, MenuItem, Select, Stack, TextField, ToggleButton, ToggleButtonGroup, Typography } from "@mui/material";
import PaletteIcon from "@mui/icons-material/PaletteOutlined";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import ScheduleIcon from "@mui/icons-material/ScheduleOutlined";
import RestartIcon from "@mui/icons-material/RestartAltRounded";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import AuditTable from "../components/AuditTable.jsx";
import ReportExportButton from "../components/ReportExportButton.jsx";
import UserManagementTable from "../components/UserManagementTable.jsx";
import { useConsoleSettings } from "../context/ConsoleSettings.jsx";
import { useThemeMode } from "../context/ThemeMode.jsx";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { useAuth } from "../context/AuthContext.jsx";
import { socApi } from "../services/socApi.js";
import { colors } from "../theme.js";
import { api } from "../api/client.js";
import { DEFAULT_CASE_SLA_POLICY } from "../lib/caseSla.js";

export default function Settings({ onOpenPalette }) {
  const { settings, updateSettings } = useConsoleSettings();
  const { mode, setMode } = useThemeMode();
  const { connected } = useLiveConnection();
  const identity = useAuth();
  const canAdmin = identity.roles?.some(role => String(role).toLowerCase() === "admin") || false;
  const [audit, setAudit] = useState({ data: [], source: "unavailable", error: null, errorCode: null });
  const [auditLoading, setAuditLoading] = useState(true);
  const [users, setUsers] = useState({
    data: { users: [], roles: [] },
    source: "unavailable",
    error: null,
    errorCode: null
  });
  const [usersLoading, setUsersLoading] = useState(false);
  const [slaPolicy, setSlaPolicy] = useState(DEFAULT_CASE_SLA_POLICY);
  const [slaTeams, setSlaTeams] = useState([]);
  const [slaLoading, setSlaLoading] = useState(true);
  const [slaSaving, setSlaSaving] = useState(false);
  const [slaError, setSlaError] = useState("");
  const [slaSuccess, setSlaSuccess] = useState("");
  const [teamDirectoryError, setTeamDirectoryError] = useState("");

  async function refreshAudit() {
    setAuditLoading(true);
    try {
      const result = await socApi.getAuditLog(100);
      setAudit({
        ...result,
        data: Array.isArray(result.data) ? result.data : []
      });
    } catch (error) {
      setAudit({
        data: [],
        source: "error",
        error: error instanceof Error ? error.message : String(error),
        errorCode: error?.code || null
      });
    } finally {
      setAuditLoading(false);
    }
  }

  async function refreshUsers() {
    if (!canAdmin) return;
    setUsersLoading(true);
    try {
      const result = await socApi.getUsers();
      setUsers({
        ...result,
        data: {
          users: Array.isArray(result.data?.users) ? result.data.users : [],
          roles: Array.isArray(result.data?.roles) ? result.data.roles : []
        }
      });
    } catch (error) {
      setUsers({
        data: { users: [], roles: [] },
        source: "error",
        error: error instanceof Error ? error.message : String(error),
        errorCode: error?.code || null
      });
    } finally {
      setUsersLoading(false);
    }
  }

  async function updateUser(user, body) {
    const result = await socApi.updateUser(user.id || user.sub, body);
    if (result.ok && result.applied) await refreshUsers();
    return result;
  }

  useEffect(() => {
    let active = true;
    api.caseSlaPolicy()
      .then(policy => {
        if (active) {
          setSlaPolicy(policy);
          setSlaError("");
        }
      })
      .catch(error => {
        if (active) setSlaError(error instanceof Error ? error.message : "Could not load SLA policy.");
      })
      .finally(() => {
        if (active) setSlaLoading(false);
      });
    api.caseAssignees()
      .then(directory => {
        if (active) {
          setSlaTeams(directory.teams || []);
          setTeamDirectoryError("");
        }
      })
      .catch(error => {
        if (active) {
          setTeamDirectoryError(
            error instanceof Error ? error.message : "Could not load escalation teams."
          );
        }
      });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    void refreshAudit();
    if (canAdmin) void refreshUsers();
  }, [canAdmin]);

  function updateCaseTarget(severity, value) {
    setSlaPolicy(current => ({
      ...current,
      caseTargetHours: {
        ...current.caseTargetHours,
        [severity]: Number(value)
      }
    }));
  }

  async function saveSlaPolicy() {
    setSlaSaving(true);
    setSlaError("");
    setSlaSuccess("");
    try {
      const saved = await api.updateCaseSlaPolicy({
        caseTargetHours: {
          critical: Number(slaPolicy.caseTargetHours.critical),
          high: Number(slaPolicy.caseTargetHours.high),
          medium: Number(slaPolicy.caseTargetHours.medium),
          low: Number(slaPolicy.caseTargetHours.low)
        },
        caseDueSoonHours: Number(slaPolicy.caseDueSoonHours),
        taskDueSoonHours: Number(slaPolicy.taskDueSoonHours),
        escalationTeam: slaPolicy.escalationTeam || null
      });
      setSlaPolicy(saved);
      setSlaSuccess("SLA policy saved. The escalation worker will use it on its next scan.");
    } catch (error) {
      setSlaError(error instanceof Error ? error.message : "Could not save SLA policy.");
    } finally {
      setSlaSaving(false);
    }
  }

  function resetPreferences() {
    updateSettings({ refreshSeconds: 5, clockFormat: "24h" });
    setMode("dark");
  }

  return (
    <Layout title="Settings" subtitle="Console preferences and case management policies" connected={connected} onOpenPalette={onOpenPalette}>
      <Stack spacing={2} sx={{ maxWidth: 920 }}>
        <Panel title="Case & Task SLA Policy" meta="Persisted centrally | applied by the escalation worker without a restart">
          {slaError && <Alert severity="error" sx={{ mb: 1.5 }}>{slaError}</Alert>}
          {slaSuccess && <Alert severity="success" sx={{ mb: 1.5 }}>{slaSuccess}</Alert>}
          {teamDirectoryError && <Alert severity="warning" sx={{ mb: 1.5 }}>Could not load escalation teams: {teamDirectoryError}</Alert>}
          {slaLoading && (
            <Stack direction="row" spacing={1} alignItems="center" sx={{ mb: 1.5 }}>
              <CircularProgress size={16} />
              <Typography sx={{ fontSize: 12, color: colors.textFaint }}>Loading SLA policy...</Typography>
            </Stack>
          )}
          {!slaPolicy.canEdit && !slaLoading && !slaError && (
            <Alert severity="info" sx={{ mb: 1.5 }}>Only Keycloak administrators can change SLA policy.</Alert>
          )}
          {slaPolicy.updatedAt && (
            <Typography sx={{ mb: 1.5, fontSize: 11.5, color: colors.textFaint }}>
              Last updated by {slaPolicy.updatedBy || "administrator"} | {new Date(slaPolicy.updatedAt).toLocaleString()}
            </Typography>
          )}
          <Grid container spacing={1.5}>
            {["critical", "high", "medium", "low"].map(severity => (
              <Grid item xs={6} sm={3} key={severity}>
                <TextField
                  fullWidth
                  size="small"
                  type="number"
                  label={`${severity} case target (hours)`}
                  value={slaPolicy.caseTargetHours[severity]}
                  onChange={event => updateCaseTarget(severity, event.target.value)}
                  inputProps={{ min: 1, max: 720, "aria-label": `${severity} case target in hours` }}
                  disabled={slaLoading || !slaPolicy.canEdit}
                />
              </Grid>
            ))}
            <Grid item xs={6} sm={4}>
              <TextField
                fullWidth
                size="small"
                type="number"
                label="Case due-soon window (hours)"
                value={slaPolicy.caseDueSoonHours}
                onChange={event => setSlaPolicy(current => ({
                  ...current,
                  caseDueSoonHours: Number(event.target.value)
                }))}
                inputProps={{ min: 1, max: 720, "aria-label": "Case due-soon window in hours" }}
                disabled={slaLoading || !slaPolicy.canEdit}
              />
            </Grid>
            <Grid item xs={6} sm={4}>
              <TextField
                fullWidth
                size="small"
                type="number"
                label="Task due-soon window (hours)"
                value={slaPolicy.taskDueSoonHours}
                onChange={event => setSlaPolicy(current => ({
                  ...current,
                  taskDueSoonHours: Number(event.target.value)
                }))}
                inputProps={{ min: 1, max: 720, "aria-label": "Task due-soon window in hours" }}
                disabled={slaLoading || !slaPolicy.canEdit}
              />
            </Grid>
            <Grid item xs={12} sm={4}>
              <FormControl fullWidth size="small">
                <FormLabel sx={{ display: "none" }}>Overdue escalation team</FormLabel>
                <Select
                  value={slaPolicy.escalationTeam || ""}
                  onChange={event => setSlaPolicy(current => ({
                    ...current,
                    escalationTeam: event.target.value || null
                  }))}
                  inputProps={{ "aria-label": "Overdue escalation team" }}
                  disabled={slaLoading || !slaPolicy.canEdit || Boolean(teamDirectoryError)}
                  displayEmpty
                >
                  <MenuItem value="">No additional escalation team</MenuItem>
                  {slaPolicy.escalationTeam && !slaTeams.includes(slaPolicy.escalationTeam) && (
                    <MenuItem value={slaPolicy.escalationTeam}>
                      {slaPolicy.escalationTeam} (not in current directory)
                    </MenuItem>
                  )}
                  {slaTeams.map(team => <MenuItem key={team} value={team}>{team}</MenuItem>)}
                </Select>
              </FormControl>
            </Grid>
          </Grid>
          {slaPolicy.canEdit && (
            <Stack direction="row" justifyContent="flex-end" sx={{ mt: 1.5 }}>
              <Button
                variant="contained"
                onClick={saveSlaPolicy}
                disabled={slaLoading || slaSaving}
                startIcon={slaSaving ? <CircularProgress size={14} /> : null}
              >
                Save SLA policy
              </Button>
            </Stack>
          )}
        </Panel>

        <Panel title="Appearance" meta="Applied across the console">
          <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={2}>
            <Stack direction="row" gap={1.2} alignItems="center">
              <Box sx={{ width: 38, height: 38, display: "grid", placeItems: "center", border: `1px solid ${colors.panelBorder}`, borderRadius: "8px", color: colors.accent }}><PaletteIcon fontSize="small" /></Box>
              <Box><Typography sx={{ fontSize: 13, fontWeight: 700 }}>Color theme</Typography><Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>Choose the console's light or dark palette.</Typography></Box>
            </Stack>
            <ToggleButtonGroup exclusive size="small" value={mode} onChange={(_, value) => value && setMode(value)} aria-label="Color theme">
              <ToggleButton value="dark">Dark</ToggleButton>
              <ToggleButton value="light">Light</ToggleButton>
            </ToggleButtonGroup>
          </Stack>
        </Panel>

        <Panel
          title="Audit trail"
          source={audit.source}
          meta={`Latest ${audit.data.length} events`}
          action={<ReportExportButton reportType="audit" filename="cybercore-audit-report.pdf" options={{ filters: { limit: 100 } }} />}
        >
          <AuditTable
            entries={audit.data}
            loading={auditLoading}
            error={audit.error}
            errorCode={audit.errorCode}
            source={audit.source}
            onRetry={() => void refreshAudit()}
          />
        </Panel>

        <Panel
          title="User management"
          source={users.source}
          meta={canAdmin ? "Keycloak directory · admin access" : "Admin access required"}
          action={canAdmin && (
            <Button size="small" onClick={() => void refreshUsers()} disabled={usersLoading} startIcon={<RefreshIcon />}>
              Refresh
            </Button>
          )}
        >
          {canAdmin ? (
            <UserManagementTable
              users={users.data.users}
              roles={users.data.roles.length ? users.data.roles : ["viewer", "analyst", "admin"]}
              loading={usersLoading}
              error={users.error}
              errorCode={users.errorCode}
              source={users.source}
              onRetry={() => void refreshUsers()}
              canAdmin
              onUpdate={updateUser}
            />
          ) : (
            <Alert severity="info">User directory and role controls are available to administrators only.</Alert>
          )}
        </Panel>

        <Panel title="Data & Time" meta="Stored locally in this browser">
          <Stack divider={<Box sx={{ borderBottom: `1px solid ${colors.panelBorder}` }} />}>
            <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1.5} sx={{ py: 1.2 }}>
              <Stack direction="row" gap={1.2} alignItems="center">
                <Box sx={{ width: 38, height: 38, display: "grid", placeItems: "center", border: `1px solid ${colors.panelBorder}`, borderRadius: "8px", color: colors.accent }}><RefreshIcon fontSize="small" /></Box>
                <Box><Typography sx={{ fontSize: 13, fontWeight: 700 }}>Dashboard auto-refresh</Typography><Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>Alerts, agents, cases, and readiness refresh every 5 seconds by default; analytics refreshes at least every 30 seconds.</Typography></Box>
              </Stack>
              <FormControl size="small" sx={{ minWidth: { xs: "100%", sm: 180 } }}>
                <FormLabel sx={{ display: "none" }}>Dashboard auto-refresh interval</FormLabel>
                <Select value={settings.refreshSeconds} onChange={event => updateSettings({ refreshSeconds: Number(event.target.value) })} inputProps={{ "aria-label": "Dashboard auto-refresh interval" }}>
                  <MenuItem value={0}>Off</MenuItem>
                  <MenuItem value={5}>Every 5 seconds</MenuItem>
                  <MenuItem value={30}>Every 30 seconds</MenuItem>
                  <MenuItem value={60}>Every minute</MenuItem>
                  <MenuItem value={300}>Every 5 minutes</MenuItem>
                </Select>
              </FormControl>
            </Stack>

            <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1.5} sx={{ py: 1.2 }}>
              <Stack direction="row" gap={1.2} alignItems="center">
                <Box sx={{ width: 38, height: 38, display: "grid", placeItems: "center", border: `1px solid ${colors.panelBorder}`, borderRadius: "8px", color: colors.accent }}><ScheduleIcon fontSize="small" /></Box>
                <Box><Typography sx={{ fontSize: 13, fontWeight: 700 }}>Clock format</Typography><Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>Uses this device's local time zone.</Typography></Box>
              </Stack>
              <FormControl size="small" sx={{ minWidth: { xs: "100%", sm: 180 } }}>
                <Select value={settings.clockFormat} onChange={event => updateSettings({ clockFormat: event.target.value })} inputProps={{ "aria-label": "Clock format" }}>
                  <MenuItem value="24h">24-hour</MenuItem>
                  <MenuItem value="12h">12-hour</MenuItem>
                </Select>
              </FormControl>
            </Stack>
          </Stack>
        </Panel>

        <Panel title="Preferences" meta="This only resets local console settings">
          <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1.2}>
            <Box><Typography sx={{ fontSize: 13, fontWeight: 700 }}>Restore defaults</Typography><Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>Dark theme, 5-second dashboard refresh and 24-hour local time.</Typography></Box>
            <Button startIcon={<RestartIcon />} variant="outlined" onClick={resetPreferences}>Reset preferences</Button>
          </Stack>
        </Panel>
      </Stack>
    </Layout>
  );
}