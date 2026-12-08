import { useEffect, useMemo, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  Grid,
  MenuItem,
  Paper,
  Stack,
  Tab,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TablePagination,
  TableRow,
  Tabs,
  TextField,
  Typography
} from "@mui/material";
import AdminPanelSettingsOutlinedIcon from "@mui/icons-material/AdminPanelSettingsOutlined";
import KeyOutlinedIcon from "@mui/icons-material/KeyOutlined";
import DevicesOutlinedIcon from "@mui/icons-material/DevicesOutlined";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import ResourceState from "../components/ResourceState.jsx";
import UserManagementTable from "../components/UserManagementTable.jsx";
import { useAuth } from "../context/AuthContext.jsx";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { socApi } from "../services/socApi.js";
import { colors } from "../theme.js";
import {
  ADMIN_USERS_PAGE_SIZE,
  parseAdminUsersState,
  serializeAdminUsersState
} from "./adminUsersState.js";

const EMPTY_USERS = { users: [], roles: ["analyst", "admin"], total: 0 };
const EMPTY_SESSIONS = { items: [], total: 0 };

export default function AdminUsers({ onOpenPalette }) {
  const identity = useAuth();
  const { connected } = useLiveConnection();
  const location = useLocation();
  const navigate = useNavigate();
  const urlState = useMemo(
    () => parseAdminUsersState(location.search),
    [location.search]
  );
  const canAdmin = identity.roles?.some(role => String(role).toLowerCase() === "admin") || false;
  const [userResource, setUserResource] = useState({
    data: EMPTY_USERS,
    source: "recorded",
    error: null,
    errorCode: null,
    loading: true
  });
  const [apiKeyResource, setApiKeyResource] = useState({
    data: { items: [], total: 0 },
    source: "recorded",
    error: null,
    errorCode: null,
    loading: false
  });
  const [sessionResource, setSessionResource] = useState({
    data: EMPTY_SESSIONS,
    source: "recorded",
    error: null,
    errorCode: null,
    loading: false
  });
  const [refreshUsers, setRefreshUsers] = useState(0);
  const [refreshApiKeys, setRefreshApiKeys] = useState(0);
  const [refreshSessions, setRefreshSessions] = useState(0);
  const [pendingSession, setPendingSession] = useState(null);
  const [sessionActionError, setSessionActionError] = useState("");

  function updateUrl(patch) {
    const next = { ...urlState, ...patch };
    navigate({
      pathname: location.pathname,
      search: serializeAdminUsersState(next)
    }, { replace: true });
  }

  useEffect(() => {
    if (!canAdmin || urlState.tab !== "users") return undefined;
    let active = true;
    setUserResource(resource => ({ ...resource, loading: true, error: null }));
    const params = {
      search: urlState.search.trim() || undefined,
      role: urlState.role === "all" ? undefined : urlState.role,
      enabled: urlState.enabled === "all" ? undefined : urlState.enabled === "enabled",
      limit: ADMIN_USERS_PAGE_SIZE,
      offset: urlState.page * ADMIN_USERS_PAGE_SIZE
    };
    socApi.getUsers(params)
      .then(result => {
        if (!active) return;
        setUserResource({
          data: result.data || EMPTY_USERS,
          source: result.source || "error",
          error: result.error || null,
          errorCode: result.errorCode || null,
          loading: false
        });
      })
      .catch(error => {
        if (!active) return;
        setUserResource({
          data: EMPTY_USERS,
          source: "error",
          error: error instanceof Error ? error.message : String(error),
          errorCode: error?.code || null,
          loading: false
        });
      });
    return () => { active = false; };
  }, [
    canAdmin,
    urlState.tab,
    urlState.search,
    urlState.role,
    urlState.enabled,
    urlState.page,
    refreshUsers
  ]);

  useEffect(() => {
    if (!canAdmin || urlState.tab !== "api-keys") return undefined;
    let active = true;
    setApiKeyResource(resource => ({ ...resource, loading: true, error: null }));
    socApi.getAdminApiKeys()
      .then(result => {
        if (!active) return;
        setApiKeyResource({
          data: result.data || { items: [], total: 0 },
          source: result.source || "error",
          error: result.error || null,
          errorCode: result.errorCode || null,
          loading: false
        });
      })
      .catch(error => {
        if (!active) return;
        setApiKeyResource({
          data: { items: [], total: 0 },
          source: "error",
          error: error instanceof Error ? error.message : String(error),
          errorCode: error?.code || null,
          loading: false
        });
      });
    return () => { active = false; };
  }, [canAdmin, urlState.tab, refreshApiKeys]);

  useEffect(() => {
    if (!canAdmin || urlState.tab !== "sessions") return undefined;
    let active = true;
    setSessionResource(resource => ({ ...resource, loading: true, error: null }));
    socApi.getAdminSessions({ limit: 200, offset: 0 })
      .then(result => {
        if (!active) return;
        setSessionResource({
          data: result.data || EMPTY_SESSIONS,
          source: result.source || "error",
          error: result.error || null,
          errorCode: result.errorCode || null,
          loading: false
        });
      })
      .catch(error => {
        if (!active) return;
        setSessionResource({
          data: EMPTY_SESSIONS,
          source: "error",
          error: error instanceof Error ? error.message : String(error),
          errorCode: error?.code || null,
          loading: false
        });
      });
    return () => { active = false; };
  }, [canAdmin, urlState.tab, refreshSessions]);

  async function updateUser(user, body) {
    const result = await socApi.updateUser(user.id || user.sub, body);
    if (result.ok && result.applied) setRefreshUsers(value => value + 1);
    return result;
  }

  async function updateEnabled(user, body) {
    const result = await socApi.updateUser(user.id || user.sub, body);
    if (result.ok && result.applied) setRefreshUsers(value => value + 1);
    return result;
  }

  async function confirmSessionAction() {
    if (!pendingSession) return;
    setSessionActionError("");
    const result = pendingSession.type === "session"
      ? await socApi.revokeAdminSession(pendingSession.session.id)
      : await socApi.revokeUserSessions(pendingSession.user.id);
    if (!result.ok || !result.applied) {
      setSessionActionError(result.error || "The session action was not applied.");
      return;
    }
    setPendingSession(null);
    setRefreshSessions(value => value + 1);
  }

  const users = userResource.data?.users || [];
  const sessions = sessionResource.data?.items || [];
  const totalUsers = userResource.data?.total ?? users.length;
  const enabledFilter = urlState.enabled === "all" ? "all" : urlState.enabled;

  return (
    <Layout
      title="Administration"
      subtitle="Identity directory, API access, and active sessions"
      connected={connected}
      onOpenPalette={onOpenPalette}
    >
      <Stack spacing={2.2}>
        {!canAdmin ? (
          <Alert severity="error" role="alert">This action requires an admin role.</Alert>
        ) : (
          <>
            <Panel
              source="configured"
              title="Privileged access surface"
              meta="Changes are enforced by the API and recorded in the audit trail"
            >
              <Grid container spacing={1.5}>
                {[
                  {
                    label: "Directory",
                    value: "KEYCLOAK",
                    detail: "Roles and enabled state",
                    icon: AdminPanelSettingsOutlinedIcon
                  },
                  {
                    label: "Managed API keys",
                    value: "NOT AVAILABLE",
                    detail: "No per-user key store exists",
                    icon: KeyOutlinedIcon
                  },
                  {
                    label: "Session source",
                    value: "IDENTITY PROVIDER",
                    detail: "Keycloak Admin REST",
                    icon: DevicesOutlinedIcon
                  }
                ].map(({ label, value, detail, icon: Icon }) => (
                  <Grid item xs={12} md={4} key={label}>
                    <Paper
                      variant="outlined"
                      sx={{
                        p: 1.6,
                        height: "100%",
                        borderColor: colors.panelBorder,
                        background: "rgba(6, 18, 30, 0.48)"
                      }}
                    >
                      <Stack direction="row" spacing={1.2} alignItems="center">
                        <Box sx={{
                          width: 36,
                          height: 36,
                          display: "grid",
                          placeItems: "center",
                          border: `1px solid ${colors.panelBorder}`,
                          borderRadius: 1.5,
                          color: colors.accent
                        }}>
                          <Icon fontSize="small" />
                        </Box>
                        <Box>
                          <Typography sx={{ fontSize: 10, letterSpacing: ".12em", color: colors.textFaint, textTransform: "uppercase" }}>
                            {label}
                          </Typography>
                          <Typography sx={{ fontSize: 13, fontWeight: 800, letterSpacing: ".04em" }}>
                            {value}
                          </Typography>
                          <Typography sx={{ fontSize: 11, color: colors.textDim }}>
                            {detail}
                          </Typography>
                        </Box>
                      </Stack>
                    </Paper>
                  </Grid>
                ))}
              </Grid>
            </Panel>

            <Panel
              source="configured"
              title="Administration workspace"
              meta="Directory-backed controls · no credential material is displayed"
            >
              <Tabs
                value={urlState.tab}
                onChange={(_event, tab) => updateUrl({ tab, page: 0 })}
                aria-label="Administration sections"
                sx={{
                  mb: 2,
                  borderBottom: `1px solid ${colors.panelBorder}`,
                  "& .MuiTab-root": { minHeight: 44, textTransform: "none", fontSize: 12.5 }
                }}
              >
                <Tab value="users" label="Users" />
                <Tab value="api-keys" label="API keys" />
                <Tab value="sessions" label="Sessions" />
              </Tabs>

              {urlState.tab === "users" && (
                <Stack spacing={1.5}>
                  <Stack
                    direction={{ xs: "column", md: "row" }}
                    spacing={1}
                    alignItems={{ md: "center" }}
                  >
                    <TextField
                      size="small"
                      fullWidth
                      label="Search username, name, or email"
                      value={urlState.search}
                      onChange={event => updateUrl({ search: event.target.value, page: 0 })}
                      inputProps={{ maxLength: 256 }}
                    />
                    <FormControl size="small" sx={{ minWidth: { xs: "100%", md: 145 } }}>
                      <TextField
                        select
                        label="Role"
                        value={urlState.role}
                        onChange={event => updateUrl({ role: event.target.value, page: 0 })}
                      >
                        <MenuItem value="all">All roles</MenuItem>
                        <MenuItem value="analyst">Analyst</MenuItem>
                        <MenuItem value="admin">Admin</MenuItem>
                      </TextField>
                    </FormControl>
                    <FormControl size="small" sx={{ minWidth: { xs: "100%", md: 155 } }}>
                      <TextField
                        select
                        label="Account state"
                        value={enabledFilter}
                        onChange={event => updateUrl({ enabled: event.target.value, page: 0 })}
                      >
                        <MenuItem value="all">All accounts</MenuItem>
                        <MenuItem value="enabled">Enabled</MenuItem>
                        <MenuItem value="disabled">Disabled</MenuItem>
                      </TextField>
                    </FormControl>
                  </Stack>
                  <UserManagementTable
                    users={users}
                    roles={userResource.data?.roles || ["analyst", "admin"]}
                    loading={userResource.loading}
                    error={userResource.error}
                    errorCode={userResource.errorCode}
                    source={userResource.source}
                    onRetry={() => setRefreshUsers(value => value + 1)}
                    canAdmin={canAdmin && userResource.source !== "demo"}
                    onUpdate={updateUser}
                    onEnableToggle={updateEnabled}
                    adminMode
                    currentUserId={identity.sub}
                  />
                  <TablePagination
                    component="div"
                    count={totalUsers}
                    page={urlState.page}
                    onPageChange={(_event, page) => updateUrl({ page })}
                    rowsPerPage={ADMIN_USERS_PAGE_SIZE}
                    rowsPerPageOptions={[ADMIN_USERS_PAGE_SIZE]}
                    labelDisplayedRows={({ from, to, count }) => `${from}–${to} of ${count}`}
                  />
                </Stack>
              )}

              {urlState.tab === "api-keys" && (
                <Stack spacing={1.5}>
                  {apiKeyResource.loading ? (
                    <ResourceState loading source={apiKeyResource.source} />
                  ) : apiKeyResource.errorCode === "api_key_management_unavailable" ? (
                    <Alert
                      severity="warning"
                      action={(
                        <Button
                          color="inherit"
                          size="small"
                          onClick={() => setRefreshApiKeys(value => value + 1)}
                        >
                          Retry
                        </Button>
                      )}
                    >
                      Per-user API-key management is unavailable. This deployment verifies one
                      process-wide key; it has no owner, prefix, scopes, expiry, last-used record,
                      or revocation store. Key creation and revocation are intentionally disabled.
                    </Alert>
                  ) : (
                    <ResourceState
                      loading={apiKeyResource.loading}
                      error={apiKeyResource.error}
                      errorCode={apiKeyResource.errorCode}
                      source={apiKeyResource.source}
                      onRetry={() => setRefreshApiKeys(value => value + 1)}
                      empty={!apiKeyResource.data?.items?.length}
                      emptyMessage="No managed API keys are recorded."
                    />
                  )}
                  {apiKeyResource.source === "demo" && (
                    <Alert severity="info">
                      Demo mode is read-only. No API key records or credentials are displayed.
                    </Alert>
                  )}
                </Stack>
              )}

              {urlState.tab === "sessions" && (
                <Stack spacing={1.5}>
                  {sessionActionError && <Alert severity="error">{sessionActionError}</Alert>}
                  {sessionResource.loading ? (
                    <ResourceState loading source={sessionResource.source} />
                  ) : sessionResource.errorCode === "session_management_unavailable"
                    || sessionResource.errorCode === "directory_not_configured" ? (
                    <Alert
                      severity="warning"
                      action={(
                        <Button
                          color="inherit"
                          size="small"
                          onClick={() => setRefreshSessions(value => value + 1)}
                        >
                          Retry
                        </Button>
                      )}
                    >
                      Session management unavailable. The configured identity directory must
                      provide its Admin REST session endpoints.
                    </Alert>
                  ) : (
                    <ResourceState
                      loading={sessionResource.loading}
                      error={sessionResource.error}
                      errorCode={sessionResource.errorCode}
                      source={sessionResource.source}
                      onRetry={() => setRefreshSessions(value => value + 1)}
                      empty={!sessions.length}
                      emptyMessage="No active identity-provider sessions were returned."
                    >
                      <Box sx={{ overflowX: "auto" }}>
                        <Table size="small" aria-label="Active user sessions">
                          <TableHead>
                            <TableRow>
                              <TableCell>User</TableCell>
                              <TableCell>Client / app</TableCell>
                              <TableCell>IP address</TableCell>
                              <TableCell>Started</TableCell>
                              <TableCell>Last seen</TableCell>
                              <TableCell align="right">Actions</TableCell>
                            </TableRow>
                          </TableHead>
                          <TableBody>
                            {sessions.map(session => (
                              <TableRow key={session.id} hover>
                                <TableCell>{session.username || session.user_id}</TableCell>
                                <TableCell>{session.client?.join(", ") || "Unknown"}</TableCell>
                                <TableCell>{session.ip_address || "Unknown"}</TableCell>
                                <TableCell>{session.started_at ? new Date(session.started_at).toLocaleString() : "—"}</TableCell>
                                <TableCell>{session.last_seen_at ? new Date(session.last_seen_at).toLocaleString() : "—"}</TableCell>
                                <TableCell align="right">
                                  <Stack direction="row" spacing={0.5} justifyContent="flex-end">
                                    <Button
                                      size="small"
                                      color="error"
                                      disabled={sessionResource.source === "demo"}
                                      onClick={() => setPendingSession({ type: "session", session })}
                                    >
                                      Revoke
                                    </Button>
                                    {!sessions.some(
                                      other => other.user_id === session.user_id
                                        && other.id < session.id
                                    ) && (
                                      <Button
                                        size="small"
                                        color="error"
                                        disabled={sessionResource.source === "demo"}
                                        onClick={() => setPendingSession({
                                          type: "user",
                                          user: {
                                            id: session.user_id,
                                            username: session.username
                                          }
                                        })}
                                      >
                                        Revoke all for user
                                      </Button>
                                    )}
                                  </Stack>
                                </TableCell>
                              </TableRow>
                            ))}
                          </TableBody>
                        </Table>
                      </Box>
                    </ResourceState>
                  )}
                </Stack>
              )}
            </Panel>
          </>
        )}
      </Stack>

      <Dialog
        open={Boolean(pendingSession)}
        onClose={() => setPendingSession(null)}
        maxWidth="xs"
        fullWidth
      >
        <DialogTitle>
          {pendingSession?.type === "session" ? "Revoke active session?" : "Revoke all user sessions?"}
        </DialogTitle>
        <DialogContent>
          This immediately signs out{" "}
          <strong>
            {pendingSession?.type === "session"
              ? pendingSession.session.username
              : pendingSession?.user.username}
          </strong>
          {" "}from the identity provider. The user may need to authenticate again.
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setPendingSession(null)}>Cancel</Button>
          <Button variant="contained" color="error" onClick={() => void confirmSessionAction()}>
            Revoke session
          </Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}
