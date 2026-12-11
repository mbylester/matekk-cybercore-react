import { useState } from "react";
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  MenuItem,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField
} from "@mui/material";
import ResourceState from "./ResourceState.jsx";

export default function UserManagementTable({
  users = [],
  roles = ["viewer", "analyst", "admin"],
  loading = false,
  error = null,
  errorCode = null,
  source = "recorded",
  onRetry,
  canAdmin = false,
  onUpdate,
  adminMode = false,
  currentUserId = "",
  onEnableToggle
}) {
  const [draftRoles, setDraftRoles] = useState({});
  const [saveError, setSaveError] = useState("");
  const [pendingAction, setPendingAction] = useState(null);
  const [saving, setSaving] = useState(false);

  function save(user) {
    const selectedRoles = draftRoles[user.id] ?? user.roles ?? [];
    if (adminMode) {
      setPendingAction({ type: "roles", user, roles: selectedRoles });
      return;
    }
    void applyAction({ type: "roles", user, roles: selectedRoles });
  }

  async function applyAction(action = pendingAction) {
    if (!action) return;
    setSaveError("");
    setSaving(true);
    try {
      const result = action.type === "roles"
        ? await onUpdate?.(action.user, { roles: action.roles })
        : await onEnableToggle?.(action.user, { enabled: action.enabled });
      if (result?.ok === false || result?.applied === false || result?.error) {
        throw new Error(result.error || "User update was not applied.");
      }
      setPendingAction(null);
    } catch (caught) {
      setSaveError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSaving(false);
    }
  }

  function currentRoles(user) {
    return draftRoles[user.id] ?? user.roles ?? [];
  }

  return (
    <Box>
      {saveError && <Alert severity="error" sx={{ mb: 1 }}>{saveError}</Alert>}
      <ResourceState
        loading={loading}
        error={error}
        errorCode={errorCode}
        source={source}
        onRetry={onRetry}
        empty={!users.length}
        emptyMessage="No users are available from the configured identity directory"
      >
        {!canAdmin && users.length > 0 && (
          <Alert severity="info" sx={{ mb: 1 }}>
            Viewing users is read-only. Role changes require an admin role.
          </Alert>
        )}
        <Box sx={{ overflowX: "auto" }}>
          <Table size="small" aria-label="User management">
            <TableHead>
              <TableRow>
                <TableCell>User</TableCell>
                {adminMode && <TableCell>Email</TableCell>}
                <TableCell>Status</TableCell>
                <TableCell>Roles</TableCell>
                {adminMode && <TableCell>Last login</TableCell>}
                <TableCell align="right">Action</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {users.map(user => (
                <TableRow key={user.id || user.sub || user.username} hover>
                  <TableCell>
                    <Box sx={{ fontWeight: 700 }}>{user.display_name || user.name || user.username}</Box>
                    {!adminMode && <Box sx={{ fontSize: 11, color: "text.secondary" }}>{user.email || user.username}</Box>}
                  </TableCell>
                  {adminMode && <TableCell>{user.email || "Not provided"}</TableCell>}
                  <TableCell>
                    <Chip
                      size="small"
                      label={user.enabled === false || user.active === false ? "Disabled" : "Enabled"}
                      color={user.enabled === false || user.active === false ? "default" : "success"}
                      variant="outlined"
                    />
                  </TableCell>
                  <TableCell>
                    {adminMode ? (
                      <Stack direction="row" spacing={1} alignItems="center">
                        <TextField
                          select
                          size="small"
                          value={currentRoles(user)}
                          onChange={event => setDraftRoles(current => ({
                            ...current,
                            [user.id]: event.target.value
                          }))}
                          SelectProps={{
                            multiple: true,
                            renderValue: selected => selected.join(", ")
                          }}
                          aria-label={`Roles for ${user.username}`}
                          sx={{ minWidth: 150 }}
                        >
                          {roles.map(role => (
                            <MenuItem key={role} value={role}>
                              <Checkbox checked={currentRoles(user).includes(role)} size="small" />
                              {role.charAt(0).toUpperCase() + role.slice(1)}
                            </MenuItem>
                          ))}
                        </TextField>
                      </Stack>
                    ) : (
                      <TextField
                        select
                        size="small"
                        value={(draftRoles[user.id] ?? user.roles?.[0] ?? "")}
                        onChange={event => setDraftRoles(current => ({ ...current, [user.id]: event.target.value }))}
                        aria-label={`Role for ${user.username}`}
                      >
                        <MenuItem value="">Unknown</MenuItem>
                        {roles.map(role => (
                          <MenuItem key={role} value={role}>
                            {role.charAt(0).toUpperCase() + role.slice(1)}
                          </MenuItem>
                        ))}
                      </TextField>
                    )}
                  </TableCell>
                  {adminMode && (
                    <TableCell>
                      {user.last_login
                        ? new Date(user.last_login).toLocaleString()
                        : "Not provided"}
                    </TableCell>
                  )}
                  <TableCell align="right">
                    <Stack direction="row" justifyContent="flex-end" spacing={0.5}>
                      <Button
                        size="small"
                        onClick={() => save(user)}
                        disabled={!onUpdate || !canAdmin || saving || (
                          adminMode && JSON.stringify(currentRoles(user)) === JSON.stringify(user.roles || [])
                        )}
                        title={canAdmin ? undefined : "This action requires an admin role."}
                      >
                        Save roles
                      </Button>
                      {adminMode && (
                        <Button
                          size="small"
                          color={user.enabled === false ? "success" : "error"}
                          onClick={() => setPendingAction({
                            type: "enabled",
                            user,
                            enabled: user.enabled === false
                          })}
                          disabled={!onEnableToggle || !canAdmin || saving || user.id === currentUserId}
                          title={user.id === currentUserId
                            ? "Administrators cannot disable their own account."
                            : undefined}
                        >
                          {user.enabled === false ? "Enable" : "Disable"}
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
      <Dialog
        open={Boolean(pendingAction)}
        onClose={() => !saving && setPendingAction(null)}
        maxWidth="xs"
        fullWidth
      >
        <DialogTitle>
          {pendingAction?.type === "roles"
            ? "Confirm role change"
            : `${pendingAction?.enabled ? "Enable" : "Disable"} account`}
        </DialogTitle>
        <DialogContent>
          <Box sx={{ color: "text.secondary", fontSize: 14, lineHeight: 1.6 }}>
            {pendingAction?.type === "roles" ? (
              <>
                Update roles for <strong>{pendingAction.user.username}</strong> to{" "}
                {pendingAction.roles.length ? pendingAction.roles.join(", ") : "no assignable roles"}?
                This changes the access this account receives.
              </>
            ) : pendingAction?.enabled ? (
              <>
                Enable <strong>{pendingAction.user.username}</strong> so the account can sign in
                again. This does not restore previously revoked sessions.
              </>
            ) : (
              <>
                Disable <strong>{pendingAction?.user.username}</strong>? This revokes active
                directory sessions and pauses that user’s saved-search and report schedules.
              </>
            )}
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setPendingAction(null)} disabled={saving}>Cancel</Button>
          <Button
            variant="contained"
            onClick={() => void applyAction()}
            disabled={saving}
          >
            Confirm
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}
