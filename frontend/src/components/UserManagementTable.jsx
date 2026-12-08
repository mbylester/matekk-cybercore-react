import { useState } from "react";
import { Alert, Box, Button, MenuItem, Table, TableBody, TableCell, TableHead, TableRow, TextField } from "@mui/material";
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
  onUpdate
}) {
  const [draftRoles, setDraftRoles] = useState({});
  const [saveError, setSaveError] = useState("");

  async function save(user) {
    setSaveError("");
    try {
      const role = draftRoles[user.id] ?? user.roles?.[0];
      const result = await onUpdate?.(user, { roles: role ? [role] : [] });
      if (result?.ok === false || result?.applied === false || result?.error) {
        throw new Error(result.error || "User update was not applied.");
      }
    } catch (caught) {
      setSaveError(caught instanceof Error ? caught.message : String(caught));
    }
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
            <TableHead><TableRow><TableCell>User</TableCell><TableCell>Status</TableCell><TableCell>Roles</TableCell><TableCell align="right">Action</TableCell></TableRow></TableHead>
            <TableBody>
              {users.map(user => (
                <TableRow key={user.id || user.sub || user.username} hover>
                  <TableCell>
                    <Box sx={{ fontWeight: 700 }}>{user.display_name || user.name || user.username}</Box>
                    <Box sx={{ fontSize: 11, color: "text.secondary" }}>{user.email || user.username}</Box>
                  </TableCell>
                  <TableCell>{user.enabled === false || user.active === false ? "Disabled" : "Enabled"}</TableCell>
                  <TableCell>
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
                  </TableCell>
                  <TableCell align="right">
                    <Button
                      size="small"
                      onClick={() => save(user)}
                      disabled={!onUpdate || !canAdmin}
                      title={canAdmin ? undefined : "This action requires an admin role."}
                    >
                      Save
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Box>
      </ResourceState>
    </Box>
  );
}
