import { useEffect, useState } from "react";
import { Alert, Autocomplete, Box, Button, Stack, TextField, Typography } from "@mui/material";
import { api, detectionAgentApi } from "../api/client.js";
import { canAdminister } from "../auth/roles.js";
import { useAuth } from "../context/AuthContext.jsx";
import { ownerIdFromInput, ownerLabel, ownerOptions } from "../lib/agentOwner.js";

export default function AgentOwner({ agent, onChanged }) {
  const isAdmin = canAdminister(useAuth().roles);
  const [users, setUsers] = useState([]);
  const [listUnavailable, setListUnavailable] = useState(false);
  const [editing, setEditing] = useState(false);
  const [input, setInput] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!isAdmin) return;
    let active = true;
    api.users({ limit: 100 })
      .then(result => { if (active) setUsers(result.users || []); })
      .catch(() => { if (active) setListUnavailable(true); });
    return () => { active = false; };
  }, [isAdmin]);

  const options = ownerOptions(users);
  const ownerId = ownerIdFromInput(input, options);
  const listed = options.some(option => option.id === ownerId);

  const save = async () => {
    setSaving(true);
    setError("");
    try {
      const result = await detectionAgentApi.changeOwner(agent.agent_id, ownerId);
      setEditing(false);
      onChanged(result.owner_user_id);
    } catch (err) {
      setError(err.message || "Could not change the owner.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Box>
      <Stack direction="row" alignItems="center" gap={1}>
        <Typography>Owner: {ownerLabel(agent.owner_user_id, users)}</Typography>
        {isAdmin && !editing && (
          <Button size="small" onClick={() => { setInput(""); setError(""); setEditing(true); }}>Change owner</Button>
        )}
      </Stack>
      {editing && (
        <Stack gap={1} sx={{ my: 1 }}>
          <Autocomplete
            freeSolo
            size="small"
            options={options.map(option => option.label)}
            inputValue={input}
            onInputChange={(_event, value) => setInput(value)}
            disabled={saving}
            renderInput={params => (
              <TextField
                {...params}
                label="New owner"
                helperText={ownerId && !listed
                  ? "This will be saved as a user ID. The agent is hidden from non-admins if the ID is wrong."
                  : listUnavailable
                    ? "The user list is unavailable. Enter the user's Keycloak ID."
                    : "Pick a user, or enter a Keycloak user ID if they are not listed."}
              />
            )}
          />
          {error && <Alert severity="error">{error}</Alert>}
          <Stack direction="row" gap={1}>
            <Button size="small" variant="contained" disabled={!ownerId || saving} onClick={save}>Save owner</Button>
            <Button size="small" disabled={saving} onClick={() => setEditing(false)}>Cancel</Button>
          </Stack>
        </Stack>
      )}
    </Box>
  );
}
