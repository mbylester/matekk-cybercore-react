import { ListSubheader, MenuItem, TextField } from "@mui/material";

export default function CaseAssigneeField({
  value,
  onChange,
  users = [],
  teams = [],
  currentUserSub,
  disabled = false,
  label = "Assignment"
}) {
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
      <MenuItem value="unassigned">Unassigned</MenuItem>
      <ListSubheader>Analysts</ListSubheader>
      {users.map(user => (
        <MenuItem key={user.sub} value={`user:${encodeURIComponent(user.sub)}`}>
          {user.display_name
            ? `${user.display_name} (${user.username})`
            : user.username}
          {user.sub === currentUserSub ? " (you)" : ""}
        </MenuItem>
      ))}
      <ListSubheader>Teams</ListSubheader>
      {teams.map(team => (
        <MenuItem key={team} value={`team:${encodeURIComponent(team)}`}>
          {team}
        </MenuItem>
      ))}
    </TextField>
  );
}
