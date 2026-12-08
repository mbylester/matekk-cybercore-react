import { useEffect, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  IconButton,
  MenuItem,
  Stack,
  Switch,
  TextField,
  Tooltip,
  Typography
} from "@mui/material";
import DeleteOutlineIcon from "@mui/icons-material/DeleteOutlineRounded";
import EditOutlinedIcon from "@mui/icons-material/EditOutlined";
import ResourceState from "./ResourceState.jsx";
import { savedSearchWritePayload } from "./savedSearchForm.js";

export default function SavedSearchesPanel({
  searches = [],
  loading = false,
  error = null,
  errorCode = null,
  source = "recorded",
  defaultQuery = "",
  onRetry,
  onSave,
  onRun,
  onUpdate,
  onDelete
}) {
  const [name, setName] = useState("");
  const [query, setQuery] = useState(defaultQuery);
  const [description, setDescription] = useState("");
  const [scheduleEnabled, setScheduleEnabled] = useState(false);
  const [intervalMinutes, setIntervalMinutes] = useState(15);
  const [threshold, setThreshold] = useState(1);
  const [alertOnAnyMatch, setAlertOnAnyMatch] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [runError, setRunError] = useState("");
  const [writeError, setWriteError] = useState("");
  const [pendingId, setPendingId] = useState("");
  const [editing, setEditing] = useState(null);
  const [editName, setEditName] = useState("");
  const [editQuery, setEditQuery] = useState("");
  const [editDescription, setEditDescription] = useState("");
  const [scheduleDrafts, setScheduleDrafts] = useState({});

  useEffect(() => {
    setScheduleDrafts(Object.fromEntries(searches.map(search => [
      search.id,
      {
        interval_minutes: search.schedule?.interval_minutes || 15,
        threshold: search.schedule?.threshold || 1
      }
    ])));
  }, [searches]);

  useEffect(() => {
    setQuery(defaultQuery);
  }, [defaultQuery]);

  async function run(search) {
    setRunError("");
    try {
      const result = await onRun?.(search);
      if (result?.ok === false || result?.applied === false || result?.error) {
        throw new Error(result.error || "The saved search did not run.");
      }
    } catch (caught) {
      setRunError(caught instanceof Error ? caught.message : String(caught));
    }
  }

  async function submit(event) {
    event.preventDefault();
    setSaveError("");
    try {
      const result = await onSave?.(savedSearchWritePayload({
        name: name.trim(),
        query: query.trim(),
        description: description.trim() || null,
        scheduleEnabled,
        intervalMinutes,
        threshold,
        alertOnAnyMatch
      }));
      if (result?.ok === false || result?.applied === false || result?.error) {
        throw new Error(result.error || "The saved search was not stored.");
      }
      setName("");
      setDescription("");
      setScheduleEnabled(false);
      setAlertOnAnyMatch(false);
    } catch (caught) {
      setSaveError(caught instanceof Error ? caught.message : String(caught));
    }
  }

  async function toggleSchedule(search) {
    setWriteError("");
    setPendingId(search.id);
    const current = search.schedule || {};
    try {
      const result = await onUpdate?.(search.id, {
        schedule: {
          enabled: !current.enabled,
          interval_minutes: current.interval_minutes || 15,
          threshold: current.threshold || 1
        }
      });
      if (result?.ok === false || result?.applied === false || result?.error) {
        throw new Error(result.error || "The schedule change was not stored.");
      }
    } catch (caught) {
      setWriteError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setPendingId("");
    }
  }

  async function saveSchedule(search) {
    const draft = scheduleDrafts[search.id] || {};
    const interval = Number(draft.interval_minutes);
    const alertThreshold = Number(draft.threshold);
    if (!Number.isInteger(interval) || interval < 5 || interval > 1440
      || !Number.isInteger(alertThreshold) || alertThreshold < 1 || alertThreshold > 10000) {
      setWriteError("Schedule interval must be 5–1440 minutes and threshold must be 1–10000.");
      return;
    }
    setWriteError("");
    setPendingId(search.id);
    try {
      const result = await onUpdate?.(search.id, {
        schedule: {
          enabled: Boolean(search.schedule?.enabled),
          interval_minutes: interval,
          threshold: alertThreshold
        }
      });
      if (result?.ok === false || result?.applied === false || result?.error) {
        throw new Error(result.error || "The schedule settings were not stored.");
      }
    } catch (caught) {
      setWriteError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setPendingId("");
    }
  }

  async function remove(search) {
    if (!window.confirm(`Delete saved search "${search.name}"?`)) return;
    setWriteError("");
    setPendingId(search.id);
    try {
      const result = await onDelete?.(search.id);
      if (result?.ok === false || result?.applied === false || result?.error) {
        throw new Error(result.error || "The saved search was not deleted.");
      }
    } catch (caught) {
      setWriteError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setPendingId("");
    }
  }

  function beginEdit(search) {
    setEditing(search);
    setEditName(search.name);
    setEditQuery(typeof search.query === "string"
      ? search.query
      : search.query?.text ?? search.query?.query ?? "");
    setEditDescription(search.description || "");
  }

  async function saveEdit() {
    if (!editing) return;
    setWriteError("");
    setPendingId(editing.id);
    const query = typeof editing.query === "object" && editing.query !== null
      ? { ...editing.query, text: editQuery }
      : editQuery;
    try {
      const result = await onUpdate?.(editing.id, {
        name: editName.trim(),
        description: editDescription.trim() || null,
        query
      });
      if (result?.ok === false || result?.applied === false || result?.error) {
        throw new Error(result.error || "The saved search was not updated.");
      }
      setEditing(null);
    } catch (caught) {
      setWriteError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setPendingId("");
    }
  }

  return (
    <Stack spacing={2}>
      <Stack component="form" direction={{ xs: "column", sm: "row" }} spacing={1} onSubmit={submit}>
        <TextField size="small" label="Name" value={name} onChange={event => setName(event.target.value)} required inputProps={{ maxLength: 100 }} />
        <TextField size="small" fullWidth label="Text contains" value={query} onChange={event => setQuery(event.target.value)} inputProps={{ maxLength: 512 }} />
        <TextField size="small" label="Description (optional)" value={description} onChange={event => setDescription(event.target.value)} inputProps={{ maxLength: 500 }} />
        <Button type="submit" variant="contained" disabled={loading || !onSave}>Save</Button>
      </Stack>
      <Stack direction={{ xs: "column", sm: "row" }} spacing={1.5} alignItems={{ sm: "center" }}>
        <FormControlLabel
          control={<Switch checked={scheduleEnabled} onChange={event => {
            setScheduleEnabled(event.target.checked);
            if (!event.target.checked) setAlertOnAnyMatch(false);
          }} />}
          label="Schedule this search"
        />
        <TextField
          select size="small" label="Run every" value={intervalMinutes}
          onChange={event => setIntervalMinutes(Number(event.target.value))}
          disabled={!scheduleEnabled}
          sx={{ minWidth: 150 }}
        >
          {[5, 15, 30, 60, 240, 1440].map(value => (
            <MenuItem key={value} value={value}>{value < 60 ? `${value} minutes` : value < 1440 ? `${value / 60} hours` : "24 hours"}</MenuItem>
          ))}
        </TextField>
        <TextField
          size="small" type="number" label="Alert at matches" value={threshold}
          onChange={event => setThreshold(event.target.value)}
          inputProps={{ min: 1, max: 10000 }}
          disabled={!scheduleEnabled || alertOnAnyMatch}
          sx={{ width: 160 }}
        />
        <FormControlLabel
          control={<Checkbox checked={alertOnAnyMatch} onChange={event => setAlertOnAnyMatch(event.target.checked)} disabled={!scheduleEnabled} />}
          label="Also alert on count > 0"
        />
      </Stack>
      {saveError && <Alert severity="error">{saveError}</Alert>}
      {runError && <Alert severity="error">{runError}</Alert>}
      {writeError && <Alert severity="error">{writeError}</Alert>}
      <ResourceState
        loading={loading}
        error={error}
        errorCode={errorCode}
        source={source}
        onRetry={onRetry}
        empty={!searches.length}
        emptyMessage="No saved searches yet"
      >
        <Stack divider={<Box sx={{ borderBottom: 1, borderColor: "divider" }} />} spacing={0}>
          {searches.map(search => (
            <Box key={search.id} sx={{ py: 1.25, display: "flex", alignItems: "center", justifyContent: "space-between", gap: 2 }}>
              <Box sx={{ minWidth: 0 }}>
                <Typography sx={{ fontWeight: 700 }}>{search.name}</Typography>
                <Typography noWrap variant="caption" color="text.secondary">{typeof search.query === "string" ? search.query : JSON.stringify(search.query)}</Typography>
                {search.description && <Typography variant="caption" display="block" color="text.secondary">{search.description}</Typography>}
                <Typography variant="caption" display="block" color="text.secondary">
                  {search.schedule?.enabled
                    ? `Scheduled every ${search.schedule.interval_minutes} min · alert at ${search.schedule.threshold}+ matches`
                    : "Manual run"}
                  {search.schedule?.last_run_at ? ` · Last run ${new Date(search.schedule.last_run_at).toLocaleString()}` : ""}
                  {search.schedule?.last_run_status === "failed" ? " · Last run failed" : ""}
                </Typography>
                {search.schedule?.pause_reason === "user_directory_not_configured" && (
                  <Typography variant="caption" display="block" color="warning.main">
                    Schedule paused: user directory not configured
                  </Typography>
                )}
                {search.schedule?.pause_reason === "owner_disabled" && (
                  <Typography variant="caption" display="block" color="warning.main">
                    Schedule paused: owner is disabled or unavailable in the user directory
                  </Typography>
                )}
                {search.schedule?.enabled && (
                  <Stack direction={{ xs: "column", sm: "row" }} spacing={1} alignItems={{ sm: "center" }} sx={{ mt: 1 }}>
                    <TextField
                      select size="small" label="Every"
                      value={scheduleDrafts[search.id]?.interval_minutes || 15}
                      onChange={event => setScheduleDrafts(current => ({
                        ...current,
                        [search.id]: { ...current[search.id], interval_minutes: Number(event.target.value) }
                      }))}
                      sx={{ minWidth: 130 }}
                    >
                      {[5, 15, 30, 60, 240, 1440].map(value => (
                        <MenuItem key={value} value={value}>{value < 60 ? `${value} min` : value < 1440 ? `${value / 60} hr` : "24 hr"}</MenuItem>
                      ))}
                    </TextField>
                    <TextField
                      size="small" type="number" label="Alert at"
                      value={scheduleDrafts[search.id]?.threshold || 1}
                      inputProps={{ min: 1, max: 10000 }}
                      onChange={event => setScheduleDrafts(current => ({
                        ...current,
                        [search.id]: { ...current[search.id], threshold: event.target.value }
                      }))}
                      sx={{ width: 120 }}
                    />
                    <Button size="small" onClick={() => void saveSchedule(search)} disabled={pendingId === search.id}>
                      Save schedule
                    </Button>
                  </Stack>
                )}
              </Box>
              <Stack direction="row" alignItems="center">
                <Tooltip title={search.schedule?.enabled ? "Pause schedule" : "Enable schedule"}>
                  <span>
                    <Switch
                      size="small"
                      checked={Boolean(search.schedule?.enabled)}
                      onChange={() => void toggleSchedule(search)}
                      disabled={!onUpdate || pendingId === search.id}
                      inputProps={{ "aria-label": `${search.schedule?.enabled ? "Pause" : "Enable"} schedule for ${search.name}` }}
                    />
                  </span>
                </Tooltip>
                <Tooltip title="Edit saved search">
                  <span>
                    <IconButton
                      size="small"
                      aria-label={`Edit ${search.name}`}
                      onClick={() => beginEdit(search)}
                      disabled={!onUpdate || pendingId === search.id}
                    >
                      <EditOutlinedIcon fontSize="small" />
                    </IconButton>
                  </span>
                </Tooltip>
                <Button size="small" onClick={() => run(search)} disabled={!onRun || pendingId === search.id}>Run</Button>
                <Tooltip title="Delete saved search">
                  <span>
                    <IconButton
                      size="small"
                      aria-label={`Delete ${search.name}`}
                      onClick={() => void remove(search)}
                      disabled={!onDelete || pendingId === search.id}
                    >
                      <DeleteOutlineIcon fontSize="small" />
                    </IconButton>
                  </span>
                </Tooltip>
              </Stack>
            </Box>
          ))}
        </Stack>
      </ResourceState>
      <Dialog open={Boolean(editing)} onClose={() => setEditing(null)} fullWidth maxWidth="sm">
        <DialogTitle>Edit saved search</DialogTitle>
        <DialogContent>
          <Stack spacing={2} sx={{ pt: 1 }}>
            <TextField
              label="Name" value={editName}
              onChange={event => setEditName(event.target.value)}
              required inputProps={{ maxLength: 100 }}
            />
            <TextField
              label="Description (optional)" value={editDescription}
              onChange={event => setEditDescription(event.target.value)}
              inputProps={{ maxLength: 500 }}
            />
            <TextField
              label="Text contains" value={editQuery}
              onChange={event => setEditQuery(event.target.value)}
              inputProps={{ maxLength: 512 }}
              helperText="Other structured filters and time settings are preserved."
            />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setEditing(null)} disabled={pendingId === editing?.id}>Cancel</Button>
          <Button
            variant="contained"
            onClick={() => void saveEdit()}
            disabled={!editName.trim() || pendingId === editing?.id}
          >
            Save changes
          </Button>
        </DialogActions>
      </Dialog>
    </Stack>
  );
}
