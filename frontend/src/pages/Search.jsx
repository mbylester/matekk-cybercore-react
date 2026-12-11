import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  Alert,
  Box,
  Button,
  MenuItem,
  Paper,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Typography
} from "@mui/material";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import ContentCopyIcon from "@mui/icons-material/ContentCopyRounded";
import AddIcon from "@mui/icons-material/AddRounded";
import DeleteOutlineIcon from "@mui/icons-material/DeleteOutlineRounded";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import SavedSearchesPanel from "../components/SavedSearchesPanel.jsx";
import EntityLink from "../components/EntityLink.jsx";
import DataSourceNotice from "../components/DataSourceNotice.jsx";
import DemoDataBanner from "../components/DemoDataBanner.jsx";
import { socApi } from "../services/socApi.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";
import {
  createDefaultFilters,
  localDateTimeInput,
  parseSearchState,
  serializeSearchState,
  simpleStructuredFilters,
  toSearchRequest
} from "./searchState.js";

const PAGE_SIZE = 50;
const SEARCH_RANGE_MINUTES = {
  "1h": 60,
  "6h": 360,
  "24h": 1440,
  "7d": 7 * 1440,
  "30d": 30 * 1440
};

function filtersForTimeRange(filters, range, now = new Date()) {
  const minutes = SEARCH_RANGE_MINUTES[range];
  if (!minutes) return filters;
  return {
    ...filters,
    start_time: localDateTimeInput(new Date(now.getTime() - minutes * 60000)),
    end_time: localDateTimeInput(now)
  };
}

function displayTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

function formatTactic(tactic) {
  return tactic
    .split("-")
    .map(word => word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ")
    .replace("Command And Control", "Command and Control");
}

export default function Search({ onOpenPalette }) {
  const [filters, setFilters] = useState(createDefaultFilters);
  const [timeRange, setTimeRange] = useState("24h");
  const [advancedFilters, setAdvancedFilters] = useState([]);
  const [filterLogic, setFilterLogic] = useState("and");
  const [filterGroups, setFilterGroups] = useState([]);
  const [fieldMetadata, setFieldMetadata] = useState([]);
  const [fieldError, setFieldError] = useState("");
  const [fieldSuggestions, setFieldSuggestions] = useState({});
  const [searchSource, setSearchSource] = useState("live");
  const [copyMessage, setCopyMessage] = useState("");
  const [submittedFilters, setSubmittedFilters] = useState(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [savedSearches, setSavedSearches] = useState({
    data: [],
    source: "unavailable",
    error: null,
    errorCode: null
  });
  const [savedSearchesLoading, setSavedSearchesLoading] = useState(true);
  const [savedSearchRun, setSavedSearchRun] = useState(null);
  const { connected } = useLiveConnection();
  const [params, setParams] = useSearchParams();
  const initializedFromUrl = useRef(false);

  const refreshSavedSearches = useCallback(async () => {
    setSavedSearchesLoading(true);
    try {
      const response = await socApi.getSavedSearches();
      setSavedSearches({
        ...response,
        data: Array.isArray(response.data) ? response.data : []
      });
    } catch (caught) {
      setSavedSearches({
        data: [],
        source: "error",
        error: caught instanceof Error ? caught.message : String(caught),
        errorCode: caught?.code || null
      });
    } finally {
      setSavedSearchesLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshSavedSearches();
  }, [refreshSavedSearches]);

  useEffect(() => {
    let active = true;
    socApi.getSearchFields().then(response => {
      if (!active) return;
      if (response.error) setFieldError(response.error);
      else {
        setFieldError("");
        setFieldMetadata(response.data || []);
      }
    });
    return () => { active = false; };
  }, []);

  const executeSearch = useCallback(async (
    nextFilters,
    offset = 0,
    nextAdvanced = advancedFilters,
    nextLogic = filterLogic,
    nextGroups = filterGroups,
    nextTimeRange = timeRange
  ) => {
    setLoading(true);
    setError("");
    setSubmittedFilters(nextFilters);
    try {
      if (Number.isNaN(new Date(nextFilters.start_time).getTime())
        || Number.isNaN(new Date(nextFilters.end_time).getTime())) {
        throw new Error("Choose a valid start and end time.");
      }
      const start = new Date(nextFilters.start_time);
      const end = new Date(nextFilters.end_time);
      if (start >= end || end - start > 90 * 24 * 60 * 60 * 1000) {
        throw new Error("The time range must be positive and no longer than 90 days.");
      }
      if (nextFilters.event_id.trim() && (
        !/^\d+$/.test(nextFilters.event_id.trim())
        || Number(nextFilters.event_id) > 2147483647
      )) {
        throw new Error("Event ID must be an integer from 0 to 2147483647.");
      }
      const allRows = [
        ...nextAdvanced,
        ...nextGroups.flatMap(group => group.filters || [])
      ];
      if (allRows.length + simpleStructuredFilters(nextFilters).length > 20) {
        throw new Error("A search can contain at most 20 structured filter rows.");
      }
      if (nextGroups.some(group => !group.filters?.length)) {
        throw new Error("Every filter group must contain at least one filter.");
      }
      for (const row of allRows) {
        if (!row.field || !row.operator || !String(row.value || "").trim()) {
          throw new Error("Complete every structured filter before searching.");
        }
        if (row.operator === "in" && !row.value.split(",").some(value => value.trim())) {
          throw new Error("Enter at least one comma-separated value for each in-list filter.");
        }
        const values = row.operator === "in" ? row.value.split(",").map(value => value.trim()) : [row.value];
        if (["event_id", "alert_level"].includes(row.field)
          && values.some(value => Number.isNaN(Number(value)) || !Number.isInteger(Number(value)))) {
          throw new Error(`${row.field === "event_id" ? "Event ID" : "Alert level"} must be an integer.`);
        }
        if (row.field === "event_id" && values.some(value => Number(value) < 0 || Number(value) > 2147483647)) {
          throw new Error("Event ID values must be from 0 to 2147483647.");
        }
        if (row.field === "alert_level" && values.some(value => Number(value) < 0 || Number(value) > 100)) {
          throw new Error("Alert level values must be from 0 to 100.");
        }
        if (values.length > 25 || values.some(value => String(value).length > 256)) {
          throw new Error("Filter values are limited to 256 characters and 25 list entries.");
        }
        if (row.field === "timestamp" && values.some(value => Number.isNaN(new Date(value).getTime()))) {
          throw new Error("Timestamp filters must use a valid date and time.");
        }
      }
      const request = toSearchRequest(
        nextFilters,
        offset,
        nextAdvanced,
        nextLogic,
        nextGroups,
        PAGE_SIZE,
        nextTimeRange
      );
      const response = await socApi.getSearch(request);
      if (response.error) throw new Error(response.error);
      setSearchSource(response.source);
      setResult(response.data);
      setParams({
        state: serializeSearchState({
          filters: nextFilters,
          advancedFilters: nextAdvanced,
          filterLogic: nextLogic,
          filterGroups: nextGroups,
          timeRange: nextTimeRange
        })
      });
    } catch (searchError) {
      setResult(null);
      setError(searchError instanceof Error ? searchError.message : String(searchError));
    } finally {
      setLoading(false);
    }
  }, [advancedFilters, filterLogic, filterGroups, timeRange, setParams]);

  useEffect(() => {
    if (initializedFromUrl.current) return;
    initializedFromUrl.current = true;
    const shared = params.get("state");
    if (shared) {
      try {
        const state = parseSearchState(shared);
        const defaults = createDefaultFilters();
        const restored = filtersForTimeRange(
          { ...defaults, ...(state.filters || {}) },
          state.timeRange
        );
        const advanced = state.advancedFilters;
        const logic = state.filterLogic;
        const groups = state.filterGroups;
        const restoredTimeRange = state.timeRange || "custom";
        setFilters(restored);
        setAdvancedFilters(advanced);
        setFilterLogic(logic);
        setFilterGroups(groups);
        setTimeRange(restoredTimeRange);
        void executeSearch(restored, 0, advanced, logic, groups, restoredTimeRange);
      } catch {
        setError("The shared search URL contains invalid state.");
      }
      return;
    }
    const query = params.get("q");
    if (!query) return;
    const nextFilters = { ...createDefaultFilters(), query };
    setFilters(nextFilters);
    setTimeRange("24h");
    executeSearch(nextFilters, 0, advancedFilters, filterLogic, filterGroups, "24h");
  }, [params, executeSearch]);

  function updateFilter(key, value) {
    if (key === "start_time" || key === "end_time") setTimeRange("custom");
    setFilters(current => {
      const next = { ...current, [key]: value };
      if (key === "attack_types" && value) {
        next.record_type = "alerts";
        next.source_type = "";
      }
      if (key === "record_type" && value === "events") {
        next.attack_types = "";
      }
      return next;
    });
  }

  function clearFilters() {
    const defaults = createDefaultFilters();
    setFilters(defaults);
    setTimeRange("24h");
    setAdvancedFilters([]);
    setFilterGroups([]);
    setFilterLogic("and");
    setSubmittedFilters(null);
    setResult(null);
    setError("");
    setParams({}, { replace: true });
  }

  async function saveSearch(search) {
    const savedQuery = toSearchRequest(
      { ...filters, query: search.query },
      0,
      advancedFilters,
      filterLogic,
      filterGroups,
      PAGE_SIZE,
      timeRange
    );
    const response = await socApi.saveSearch({
      name: search.name,
      query: savedQuery,
      schedule: search.schedule
    });
    if (!response.ok || !response.applied) return response;
    await refreshSavedSearches();
    return response;
  }

  async function updateSavedSearch(id, changes) {
    const response = await socApi.updateSavedSearch(id, changes);
    if (!response.ok || !response.applied) return response;
    await refreshSavedSearches();
    return response;
  }

  async function deleteSavedSearch(id) {
    const response = await socApi.deleteSavedSearch(id);
    if (!response.ok || !response.applied) return response;
    await refreshSavedSearches();
    return response;
  }

  async function runSearch(search) {
    const response = await socApi.runSavedSearch(search.id);
    if (!response.ok || !response.applied) return response;
    const defaultFilters = createDefaultFilters();
    const savedFilters = typeof search.query === "object" && search.query !== null
      ? search.query
      : { query: String(search.query || "") };
    let restoredFilters = {
      ...defaultFilters,
      query: savedFilters.text ?? savedFilters.query ?? "",
      record_type: savedFilters.record_type || defaultFilters.record_type,
      attack_types: savedFilters.attack_types || "",
      hostname: "",
      agent_id: "",
      source_type: "",
      event_id: ""
    };
    if (savedFilters.time_range) {
      restoredFilters = filtersForTimeRange(restoredFilters, savedFilters.time_range);
    }
    for (const key of ["start_time", "end_time"]) {
      const date = new Date(savedFilters[key] || restoredFilters[key]);
      restoredFilters[key] = Number.isNaN(date.getTime())
        ? defaultFilters[key]
        : localDateTimeInput(date);
    }
    const restoreRow = (row, index, prefix) => ({
      ...row,
      id: row.id || `${prefix}-${index}`,
      value: Array.isArray(row.value) ? row.value.join(", ") : String(row.value ?? "")
    });
    const restoredAdvanced = (savedFilters.filters || []).map((row, index) =>
      restoreRow(row, index, "saved-filter")
    );
    const restoredGroups = (savedFilters.groups || []).map((group, groupIndex) => ({
      ...group,
      id: group.id || `saved-group-${groupIndex}`,
      filters: (group.filters || []).map((row, rowIndex) =>
        restoreRow(row, rowIndex, `saved-group-${groupIndex}`)
      )
    }));
    setAdvancedFilters(restoredAdvanced);
    setFilterGroups(restoredGroups);
    setFilterLogic(savedFilters.logic || "and");
    setTimeRange(savedFilters.time_range || "custom");
    setFilters(restoredFilters);
    setSubmittedFilters(restoredFilters);
    setResult(response.data);
    setSearchSource(response.source);
    setParams({
      state: serializeSearchState({
        filters: restoredFilters,
        advancedFilters: restoredAdvanced,
        filterLogic: savedFilters.logic || "and",
        filterGroups: restoredGroups,
        timeRange: savedFilters.time_range || "custom"
      })
    });
    setError("");
    setSavedSearchRun({
      name: search.name,
      matches: response.data?.total ?? response.data?.results?.length ?? 0,
      source: response.source
    });
    return response;
  }

  function addFilter(groupId = null) {
    const first = fieldMetadata[0];
    if (!first) return;
    const row = {
      id: `${Date.now()}-${Math.random()}`,
      field: first.name,
      operator: first.operators[0],
      value: ""
    };
    if (groupId === null) {
      setAdvancedFilters(current => [...current, row]);
    } else {
      setFilterGroups(current => current.map(group => group.id === groupId
        ? { ...group, filters: [...group.filters, row] }
        : group));
    }
  }

  function updateFilterRow(rowId, changes, groupId = null) {
    const updateRows = rows => rows.map(row => row.id === rowId ? { ...row, ...changes } : row);
    if (groupId === null) {
      setAdvancedFilters(updateRows);
    } else {
      setFilterGroups(current => current.map(group => group.id === groupId
        ? { ...group, filters: updateRows(group.filters) }
        : group));
    }
  }

  async function loadSuggestions(rowId, field, prefix) {
    const definition = fieldMetadata.find(item => item.name === field);
    if (!definition?.suggestions) return;
    const response = await socApi.getSearchFieldValues(field, prefix, 20);
    if (!response.error) {
      setFieldSuggestions(current => ({ ...current, [rowId]: response.data }));
    }
  }

  async function copySearchLink() {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setCopyMessage("Search link copied");
    } catch {
      setCopyMessage("Could not copy link; copy it from the address bar.");
    }
    window.setTimeout(() => setCopyMessage(""), 2500);
  }

  const renderFilterRows = (rows, groupId = null) => rows.map(row => {
    const definition = fieldMetadata.find(item => item.name === row.field);
    const operators = definition?.operators || [];
    const removeRow = () => {
      if (groupId === null) {
        setAdvancedFilters(current => current.filter(item => item.id !== row.id));
      } else {
        setFilterGroups(current => current.map(group => group.id === groupId
          ? { ...group, filters: group.filters.filter(item => item.id !== row.id) }
          : group));
      }
    };
    return (
      <Fragment key={row.id}>
      <Stack direction={{ xs: "column", md: "row" }} spacing={1} alignItems={{ md: "center" }}>
        <TextField
          select size="small" label="Field" value={row.field}
          onChange={event => {
            const nextField = fieldMetadata.find(item => item.name === event.target.value);
            updateFilterRow(row.id, {
              field: event.target.value,
              operator: nextField?.operators?.[0] || "equals",
              value: ""
            }, groupId);
          }}
          sx={{ minWidth: 180 }}
        >
          {fieldMetadata.map(field => (
            <MenuItem key={field.name} value={field.name}>{field.label}</MenuItem>
          ))}
        </TextField>
        <TextField
          select size="small" label="Operator" value={row.operator}
          onChange={event => updateFilterRow(row.id, { operator: event.target.value, value: "" }, groupId)}
          sx={{ minWidth: 170 }}
        >
          {operators.map(operator => (
            <MenuItem key={operator} value={operator}>{operator.replaceAll("_", " ")}</MenuItem>
          ))}
        </TextField>
        <TextField
          size="small"
          label={row.operator === "in" ? "Values (comma separated)" : "Value"}
          type={definition?.type === "number" ? "number" : definition?.type === "datetime" ? "datetime-local" : "text"}
          value={row.value}
          onChange={event => {
            updateFilterRow(row.id, { value: event.target.value }, groupId);
            void loadSuggestions(row.id, row.field, event.target.value);
          }}
          inputProps={{
            list: `suggestions-${row.id}`,
            step: definition?.type === "number" ? "1" : undefined
          }}
          sx={{ flex: 1, minWidth: 180 }}
          helperText={row.operator === "in" ? "Separate exact values with commas" : " "}
        />
        <Button size="small" color="inherit" onClick={removeRow} startIcon={<DeleteOutlineIcon />}>Remove</Button>
      </Stack>
      {fieldSuggestions[row.id]?.length > 0 && (
        <datalist id={`suggestions-${row.id}`}>
          {fieldSuggestions[row.id].map(value => <option key={value} value={value} />)}
        </datalist>
      )}
      </Fragment>
    );
  });

  const structuredFilterCount = simpleStructuredFilters(filters).length
    + advancedFilters.length
    + filterGroups.reduce((count, group) => count + group.filters.length, 0);

  const previousOffset = result ? Math.max(0, result.offset - result.limit) : 0;
  const nextOffset = result?.next_offset;

  return (
    <Layout title="Search" subtitle="Investigate retained events and detection alerts"
      connected={connected} onOpenPalette={onOpenPalette}>
      <DataSourceNotice>
        Searches PostgreSQL records within a bounded time range. Query text is a literal substring, not SPL or SQL; OpenSearch is not currently indexed.
      </DataSourceNotice>

      <Paper sx={{ p: "20px 22px", borderRadius: "16px", mb: 2.5, background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Stack
          component="form"
          spacing={1.5}
          onSubmit={event => {
            event.preventDefault();
            executeSearch(filters);
          }}
        >
          <TextField
            label="Text contains"
            size="small"
            value={filters.query}
            onChange={event => updateFilter("query", event.target.value)}
            inputProps={{ maxLength: 512 }}
            helperText="Literal, case-insensitive substring search across event and alert details"
          />
          <Stack direction={{ xs: "column", md: "row" }} gap={1.5}>
            <TextField
              fullWidth label="From" type="datetime-local" size="small"
              value={filters.start_time} onChange={event => updateFilter("start_time", event.target.value)}
              required
              InputLabelProps={{ shrink: true }}
            />
            <TextField
              select fullWidth label="Time range" size="small"
              value={timeRange}
              onChange={event => {
                const range = event.target.value;
                setTimeRange(range);
                if (range !== "custom") {
                  setFilters(current => filtersForTimeRange(current, range));
                }
              }}
            >
              <MenuItem value="1h">Last hour</MenuItem>
              <MenuItem value="6h">Last 6 hours</MenuItem>
              <MenuItem value="24h">Last 24 hours</MenuItem>
              <MenuItem value="7d">Last 7 days</MenuItem>
              <MenuItem value="30d">Last 30 days</MenuItem>
              <MenuItem value="custom">Custom</MenuItem>
            </TextField>
            <TextField
              fullWidth label="To" type="datetime-local" size="small"
              value={filters.end_time} onChange={event => updateFilter("end_time", event.target.value)}
              required
              InputLabelProps={{ shrink: true }}
            />
            <TextField
              select fullWidth label="Record type" size="small"
              value={filters.record_type} onChange={event => updateFilter("record_type", event.target.value)}
            >
              <MenuItem value="all">Events and alerts</MenuItem>
              <MenuItem value="events">Events only</MenuItem>
              <MenuItem value="alerts">Alerts only</MenuItem>
            </TextField>
            <TextField
              select fullWidth label="Attack types" size="small"
              value={filters.attack_types} onChange={event => updateFilter("attack_types", event.target.value)}
              helperText="Filters MITRE-mapped alerts only; raw events are not assigned an attack type."
            >
              <MenuItem value="">All attack types</MenuItem>
              <MenuItem value="recon">Reconnaissance / discovery</MenuItem>
              <MenuItem value="lateral_movement">Lateral movement</MenuItem>
              <MenuItem value="privilege_escalation">Privilege escalation</MenuItem>
              <MenuItem value="exfiltration">Exfiltration</MenuItem>
            </TextField>
          </Stack>
          <Stack direction={{ xs: "column", md: "row" }} gap={1.5}>
            <TextField
              fullWidth label="Hostname contains" size="small" value={filters.hostname}
              onChange={event => updateFilter("hostname", event.target.value)}
            />
            <TextField
              fullWidth label="Agent ID" size="small" value={filters.agent_id}
              onChange={event => updateFilter("agent_id", event.target.value)}
            />
            <TextField
              fullWidth label="Source type" size="small" value={filters.source_type}
              onChange={event => updateFilter("source_type", event.target.value)}
              helperText="Event records only, e.g. sysmon"
            />
            <TextField
              fullWidth label="Event ID" size="small" value={filters.event_id}
              onChange={event => updateFilter("event_id", event.target.value)}
            />
          </Stack>
          <Paper variant="outlined" sx={{ p: 1.5, borderColor: colors.panelBorder, bgcolor: "transparent" }}>
            <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1} sx={{ mb: 1.5 }}>
            <Box>
              <Typography sx={{ fontWeight: 700, fontSize: 13 }}>Structured filters</Typography>
              <Typography variant="caption" color="text.secondary">
                Combine exact, range, and text filters without entering query syntax.
              </Typography>
            </Box>
            <Stack direction="row" spacing={1} alignItems="center">
              <TextField
                select size="small" label="Combine with" value={filterLogic}
                onChange={event => setFilterLogic(event.target.value)}
                sx={{ minWidth: 130 }}
              >
                <MenuItem value="and">AND</MenuItem>
                <MenuItem value="or">OR</MenuItem>
              </TextField>
              <Button size="small" startIcon={<AddIcon />} onClick={() => addFilter()} disabled={!fieldMetadata.length || structuredFilterCount >= 20}>
                Add filter
              </Button>
              <Button
                size="small"
                onClick={() => {
                  const first = fieldMetadata[0];
                  if (!first) return;
                  setFilterGroups(current => [...current, {
                    id: `group-${Date.now()}`,
                    logic: "and",
                    filters: [{
                      id: `group-filter-${Date.now()}`,
                      field: first.name,
                      operator: first.operators[0],
                      value: ""
                    }]
                  }]);
                }}
                disabled={!fieldMetadata.length || structuredFilterCount >= 20}
              >
                Add group
              </Button>
            </Stack>
            </Stack>
            <Stack spacing={1.5}>
              {fieldError && (
                <Alert
                  severity="error"
                  action={<Button color="inherit" size="small" onClick={() => socApi.getSearchFields().then(response => {
                    if (response.error) setFieldError(response.error);
                    else {
                      setFieldError("");
                      setFieldMetadata(response.data || []);
                    }
                  })}>Retry</Button>}
                >
                  {fieldError}
                </Alert>
              )}
            {renderFilterRows(advancedFilters)}
            {filterGroups.map(group => (
              <Paper key={group.id} variant="outlined" sx={{ p: 1.25, borderColor: colors.panelBorder, bgcolor: "var(--panel2)" }}>
                <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" alignItems={{ sm: "center" }} sx={{ mb: 1.25 }}>
                  <Typography variant="caption" sx={{ fontWeight: 800, textTransform: "uppercase" }}>
                    Group
                  </Typography>
                  <Stack direction="row" spacing={1}>
                    <TextField
                      select size="small" label="Group logic" value={group.logic}
                      onChange={event => setFilterGroups(current => current.map(item => item.id === group.id ? { ...item, logic: event.target.value } : item))}
                      sx={{ minWidth: 130 }}
                    >
                      <MenuItem value="and">AND</MenuItem>
                      <MenuItem value="or">OR</MenuItem>
                    </TextField>
                    <Button size="small" onClick={() => addFilter(group.id)} startIcon={<AddIcon />} disabled={structuredFilterCount >= 20}>Add row</Button>
                    <Button size="small" color="inherit" onClick={() => setFilterGroups(current => current.filter(item => item.id !== group.id))}>Remove group</Button>
                  </Stack>
                </Stack>
                <Stack spacing={1}>{renderFilterRows(group.filters, group.id)}</Stack>
              </Paper>
            ))}
            {!advancedFilters.length && !filterGroups.length && (
              <Typography variant="caption" color="text.secondary">No advanced filters added.</Typography>
            )}
            </Stack>
          </Paper>
          <Stack direction="row" gap={1} justifyContent="flex-end">
            <Button type="button" variant="text" onClick={() => void copySearchLink()} startIcon={<ContentCopyIcon />}>
            {copyMessage || "Copy link"}
            </Button>
            <Button type="button" variant="outlined" disabled={loading} onClick={clearFilters}>Clear</Button>
            <Button type="submit" variant="contained" disabled={loading}>
              {loading ? "Searching…" : "Search"}
            </Button>
          </Stack>
        </Stack>
      </Paper>

      <Panel
        title="Saved searches"
        source={savedSearches.source}
        meta="Private to your signed-in account"
        action={(
          <Button
            size="small"
            onClick={() => void refreshSavedSearches()}
            disabled={savedSearchesLoading}
            startIcon={<RefreshIcon />}
          >
            Refresh
          </Button>
        )}
        sx={{ mb: 2 }}
      >
        <SavedSearchesPanel
          searches={savedSearches.data}
          loading={savedSearchesLoading}
          error={savedSearches.error}
          errorCode={savedSearches.errorCode}
          source={savedSearches.source}
          onRetry={() => void refreshSavedSearches()}
          onSave={saveSearch}
          onRun={runSearch}
          onUpdate={updateSavedSearch}
          onDelete={deleteSavedSearch}
          defaultQuery={filters.query}
        />
        {savedSearchRun && (
          <Alert severity={savedSearchRun.source === "demo" ? "warning" : "success"} sx={{ mt: 1.5 }}>
            “{savedSearchRun.name}” returned {savedSearchRun.matches} records.
          </Alert>
        )}
      </Panel>

      {error && (
        <Alert
          severity="error"
          sx={{ mb: 2 }}
          action={<Button color="inherit" size="small" disabled={loading} onClick={() => executeSearch(submittedFilters || filters)}>Retry</Button>}
        >
          {error}
        </Alert>
      )}

      {result && (
        <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
          <DemoDataBanner source={searchSource} sx={{ mb: 1.5 }} />
          <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" gap={1} sx={{ mb: 2 }}>
            <Typography sx={{ fontSize: 14, fontWeight: 700 }}>
              {result.total.toLocaleString()} matching records
            </Typography>
            <Typography sx={{ fontSize: 12, color: colors.textFaint }}>
              PostgreSQL · {result.tookMs == null ? "saved search" : `${result.tookMs} ms`} · {displayTime(result.start_time)} — {displayTime(result.end_time)}
            </Typography>
          </Stack>
          <TableContainer>
            <Table size="small">
              <TableHead>
                <TableRow>
                  {["Time", "Type", "Host", "Agent", "Event ID", "Severity", "User", "Source IP", "Destination IP", "Action", "Attack type", "Details"].map(heading => (
                    <TableCell key={heading} sx={{ fontSize: 11, textTransform: "uppercase", color: colors.textFaint, fontWeight: 700, borderColor: colors.panelBorder }}>
                      {heading}
                    </TableCell>
                  ))}
                </TableRow>
              </TableHead>
              <TableBody>
                {result.results.map(record => (
                  <TableRow key={`${record.record_type}-${record.id}`} hover>
                    <TableCell sx={{ whiteSpace: "nowrap", fontSize: 12, borderColor: colors.panelBorder }}>
                      {displayTime(record.timestamp)}
                    </TableCell>
                    <TableCell sx={{ fontSize: 12, borderColor: colors.panelBorder }}>{record.record_type}</TableCell>
                    <TableCell sx={{ fontSize: 12, borderColor: colors.panelBorder }}>
                      {record.hostname ? <EntityLink value={record.hostname} entityType="host" /> : "—"}
                    </TableCell>
                    <TableCell sx={{ fontSize: 12, borderColor: colors.panelBorder }}>{record.agent_id || "—"}</TableCell>
                    <TableCell sx={{ fontSize: 12, borderColor: colors.panelBorder }}>{record.event_id || "—"}</TableCell>
                    <TableCell sx={{ fontSize: 12, borderColor: colors.panelBorder }}>{record.severity || (record.alert_level != null ? `Level ${record.alert_level}` : "—")}</TableCell>
                    <TableCell sx={{ fontSize: 12, borderColor: colors.panelBorder }}>
                      {record.user ? <EntityLink value={record.user} entityType="user" /> : "—"}
                    </TableCell>
                    <TableCell sx={{ fontSize: 12, borderColor: colors.panelBorder }}>
                      {record.source_ip ? <EntityLink value={record.source_ip} entityType="ip" /> : "—"}
                    </TableCell>
                    <TableCell sx={{ fontSize: 12, borderColor: colors.panelBorder }}>
                      {record.dest_ip ? <EntityLink value={record.dest_ip} entityType="ip" /> : "—"}
                    </TableCell>
                    <TableCell sx={{ fontSize: 12, borderColor: colors.panelBorder }}>{record.action || "—"}</TableCell>
                    <TableCell sx={{ fontSize: 12, borderColor: colors.panelBorder }}>
                      {record.mitre_tactics?.length
                        ? record.mitre_tactics.map(formatTactic).join(", ")
                        : "—"}
                    </TableCell>
                    <TableCell
                      title={record.message || ""}
                      sx={{ maxWidth: 480, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", fontSize: 12, borderColor: colors.panelBorder }}
                    >
                      {record.message || "—"}
                    </TableCell>
                  </TableRow>
                ))}
                {result.results.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={12} align="center" sx={{ py: 4, color: colors.textFaint, borderColor: colors.panelBorder }}>
                      No records matched this search.
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </TableContainer>
          <Stack direction="row" justifyContent="flex-end" gap={1} sx={{ mt: 2 }}>
            <Button variant="outlined" disabled={loading || result.offset === 0} onClick={() => executeSearch(submittedFilters || filters, previousOffset)}>
              Previous
            </Button>
            <Button variant="outlined" disabled={loading || nextOffset === null} onClick={() => executeSearch(submittedFilters || filters, nextOffset)}>
              Next
            </Button>
          </Stack>
        </Paper>
      )}
    </Layout>
  );
}
