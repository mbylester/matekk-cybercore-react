import { Fragment, useEffect, useMemo, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Collapse,
  FormControl,
  IconButton,
  InputLabel,
  ListItemText,
  MenuItem,
  OutlinedInput,
  Paper,
  Select,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TablePagination,
  TableRow,
  TextField,
  Tooltip,
  Typography
} from "@mui/material";
import { useNavigate } from "react-router-dom";
import CopyIcon from "@mui/icons-material/ContentCopyRounded";
import ExpandMoreIcon from "@mui/icons-material/ExpandMoreRounded";
import OpenInNewIcon from "@mui/icons-material/OpenInNewRounded";
import ResourceState from "./ResourceState.jsx";
import { socApi } from "../services/socApi.js";
import { colors } from "../theme.js";
import {
  distinctUserAccountForms,
  entitySearchUrl,
  formatTimelineTime,
  groupEventsByDay,
  isDomainScopedUser
} from "./entityTimelineUtils.js";

const PAGE_SIZE = 50;
const RANGE_MS = {
  "1h": 60 * 60 * 1000,
  "6h": 6 * 60 * 60 * 1000,
  "24h": 24 * 60 * 60 * 1000,
  "7d": 7 * 24 * 60 * 60 * 1000,
  "30d": 30 * 24 * 60 * 60 * 1000
};

function severityColor(severity) {
  const value = String(severity || "").toLowerCase();
  if (["critical", "crit", "high", "12", "13", "14", "15"].includes(value)) return colors.crit;
  if (["medium", "warning", "warn", "8", "9", "10", "11"].includes(value)) return colors.warn;
  if (["low", "informational", "info"].includes(value)) return colors.ok;
  return colors.textFaint;
}

function eventTime(event) {
  return event.event_time || event.ts || event.timestamp;
}

export default function EntityTimeline({
  entityType,
  entityValue,
  active = true,
  onOpenSearch,
  events: suppliedEvents,
  loading: suppliedLoading = false,
  error: suppliedError = null,
  errorCode: suppliedErrorCode = null,
  source: suppliedSource = "recorded",
  onRetry: suppliedRetry,
  sourceType: suppliedSourceType,
  onSourceTypeChange: suppliedSourceTypeChange,
  sourceTypes: suppliedSourceTypes = []
}) {
  const [range, setRange] = useState("24h");
  const [sort, setSort] = useState("desc");
  const [page, setPage] = useState(0);
  const [selectedTypes, setSelectedTypes] = useState([]);
  const [userAccount, setUserAccount] = useState("");
  const [refreshKey, setRefreshKey] = useState(0);
  const [response, setResponse] = useState({
    data: null,
    source: "unavailable",
    error: null,
    errorCode: null
  });
  const [expandedId, setExpandedId] = useState(null);
  const [rawById, setRawById] = useState({});
  const [rawLoadingId, setRawLoadingId] = useState(null);
  const [rawErrorById, setRawErrorById] = useState({});
  const [showFullRaw, setShowFullRaw] = useState({});
  const navigate = useNavigate();

  const events = suppliedEvents || response.data?.items || [];
  const sourceTypes = suppliedSourceTypes.length
    ? suppliedSourceTypes
    : response.data?.source_types || [];
  const sourceType = suppliedSourceType ?? selectedTypes;
  const isLegacySourceFilter = typeof sourceType === "string";
  const sourceFilter = isLegacySourceFilter
    ? sourceType ? [sourceType] : []
    : sourceType;
  const loading = suppliedEvents ? suppliedLoading : response.loading || (active && !response.data && !response.error);
  const error = suppliedEvents ? suppliedError : response.error;
  const errorCode = suppliedEvents ? suppliedErrorCode : response.errorCode;
  const source = suppliedEvents ? suppliedSource : response.source;
  const retry = suppliedRetry || (() => setRefreshKey(key => key + 1));
  const supported = ["host", "ip", "user"].includes(String(entityType).toLowerCase());
  const matchedAccountForms = useMemo(
    () => distinctUserAccountForms(response.data?.matched_accounts || []),
    [response.data?.matched_accounts]
  );
  const accountChoices = useMemo(
    () => distinctUserAccountForms([...matchedAccountForms, userAccount]),
    [matchedAccountForms, userAccount]
  );
  const visibleAccountForms = matchedAccountForms.slice(0, 5);
  const moreAccountForms = matchedAccountForms.length - visibleAccountForms.length;
  const showAccountFilter = String(entityType).toLowerCase() === "user"
    && !isDomainScopedUser(entityValue)
    && accountChoices.length > 0;

  useEffect(() => {
    setPage(0);
    setSelectedTypes([]);
    setUserAccount("");
    setExpandedId(null);
    setRawById({});
    setRawErrorById({});
    setShowFullRaw({});
  }, [entityType, entityValue]);

  useEffect(() => {
    if (!active || suppliedEvents || !supported || !entityValue) return undefined;
    let current = true;
    const end = new Date();
    const start = new Date(end.getTime() - RANGE_MS[range]);
    setResponse(currentResponse => ({
      ...currentResponse,
      loading: true,
      error: null,
      errorCode: null
    }));
    socApi.getEntityEvents(String(entityType).toLowerCase(), entityValue, {
      limit: PAGE_SIZE,
      offset: page * PAGE_SIZE,
      source_type: selectedTypes,
      user_account: userAccount || undefined,
      start: start.toISOString(),
      end: end.toISOString(),
      sort
    }).then(result => {
      if (!current) return;
      setResponse({ ...result, loading: false });
    }).catch(caught => {
      if (!current) return;
      setResponse({
        data: null,
        source: "error",
        error: caught instanceof Error ? caught.message : String(caught),
        errorCode: caught?.code || null,
        loading: false
      });
    });
    return () => { current = false; };
  }, [active, entityType, entityValue, page, range, refreshKey, selectedTypes, sort, suppliedEvents, supported, userAccount]);

  const dayGroups = useMemo(() => groupEventsByDay(events), [events]);
  const total = suppliedEvents
    ? suppliedEvents.length
    : response.data?.total || 0;

  function changeSourceTypes(next) {
    const values = typeof next === "string" ? next.split(",") : next;
    setPage(0);
    if (onSourceTypeChange) {
      onSourceTypeChange(values[0] || "");
    } else {
      setSelectedTypes(values);
    }
  }

  async function fetchRaw(event) {
    if (rawById[event.id] || rawLoadingId === event.id) return;
    setRawLoadingId(event.id);
    setRawErrorById(current => ({ ...current, [event.id]: null }));
    try {
      const result = await socApi.getEntityEventRaw(
        String(entityType).toLowerCase(),
        entityValue,
        event.id
      );
      if (result.error) {
        setRawErrorById(current => ({ ...current, [event.id]: result.error }));
      } else {
        setRawById(current => ({ ...current, [event.id]: result }));
      }
    } catch (caught) {
      setRawErrorById(current => ({
        ...current,
        [event.id]: caught instanceof Error ? caught.message : String(caught)
      }));
    } finally {
      setRawLoadingId(null);
    }
  }

  async function toggleRaw(event) {
    if (expandedId === event.id) {
      setExpandedId(null);
      return;
    }
    setExpandedId(event.id);
    await fetchRaw(event);
  }

  function openSearch() {
    const url = entitySearchUrl(String(entityType).toLowerCase(), entityValue);
    if (onOpenSearch) onOpenSearch(url);
    else navigate(url);
  }

  if (!supported) {
    return <Alert severity="info">Event timelines are available for hosts, IP addresses, and users.</Alert>;
  }

  return (
    <Stack spacing={1.5} sx={{ minWidth: 0 }}>
      <Stack direction={{ xs: "column", md: "row" }} spacing={1} alignItems={{ md: "center" }}>
        <TextField
          select
          size="small"
          label="Time range"
          value={range}
          onChange={event => {
            setPage(0);
            setRange(event.target.value);
          }}
          sx={{ minWidth: 130 }}
        >
          {Object.keys(RANGE_MS).map(value => (
            <MenuItem key={value} value={value}>{value === "24h" ? "Last 24 hours" : `Last ${value}`}</MenuItem>
          ))}
        </TextField>
        <FormControl size="small" sx={{ minWidth: 200, flex: 1 }}>
          <InputLabel id="entity-source-type-label">Source types</InputLabel>
          <Select
            labelId="entity-source-type-label"
            multiple
            value={sourceFilter}
            onChange={event => changeSourceTypes(event.target.value)}
            input={<OutlinedInput label="Source types" />}
            renderValue={selected => selected.length ? selected.join(", ") : "All source types"}
          >
            {sourceTypes.map(value => (
              <MenuItem key={value} value={value}>
                <ListItemText primary={value} />
              </MenuItem>
            ))}
          </Select>
        </FormControl>
        <TextField
          select
          size="small"
          label="Order"
          value={sort}
          onChange={event => {
            setPage(0);
            setSort(event.target.value);
          }}
          sx={{ minWidth: 140 }}
        >
          <MenuItem value="desc">Newest first</MenuItem>
          <MenuItem value="asc">Oldest first</MenuItem>
        </TextField>
        <Button size="small" variant="outlined" startIcon={<OpenInNewIcon />} onClick={openSearch}>
          Open in Search
        </Button>
      </Stack>

      {showAccountFilter && (
        <Alert severity="info" sx={{ py: 0.25 }}>
          <Stack direction={{ xs: "column", sm: "row" }} spacing={1} alignItems={{ sm: "center" }}>
            <Typography variant="caption">
              {matchedAccountForms.length > 1
                ? `Includes events for ${visibleAccountForms.join(", ")}${moreAccountForms > 0 ? `, and ${moreAccountForms} more` : ""}${response.data?.matched_accounts_truncated ? " (list capped)" : ""}`
                : matchedAccountForms.length === 1
                  ? `Matched account form: ${matchedAccountForms[0]}`
                  : "No account forms were returned for this filter."}
            </Typography>
            <TextField
              select
              size="small"
              label="Narrow to exact account"
              value={userAccount}
              onChange={event => {
                setPage(0);
                setUserAccount(event.target.value);
              }}
              sx={{ minWidth: 220 }}
            >
              <MenuItem value="">All matching accounts</MenuItem>
              {accountChoices.map(account => (
                <MenuItem key={account} value={account}>{account}</MenuItem>
              ))}
            </TextField>
          </Stack>
        </Alert>
      )}

      <ResourceState
        loading={loading}
        error={error}
        errorCode={errorCode}
        source={source}
        onRetry={retry}
        empty={!events.length}
        emptyMessage="No events for this entity in the selected range"
      >
        <Paper variant="outlined" sx={{ overflow: "hidden", borderColor: colors.panelBorder }}>
          <Box sx={{ px: 1.5, py: 0.6, borderBottom: `1px solid ${colors.panelBorder}` }}>
            <Typography variant="caption" color="text.secondary">
              {total.toLocaleString()} events · timestamps shown in your local timezone
            </Typography>
          </Box>
          <Box sx={{ overflowX: "auto" }}>
            <Table size="small" aria-label="Entity event timeline">
              <TableHead>
                <TableRow>
                  <TableCell />
                  <TableCell>Time</TableCell>
                  <TableCell>Source</TableCell>
                  <TableCell>Source IP</TableCell>
                  <TableCell>Destination IP</TableCell>
                  <TableCell>Action</TableCell>
                  <TableCell>Severity</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {dayGroups.map(group => (
                  <Fragment key={group.key}>
                    <TableRow>
                      <TableCell colSpan={7} sx={{
                        py: 0.65,
                        bgcolor: "var(--panel2)",
                        color: colors.accent,
                        fontSize: 11,
                        fontWeight: 800
                      }}>
                        {group.label}
                      </TableCell>
                    </TableRow>
                    {group.events.map(event => {
                      const time = formatTimelineTime(eventTime(event));
                      const raw = rawById[event.id];
                      const rawText = raw?.data?.raw_evidence || "";
                      const rawTruncated = rawText.length > 4000;
                      const visibleRaw = rawTruncated && !showFullRaw[event.id]
                        ? `${rawText.slice(0, 4000)}\n…`
                        : rawText;
                      const isExpanded = expandedId === event.id;
                      const levelColor = severityColor(event.severity);
                      return (
                        <Fragment key={event.id}>
                          <TableRow
                            hover
                            sx={{
                              bgcolor: event.mode === "demo"
                                ? "rgba(255, 170, 0, 0.05)"
                                : event.alert_id ? "rgba(var(--warn-rgb), 0.07)" : undefined
                            }}
                          >
                            <TableCell sx={{ width: 36, px: 0.5 }}>
                              <Tooltip title={isExpanded ? "Hide raw evidence" : "Expand raw evidence"}>
                                <IconButton
                                  size="small"
                                  aria-label={`${isExpanded ? "Collapse" : "Expand"} event ${event.id}`}
                                  onClick={() => void toggleRaw(event)}
                                >
                                  <ExpandMoreIcon sx={{
                                    transform: isExpanded ? "rotate(180deg)" : "none",
                                    transition: "transform 120ms ease"
                                  }} fontSize="small" />
                                </IconButton>
                              </Tooltip>
                            </TableCell>
                            <TableCell sx={{ minWidth: 185, whiteSpace: "nowrap" }}>
                              <Typography variant="caption" display="block">{time.absolute}</Typography>
                              <Typography variant="caption" color="text.secondary">{time.relative}</Typography>
                            </TableCell>
                            <TableCell>
                              <Typography variant="caption">{event.source_type || "—"}</Typography>
                              {event.mode === "demo" && <Chip size="small" label="DEMO" color="warning" sx={{ ml: 0.5, height: 18 }} />}
                            </TableCell>
                            <TableCell sx={{ fontFamily: "ui-monospace, Consolas, monospace", fontSize: 11 }}>{event.source_ip || "—"}</TableCell>
                            <TableCell sx={{ fontFamily: "ui-monospace, Consolas, monospace", fontSize: 11 }}>{event.dest_ip || "—"}</TableCell>
                            <TableCell>{event.action || "—"}</TableCell>
                            <TableCell>
                              <Chip
                                size="small"
                                label={event.severity || "unknown"}
                                sx={{ color: levelColor, borderColor: levelColor, height: 20 }}
                                variant="outlined"
                              />
                              {event.alert_id && (
                                <Stack direction="row" spacing={0.5} sx={{ mt: 0.5 }}>
                                  <Button
                                    size="small"
                                    sx={{ minWidth: 0, p: 0, fontSize: 10 }}
                                    onClick={() => navigate(`/alerts?id=${encodeURIComponent(event.alert_id)}`)}
                                  >
                                    Alert #{event.alert_id}
                                  </Button>
                                  {event.case_id && (
                                    <Button
                                      size="small"
                                      sx={{ minWidth: 0, p: 0, fontSize: 10 }}
                                      onClick={() => navigate(`/cases?case=${encodeURIComponent(event.case_id)}`)}
                                    >
                                      Case #{event.case_id}
                                    </Button>
                                  )}
                                </Stack>
                              )}
                            </TableCell>
                          </TableRow>
                          <TableRow>
                            <TableCell colSpan={7} sx={{ p: 0, border: 0 }}>
                              <Collapse in={isExpanded} timeout="auto" unmountOnExit>
                                <Box sx={{ p: 1.5, bgcolor: "var(--panel2)" }}>
                                  <Typography sx={{ mb: 1, fontSize: 12, fontWeight: 700 }}>
                                    {event.summary || "Raw event evidence"}
                                  </Typography>
                                  {rawLoadingId === event.id && <Typography variant="caption">Loading raw evidence…</Typography>}
                                  {rawErrorById[event.id] && (
                                    <Alert severity="error" action={
                                      <Button size="small" onClick={() => {
                                        setRawById(current => {
                                          const next = { ...current };
                                          delete next[event.id];
                                          return next;
                                        });
                                        void fetchRaw(event);
                                      }}>Retry</Button>
                                    }>
                                      {rawErrorById[event.id]}
                                    </Alert>
                                  )}
                                  {raw && (
                                    <Stack spacing={1}>
                                      {raw.data.redacted && (
                                        <Typography variant="caption" color="text.secondary">
                                          Some values were redacted by server-side rules.
                                        </Typography>
                                      )}
                                      {raw.source === "demo" && (
                                        <Alert severity="warning">Synthetic demo evidence — this is not data collected from the entity.</Alert>
                                      )}
                                      {raw.data.truncated && (
                                        <Alert severity="warning">Server response was capped at {raw.data.max_bytes || 131072} bytes.</Alert>
                                      )}
                                      <Stack direction="row" spacing={1}>
                                        <Button
                                          size="small"
                                          startIcon={<CopyIcon />}
                                          onClick={() => navigator.clipboard?.writeText(rawText)}
                                        >
                                          Copy evidence
                                        </Button>
                                        {rawTruncated && (
                                          <Button size="small" onClick={() => setShowFullRaw(current => ({
                                            ...current,
                                            [event.id]: !current[event.id]
                                          }))}>
                                            {showFullRaw[event.id] ? "Show less" : "Show more"}
                                          </Button>
                                        )}
                                      </Stack>
                                      <Box
                                        component="pre"
                                        sx={{
                                          m: 0,
                                          maxHeight: showFullRaw[event.id] ? 560 : 220,
                                          overflow: "auto",
                                          whiteSpace: "pre-wrap",
                                          overflowWrap: "anywhere",
                                          p: 1,
                                          borderRadius: 1,
                                          bgcolor: colors.bg,
                                          fontFamily: "ui-monospace, Consolas, monospace",
                                          fontSize: 11
                                        }}
                                      >
                                        {visibleRaw}
                                      </Box>
                                    </Stack>
                                  )}
                                </Box>
                              </Collapse>
                            </TableCell>
                          </TableRow>
                        </Fragment>
                      );
                    })}
                  </Fragment>
                ))}
              </TableBody>
            </Table>
          </Box>
          <TablePagination
            component="div"
            count={total}
            page={page}
            rowsPerPage={PAGE_SIZE}
            rowsPerPageOptions={[PAGE_SIZE]}
            onPageChange={(_, nextPage) => setPage(nextPage)}
            labelRowsPerPage="Events per page"
          />
        </Paper>
      </ResourceState>
    </Stack>
  );
}
