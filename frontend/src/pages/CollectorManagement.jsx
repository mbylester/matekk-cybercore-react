import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  InputLabel,
  MenuItem,
  Select,
  Stack,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Tooltip,
  Typography
} from "@mui/material";
import AddIcon from "@mui/icons-material/AddRounded";
import HelpOutlineIcon from "@mui/icons-material/HelpOutlineRounded";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import RestartIcon from "@mui/icons-material/RestartAltRounded";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import ResourceState from "../components/ResourceState.jsx";
import TimeRangeChart, { TIME_RANGES } from "../components/TimeRangeChart.jsx";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { useAuth } from "../context/AuthContext.jsx";
import { useToast } from "../context/Toast.jsx";
import { socApi } from "../services/socApi.js";
import { colors } from "../theme.js";

const EMPTY_RESOURCE = { data: null, source: "unavailable", error: null, errorCode: null };
const RANGE_MS = {
  "1h": 60 * 60 * 1000,
  "6h": 6 * 60 * 60 * 1000,
  "24h": 24 * 60 * 60 * 1000,
  "7d": 7 * 24 * 60 * 60 * 1000,
  "30d": 30 * 24 * 60 * 60 * 1000
};
const TYPE_LABELS = {
  tail: "Tail file",
  winlog: "Windows event log",
  winevtlog: "Sysmon / Windows event log",
  systemd: "systemd journal"
};
const SOURCE_TYPE_LABELS = {
  aws_cloudtrail: "AWS CloudTrail",
  dns: "DNS",
  email: "Email",
  firewall: "Firewall",
  m365_audit: "Microsoft 365 audit",
  network_inventory: "Network inventory",
  suricata: "Suricata",
  syslog: "Syslog",
  web_server: "Web server",
  yara: "YARA",
  zeek: "Zeek"
};
const METRIC_SERIES = [
  { key: "recordsIn", label: "Input records", color: colors.accent },
  { key: "recordsOut", label: "Output records", color: colors.accent2 }
];

function isAbsolutePath(value) {
  return value.startsWith("/") || /^[A-Za-z]:[\\/]/.test(value);
}

function relativeTime(value) {
  if (!value) return "Not observed";
  const timestamp = new Date(value).getTime();
  if (!Number.isFinite(timestamp)) return "Not observed";
  const seconds = Math.max(0, Math.floor((Date.now() - timestamp) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

function formatNumber(value) {
  return Number(value || 0).toLocaleString();
}

function formatBytes(value) {
  const bytes = Number(value || 0);
  if (bytes < 1024) return `${formatNumber(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function resourceFrom(result) {
  return {
    data: result?.data ?? null,
    source: result?.source || "error",
    error: result?.error || null,
    errorCode: result?.errorCode || null,
    warning: result?.warning || null,
    status: result?.status ?? null
  };
}

function pendingError(result) {
  return result?.ok === false || result?.applied === false || Boolean(result?.error);
}

export default function CollectorManagement({ onOpenPalette }) {
  const { connected } = useLiveConnection();
  const identity = useAuth();
  const toast = useToast();
  const canAdmin = identity.roles?.some(role => String(role).toLowerCase() === "admin") || false;
  const [statusResource, setStatusResource] = useState({ ...EMPTY_RESOURCE });
  const [inputsResource, setInputsResource] = useState({ ...EMPTY_RESOURCE });
  const [metricsResource, setMetricsResource] = useState({ ...EMPTY_RESOURCE });
  const [loading, setLoading] = useState(true);
  const [history, setHistory] = useState([]);
  const [range, setRange] = useState("1h");
  const [search, setSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState("");
  const [enabledFilter, setEnabledFilter] = useState("");
  const [updatingInputs, setUpdatingInputs] = useState([]);
  const [addingInput, setAddingInput] = useState(false);
  const [restarting, setRestarting] = useState(false);
  const [addDialogOpen, setAddDialogOpen] = useState(false);
  const [restartDialogOpen, setRestartDialogOpen] = useState(false);
  const [inputType, setInputType] = useState("tail");
  const [inputPath, setInputPath] = useState("");
  const [inputChannel, setInputChannel] = useState("");
  const [inputParser, setInputParser] = useState("json");
  const [inputSourceType, setInputSourceType] = useState("");
  const [inputTag, setInputTag] = useState("");
  const [formError, setFormError] = useState("");
  const previousMetrics = useRef(null);

  const refresh = useCallback(async (showLoading = false) => {
    if (showLoading) setLoading(true);
    const [status, inputs, metrics] = await Promise.all([
      socApi.getCollectorStatus(),
      socApi.getCollectorInputs(),
      socApi.getCollectorMetrics()
    ]);
    setStatusResource(resourceFrom(status));
    setInputsResource(resourceFrom(inputs));
    setMetricsResource(resourceFrom(metrics));

    const point = metrics?.data;
    if (point && Number.isFinite(Number(point.inputRecords))) {
      const current = {
        inputRecords: Number(point.inputRecords || 0),
        outputRecords: Number(point.outputRecords || 0)
      };
      const previous = previousMetrics.current;
      const minute = Math.floor(Date.now() / 60000) * 60000;
      const sample = {
        timestamp: minute,
        time: new Date(minute).toLocaleString(undefined, {
          month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"
        }),
        recordsIn: previous ? Math.max(0, current.inputRecords - previous.inputRecords) : 0,
        recordsOut: previous ? Math.max(0, current.outputRecords - previous.outputRecords) : 0
      };
      previousMetrics.current = current;
      setHistory(currentHistory => {
        const last = currentHistory[currentHistory.length - 1];
        const next = last?.timestamp === sample.timestamp
          ? [...currentHistory.slice(0, -1), {
            ...last,
            recordsIn: last.recordsIn + sample.recordsIn,
            recordsOut: last.recordsOut + sample.recordsOut
          }]
          : [...currentHistory, sample];
        return next.slice(-43200);
      });
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    let timer;
    let active = true;
    const poll = async () => {
      if (!active || document.visibilityState !== "visible") return;
      await refresh();
    };
    const syncPolling = () => {
      if (timer) window.clearInterval(timer);
      timer = undefined;
      if (document.visibilityState === "visible") {
        void poll();
        timer = window.setInterval(poll, 12000);
      }
    };
    document.addEventListener("visibilitychange", syncPolling);
    syncPolling();
    return () => {
      active = false;
      if (timer) window.clearInterval(timer);
      document.removeEventListener("visibilitychange", syncPolling);
    };
  }, [refresh]);

  const inputs = Array.isArray(inputsResource.data?.inputs) ? inputsResource.data.inputs : [];
  const filteredInputs = useMemo(() => inputs.filter(input => {
    const query = search.trim().toLowerCase();
    const matchesText = !query || [
      input.id,
      input.tag,
      input.name,
      input.type,
      input.path,
      input.channel,
      input.parser,
      input.sourceType
    ].some(value => String(value || "").toLowerCase().includes(query));
    const matchesType = !typeFilter || input.type === typeFilter;
    const matchesEnabled = !enabledFilter
      || (enabledFilter === "enabled" ? input.enabled : !input.enabled);
    return matchesText && matchesType && matchesEnabled;
  }), [inputs, search, typeFilter, enabledFilter]);
  const groupedInputs = useMemo(() => {
    const groups = new Map();
    for (const input of filteredInputs) {
      if (!groups.has(input.type)) groups.set(input.type, []);
      groups.get(input.type).push(input);
    }
    return [...groups.entries()];
  }, [filteredInputs]);
  const chartData = useMemo(() => {
    const cutoff = Date.now() - RANGE_MS[range];
    return history.filter(point => point.timestamp >= cutoff);
  }, [history, range]);

  async function toggleInput(input, enabled) {
    if (!canAdmin || inputsResource.source === "demo") return;
    setUpdatingInputs(current => [...current, input.id]);
    setInputsResource(current => ({
      ...current,
      data: {
        ...current.data,
        inputs: (current.data?.inputs || []).map(item =>
          item.id === input.id ? { ...item, enabled } : item
        )
      }
    }));
    const result = await socApi.toggleCollectorInput(input.id, enabled);
    if (pendingError(result)) {
      setInputsResource(current => ({
        ...current,
        data: {
          ...current.data,
          inputs: (current.data?.inputs || []).map(item =>
            item.id === input.id ? { ...item, enabled: input.enabled } : item
          )
        }
      }));
      toast(result.error || "Collector input change was not saved.", { severity: "error" });
    } else {
      toast("Input change saved. Restart the collector to apply it.", { severity: "info" });
      await refresh();
    }
    setUpdatingInputs(current => current.filter(id => id !== input.id));
  }

  async function saveInput() {
    setFormError("");
    const tag = inputTag.trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(tag)) {
      setFormError("Use a tag beginning with a letter or number; '.', '_' and '-' are also allowed.");
      return;
    }
    if (inputType === "tail") {
      const path = inputPath.trim();
      if (!path || !isAbsolutePath(path) || path.split(/[\\/]/).includes("..")) {
        setFormError("Enter an absolute path within an allowed collector data directory.");
        return;
      }
      if (/[;&|<>`\r\n]/.test(path)) {
        setFormError("The path contains unsupported characters.");
        return;
      }
    }
    if (["winlog", "winevtlog"].includes(inputType) && !inputChannel.trim()) {
      setFormError("Select or enter a Windows event channel.");
      return;
    }

    const body = {
      type: inputType,
      tag,
      source_type: inputSourceType || null,
      ...(inputType === "tail" ? { path: inputPath.trim(), parser: inputParser || null } : {}),
      ...(inputType === "winlog" || inputType === "winevtlog"
        ? { channel: inputChannel.trim() }
        : {})
    };
    setAddingInput(true);
    const result = await socApi.addCollectorInput(body);
    setAddingInput(false);
    if (pendingError(result)) {
      setFormError(result.error || "The input was not added.");
      return;
    }
    setAddDialogOpen(false);
    setInputPath("");
    setInputChannel("");
    setInputTag("");
    setInputSourceType("");
    toast("Input saved. Restart the collector to apply it.", { severity: "success" });
    await refresh();
  }

  async function restartCollector() {
    setRestarting(true);
    const result = await socApi.restartCollector();
    setRestarting(false);
    setRestartDialogOpen(false);
    if (pendingError(result)) {
      toast(result.error || "Collector restart failed.", { severity: "error" });
      await refresh();
      return;
    }
    toast(result.data?.status === "reloaded" ? "Fluent Bit configuration reloaded." : "Fluent Bit restarted.", {
      severity: "success"
    });
    await refresh();
  }

  const collector = statusResource.data?.collector || {};
  const metrics = metricsResource.data || collector.metrics || {};
  const metricsAvailable = Boolean(metricsResource.data || collector.metrics?.collectedAt);
  const isNotConfigured = collector.errorCode === "collector_not_configured"
    || inputsResource.errorCode === "collector_not_configured"
    || metricsResource.errorCode === "collector_not_configured";
  const heartbeatTime = collector.lastHeartbeat ? new Date(collector.lastHeartbeat).getTime() : 0;
  const heartbeatStale = Boolean(collector.stale || (heartbeatTime && Date.now() - heartbeatTime > 30000));
  const agentLastSeen = statusResource.data?.lastUpdate
    ? `${String(statusResource.data.state || "unknown").toUpperCase()} · ${relativeTime(statusResource.data.lastUpdate)}`
    : `${String(statusResource.data?.state || "unknown").toUpperCase()} · not recorded`;
  const pendingRestart = Boolean(inputsResource.data?.pendingRestart);
  const types = inputsResource.data?.types || [];
  const parsers = inputsResource.data?.parsers || [];
  const sourceTypes = inputsResource.data?.sourceTypes || [];
  const writeControlsDisabled = !canAdmin || inputsResource.source === "demo" || isNotConfigured;
  const actionTooltip = !canAdmin
    ? "This action requires an admin role."
    : inputsResource.source === "demo"
      ? "Write actions are disabled while showing demo data."
      : undefined;

  return (
    <Layout
      title="Collector Management"
      subtitle="Fluent Bit health, inputs, and ingestion controls"
      connected={connected}
      onOpenPalette={onOpenPalette}
      topRight={(
        <Stack direction="row" spacing={1}>
          <Button
            startIcon={<RefreshIcon />}
            onClick={() => refresh(true)}
            disabled={loading}
            size="small"
          >
            Refresh
          </Button>
          <Tooltip title={actionTooltip || ""}>
            <span>
              <Button
                startIcon={<RestartIcon />}
                variant="contained"
                onClick={() => setRestartDialogOpen(true)}
                disabled={writeControlsDisabled || restarting}
                size="small"
              >
                Restart collector
              </Button>
            </span>
          </Tooltip>
        </Stack>
      )}
    >
      <Stack spacing={2.2}>
        {isNotConfigured && (
          <Alert severity="warning" role="alert">
            <strong>Collector not configured.</strong>{" "}
            {collector.error || inputsResource.error || metricsResource.error
              || "Configure a writable Fluent Bit profile before managing inputs."}
          </Alert>
        )}
        {statusResource.errorCode === "collector_unreachable" && (
          <Alert severity="error">
            Fluent Bit metrics are unreachable. The collector may be stopped or its metrics URL may be misconfigured.
          </Alert>
        )}
        {pendingRestart && (
          <Alert severity="info" action={<Chip size="small" label="Applied after restart" />}>
            Input changes are saved but are not active yet.
          </Alert>
        )}

        <Panel title="Collector health" meta="12-second polling · pauses when this tab is hidden" source={statusResource.source}>
          <ResourceState
            loading={loading && !statusResource.data}
            error={statusResource.error && !isNotConfigured ? statusResource.error : null}
            errorCode={statusResource.errorCode}
            source={statusResource.source}
            onRetry={() => refresh(true)}
          >
            {statusResource.data && (
              <Stack spacing={2}>
                <Box sx={{ display: "grid", gridTemplateColumns: { xs: "repeat(2, 1fr)", lg: "repeat(3, 1fr)" }, gap: 1.2 }}>
                  {[
                    {
                      label: "Collector (Fluent Bit)",
                      value: isNotConfigured ? "Not configured" : collector.connected ? "Connected" : "Disconnected",
                      tooltip: "Whether the API can reach Fluent Bit's metrics endpoint. This does not indicate whether an endpoint agent is sending events."
                    },
                    { label: "Input records", value: metricsAvailable ? formatNumber(metrics.inputRecords) : "Unavailable" },
                    { label: "Output records", value: metricsAvailable ? formatNumber(metrics.outputRecords) : "Unavailable" },
                    {
                      label: "Errors / retries",
                      value: metricsAvailable
                        ? `${formatNumber(metrics.errors)} / ${formatNumber(metrics.retries)}`
                        : "Unavailable"
                    },
                    {
                      label: "Uptime",
                      value: !metricsAvailable || metrics.uptimeSeconds == null
                        ? "Unavailable"
                        : `${Math.floor(metrics.uptimeSeconds / 3600)}h`
                    },
                    {
                      label: "Agent last seen",
                      value: agentLastSeen,
                      tooltip: "Agent status and last-seen timestamp from the API's agent inventory. This is separate from Fluent Bit metrics reachability."
                    }
                  ].map(({ label, value, tooltip }) => (
                    <Box key={label} sx={{ p: 1.4, minHeight: 76, border: `1px solid ${colors.panelBorder}`, borderRadius: 2, bgcolor: "rgba(255,255,255,0.018)" }}>
                      <Stack direction="row" spacing={0.6} alignItems="center">
                        <Typography sx={{ fontSize: 10, textTransform: "uppercase", letterSpacing: ".1em", color: colors.textFaint }}>{label}</Typography>
                        {tooltip && (
                          <Tooltip title={tooltip} arrow>
                            <Box component="span" sx={{ display: "inline-flex", color: colors.textFaint, cursor: "help" }}>
                              <HelpOutlineIcon sx={{ fontSize: 13 }} />
                            </Box>
                          </Tooltip>
                        )}
                      </Stack>
                      <Typography sx={{ mt: 0.7, fontSize: 17, fontWeight: 700, color: label === "Collector (Fluent Bit)" && collector.connected ? colors.ok : colors.text }}>
                        {value}
                      </Typography>
                    </Box>
                  ))}
                </Box>
                <Stack direction={{ xs: "column", sm: "row" }} spacing={1} alignItems={{ sm: "center" }}>
                  <Tooltip title="Time the API last successfully fetched Fluent Bit metrics; it is not an endpoint-agent heartbeat." arrow>
                    <Typography component="span" sx={{ fontSize: 12, color: colors.textDim, cursor: "help" }}>
                      Metrics endpoint checked: {collector.lastHeartbeat ? `${relativeTime(collector.lastHeartbeat)} · ${new Date(collector.lastHeartbeat).toLocaleTimeString()}` : "Not checked"}
                    </Typography>
                  </Tooltip>
                  {heartbeatStale && !isNotConfigured && (
                    <Chip color="warning" size="small" label="Heartbeat stale (>30s)" />
                  )}
                  <Typography sx={{ fontSize: 12, color: colors.textFaint }}>
                    Bytes in/out: {metricsAvailable ? `${formatBytes(metrics.inputBytes)} / ${formatBytes(metrics.outputBytes)}` : "Unavailable"}
                    {" · "}Dropped: {metricsAvailable ? formatNumber(metrics.droppedRecords) : "Unavailable"}
                  </Typography>
                </Stack>
                {collector.error && !isNotConfigured && (
                  <Alert severity="warning">{collector.error}</Alert>
                )}
              </Stack>
            )}
          </ResourceState>
        </Panel>

        <Panel title="Ingestion throughput" meta="Records observed per minute" source={metricsResource.source}>
          <TimeRangeChart
            data={chartData}
            range={range}
            onRangeChange={value => {
              if (TIME_RANGES.includes(value)) setRange(value);
            }}
            source={metricsResource.source}
            loading={loading && !metricsResource.data}
            error={metricsResource.error && !isNotConfigured ? metricsResource.error : null}
            errorCode={metricsResource.errorCode}
            onRetry={() => refresh(true)}
            height={245}
            timeKey="time"
            series={METRIC_SERIES}
          />
        </Panel>

        <Panel
          title="Configured inputs"
          meta={`${filteredInputs.length} shown · ${inputs.length} configured`}
          source={inputsResource.source}
          action={(
            <Tooltip title={actionTooltip || ""}>
              <span>
                <Button
                  size="small"
                  startIcon={<AddIcon />}
                  onClick={() => {
                    setFormError("");
                    setAddDialogOpen(true);
                  }}
                  disabled={writeControlsDisabled || !types.length}
                >
                  Add input
                </Button>
              </span>
            </Tooltip>
          )}
        >
          <ResourceState
            loading={loading && !inputsResource.data}
            error={inputsResource.error}
            errorCode={inputsResource.errorCode}
            source={inputsResource.source}
            onRetry={() => refresh(true)}
            empty={!inputs.length}
            emptyMessage="No collector inputs are configured."
          >
            <Stack spacing={1.5}>
              <Box sx={{ display: "grid", gridTemplateColumns: { xs: "1fr", md: "2fr 1fr 1fr" }, gap: 1 }}>
                <TextField
                  size="small"
                  label="Search inputs"
                  value={search}
                  onChange={event => setSearch(event.target.value)}
                />
                <FormControl size="small">
                  <InputLabel id="collector-type-label">Type</InputLabel>
                  <Select
                    labelId="collector-type-label"
                    label="Type"
                    value={typeFilter}
                    onChange={event => setTypeFilter(event.target.value)}
                  >
                    <MenuItem value="">All types</MenuItem>
                    {types.map(type => <MenuItem key={type} value={type}>{TYPE_LABELS[type] || type}</MenuItem>)}
                  </Select>
                </FormControl>
                <FormControl size="small">
                  <InputLabel id="collector-enabled-label">Enabled state</InputLabel>
                  <Select
                    labelId="collector-enabled-label"
                    label="Enabled state"
                    value={enabledFilter}
                    onChange={event => setEnabledFilter(event.target.value)}
                  >
                    <MenuItem value="">All inputs</MenuItem>
                    <MenuItem value="enabled">Enabled</MenuItem>
                    <MenuItem value="disabled">Disabled</MenuItem>
                  </Select>
                </FormControl>
              </Box>
              {!filteredInputs.length ? (
                <Typography role="status" sx={{ py: 3, textAlign: "center", color: colors.textFaint }}>
                  No inputs match the current search and filters.
                </Typography>
              ) : (
                <Box sx={{ overflowX: "auto" }}>
                  <Table size="small" sx={{ minWidth: 950 }}>
                    <TableHead>
                      <TableRow>
                        {["Input", "Path / channel", "Parser", "Source type", "Status", "Last record", "Records", "Errors", "Enabled"].map(label => (
                          <TableCell key={label}>{label}</TableCell>
                        ))}
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {groupedInputs.map(([type, group]) => (
                        <FragmentGroup key={type} title={TYPE_LABELS[type] || type} inputs={group}>
                          {input => (
                            <TableRow key={input.id} hover>
                              <TableCell>
                                <Typography sx={{ fontSize: 12, fontWeight: 700 }}>{input.id}</Typography>
                                <Typography sx={{ fontSize: 10, color: colors.textFaint }}>{input.tag}</Typography>
                              </TableCell>
                              <TableCell sx={{ maxWidth: 300, wordBreak: "break-word" }}>
                                {input.path || input.channel || "Journal"}
                              </TableCell>
                              <TableCell>{input.parser || "—"}</TableCell>
                              <TableCell>{SOURCE_TYPE_LABELS[input.sourceType] || input.sourceType || "—"}</TableCell>
                              <TableCell>
                                <Chip
                                  size="small"
                                  color={input.status === "running" ? "success" : input.status === "disabled" ? "default" : "warning"}
                                  label={input.status || "unknown"}
                                />
                              </TableCell>
                              <TableCell title={input.lastRecordTime || ""}>
                                {relativeTime(input.lastRecordTime)}
                              </TableCell>
                              <TableCell>{["unknown", "not_reporting"].includes(input.status) ? "—" : formatNumber(input.records)}</TableCell>
                              <TableCell>{["unknown", "not_reporting"].includes(input.status) ? "—" : formatNumber(input.errors)}</TableCell>
                              <TableCell>
                                <Tooltip title={actionTooltip || ""}>
                                  <span>
                                    <Switch
                                      size="small"
                                      checked={Boolean(input.enabled)}
                                      onChange={event => toggleInput(input, event.target.checked)}
                                      disabled={writeControlsDisabled || updatingInputs.includes(input.id)}
                                      inputProps={{ "aria-label": `Enable ${input.id}` }}
                                    />
                                  </span>
                                </Tooltip>
                              </TableCell>
                            </TableRow>
                          )}
                        </FragmentGroup>
                      ))}
                    </TableBody>
                  </Table>
                </Box>
              )}
            </Stack>
          </ResourceState>
        </Panel>
      </Stack>

      <Dialog open={addDialogOpen} onClose={() => !addingInput && setAddDialogOpen(false)} fullWidth maxWidth="sm">
        <DialogTitle>Add Fluent Bit input</DialogTitle>
        <DialogContent>
          <Stack spacing={2} sx={{ pt: 1 }}>
            {!canAdmin && <Alert severity="info">Adding collector inputs requires an admin role.</Alert>}
            <FormControl fullWidth size="small">
              <InputLabel id="collector-input-type-label">Input type</InputLabel>
              <Select
                labelId="collector-input-type-label"
                label="Input type"
                value={inputType}
                onChange={event => setInputType(event.target.value)}
              >
                {types.map(type => <MenuItem key={type} value={type}>{TYPE_LABELS[type] || type}</MenuItem>)}
              </Select>
            </FormControl>
            {inputType === "tail" && (
              <>
                <TextField
                  fullWidth
                  size="small"
                  label="Absolute file path"
                  placeholder={inputsResource.data?.profile === "linux" ? "/collector/data/example.jsonl" : "C:\\path\\to\\collector\\data\\example.jsonl"}
                  value={inputPath}
                  onChange={event => setInputPath(event.target.value)}
                  helperText="Must be inside an allowlisted collector data or audit-log directory."
                />
                <FormControl fullWidth size="small">
                  <InputLabel id="collector-parser-label">Parser</InputLabel>
                  <Select
                    labelId="collector-parser-label"
                    label="Parser"
                    value={inputParser}
                    onChange={event => setInputParser(event.target.value)}
                  >
                    <MenuItem value="">No parser</MenuItem>
                    {parsers.map(parser => <MenuItem key={parser} value={parser}>{parser}</MenuItem>)}
                  </Select>
                </FormControl>
              </>
            )}
            {(inputType === "winlog" || inputType === "winevtlog") && (
              <TextField
                fullWidth
                size="small"
                label="Windows event channel"
                placeholder="Security"
                value={inputChannel}
                onChange={event => setInputChannel(event.target.value)}
                helperText="The backend validates this against the supported channel allowlist."
              />
            )}
            <TextField
              fullWidth
              size="small"
              label="Tag"
              placeholder="events.new_source"
              value={inputTag}
              onChange={event => setInputTag(event.target.value)}
            />
            <FormControl fullWidth size="small">
              <InputLabel id="collector-source-type-label">Source type (optional)</InputLabel>
              <Select
                labelId="collector-source-type-label"
                label="Source type (optional)"
                value={inputSourceType}
                onChange={event => setInputSourceType(event.target.value)}
              >
                <MenuItem value="">No override</MenuItem>
                {sourceTypes.map(sourceType => (
                  <MenuItem key={sourceType} value={sourceType}>
                    {SOURCE_TYPE_LABELS[sourceType] || sourceType}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
            {formError && <Alert severity="error">{formError}</Alert>}
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setAddDialogOpen(false)} disabled={addingInput}>Cancel</Button>
          <Button variant="contained" onClick={saveInput} disabled={!canAdmin || addingInput || inputsResource.source === "demo"}>
            {addingInput ? <CircularProgress size={18} /> : "Save input"}
          </Button>
        </DialogActions>
      </Dialog>

      <Dialog open={restartDialogOpen} onClose={() => !restarting && setRestartDialogOpen(false)}>
        <DialogTitle>Restart Fluent Bit?</DialogTitle>
        <DialogContent>
          <Typography>
            Fluent Bit will reload its managed configuration. Ingestion may pause briefly during the reload;
            buffered records will resume when the input pipeline is healthy.
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setRestartDialogOpen(false)} disabled={restarting}>Cancel</Button>
          <Button
            variant="contained"
            color="warning"
            onClick={restartCollector}
            disabled={writeControlsDisabled || restarting}
            startIcon={restarting ? <CircularProgress size={16} color="inherit" /> : <RestartIcon />}
          >
            {restarting ? "Restarting…" : "Confirm restart"}
          </Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}

function FragmentGroup({ title, inputs, children }) {
  return (
    <>
      <TableRow>
        <TableCell colSpan={9} sx={{ bgcolor: "rgba(255,255,255,0.025)", py: 0.75 }}>
          <Typography sx={{ color: colors.accent, fontSize: 10, fontWeight: 800, letterSpacing: ".12em", textTransform: "uppercase" }}>
            {title} · {inputs.length}
          </Typography>
        </TableCell>
      </TableRow>
      {inputs.map(children)}
    </>
  );
}
