import { useEffect, useMemo, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  FormControl,
  Grid,
  IconButton,
  InputAdornment,
  MenuItem,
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
import ArrowBackIcon from "@mui/icons-material/ArrowBackRounded";
import OpenInNewIcon from "@mui/icons-material/OpenInNewRounded";
import SearchIcon from "@mui/icons-material/SearchRounded";
import SortIcon from "@mui/icons-material/SortRounded";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import EntityLink from "../components/EntityLink.jsx";
import HostGraphsPanel from "../components/HostGraphsPanel.jsx";
import HostSparkline from "../components/HostSparkline.jsx";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import ResourceState from "../components/ResourceState.jsx";
import { useEntity } from "../context/Entity.jsx";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { socApi } from "../services/socApi.js";
import { detectionAgentApi } from "../api/client.js";
import { colors } from "../theme.js";
import { entitySearchUrl } from "../components/entityTimelineUtils.js";
import { hostGraphUrl, normalizeHostGraphRange } from "../components/hostGraphsUtils.js";

function displayTime(value) {
  if (!value) return "Not reported";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Not reported" : date.toLocaleString();
}

function severityColor(severity) {
  if (severity === "critical") return colors.crit;
  if (severity === "high") return colors.warn;
  if (severity === "medium") return colors.accent2;
  if (severity === "low") return colors.ok;
  return colors.textFaint;
}

function AgentStatus({ status }) {
  const label = status === "active"
    ? "Active"
    : status === "disconnected"
      ? "Disconnected"
      : "No agent";
  const color = status === "active" ? colors.ok : status === "disconnected" ? colors.warn : colors.textFaint;
  return <Chip size="small" label={label} sx={{ color, borderColor: `${color}66` }} variant="outlined" />;
}

function HostInventory({ onOpenPalette }) {
  const { connected } = useLiveConnection();
  const navigate = useNavigate();
  const [queryInput, setQueryInput] = useState("");
  const [query, setQuery] = useState("");
  const [agentStatus, setAgentStatus] = useState("");
  const [agentId, setAgentId] = useState("");
  const [agents, setAgents] = useState([]);
  const [alertFilter, setAlertFilter] = useState("");
  const [sort, setSort] = useState("hostname");
  const [order, setOrder] = useState("asc");
  const [page, setPage] = useState(0);
  const [limit, setLimit] = useState(50);
  const [resource, setResource] = useState({
    data: null,
    source: "unavailable",
    error: null,
    errorCode: null,
    loading: true
  });
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setPage(0);
      setQuery(queryInput.trim());
    }, 250);
    return () => window.clearTimeout(timer);
  }, [queryInput]);

  const params = useMemo(() => ({
    q: query || undefined,
    agent_status: agentStatus || undefined,
    has_alerts: alertFilter === "" ? undefined : alertFilter,
    agent_id: agentId || undefined,
    sort,
    order,
    limit,
    offset: page * limit
  }), [query, agentStatus, agentId, alertFilter, sort, order, limit, page]);

  useEffect(() => { detectionAgentApi.agents().then(setAgents).catch(() => setAgents([])); }, []);

  useEffect(() => {
    let active = true;
    socApi.getHosts(params).then(result => {
      if (active) setResource({ ...result, loading: false });
    }).catch(error => {
      if (!active) return;
      setResource({
        data: null,
        source: "error",
        error: error instanceof Error ? error.message : String(error),
        errorCode: error?.code || null,
        loading: false
      });
    });
    return () => { active = false; };
  }, [params, retry]);

  const items = resource.data?.items || [];
  const total = Number(resource.data?.total || 0);

  return (
    <Layout
      title="Host Graphs"
      subtitle="Inventory and time-bounded endpoint telemetry"
      connected={connected}
      onOpenPalette={onOpenPalette}
    >
      <Grid container spacing={2.2}>
        <Grid item xs={12}>
          <Panel
            title="Host inventory"
            meta={`${total.toLocaleString()} hosts`}
            source={resource.source}
          >
            <Stack direction={{ xs: "column", lg: "row" }} spacing={1.2} sx={{ mb: 2 }}>
              <TextField
                size="small"
                placeholder="Search hostname or IP"
                value={queryInput}
                onChange={event => setQueryInput(event.target.value)}
                inputProps={{ "aria-label": "Search hosts" }}
                InputProps={{
                  startAdornment: <InputAdornment position="start"><SearchIcon fontSize="small" /></InputAdornment>
                }}
                sx={{ flex: 1, minWidth: 180 }}
              />
              <FormControl size="small" sx={{ minWidth: 155 }}>
                <TextField
                  select
                  label="Agent status"
                  value={agentStatus}
                  onChange={event => { setAgentStatus(event.target.value); setPage(0); }}
                >
                  <MenuItem value="">All agent states</MenuItem>
                  <MenuItem value="active">Active</MenuItem>
                  <MenuItem value="disconnected">Disconnected</MenuItem>
                  <MenuItem value="not-installed">No agent</MenuItem>
                </TextField>
              </FormControl>
              <FormControl size="small" sx={{ minWidth: 175 }}>
                <TextField select label="Agent / host" value={agentId} onChange={event => { setAgentId(event.target.value); setPage(0); }}>
                  <MenuItem value="">All agents</MenuItem>{agents.map(agent => <MenuItem key={agent.agent_id} value={agent.agent_id}>{agent.hostname}</MenuItem>)}
                </TextField>
              </FormControl>
              <FormControl size="small" sx={{ minWidth: 140 }}>
                <TextField
                  select
                  label="Alerts"
                  value={alertFilter}
                  onChange={event => { setAlertFilter(event.target.value); setPage(0); }}
                >
                  <MenuItem value="">Any alert state</MenuItem>
                  <MenuItem value="true">Has recent alerts</MenuItem>
                  <MenuItem value="false">No recent alerts</MenuItem>
                </TextField>
              </FormControl>
              <FormControl size="small" sx={{ minWidth: 150 }}>
                <TextField
                  select
                  label="Sort by"
                  value={sort}
                  onChange={event => setSort(event.target.value)}
                >
                  <MenuItem value="hostname">Hostname</MenuItem>
                  <MenuItem value="last_seen">Last seen</MenuItem>
                  <MenuItem value="alert_severity">Alert severity</MenuItem>
                </TextField>
              </FormControl>
              <Tooltip title={`Sort ${order === "asc" ? "ascending" : "descending"}`}>
                <IconButton
                  aria-label="Toggle sort order"
                  onClick={() => setOrder(current => current === "asc" ? "desc" : "asc")}
                  sx={{ border: `1px solid ${colors.panelBorder}`, borderRadius: 2 }}
                >
                  <SortIcon sx={{ transform: order === "desc" ? "scaleY(-1)" : "none" }} />
                </IconButton>
              </Tooltip>
            </Stack>

            <ResourceState
              loading={resource.loading}
              error={resource.error}
              errorCode={resource.errorCode}
              source={resource.source}
              onRetry={() => setRetry(value => value + 1)}
              empty={!items.length}
              emptyMessage="No hosts match these filters"
            >
              <Box sx={{ overflowX: "auto" }}>
                <Table size="small" aria-label="Host inventory">
                  <TableHead>
                    <TableRow>
                      <TableCell>Host</TableCell>
                      <TableCell>IP addresses</TableCell>
                      <TableCell>Agent</TableCell>
                      <TableCell>Last seen</TableCell>
                      <TableCell align="right">Events · 24h</TableCell>
                      <TableCell>Activity</TableCell>
                      <TableCell>Highest alert</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {items.map(host => (
                      <TableRow
                        key={`${host.hostname}-${host.agentIds?.join(",") || "inventory"}`}
                        hover
                        tabIndex={0}
                        onClick={() => navigate(hostGraphUrl(host.hostname))}
                        onKeyDown={event => {
                          if (event.key === "Enter") navigate(hostGraphUrl(host.hostname));
                        }}
                        sx={{ cursor: "pointer", "&:focus-visible": { outline: `2px solid ${colors.accent}` } }}
                      >
                        <TableCell>
                          <Typography sx={{ fontWeight: 700, fontSize: 13 }}>{host.hostname}</Typography>
                          {host.aliases?.length > 1 && (
                            <Typography variant="caption" color="text.secondary">
                              Also known as {host.aliases.filter(alias => alias !== host.hostname).join(", ")}
                            </Typography>
                          )}
                          {host.ambiguousShortName && (
                            <Typography variant="caption" sx={{ display: "block", color: colors.warn }}>
                              Multiple hosts share this short name
                            </Typography>
                          )}
                        </TableCell>
                        <TableCell>
                          <Stack direction="row" flexWrap="wrap" spacing={0.75}>
                            {(host.ipAddresses || []).map(ip => (
                              <EntityLink key={ip} value={ip} entityType="ip">
                                <Chip size="small" variant="outlined" label={ip} sx={{ fontFamily: "monospace", cursor: "pointer" }} />
                              </EntityLink>
                            ))}
                            {!host.ipAddresses?.length && <Typography variant="caption" color="text.secondary">—</Typography>}
                          </Stack>
                        </TableCell>
                        <TableCell><AgentStatus status={host.agentStatus} /></TableCell>
                        <TableCell sx={{ whiteSpace: "nowrap" }}>{displayTime(host.lastSeen)}</TableCell>
                        <TableCell align="right" sx={{ fontVariantNumeric: "tabular-nums" }}>
                          {Number(host.eventCount24h || 0).toLocaleString()}
                        </TableCell>
                        <TableCell>
                          <HostSparkline data={host.sparkline || []} label={`24-hour events for ${host.hostname}`} />
                        </TableCell>
                        <TableCell>
                          {host.highestAlertSeverity
                            ? <Chip size="small" label={host.highestAlertSeverity} sx={{ color: severityColor(host.highestAlertSeverity), borderColor: `${severityColor(host.highestAlertSeverity)}66` }} variant="outlined" />
                            : <Typography variant="caption" color="text.secondary">No alerts</Typography>}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </Box>
              <TablePagination
                component="div"
                count={total}
                page={page}
                rowsPerPage={limit}
                rowsPerPageOptions={[25, 50, 100]}
                onPageChange={(_, nextPage) => setPage(nextPage)}
                onRowsPerPageChange={event => { setLimit(Number(event.target.value)); setPage(0); }}
              />
            </ResourceState>
          </Panel>
        </Grid>
      </Grid>
    </Layout>
  );
}

function HostGraphDetail({ hostname, onOpenPalette }) {
  const { connected } = useLiveConnection();
  const { open } = useEntity();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const range = normalizeHostGraphRange(searchParams.get("range"));
  const [resource, setResource] = useState({
    data: null,
    source: "unavailable",
    error: null,
    errorCode: null,
    loading: true
  });
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    let active = true;
    setResource(previous => ({ ...previous, loading: true, error: null }));
    socApi.getHostGraphs(hostname, range).then(result => {
      if (active) setResource({ ...result, loading: false });
    }).catch(error => {
      if (active) {
        setResource({
          data: null,
          source: "error",
          error: error instanceof Error ? error.message : String(error),
          errorCode: error?.code || null,
          loading: false
        });
      }
    });
    return () => { active = false; };
  }, [hostname, range, retry]);

  const changeRange = value => {
    const next = new URLSearchParams(searchParams);
    next.set("range", value);
    setSearchParams(next, { replace: true });
  };
  const openSearch = () => navigate(entitySearchUrl("host", hostname));

  return (
    <Layout
      title="Host Graphs"
      subtitle={hostname}
      connected={connected}
      onOpenPalette={onOpenPalette}
    >
      <Stack spacing={2}>
        <Panel
          title={hostname}
          meta="Host telemetry"
          source={resource.source}
          action={
            <Stack direction="row" flexWrap="wrap" gap={0.75}>
              <Button size="small" startIcon={<ArrowBackIcon />} onClick={() => navigate("/host-graphs")}>
                All hosts
              </Button>
              <Button size="small" onClick={() => open(hostname, "host", "timeline")}>
                View all events
              </Button>
              <Button size="small" startIcon={<OpenInNewIcon />} onClick={openSearch}>
                Open in Search
              </Button>
            </Stack>
          }
        >
          {resource.data?.hostKnown && !resource.data?.hasTelemetry && !resource.error && (
            <Alert severity="info" sx={{ mb: 2 }}>
              The host is known, but there is no event or alert telemetry in the selected window.
            </Alert>
          )}
          {(resource.status === 404 || resource.errorCode === "404") && (
            <Alert severity="warning" sx={{ mb: 2 }}>
              Host not found. Return to the host inventory or check the hostname.
            </Alert>
          )}
          <HostGraphsPanel
            data={resource.data}
            range={range}
            onRangeChange={changeRange}
            loading={resource.loading}
            error={resource.error}
            errorCode={resource.errorCode}
            source={resource.source}
            onRetry={() => setRetry(value => value + 1)}
          />
        </Panel>
      </Stack>
    </Layout>
  );
}

export default function HostGraphs({ onOpenPalette }) {
  const { hostname } = useParams();
  return hostname
    ? <HostGraphDetail hostname={hostname} onOpenPalette={onOpenPalette} />
    : <HostInventory onOpenPalette={onOpenPalette} />;
}
