import { useCallback, useEffect, useMemo, useState } from "react";
import RefreshIcon from "@mui/icons-material/RefreshOutlined";
import {
  Box,
  Chip,
  IconButton,
  MenuItem,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from "@mui/material";
import { useSearchParams } from "react-router-dom";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import { api, detectionAgentApi } from "../api/client";
import { stackedRows } from "../lib/stackedRows.js";
import { colors } from "../theme";
import { useLiveConnection } from "../context/LiveContext.jsx";

function normalizeRows(payload) {
  const rows = Array.isArray(payload?.items)
    ? payload.items
    : Array.isArray(payload?.results)
      ? payload.results
      : Array.isArray(payload)
        ? payload
        : [];
  return rows.map((row, index) => ({
    id: row.id ?? row.event_id ?? row.uuid ?? `${row.received_at ?? "row"}-${index}`,
    ts: row.event_time ?? row.timestamp ?? row.ts ?? row.received_at ?? "—",
    source_type: row.source_type ?? row.source ?? "—",
    event_id: row.event_id ?? row.eventId ?? "—",
    hostname: row.hostname ?? row.host ?? "—",
    agent_id: row.agent_id ?? row.agentId ?? "",
    user: row.user_name ?? row.username ?? row.user ?? "—",
    source_ip: row.source_ip ?? row.src_ip ?? row.ip ?? "—",
    action: row.action ?? row.message ?? row.summary ?? "—",
  }));
}

export default function Logs({ onOpenPalette }) {
  const { connected } = useLiveConnection();
  const [params, setParams] = useSearchParams();
  const timeRange = params.get("range") || "1h";
  const [rows, setRows] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [agents, setAgents] = useState([]);
  const agentFilter = params.get("agent_id") || "all";

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const payload = await api.search({
        query: "",
        time_range: timeRange === "24h" ? "24h" : timeRange === "7d" ? "7d" : "1h",
        limit: 100,
        agent_id: agentFilter === "all" ? undefined : agentFilter,
      });
      const nextRows = normalizeRows(payload);
      setRows(nextRows);
      const reportedTotal = payload?.total ?? payload?.count ?? payload?.stats?.total ?? nextRows.length;
      setTotal(Number(reportedTotal) || nextRows.length);
    } catch (err) {
      setError(err?.message || "Failed to load logs");
      setRows([]);
      setTotal(0);
    } finally {
      setLoading(false);
    }
  }, [agentFilter, timeRange]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => { detectionAgentApi.agents().then(setAgents).catch(() => setAgents([])); }, []);

  useEffect(() => {
    const id = window.setInterval(() => {
      void load();
    }, 15000);
    return () => window.clearInterval(id);
  }, [load]);

  const columns = useMemo(
    () => [
      { id: "ts", label: "Time", value: (r) => String(r.ts) },
      { id: "source_type", label: "Source", value: (r) => String(r.source_type) },
      { id: "event_id", label: "Event ID", value: (r) => String(r.event_id) },
      { id: "hostname", label: "Host", value: (r) => String(r.hostname) },
      { id: "user", label: "User", value: (r) => String(r.user) },
      { id: "source_ip", label: "Source IP", value: (r) => String(r.source_ip) },
      { id: "action", label: "Action / Message", value: (r) => String(r.action) },
    ],
    []
  );

  return (
    <Layout title="Logs" subtitle="Raw ingested event logs. Detection alerts stay on the Alerts page." onOpenPalette={onOpenPalette} connected={connected}>
      <Panel
        title="Event Logs"
        subtitle="Raw logs are auto-purged after the configured retention window. Alerts (detected attacks) are kept separately."
        action={
          <Stack direction="row" gap={1} rowGap={1.25} flexWrap="wrap" alignItems="center">
            <Chip label={`${total} loaded`} size="small" sx={{ bgcolor: colors.bg, border: `1px solid ${colors.border}` }} />
            <TextField
              select
              size="small"
              value={timeRange}
              onChange={(e) => {
                const next = new URLSearchParams(params);
                next.set("range", e.target.value);
                setParams(next);
              }}
              sx={{ minWidth: 110 }}
            >
              <MenuItem value="1h">Last 1h</MenuItem>
              <MenuItem value="24h">Last 24h</MenuItem>
              <MenuItem value="7d">Last 7d</MenuItem>
            </TextField>
            <TextField select size="small" label="Agent / host" value={agentFilter} onChange={event => { const next = new URLSearchParams(params); if (event.target.value === "all") next.delete("agent_id"); else next.set("agent_id", event.target.value); setParams(next); }} sx={{ minWidth: 170 }}>
              <MenuItem value="all">All agents</MenuItem>{agents.map(agent => <MenuItem key={agent.agent_id} value={agent.agent_id}>{agent.hostname}</MenuItem>)}
            </TextField>
            <IconButton aria-label="Refresh logs" onClick={() => void load()} sx={{ border: `1px solid ${colors.border}` }}>
              <RefreshIcon fontSize="small" />
            </IconButton>
          </Stack>
        }
      >
        {error ? <Box sx={{ mb: 1.5, color: "error.main", fontSize: 13 }}>{error}</Box> : null}
        <Box sx={{ overflowX: "auto" }}>
          <Table size="small" role="table" aria-label="Event logs" sx={stackedRows}>
            <TableHead className="stack-head">
              <TableRow>
                {columns.map((col) => (
                  <TableCell key={col.id} sx={{ color: colors.text2, fontSize: 11, fontWeight: 700 }}>
                    {col.label}
                  </TableCell>
                ))}
              </TableRow>
            </TableHead>
            <TableBody role="rowgroup" className="stack-body">
              {loading ? (
                <TableRow>
                  <TableCell colSpan={columns.length} sx={{ color: colors.text2, py: 4, textAlign: "center" }}>
                    Loading logs...
                  </TableCell>
                </TableRow>
              ) : rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={columns.length} sx={{ color: colors.text2, py: 4, textAlign: "center" }}>
                    No logs found for this time range.
                  </TableCell>
                </TableRow>
              ) : (
                rows.map((row) => (
                  <TableRow role="row" className="stack-row" key={row.id} hover>
                    {columns.map((col) => (
                      <TableCell role="cell" data-label={col.label} key={col.id} title={col.value(row)} sx={{ fontSize: 11, color: colors.text, whiteSpace: "nowrap", maxWidth: 360, overflow: "hidden", textOverflow: "ellipsis" }}>
                        {col.id === "source_type" ? <Chip size="small" label={col.value(row)} sx={{ bgcolor: colors.bg, border: `1px solid ${colors.border}` }} /> : col.value(row)}
                      </TableCell>
                    ))}
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </Box>
        <Typography sx={{ mt: 1.5, color: colors.text2, fontSize: 11 }}>
          Showing {rows.length} log row(s). Auto-refreshes every 15s.
        </Typography>
      </Panel>
    </Layout>
  );
}
