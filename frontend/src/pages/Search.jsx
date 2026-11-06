import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  Alert,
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
import Layout from "../components/Layout.jsx";
import DataSourceNotice from "../components/DataSourceNotice.jsx";
import { api } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

const PAGE_SIZE = 50;

function localDateTimeInput(date) {
  const localDate = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
  return localDate.toISOString().slice(0, 16);
}

function createDefaultFilters() {
  const now = new Date();
  return {
    query: "",
    start_time: localDateTimeInput(new Date(now.getTime() - 24 * 60 * 60 * 1000)),
    end_time: localDateTimeInput(now),
    hostname: "",
    agent_id: "",
    source_type: "",
    event_id: "",
    record_type: "all",
    attack_types: "",
  };
}

function toRequest(filters, offset) {
  return {
    query: filters.query.trim(),
    start_time: new Date(filters.start_time).toISOString(),
    end_time: new Date(filters.end_time).toISOString(),
    hostname: filters.hostname.trim() || null,
    agent_id: filters.agent_id.trim() || null,
    source_type: filters.source_type || null,
    event_id: filters.event_id.trim() || null,
    record_type: filters.record_type,
    attack_types: filters.attack_types || null,
    limit: PAGE_SIZE,
    offset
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
  const [submittedFilters, setSubmittedFilters] = useState(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const { connected } = useLiveConnection();
  const [params] = useSearchParams();

  const executeSearch = useCallback(async (nextFilters, offset = 0) => {
    setLoading(true);
    setError("");
    setSubmittedFilters(nextFilters);
    try {
      const response = await api.search(toRequest(nextFilters, offset));
      setResult(response);
    } catch (searchError) {
      setResult(null);
      setError(searchError instanceof Error ? searchError.message : String(searchError));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const query = params.get("q");
    if (!query) return;
    const nextFilters = { ...createDefaultFilters(), query };
    setFilters(nextFilters);
    executeSearch(nextFilters);
  }, [params, executeSearch]);

  function updateFilter(key, value) {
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
    setSubmittedFilters(null);
    setResult(null);
    setError("");
  }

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
          <Stack direction="row" gap={1} justifyContent="flex-end">
            <Button type="button" variant="outlined" disabled={loading} onClick={clearFilters}>Clear</Button>
            <Button type="submit" variant="contained" disabled={loading}>
              {loading ? "Searching…" : "Search"}
            </Button>
          </Stack>
        </Stack>
      </Paper>

      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}

      {result && (
        <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
          <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" gap={1} sx={{ mb: 2 }}>
            <Typography sx={{ fontSize: 14, fontWeight: 700 }}>
              {result.total.toLocaleString()} matching records
            </Typography>
            <Typography sx={{ fontSize: 12, color: colors.textFaint }}>
              PostgreSQL · {result.tookMs} ms · {displayTime(result.start_time)} — {displayTime(result.end_time)}
            </Typography>
          </Stack>
          <TableContainer>
            <Table size="small">
              <TableHead>
                <TableRow>
                  {["Time", "Type", "Host", "Agent", "Event ID", "Source IP", "Attack type", "Details"].map(heading => (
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
                    <TableCell sx={{ fontSize: 12, borderColor: colors.panelBorder }}>{record.hostname || "—"}</TableCell>
                    <TableCell sx={{ fontSize: 12, borderColor: colors.panelBorder }}>{record.agent_id || "—"}</TableCell>
                    <TableCell sx={{ fontSize: 12, borderColor: colors.panelBorder }}>{record.event_id || "—"}</TableCell>
                    <TableCell sx={{ fontSize: 12, borderColor: colors.panelBorder }}>{record.source_ip || "—"}</TableCell>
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
                    <TableCell colSpan={8} align="center" sx={{ py: 4, color: colors.textFaint, borderColor: colors.panelBorder }}>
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
