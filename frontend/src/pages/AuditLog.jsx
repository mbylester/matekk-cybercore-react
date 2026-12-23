import { useEffect, useMemo, useState } from "react";
import { Box, Button, MenuItem, Stack, TextField } from "@mui/material";
import DownloadIcon from "@mui/icons-material/DownloadRounded";
import { useSearchParams } from "react-router-dom";
import CollapsibleFilters from "../components/CollapsibleFilters.jsx";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import AuditTable from "../components/AuditTable.jsx";
import DemoDataBanner from "../components/DemoDataBanner.jsx";
import { socApi } from "../services/socApi.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { readAuditLogState, writeAuditLogState } from "./auditLogState.js";

export default function AuditLog({ onOpenPalette }) {
  const { connected } = useLiveConnection();
  const [searchParams, setSearchParams] = useSearchParams();
  const [resource, setResource] = useState({ loading: true, data: null, source: "recorded", error: null });
  const [page, setPage] = useState(Number(searchParams.get("offset") || 0) / 50);

  const filters = useMemo(() => {
    const state = readAuditLogState(searchParams);
    return Object.fromEntries(Object.entries(state).filter(([, value]) => value));
  }, [searchParams]);

  function updateFilter(key, value) {
    const next = writeAuditLogState(searchParams, key, value);
    setPage(0);
    next.set("offset", "0");
    setSearchParams(next);
  }

  async function downloadAuditReport(reportFormat) {
    try {
      const result = await socApi.exportPDF("audit", { format: reportFormat, filters });
      if (!result.data) throw new Error(result.error || "Audit export returned no file.");
      const url = URL.createObjectURL(result.data);
      const link = document.createElement("a");
      link.href = url;
      link.download = `cybercore-audit.${reportFormat}`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) {
      setResource(current => ({
        ...current,
        error: error instanceof Error ? error : new Error(String(error)),
      }));
    }
  }

  useEffect(() => {
    let active = true;
    socApi.getAuditLog(50, { ...filters, offset: page * 50 }).then(result => {
      if (!active) return;
      setResource({ loading: false, data: result.data || result, source: result.source || "recorded", error: null });
    }).catch(error => setResource({ loading: false, data: null, source: "error", error }));
    return () => { active = false; };
  }, [filters, page]);

  const data = resource.data;
  const entries = Array.isArray(data) ? data : data?.items || [];

  return (
    <Layout title="Audit Log" subtitle="Immutable activity trail and audit-of-audit view" connected={connected} onOpenPalette={onOpenPalette}>
      {resource.source === "demo" && <DemoDataBanner />}
      <Panel title="Filtered audit events" meta={`${data?.total ?? entries.length} events`} source={resource.source}>
        <Stack direction={{ xs: "column", md: "row" }} spacing={1.2} sx={{ mb: 2 }}>
          <CollapsibleFilters activeCount={["start", "end", "actor", "action", "outcome", "target"].filter(key => filters[key]).length}>
          <Stack direction={{ xs: "column", md: "row" }} gap={1.2} flex={1}>
          <TextField size="small" label="Start" type="datetime-local" value={filters.start || ""} onChange={e => updateFilter("start", e.target.value)} InputLabelProps={{ shrink: true }} />
          <TextField size="small" label="End" type="datetime-local" value={filters.end || ""} onChange={e => updateFilter("end", e.target.value)} InputLabelProps={{ shrink: true }} />
          <TextField size="small" label="Actor" value={filters.actor || ""} onChange={e => updateFilter("actor", e.target.value)} />
          <TextField size="small" label="Action" value={filters.action || ""} onChange={e => updateFilter("action", e.target.value)} />
          <TextField select size="small" label="Outcome" sx={{ minWidth: 110 }} value={filters.outcome || ""} onChange={e => updateFilter("outcome", e.target.value)}>
            <MenuItem value="">All</MenuItem><MenuItem value="success">Success</MenuItem><MenuItem value="error">Error</MenuItem>
          </TextField>
          <TextField size="small" label="Target" value={filters.target || ""} onChange={e => updateFilter("target", e.target.value)} />
          </Stack>
          </CollapsibleFilters>
          <Button startIcon={<DownloadIcon />} onClick={() => downloadAuditReport("csv")}>CSV</Button>
          <Button startIcon={<DownloadIcon />} onClick={() => downloadAuditReport("pdf")}>PDF</Button>
        </Stack>
        <AuditTable entries={entries} loading={resource.loading} error={resource.error?.message} source={resource.source} />
        <Box sx={{ display: "flex", justifyContent: "flex-end", gap: 1, mt: 1 }}>
          <Button disabled={page === 0} onClick={() => setPage(p => p - 1)}>Previous</Button>
          <Button disabled={entries.length < 50} onClick={() => setPage(p => p + 1)}>Next</Button>
        </Box>
      </Panel>
    </Layout>
  );
}
