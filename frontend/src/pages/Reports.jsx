import { useEffect, useState } from "react";
import { Alert, Box, Button, MenuItem, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography } from "@mui/material";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import DemoDataBanner from "../components/DemoDataBanner.jsx";
import ResourceState from "../components/ResourceState.jsx";
import { socApi } from "../services/socApi.js";
import { useLiveConnection } from "../context/LiveContext.jsx";

const reportTypes = [
  ["alerts", "Alerts"], ["cases", "Cases"], ["audit", "Audit"], ["detection_rules", "Detection rules"],
  ["nist_csf", "NIST CSF evidence"], ["soc2", "SOC 2 evidence"], ["pci_dss", "PCI DSS evidence"],
];

export default function Reports({ onOpenPalette }) {
  const { connected } = useLiveConnection();
  const [reportType, setReportType] = useState("alerts");
  const [format, setFormat] = useState("pdf");
  const [history, setHistory] = useState({ loading: true, data: null, source: "recorded", error: null });
  const [schedules, setSchedules] = useState({ loading: true, data: null, source: "recorded", error: null });
  const [toast, setToast] = useState("");
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    let active = true;
    Promise.all([socApi.getReports(), socApi.getReportSchedules()])
      .then(([historyResult, scheduleResult]) => {
        if (!active) return;
        setHistory({ loading: false, data: historyResult.data || historyResult, source: historyResult.source || "recorded", error: null });
        setSchedules({ loading: false, data: scheduleResult.data || scheduleResult, source: scheduleResult.source || "recorded", error: null });
      })
      .catch(error => {
        if (active) setHistory({ loading: false, data: null, source: "error", error });
      });
    return () => { active = false; };
  }, [retry]);

  async function generate() {
    setToast("");
    try {
      const result = await socApi.exportPDF(reportType, { format, filters: {} });
      if (!result.data) throw new Error(result.error || "Report generation returned no file.");
      const url = URL.createObjectURL(result.data);
      const link = document.createElement("a");
      link.href = url;
      link.download = `cybercore-${reportType.replace(/[^A-Za-z0-9_-]/g, "-")}.${format}`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setToast("Report generated and downloaded.");
    } catch (error) {
      setToast(error?.message || "Report generation failed.");
    }
  }

  async function removeReport(id) {
    const result = await socApi.deleteReport(id);
    if (result?.ok) setRetry(value => value + 1);
  }

  async function downloadReport(id, title, format) {
    try {
      const result = await socApi.downloadReport(id);
      if (!result.data) throw new Error(result.error || "Report download failed.");
      const url = URL.createObjectURL(result.data);
      const link = document.createElement("a");
      link.href = url;
      link.download = `${String(title || "report").replace(/[^A-Za-z0-9._-]/g, "-")}.${format || "pdf"}`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) {
      setToast(error instanceof Error ? error.message : "Report download failed.");
    }
  }

  async function createSchedule() {
    await socApi.createReportSchedule({ report_type: reportType, format, frequency: "daily", timezone: "UTC", hour: 2, minute: 0, enabled: true, filters: {} });
    setRetry(value => value + 1);
  }

  const items = history.data?.items || [];
  const scheduleItems = schedules.data?.items || [];

  return (
    <Layout title="Reports" subtitle="Generated reports, compliance evidence, and schedules" connected={connected} onOpenPalette={onOpenPalette}>
      {(history.source === "demo" || schedules.source === "demo") && <DemoDataBanner />}
      {toast && <Alert severity={toast.includes("failed") || toast.includes("error") ? "error" : "success"} sx={{ mb: 2 }}>{toast}</Alert>}
      <Stack direction={{ xs: "column", md: "row" }} spacing={2}>
        <Box sx={{ flex: 1 }}>
          <Panel title="Generate report" source="recorded">
            <Stack direction={{ xs: "column", sm: "row" }} spacing={1}>
              <TextField select size="small" label="Report type" value={reportType} onChange={e => setReportType(e.target.value)} sx={{ minWidth: 220 }}>
                {reportTypes.map(([value, label]) => <MenuItem key={value} value={value}>{label}</MenuItem>)}
              </TextField>
              <TextField select size="small" label="Format" value={format} onChange={e => setFormat(e.target.value)} sx={{ minWidth: 100 }}>
                <MenuItem value="pdf">PDF</MenuItem><MenuItem value="csv">CSV</MenuItem>
              </TextField>
              <Button variant="contained" onClick={generate}>Generate</Button>
              <Button onClick={createSchedule}>Schedule daily</Button>
            </Stack>
            {["nist_csf", "soc2", "pci_dss"].includes(reportType) && (
              <Typography variant="caption" sx={{ display: "block", mt: 1 }}>
                Evidence summary only: this report does not certify or assert compliance.
              </Typography>
            )}
          </Panel>
        </Box>
      </Stack>
      <Panel title="Report history" meta={`${items.length} reports`} source={history.source}>
        <ResourceState loading={history.loading} error={history.error?.message} source={history.source} onRetry={() => setRetry(v => v + 1)} empty={!items.length} emptyMessage="No reports generated">
          <Table size="small">
            <TableHead><TableRow><TableCell>Type</TableCell><TableCell>Format</TableCell><TableCell>Requested</TableCell><TableCell>Rows</TableCell><TableCell>Status</TableCell><TableCell /></TableRow></TableHead>
            <TableBody>{items.map(item => (
              <TableRow key={item.id}>
                <TableCell>{item.reportType}</TableCell><TableCell>{item.format}</TableCell><TableCell>{item.createdAt ? new Date(item.createdAt).toLocaleString() : "—"}</TableCell>
                <TableCell>{item.rowCount}{item.truncated ? " (truncated)" : ""}</TableCell><TableCell>{item.status}</TableCell>
                <TableCell><Button size="small" onClick={() => downloadReport(item.id, item.title, item.format)}>Download</Button><Button size="small" color="error" onClick={() => removeReport(item.id)}>Delete</Button></TableCell>
              </TableRow>
            ))}</TableBody>
          </Table>
        </ResourceState>
      </Panel>
      <Panel title="Scheduled reports" meta={`${scheduleItems.length} schedules`} source={schedules.source}>
        <ResourceState loading={schedules.loading} error={schedules.error?.message} source={schedules.source} onRetry={() => setRetry(v => v + 1)} empty={!scheduleItems.length} emptyMessage="No scheduled reports">
          <Table size="small">
            <TableHead><TableRow><TableCell>Type</TableCell><TableCell>Frequency</TableCell><TableCell>Next run</TableCell><TableCell>Status</TableCell><TableCell /></TableRow></TableHead>
            <TableBody>{scheduleItems.map(item => (
              <TableRow key={item.id}>
                <TableCell>{item.reportType}</TableCell><TableCell>{item.frequency}</TableCell><TableCell>{item.nextRun ? new Date(item.nextRun).toLocaleString() : "—"}</TableCell>
                <TableCell>{item.pauseReason || item.lastStatus || (item.enabled ? "enabled" : "disabled")}</TableCell>
                <TableCell><Button size="small" color="error" onClick={() => socApi.deleteReportSchedule(item.id).then(() => setRetry(v => v + 1))}>Delete</Button></TableCell>
              </TableRow>
            ))}</TableBody>
          </Table>
        </ResourceState>
      </Panel>
    </Layout>
  );
}
