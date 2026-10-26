import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Paper, Chip, Stack, Button } from "@mui/material";
import DownloadIcon from "@mui/icons-material/FileDownloadOutlined";
import Layout from "../components/Layout.jsx";
import AlertsTable from "../components/AlertsTable.jsx";
import AlertDetailDrawer from "../components/AlertDetailDrawer.jsx";
import { api } from "../api/client.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

export default function Alerts({ onOpenPalette }) {
  const [alerts, setAlerts] = useState([]);
  const [selected, setSelected] = useState(null);
  const [params, setParams] = useSearchParams();
  const sev = params.get("severity") || "all";
  const { connected, lastUpdate } = useLive();

  useEffect(() => {
    api.alerts().then(a => {
      setAlerts(a);
    }).catch(() => {});
  }, []);
  useEffect(() => {
    const id = params.get("id");
    if (id && alerts.length) setSelected(alerts.find(x => x.id === id) || null);
  }, [params, alerts.length]);
  const shown = useMemo(() => alerts.filter(a =>
    sev === "all" || (sev === "critical" ? ["critical", "high"].includes(a.severity) : sev === "new" ? a.status === "new" : a.severity === sev)
  ), [alerts, sev]);
  useEffect(() => {
    if (!lastUpdate) return;
    setAlerts(prev => prev.map(a => a.id === lastUpdate.alert.id ? lastUpdate.alert : a));
  }, [lastUpdate]);

  function exportCsv() {
    const cols = ["id", "title", "classification", "attacker", "target", "severity", "status", "source", "time"];
    const esc = v => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const csv = [cols.join(","), ...shown.map(a => cols.map(c => esc(a[c])).join(","))].join("\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    const link = document.createElement("a");
    link.href = url; link.download = `alerts-${sev}-${new Date().toISOString().slice(0, 10)}.csv`; link.click();
    URL.revokeObjectURL(url);
  }

  async function handleStatusChange(id, status) {
    const updated = await api.setAlertStatus(id, status);
    setAlerts(prev => prev.map(a => a.id === id ? updated : a));
    setSelected(updated);
  }

  return (
    <Layout title="Alerts" subtitle="All alerts correlated from Splunk, enriched and triaged"
      connected={connected} onOpenPalette={onOpenPalette}
      topRight={<Stack direction="row" gap={1} alignItems="center"><Button size="small" variant="outlined" startIcon={<DownloadIcon />} onClick={exportCsv}>Export CSV</Button><Chip size="small" label={`${shown.length} of ${alerts.length} alerts`} sx={{ bgcolor: colors.panel, color: colors.textDim, border: `1px solid ${colors.panelBorder}` }} /></Stack>}
    >
      <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Stack direction="row" gap={0.8} flexWrap="wrap" sx={{ mb: 2 }}>
          {["all", "critical", "medium", "low", "new"].map(f => (
            <Chip key={f} size="small" label={f === "new" ? "Unacknowledged" : f} onClick={() => setParams(f === "all" ? {} : { severity: f })}
              color={sev === f ? "primary" : "default"} variant={sev === f ? "filled" : "outlined"} sx={{ textTransform: "capitalize" }} />
          ))}
        </Stack>
        <AlertsTable data={shown} onRowClick={setSelected} />
      </Paper>
      <AlertDetailDrawer alert={selected} onClose={() => setSelected(null)} onStatusChange={handleStatusChange} />
    </Layout>
  );
}
