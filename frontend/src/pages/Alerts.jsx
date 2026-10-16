import { useEffect, useState } from "react";
import { Paper, Chip } from "@mui/material";
import Layout from "../components/Layout.jsx";
import AlertsTable from "../components/AlertsTable.jsx";
import AlertDetailDrawer from "../components/AlertDetailDrawer.jsx";
import { api } from "../api/client.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

export default function Alerts({ onOpenPalette }) {
  const [alerts, setAlerts] = useState([]);
  const [selected, setSelected] = useState(null);
  const { connected, lastUpdate } = useLive();

  useEffect(() => { api.alerts().then(setAlerts).catch(() => {}); }, []);
  useEffect(() => {
    if (!lastUpdate) return;
    setAlerts(prev => prev.map(a => a.id === lastUpdate.alert.id ? lastUpdate.alert : a));
  }, [lastUpdate]);

  async function handleStatusChange(id, status) {
    const updated = await api.setAlertStatus(id, status);
    setAlerts(prev => prev.map(a => a.id === id ? updated : a));
    setSelected(updated);
  }

  return (
    <Layout title="Alerts" subtitle="All alerts correlated from Splunk, enriched and triaged"
      connected={connected} onOpenPalette={onOpenPalette}
      topRight={<Chip size="small" label={`${alerts.length} alerts`} sx={{ bgcolor: colors.panel, color: colors.textDim, border: `1px solid ${colors.panelBorder}` }} />}
    >
      <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <AlertsTable data={alerts} onRowClick={setSelected} />
      </Paper>
      <AlertDetailDrawer alert={selected} onClose={() => setSelected(null)} onStatusChange={handleStatusChange} />
    </Layout>
  );
}
