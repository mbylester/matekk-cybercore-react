import { useEffect, useState } from "react";
import { Grid, Button } from "@mui/material";
import DevicesIcon from "@mui/icons-material/DevicesOutlined";
import CheckIcon from "@mui/icons-material/CheckCircleOutline";
import BlockIcon from "@mui/icons-material/BlockOutlined";
import SpeedIcon from "@mui/icons-material/SpeedOutlined";
import Layout from "../components/Layout.jsx";
import DataSourceNotice from "../components/DataSourceNotice.jsx";
import StatCard from "../components/StatCard.jsx";
import Panel from "../components/Panel.jsx";
import DataGrid, { Pill, Bar, riskColor } from "../components/DataGrid.jsx";
import { api } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { useEntity } from "../context/Entity.jsx";
import { colors } from "../theme.js";

const statusColor = s => (s === "online" ? colors.ok : s === "isolated" ? colors.crit : colors.textFaint);
const mono = { fontFamily: "ui-monospace, Consolas, monospace", fontSize: 12.5 };

export default function Assets({ onOpenPalette }) {
  const [assets, setAssets] = useState([]);
  const { connected } = useLiveConnection();
  const { open } = useEntity();
  useEffect(() => { api.assets().then(setAssets).catch(() => {}); }, []);

  async function toggle(a) {
    const u = await api.isolateAsset(a.id);
    setAssets(prev => prev.map(x => (x.id === u.id ? u : x)));
  }
  const avg = assets.length ? Math.round(assets.reduce((s, a) => s + a.risk, 0) / assets.length) : 0;

  const cols = [
    { key: "hostname", label: "Host", w: "minmax(150px,1.3fr)", render: r => <b>{r.hostname}</b> },
    { key: "ip", label: "IP", w: "120px", render: r => <span style={mono}>{r.ip}</span> },
    { key: "os", label: "OS", w: "minmax(150px,1.2fr)" },
    { key: "owner", label: "Owner", w: "100px" },
    { key: "agent", label: "Agent", w: "110px" },
    { key: "risk", label: "Risk score", w: "150px", render: r => <Bar value={r.risk} color={riskColor(r.risk)} /> },
    { key: "alerts", label: "Alerts", w: "70px" },
    { key: "status", label: "Status", w: "110px", render: r => <Pill label={r.status} color={statusColor(r.status)} /> },
    { key: "act", label: "Response", w: "130px", render: r => (
      <Button size="small" variant="outlined" color={r.status === "isolated" ? "success" : "error"} disabled={r.status === "offline"} onClick={e => { e.stopPropagation(); toggle(r); }}>
        {r.status === "isolated" ? "Restore" : "Isolate"}
      </Button>) }
  ];

  return (
    <Layout title="Assets & Endpoints" subtitle="Reference asset inventory · host isolation is not connected to an EDR" connected={connected} onOpenPalette={onOpenPalette}>
      <DataSourceNotice>
        Asset records and risk scores are bundled sample data. The isolate control changes the local demo state only; it does not contact an endpoint or EDR agent.
      </DataSourceNotice>
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={6} md={3}><StatCard label="Total assets" value={assets.length} hint="managed endpoints" icon={<DevicesIcon sx={{ fontSize: 16 }} />} tone={colors.accent} /></Grid>
        <Grid item xs={12} sm={6} md={3}><StatCard label="Online" value={assets.filter(a => a.status === "online").length} hint="agent healthy" icon={<CheckIcon sx={{ fontSize: 16 }} />} tone={colors.ok} /></Grid>
        <Grid item xs={12} sm={6} md={3}><StatCard label="Isolated" value={assets.filter(a => a.status === "isolated").length} hint="contained by EDR" icon={<BlockIcon sx={{ fontSize: 16 }} />} tone={colors.crit} /></Grid>
        <Grid item xs={12} sm={6} md={3}><StatCard label="Avg risk score" value={avg} hint="fleet-wide" icon={<SpeedIcon sx={{ fontSize: 16 }} />} tone={riskColor(avg)} /></Grid>
      </Grid>
      <Panel title="Sample endpoint inventory" meta="Reference data · no EDR source connected">
        <DataGrid cols={cols} rows={assets} minW={1050} onRow={r => open(r.hostname)} />
      </Panel>
    </Layout>
  );
}
