import { useEffect, useMemo, useState } from "react";
import { Alert, Box, Grid, Button, TextField, Tooltip, Typography } from "@mui/material";
import DevicesIcon from "@mui/icons-material/DevicesOutlined";
import CheckIcon from "@mui/icons-material/CheckCircleOutline";
import BlockIcon from "@mui/icons-material/BlockOutlined";
import SpeedIcon from "@mui/icons-material/SpeedOutlined";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import { useLocation } from "react-router-dom";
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
  const [assetsLoading, setAssetsLoading] = useState(true);
  const [inventory, setInventory] = useState({ available: false, devices: [] });
  const [inventoryFilter, setInventoryFilter] = useState("");
  const [inventoryRefresh, setInventoryRefresh] = useState(0);
  const [inventoryLoading, setInventoryLoading] = useState(false);
  const [inventoryError, setInventoryError] = useState("");
  const { connected } = useLiveConnection();
  const { open } = useEntity();
  const location = useLocation();
  useEffect(() => { api.assets().then(setAssets).catch(() => {}).finally(() => setAssetsLoading(false)); }, []);
  useEffect(() => {
    if (location.hash !== "#network-inventory") return;
    requestAnimationFrame(() => {
      document.getElementById("network-inventory")?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }, [location.hash]);
  useEffect(() => {
    let active = true;
    setInventoryLoading(true);
    setInventoryError("");
    api.networkInventory()
      .then(data => { if (active) setInventory(data); })
      .catch(error => { if (active) setInventoryError(error.message || "Network inventory is unavailable."); })
      .finally(() => { if (active) setInventoryLoading(false); });
    return () => { active = false; };
  }, [inventoryRefresh]);

  const networkDevices = useMemo(() => {
    const query = inventoryFilter.trim().toLowerCase();
    const devices = Array.isArray(inventory.devices) ? inventory.devices : [];
    if (!query) return devices;
    return devices.filter(device => [
      device.ip, device.hostname, device.mac, device.vendor, device.interface, device.type_guess
    ].some(value => String(value || "").toLowerCase().includes(query)));
  }, [inventory.devices, inventoryFilter]);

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
      <Button size="small" variant="outlined" onClick={e => { e.stopPropagation(); open(r.hostname); }}>
        Inspect / respond
      </Button>) }
  ];

  const networkCols = [
    { key: "ip", label: "IP address", w: "145px", render: row => <span style={mono}>{row.ip}</span> },
    { key: "hostname", label: "Reverse DNS name", w: "minmax(190px,1.3fr)", render: row => row.hostname || <span style={{ color: colors.textFaint }}>—</span> },
    { key: "type_guess", label: "Possible type", w: "150px", render: row => (
      <Tooltip title="Low-confidence guess from the reverse-DNS hostname only; not verified device identity.">
        <span>{row.type_guess || "Unknown"}{row.type_confidence === "low" ? " · low confidence" : ""}</span>
      </Tooltip>) },
    { key: "mac", label: "MAC address", w: "180px", render: row => <span style={mono}>{row.mac || "—"}</span> },
    { key: "vendor", label: "MAC vendor", w: "minmax(150px,1fr)", render: row => row.vendor || <span style={{ color: colors.textFaint }}>Unknown vendor</span> },
    { key: "state", label: "Neighbor state", w: "125px", render: row => <Pill label={row.state || "unknown"} color={row.state === "Reachable" ? colors.ok : colors.textFaint} /> },
    { key: "interface", label: "Interface", w: "minmax(140px,1fr)", render: row => row.interface || "—" }
  ];

  return (
    <Layout title="Assets & Endpoints" subtitle="Reference inventory · confirmed isolation requests are submitted through shuffle" connected={connected} onOpenPalette={onOpenPalette}>
      <DataSourceNotice>
        EDR assets and risk scores below are reference data. Local network entries come from the Windows neighbor cache; hostnames and possible device types are clues, not verified identity. No network scan is performed.
      </DataSourceNotice>
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={6} md={3}><StatCard loading={assetsLoading} label="Total assets" value={assets.length} hint="reference endpoints" icon={<DevicesIcon sx={{ fontSize: 16 }} />} tone={colors.accent} /></Grid>
        <Grid item xs={12} sm={6} md={3}><StatCard loading={assetsLoading} label="Reference online" value={assets.filter(a => a.status === "online").length} hint="sample inventory only" icon={<CheckIcon sx={{ fontSize: 16 }} />} tone={colors.ok} /></Grid>
        <Grid item xs={12} sm={6} md={3}><StatCard loading={assetsLoading} label="Reference isolated" value={assets.filter(a => a.status === "isolated").length} hint="not live EDR state" icon={<BlockIcon sx={{ fontSize: 16 }} />} tone={colors.crit} /></Grid>
        <Grid item xs={12} sm={6} md={3}><StatCard loading={assetsLoading} label="Avg risk score" value={avg} hint="sample scores" icon={<SpeedIcon sx={{ fontSize: 16 }} />} tone={riskColor(avg)} /></Grid>
      </Grid>
      <Panel title="Sample endpoint inventory" meta="Reference data · no EDR source connected">
        <DataGrid cols={cols} rows={assets} minW={1050} onRow={r => open(r.hostname)} />
      </Panel>
      <Box id="network-inventory" sx={{ mt: 2, scrollMarginTop: 16 }}>
        <Panel
          title="Local network devices"
          meta={inventory.available
            ? `Snapshot ${inventory.snapshot_at ? new Date(inventory.snapshot_at).toLocaleString() : "available"} · ${inventory.collector_hostname || "local host"}`
            : "Waiting for a Windows neighbor-table snapshot"}
          source={inventory.available ? "live" : "demo"}
        >
        <Box sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 1.5, flexWrap: "wrap", mb: 1.5 }}>
          <TextField
            size="small"
            value={inventoryFilter}
            onChange={event => setInventoryFilter(event.target.value)}
            placeholder="Filter IP, hostname, MAC, or type"
            inputProps={{ "aria-label": "Filter local network devices" }}
            sx={{ width: { xs: "100%", sm: 320 } }}
          />
          <Button size="small" onClick={() => setInventoryRefresh(value => value + 1)} disabled={inventoryLoading} startIcon={<RefreshIcon />}>
            {inventoryLoading ? "Loading" : "Reload snapshot"}
          </Button>
        </Box>
        {inventoryError && <Alert severity="warning" sx={{ mb: 1.5 }}>{inventoryError}</Alert>}
        {!inventory.available && !inventoryLoading && !inventoryError && (
          <Typography sx={{ mb: 1.5, color: colors.textFaint, fontSize: 12.5 }}>
            No snapshot received. Install and start the Windows neighbor collector to populate this table.
          </Typography>
        )}
        {inventory.available && !networkDevices.length && (
          <Typography sx={{ mb: 1.5, color: colors.textFaint, fontSize: 12.5 }}>
            No devices match this filter.
          </Typography>
        )}
        <DataGrid cols={networkCols} rows={networkDevices} minW={900} />
        </Panel>
      </Box>
    </Layout>
  );
}
