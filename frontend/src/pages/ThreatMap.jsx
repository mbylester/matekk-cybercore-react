import { useEffect, useState } from "react";
import { Grid, Box, Typography, Tabs, Tab, Stack, TextField, MenuItem, Chip, Button } from "@mui/material";
import Layout from "../components/Layout.jsx";
import DataSourceNotice from "../components/DataSourceNotice.jsx";
import NetworkMap from "../components/NetworkMap.jsx";
import LiveFeed from "../components/LiveFeed.jsx";
import GeoMap from "../components/GeoMap.jsx";
import Panel from "../components/Panel.jsx";
import StatCard from "../components/StatCard.jsx";
import { Bar, Pill } from "../components/DataGrid.jsx";
import { useEntity } from "../context/Entity.jsx";
import { api } from "../api/client.js";
import { useLiveConnection, useLiveEvents } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";
import PublicIcon from "@mui/icons-material/PublicOutlined";
import FlagIcon from "@mui/icons-material/OutlinedFlag";
import ShieldIcon from "@mui/icons-material/ShieldOutlined";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import EntityIcon from "@mui/icons-material/OpenInNewRounded";

const FEATURES = [
  { title: "Perimeter Monitoring", desc: "Firewall and IDS/IPS telemetry streamed into the SIEM for real-time correlation against known attacker infrastructure.", icon: "◆" },
  { title: "Endpoint Visibility", desc: "Windows/Linux event logs tracked for credential access, lateral movement, and suspicious process execution.", icon: "▣" },
  { title: "Automated Response", desc: "SOAR playbooks auto-enrich alerts with threat intel and can block IPs, disable accounts, or open cases without manual steps.", icon: "⚡" }
];
const sevColor = s => (s === "critical" ? colors.crit : s === "medium" ? colors.warn : colors.ok);

export default function ThreatMap({ onOpenPalette }) {
  const [network, setNetwork] = useState({ nodes: [], links: [] });
  const [geo, setGeo] = useState({ target: null, origins: [] });
  const [tab, setTab] = useState(0);
  const [sev, setSev] = useState("all");
  const [type, setType] = useState("all");
  const [query, setQuery] = useState("");
  const [selectedOrigin, setSelectedOrigin] = useState(null);
  const [selectedNode, setSelectedNode] = useState(null);
  const { connected } = useLiveConnection();
  const { lines } = useLiveEvents();
  const { open } = useEntity();

  useEffect(() => { api.network().then(setNetwork).catch(() => {}); api.geo().then(setGeo).catch(() => {}); }, []);

  const searchableOrigins = geo.origins.filter(o =>
    (sev === "all" || o.severity === sev) &&
    (`${o.country} ${o.city} ${o.type} ${o.topIp}`.toLowerCase().includes(query.trim().toLowerCase()))
  );
  const origins = searchableOrigins.filter(o => type === "all" || o.type === type);
  const total = geo.origins.reduce((s, o) => s + o.count, 0);
  const sorted = [...origins].sort((a, b) => b.count - a.count);
  const types = Object.entries(origins.reduce((m, o) => { m[o.type] = (m[o.type] || 0) + o.count; return m; }, {})).sort((a, b) => b[1] - a[1]);
  const activeOrigin = sorted.find(o => o.id === selectedOrigin?.id) ?? sorted[0];
  const selectedNeighbors = selectedNode && network.links
    .filter(([a, b]) => a === selectedNode.id || b === selectedNode.id)
    .map(([a, b]) => network.nodes.find(node => node.id === (a === selectedNode.id ? b : a)))
    .filter(Boolean);

  return (
    <Layout title="Threat Map" subtitle="Sample threat geography and reference network topology" connected={connected} onOpenPalette={onOpenPalette}>
      <DataSourceNotice>
        The attack origins, counts, network links, and response descriptions on this page are bundled demonstration data. They are not live threat-intelligence or firewall telemetry.
      </DataSourceNotice>
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={4}><StatCard label="Attacks (24h)" value={total.toLocaleString()} hint="simulated geo-IP telemetry" icon={<PublicIcon sx={{ fontSize: 16 }} />} tone={colors.crit} /></Grid>
        <Grid item xs={12} sm={4}><StatCard label="Origin countries" value={geo.origins.length} hint="click a pin to investigate" icon={<FlagIcon sx={{ fontSize: 16 }} />} tone={colors.warn} /></Grid>
        <Grid item xs={12} sm={4}><StatCard to="/assets" label="Critical origins" value={geo.origins.filter(o => o.severity === "critical").length} hint="driving critical alerts" icon={<ShieldIcon sx={{ fontSize: 16 }} />} tone={colors.accent} /></Grid>
      </Grid>

      <Tabs value={tab} onChange={(_, v) => setTab(v)} sx={{ mb: 2 }}>
        <Tab label="Global attacks" /><Tab label="Network topology" />
      </Tabs>

      {tab === 0 && (
        <Grid container spacing={2} sx={{ mb: 2.5 }}>
          <Grid item xs={12} lg={8}>
            <Panel title="Sample attack origins" meta="Reference map · pins are clickable">
              <Stack direction={{ xs: "column", sm: "row" }} gap={1.2} sx={{ mb: 1.5 }} alignItems={{ sm: "center" }} justifyContent="space-between">
                <Stack direction="row" gap={0.7} flexWrap="wrap">
                  {["all", "critical", "medium", "low"].map(f => (
                    <Chip key={f} label={f} onClick={() => setSev(f)} size="small" color={sev === f ? "primary" : "default"} variant={sev === f ? "filled" : "outlined"} sx={{ textTransform: "capitalize" }} />
                  ))}
                </Stack>
                <Stack direction={{ xs: "column", sm: "row" }} gap={1}>
                  <TextField select size="small" label="Attack type" value={type} onChange={event => setType(event.target.value)} sx={{ minWidth: 170 }}>
                    <MenuItem value="all">All types</MenuItem>
                    {[...new Set(geo.origins.map(o => o.type))].sort().map(attackType => <MenuItem key={attackType} value={attackType}>{attackType}</MenuItem>)}
                  </TextField>
                  <TextField size="small" value={query} onChange={event => setQuery(event.target.value)} placeholder="Country, city or IP" inputProps={{ "aria-label": "Search attack origins" }}
                    InputProps={{ startAdornment: <SearchIcon sx={{ mr: 1, color: colors.textFaint, fontSize: 18 }} /> }} sx={{ width: { xs: "100%", sm: 210 } }} />
                </Stack>
              </Stack>
              <GeoMap uid="big" origins={origins} target={geo.target} onSelect={setSelectedOrigin} />
              {activeOrigin && (
                <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1} sx={{ mt: 1.4, pt: 1.2, borderTop: `1px solid ${colors.panelBorder}` }}>
                  <Box>
                    <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{activeOrigin.city}, {activeOrigin.country}</Typography>
                    <Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>{activeOrigin.count} events · {activeOrigin.type} · {activeOrigin.topIp}</Typography>
                  </Box>
                  <Button size="small" startIcon={<EntityIcon />} onClick={() => open(activeOrigin.topIp)}>Investigate source</Button>
                </Stack>
              )}
            </Panel>
          </Grid>
          <Grid item xs={12} lg={4}>
            <Panel title="Top Attack Origins" meta={`${sorted.length} shown`}>
              {sorted.map(o => (
                <Box key={o.id} onClick={() => setSelectedOrigin(o)} sx={{ mb: 1, p: "7px 9px", borderRadius: "8px", cursor: "pointer", border: `1px solid ${activeOrigin?.id === o.id ? colors.accent : "transparent"}`, "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                  <Stack direction="row" justifyContent="space-between" alignItems="center">
                    <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{o.country}</Typography>
                    <Pill label={o.type} color={sevColor(o.severity)} />
                  </Stack>
                  <Bar value={o.count} max={Math.max(...geo.origins.map(x => x.count))} color={sevColor(o.severity)} />
                </Box>
              ))}
            </Panel>
          </Grid>
          <Grid item xs={12} md={5}>
            <Panel title="Attack Types" meta="Last 24 hours">
              {types.map(([t, n]) => (
                <Box key={t} sx={{ display: "grid", gridTemplateColumns: "150px 1fr", alignItems: "center", gap: 1, mb: 1 }}>
                  <Typography sx={{ fontSize: 12.5, color: colors.textDim }}>{t}</Typography>
                  <Bar value={n} max={types[0][1]} color={colors.accent} />
                </Box>
              ))}
            </Panel>
          </Grid>
          <Grid item xs={12} md={7}>
            <Panel title="Live Threat Feed" meta="Streaming via SSE"><LiveFeed lines={lines} height={230} /></Panel>
          </Grid>
        </Grid>
      )}

      {tab === 1 && (
        <Grid container spacing={2} sx={{ mb: 2.5 }}>
          <Grid item xs={12} md={7}>
            <Panel title="Network Topology" meta="Select a node to inspect its role and connections">
              <NetworkMap nodes={network.nodes} links={network.links} onSelect={setSelectedNode} selectedId={selectedNode?.id} />
              {selectedNode ? (
                <Box sx={{ mt: 1.5, p: 1.4, border: `1px solid ${colors.panelBorder}`, borderRadius: "8px" }}>
                  <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{selectedNode.label}</Typography>
                  <Typography sx={{ fontSize: 11.5, color: colors.textFaint, textTransform: "capitalize", mb: 0.8 }}>{selectedNode.kind} node · {selectedNeighbors.length} connections</Typography>
                  <Stack direction="row" gap={0.7} flexWrap="wrap">{selectedNeighbors.map(node => <Chip key={node.id} size="small" variant="outlined" label={node.label} />)}</Stack>
                </Box>
              ) : <Typography sx={{ fontSize: 11.5, color: colors.textFaint, mt: 1 }}>Choose any node in the topology to inspect its connected systems.</Typography>}
            </Panel>
          </Grid>
          <Grid item xs={12} md={5}>
            <Panel title="Live Threat Feed"><LiveFeed lines={lines} height={320} /></Panel>
          </Grid>
        </Grid>
      )}

      <Panel title="Defense Stack Coverage">
        <Grid container spacing={2}>
          {FEATURES.map(f => (
            <Grid item xs={12} sm={6} md={4} key={f.title}>
              <Box sx={{ p: 2.2, borderRadius: "14px", border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel }}>
                <Box sx={{ width: 34, height: 34, borderRadius: "9px", bgcolor: "rgba(var(--accent-rgb),0.14)", color: colors.accent, display: "flex", alignItems: "center", justifyContent: "center", mb: 1.4 }}>{f.icon}</Box>
                <Typography sx={{ fontSize: 14, fontWeight: 700, mb: 0.6 }}>{f.title}</Typography>
                <Typography sx={{ fontSize: 12, color: colors.textDim, lineHeight: 1.6 }}>{f.desc}</Typography>
              </Box>
            </Grid>
          ))}
        </Grid>
      </Panel>
    </Layout>
  );
}
