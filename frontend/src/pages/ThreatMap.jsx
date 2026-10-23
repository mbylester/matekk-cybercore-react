import { useEffect, useState } from "react";
import { Grid, Box, Typography, Tabs, Tab, Stack, TextField, InputAdornment } from "@mui/material";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import Layout from "../components/Layout.jsx";
import NetworkMap from "../components/NetworkMap.jsx";
import LiveFeed from "../components/LiveFeed.jsx";
import GeoMap from "../components/GeoMap.jsx";
import Panel from "../components/Panel.jsx";
import StatCard from "../components/StatCard.jsx";
import { Bar, Pill } from "../components/DataGrid.jsx";
import { useEntity } from "../context/Entity.jsx";
import { socApi } from "../services/socApi.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";
import PublicIcon from "@mui/icons-material/PublicOutlined";
import FlagIcon from "@mui/icons-material/OutlinedFlag";
import ShieldIcon from "@mui/icons-material/ShieldOutlined";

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
  const [attackType, setAttackType] = useState("all");
  const [search, setSearch] = useState("");
  const { connected, lines } = useLive();
  const { open } = useEntity();

  useEffect(() => {
    socApi.getNetwork().then(result => setNetwork(result.data));
    socApi.getGeo().then(result => setGeo(result.data));
  }, []);

  const total = geo.origins.reduce((s, o) => s + o.count, 0);
  const types = Object.entries(geo.origins.reduce((m, o) => { m[o.type] = (m[o.type] || 0) + o.count; return m; }, {})).sort((a, b) => b[1] - a[1]);
  const query = search.trim().toLowerCase();
  const origins = geo.origins.filter(o =>
    (sev === "all" || o.severity === sev)
    && (attackType === "all" || o.type === attackType)
    && (!query || [o.country, o.city, o.topIp].some(value => String(value || "").toLowerCase().includes(query)))
  );
  const sorted = [...origins].sort((a, b) => b.count - a.count);

  return (
    <Layout title="Threat Map" subtitle="Global attack origins and internal network topology" connected={connected} onOpenPalette={onOpenPalette}>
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
            <Panel title="Live Attack Origins" meta="Arcs show attacks heading to Manila HQ · pins are clickable">
              <TextField
                fullWidth
                size="small"
                value={search}
                onChange={event => setSearch(event.target.value)}
                placeholder="Search By Country, City, Or IP…"
                aria-label="Search Attacks By Country, City, Or IP"
                InputProps={{ startAdornment: <InputAdornment position="start"><SearchIcon sx={{ color: colors.textFaint }} /></InputAdornment> }}
                sx={{ mb: 1.5 }}
              />
              <Stack direction="row" gap={0.8} sx={{ mb: 1.5 }}>
                {["all", "critical", "medium", "low"].map(f => (
                  <Box key={f} onClick={() => setSev(f)} sx={{ px: 1.3, py: 0.4, borderRadius: "14px", fontSize: 12, fontWeight: 700, textTransform: "capitalize", cursor: "pointer",
                    border: `1px solid ${sev === f ? colors.accent : colors.panelBorder}`, color: sev === f ? colors.accent : colors.textDim, bgcolor: sev === f ? "rgba(var(--accent-rgb),0.12)" : "transparent" }}>{f}</Box>
                ))}
              </Stack>
              {origins.length
                ? <GeoMap uid="big" origins={origins} target={geo.target} onSelect={o => open(o.topIp)} />
                : <Typography sx={{ py: 5, textAlign: "center", color: colors.textFaint, fontSize: 13 }}>No attacks match these filters.</Typography>}
            </Panel>
          </Grid>
          <Grid item xs={12} lg={4}>
            <Panel title="Top Attack Origins" meta={`${sorted.length} shown`}>
              {sorted.map(o => (
                <Box key={o.id} onClick={() => open(o.topIp)} sx={{ mb: 1, p: "7px 9px", borderRadius: "9px", cursor: "pointer", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                  <Stack direction="row" justifyContent="space-between" alignItems="center">
                    <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{o.country}</Typography>
                    <Pill label={o.type} color={sevColor(o.severity)} />
                  </Stack>
                  <Typography sx={{ fontSize: 11, color: colors.textFaint }}>{o.city} · {o.topIp}</Typography>
                  <Bar value={o.count} max={Math.max(...geo.origins.map(x => x.count))} color={sevColor(o.severity)} />
                </Box>
              ))}
              {!sorted.length && <Typography sx={{ color: colors.textFaint, fontSize: 12 }}>No matching attack origins.</Typography>}
            </Panel>
          </Grid>
          <Grid item xs={12} md={5}>
            <Panel title="Attack Types" meta="Last 24 hours">
              {types.map(([t, n]) => (
                <Box key={t} onClick={() => setAttackType(current => current === t ? "all" : t)} sx={{ display: "grid", gridTemplateColumns: "150px 1fr auto", alignItems: "center", gap: 1, mb: 1, p: "4px 6px", borderRadius: "8px", cursor: "pointer", bgcolor: attackType === t ? "rgba(var(--accent-rgb),0.1)" : "transparent" }}>
                  <Typography sx={{ fontSize: 12.5, color: colors.textDim }}>{t}</Typography>
                  <Bar value={n} max={types[0][1]} color={colors.accent} />
                  <Typography sx={{ fontSize: 11, color: colors.textFaint }}>{n}</Typography>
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
            <Panel title="Network Topology" meta="Red = inbound hostile · Gateway · Green = defense stack">
              <NetworkMap nodes={network.nodes} links={network.links} />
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
