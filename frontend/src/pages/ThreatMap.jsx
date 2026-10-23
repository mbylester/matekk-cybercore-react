import { useEffect, useState } from "react";
import { Grid, Box, Typography, Tabs, Tab, Stack, Chip, Button, Dialog, DialogTitle, DialogContent } from "@mui/material";
import Layout from "../components/Layout.jsx";
import NetworkMap from "../components/NetworkMap.jsx";
import LiveFeed from "../components/LiveFeed.jsx";
import GeoMap from "../components/GeoMap.jsx";
import Panel from "../components/Panel.jsx";
import StatCard from "../components/StatCard.jsx";
import { Bar, Pill } from "../components/DataGrid.jsx";
import { useEntity } from "../context/Entity.jsx";
import { api } from "../api/client.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";
import PublicIcon from "@mui/icons-material/PublicOutlined";
import FlagIcon from "@mui/icons-material/OutlinedFlag";
import ShieldIcon from "@mui/icons-material/ShieldOutlined";
import EntityIcon from "@mui/icons-material/OpenInNewRounded";
import CloseIcon from "@mui/icons-material/CloseRounded";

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
  const [selectedOrigin, setSelectedOrigin] = useState(null);
  const [mapExpanded, setMapExpanded] = useState(false);
  const { connected, lines } = useLive();
  const { open } = useEntity();

  useEffect(() => { api.network().then(setNetwork).catch(() => {}); api.geo().then(setGeo).catch(() => {}); }, []);

  const origins = geo.origins.filter(o => sev === "all" || o.severity === sev);
  const activeOrigin = origins.find(o => o.id === selectedOrigin?.id) ?? null;
  const total = geo.origins.reduce((s, o) => s + o.count, 0);
  const sorted = [...origins].sort((a, b) => b.count - a.count);
  const types = Object.entries(geo.origins.reduce((m, o) => { m[o.type] = (m[o.type] || 0) + o.count; return m; }, {})).sort((a, b) => b[1] - a[1]);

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
              <Stack direction="row" gap={0.8} sx={{ mb: 1.5 }}>
                {["all", "critical", "medium", "low"].map(f => (
                  <Box key={f} onClick={() => setSev(f)} sx={{ px: 1.3, py: 0.4, borderRadius: "14px", fontSize: 12, fontWeight: 700, textTransform: "capitalize", cursor: "pointer",
                    border: `1px solid ${sev === f ? colors.accent : colors.panelBorder}`, color: sev === f ? colors.accent : colors.textDim, bgcolor: sev === f ? "rgba(var(--accent-rgb),0.12)" : "transparent" }}>{f}</Box>
                ))}
              </Stack>
              <GeoMap uid="big" origins={origins} target={geo.target} onSelect={setSelectedOrigin} selectedId={activeOrigin?.id} controls onExpand={() => setMapExpanded(true)} />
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
              <Box aria-label="Scrollable attack origins" sx={{ maxHeight: { xs: 280, md: 360 }, overflowY: "auto", pr: 0.5, overscrollBehavior: "contain" }}>
                {sorted.map(o => (
                  <Box key={o.id} onClick={() => setSelectedOrigin(o)} sx={{ mb: 1, p: "7px 9px", borderRadius: "8px", cursor: "pointer", border: `1px solid ${activeOrigin?.id === o.id ? colors.accent : "transparent"}`, "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                    <Stack direction="row" justifyContent="space-between" alignItems="center">
                      <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{o.country}</Typography>
                      <Pill label={o.type} color={sevColor(o.severity)} />
                    </Stack>
                    <Bar value={o.count} max={Math.max(...geo.origins.map(x => x.count))} color={sevColor(o.severity)} />
                  </Box>
                ))}
                {!sorted.length && <Typography sx={{ py: 2, fontSize: 12, color: colors.textFaint, textAlign: "center" }}>No origins match the filters.</Typography>}
              </Box>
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

      <Dialog fullScreen open={mapExpanded} onClose={() => setMapExpanded(false)}>
        <DialogTitle sx={{ px: { xs: 1.5, md: 3 }, py: 1.3, borderBottom: `1px solid ${colors.panelBorder}`, bgcolor: colors.bgSoft }}>
          <Stack direction="row" alignItems="center" justifyContent="space-between" gap={2}>
            <Box sx={{ minWidth: 0 }}>
              <Stack direction="row" alignItems="center" gap={1}>
                <Box sx={{ width: 7, height: 7, borderRadius: "50%", bgcolor: connected ? colors.ok : colors.textFaint, boxShadow: connected ? `0 0 9px ${colors.ok}` : "none" }} />
                <Typography sx={{ fontSize: 10, letterSpacing: "0.12em", color: colors.accent, fontWeight: 800 }}>GEOINT / GLOBAL OPERATIONS</Typography>
              </Stack>
              <Typography noWrap sx={{ fontSize: { xs: 15, md: 18 }, fontWeight: 700, mt: 0.3 }}>Attack origin analysis</Typography>
            </Box>
            <Stack direction="row" alignItems="center" gap={1}>
              <Chip size="small" label={`${origins.length} origins`} variant="outlined" sx={{ display: { xs: "none", sm: "flex" }, borderColor: colors.panelBorder, color: colors.textDim }} />
              <Button aria-label="Close expanded threat map" size="small" startIcon={<CloseIcon />} onClick={() => setMapExpanded(false)}>Close map</Button>
            </Stack>
          </Stack>
        </DialogTitle>
        <DialogContent sx={{ px: { xs: 1, md: 2 }, py: 1.5, bgcolor: colors.bg }}>
          <Grid container spacing={1.5} sx={{ height: { md: "calc(100dvh - 92px)" } }}>
            <Grid item xs={12} md={9} sx={{ height: { xs: "auto", md: "100%" } }}>
              <GeoMap uid="expanded" origins={origins} target={geo.target} onSelect={setSelectedOrigin} selectedId={activeOrigin?.id} controls height={{ xs: "55vh", md: "100%" }} />
            </Grid>
            <Grid item xs={12} md={3} sx={{ height: { xs: "auto", md: "100%" }, overflowY: "auto" }}>
              <Panel title="Origin telemetry" meta="Highest event volume first" sx={{ height: "100%" }}>
                <Stack gap={0.7}>
                  {sorted.map((origin, index) => (
                    <Button key={origin.id} onClick={() => setSelectedOrigin(origin)} color="inherit" sx={{ display: "flex", alignItems: "center", justifyContent: "flex-start", gap: 1, p: 1, minWidth: 0, borderRadius: "7px", border: `1px solid ${activeOrigin?.id === origin.id ? colors.accent : colors.panelBorder}`, bgcolor: activeOrigin?.id === origin.id ? "rgba(var(--accent-rgb),0.08)" : "transparent", textAlign: "left", textTransform: "none" }}>
                      <Typography sx={{ width: 20, flex: "none", fontSize: 10, fontFamily: "ui-monospace, Consolas, monospace", color: colors.textFaint }}>{String(index + 1).padStart(2, "0")}</Typography>
                      <Box sx={{ minWidth: 0, flex: 1 }}>
                        <Typography noWrap sx={{ fontSize: 12, fontWeight: 700 }}>{origin.city}, {origin.country}</Typography>
                        <Typography noWrap sx={{ fontSize: 10.5, color: colors.textFaint }}>{origin.type} · {origin.topIp}</Typography>
                      </Box>
                      <Typography sx={{ fontSize: 11, fontWeight: 800, color: sevColor(origin.severity) }}>{origin.count}</Typography>
                    </Button>
                  ))}
                  {!sorted.length && <Typography sx={{ fontSize: 12, color: colors.textFaint, py: 2, textAlign: "center" }}>No origins match the active filters.</Typography>}
                </Stack>
                <Box sx={{ mt: 1.5, p: 1, borderTop: `1px solid ${colors.panelBorder}` }}>
                  <Typography sx={{ fontSize: 9.5, color: colors.warn, fontWeight: 800, letterSpacing: "0.08em" }}>SIMULATED GEO-IP DATA</Typography>
                  <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.4 }}>Origin locations and counts are illustrative, not live geolocation.</Typography>
                </Box>
              </Panel>
            </Grid>
          </Grid>
        </DialogContent>
      </Dialog>
    </Layout>
  );
}
