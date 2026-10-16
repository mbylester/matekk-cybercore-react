import { useEffect, useState } from "react";
import { Grid, Paper, Box, Typography } from "@mui/material";
import Layout from "../components/Layout.jsx";
import NetworkMap from "../components/NetworkMap.jsx";
import LiveFeed from "../components/LiveFeed.jsx";
import { api } from "../api/client.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

const FEATURES = [
  { title: "Perimeter Monitoring", desc: "Firewall and IDS/IPS telemetry streamed into the SIEM for real-time correlation against known attacker infrastructure.", icon: "◆" },
  { title: "Endpoint Visibility", desc: "Windows/Linux event logs tracked for credential access, lateral movement, and suspicious process execution.", icon: "▣" },
  { title: "Automated Response", desc: "SOAR playbooks auto-enrich alerts with threat intel and can block IPs, disable accounts, or open cases without manual steps.", icon: "⚡" }
];

export default function ThreatMap({ onOpenPalette }) {
  const [network, setNetwork] = useState({ nodes: [], links: [] });
  const { connected, lines } = useLive();

  useEffect(() => { api.network().then(setNetwork).catch(() => {}); }, []);

  return (
    <Layout title="Threat Map" subtitle="Live topology view — external traffic vs. internal defense stack"
      connected={connected} onOpenPalette={onOpenPalette}>

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} md={7}>
          <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
            <Typography sx={{ fontSize: 15, fontWeight: 700, mb: 0.5 }}>Network Topology</Typography>
            <Typography sx={{ fontSize: 11.5, color: colors.textFaint, mb: 2 }}>Red = inbound hostile · Violet = gateway · Green = defense stack</Typography>
            <NetworkMap nodes={network.nodes} links={network.links} />
          </Paper>
        </Grid>
        <Grid item xs={12} md={5}>
          <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
            <Typography sx={{ fontSize: 15, fontWeight: 700, mb: 2 }}>Live Threat Feed</Typography>
            <LiveFeed lines={lines} height={320} />
          </Paper>
        </Grid>
      </Grid>

      <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Typography sx={{ fontSize: 15, fontWeight: 700, mb: 2 }}>Defense Stack Coverage</Typography>
        <Grid container spacing={2}>
          {FEATURES.map(f => (
            <Grid item xs={12} sm={6} md={4} key={f.title}>
              <Box sx={{ p: 2.2, borderRadius: "14px", border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel }}>
                <Box sx={{ width: 34, height: 34, borderRadius: "9px", bgcolor: "rgba(var(--accent-rgb),0.14)", color: colors.accent, display: "flex", alignItems: "center", justifyContent: "center", mb: 1.4 }}>
                  {f.icon}
                </Box>
                <Typography sx={{ fontSize: 14, fontWeight: 700, mb: 0.6 }}>{f.title}</Typography>
                <Typography sx={{ fontSize: 12, color: colors.textDim, lineHeight: 1.6 }}>{f.desc}</Typography>
              </Box>
            </Grid>
          ))}
        </Grid>
      </Paper>
    </Layout>
  );
}
