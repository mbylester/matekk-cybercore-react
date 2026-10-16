import { useEffect, useState } from "react";
import { Grid, Box, Typography, Tooltip } from "@mui/material";
import GridIcon from "@mui/icons-material/GridViewOutlined";
import BoltIcon from "@mui/icons-material/BoltOutlined";
import ShieldIcon from "@mui/icons-material/ShieldOutlined";
import Layout from "../components/Layout.jsx";
import StatCard from "../components/StatCard.jsx";
import Panel from "../components/Panel.jsx";
import { api } from "../api/client.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors, tint } from "../theme.js";

export default function Mitre({ onOpenPalette }) {
  const [data, setData] = useState([]);
  const { connected } = useLive();
  useEffect(() => { api.mitre().then(setData).catch(() => {}); }, []);

  const all = data.flatMap(t => t.techniques.map(x => ({ ...x, tactic: t.tactic })));
  const max = Math.max(1, ...all.map(x => x.count));
  const top = [...all].sort((a, b) => b.count - a.count)[0];
  const hit = data.filter(t => t.techniques.some(x => x.count > 0)).length;

  return (
    <Layout title="MITRE ATT&CK" subtitle="Detections mapped to adversary tactics & techniques (last 30 days)" connected={connected} onOpenPalette={onOpenPalette}>
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={4}><StatCard label="Techniques observed" value={all.length} hint="across all tactics" icon={<GridIcon sx={{ fontSize: 16 }} />} tone={colors.accent} /></Grid>
        <Grid item xs={12} sm={4}><StatCard label="Tactics covered" value={`${hit}/${data.length}`} hint="kill-chain stages seen" icon={<ShieldIcon sx={{ fontSize: 16 }} />} tone={colors.ok} /></Grid>
        <Grid item xs={12} sm={4}><StatCard label="Top technique" value={top?.id ?? "—"} hint={top ? `${top.name} · ${top.count} hits` : ""} icon={<BoltIcon sx={{ fontSize: 16 }} />} tone={colors.crit} /></Grid>
      </Grid>
      <Panel title="ATT&CK Heatmap" meta="Darker red = more detections">
        <Box sx={{ display: "flex", gap: 1.2, overflowX: "auto", pb: 1 }}>
          {data.map(t => (
            <Box key={t.tactic} sx={{ minWidth: 150, flex: 1 }}>
              <Box sx={{ fontSize: 10.5, fontWeight: 800, letterSpacing: "0.07em", textTransform: "uppercase", color: colors.accent, p: "6px 8px", mb: 1, borderBottom: `2px solid ${colors.accent}` }}>{t.tactic}</Box>
              {t.techniques.map(x => (
                <Tooltip key={x.id} title={`${x.id} · ${x.name} · ${x.count} detections`} arrow>
                  <Box sx={{ mb: 0.8, p: "8px 9px", borderRadius: "8px", cursor: "default", border: `1px solid ${tint(colors.crit, 15 + (x.count / max) * 40)}`,
                    bgcolor: tint(colors.crit, 6 + (x.count / max) * 55), transition: "transform .15s", "&:hover": { transform: "translateY(-2px)" } }}>
                    <Typography sx={{ fontSize: 10.5, fontFamily: "ui-monospace, Consolas, monospace", color: colors.textDim }}>{x.id}</Typography>
                    <Typography sx={{ fontSize: 12, fontWeight: 600, lineHeight: 1.25 }}>{x.name}</Typography>
                    <Typography sx={{ fontSize: 11, fontWeight: 800, color: colors.crit, mt: 0.4 }}>{x.count} hits</Typography>
                  </Box>
                </Tooltip>
              ))}
            </Box>
          ))}
        </Box>
      </Panel>
    </Layout>
  );
}
