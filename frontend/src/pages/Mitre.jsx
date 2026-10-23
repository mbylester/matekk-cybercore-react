import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Grid, Box, Typography, Tooltip, Dialog, DialogTitle, DialogContent, DialogActions, Button, TextField, InputAdornment } from "@mui/material";
import GridIcon from "@mui/icons-material/GridViewOutlined";
import BoltIcon from "@mui/icons-material/BoltOutlined";
import ShieldIcon from "@mui/icons-material/ShieldOutlined";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import Layout from "../components/Layout.jsx";
import StatCard from "../components/StatCard.jsx";
import Panel from "../components/Panel.jsx";
import { socApi } from "../services/socApi.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors, tint } from "../theme.js";

export default function Mitre({ onOpenPalette }) {
  const [data, setData] = useState([]);
  const { connected } = useLive();
  const [tech, setTech] = useState(null);
  const [search, setSearch] = useState("");
  const navigate = useNavigate();
  const hunt = `index=* mitre_technique="${tech?.id}" | stats count by src_ip, dest_ip, user`;
  useEffect(() => { socApi.getMitre().then(result => setData(result.data)); }, []);

  const all = data.flatMap(t => t.techniques.map(x => ({ ...x, tactic: t.tactic })));
  const query = search.trim().toLowerCase();
  const filteredData = data.map(t => {
    const tacticMatches = t.tactic.toLowerCase().includes(query);
    return {
      ...t,
      techniques: !query || tacticMatches
        ? t.techniques
        : t.techniques.filter(x => `${x.id} ${x.name}`.toLowerCase().includes(query))
    };
  }).filter(t => t.techniques.length > 0);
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
        <TextField
          fullWidth
          size="small"
          value={search}
          onChange={event => setSearch(event.target.value)}
          placeholder="Search Techniques, IDs, Or Tactics…"
          aria-label="Search MITRE ATT&CK Techniques"
          InputProps={{ startAdornment: <InputAdornment position="start"><SearchIcon sx={{ color: colors.textFaint }} /></InputAdornment> }}
          sx={{ mb: 2 }}
        />
        <Box sx={{ display: "flex", gap: 1.2, overflowX: "auto", pb: 1 }}>
          {filteredData.map(t => (
            <Box key={t.tactic} sx={{ minWidth: 150, flex: 1 }}>
              <Box sx={{ fontSize: 11, fontWeight: 800, letterSpacing: "0.03em", color: colors.accent, p: "6px 8px", mb: 1, borderBottom: `2px solid ${colors.accent}` }}>{t.tactic}</Box>
              {t.techniques.map(x => (
                <Tooltip key={x.id} title={`${x.id} · ${x.name} · ${x.count} detections`} arrow>
                  <Box onClick={() => setTech({ ...x, tactic: t.tactic })} sx={{ mb: 0.8, p: "8px 9px", borderRadius: "8px", cursor: "pointer", border: `1px solid ${tint(colors.crit, 15 + (x.count / max) * 40)}`,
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
        {query && !filteredData.length && <Typography sx={{ py: 3, textAlign: "center", color: colors.textFaint, fontSize: 13 }}>No tactics or techniques match “{search}”.</Typography>}
      </Panel>
      <Dialog open={!!tech} onClose={() => setTech(null)} fullWidth maxWidth="xs">
        <DialogTitle sx={{ pb: 0.5 }}>
          <Typography sx={{ fontSize: 11, fontWeight: 800, color: colors.accent, letterSpacing: "0.04em" }}>{tech?.tactic}</Typography>
          {tech?.id} · {tech?.name}
        </DialogTitle>
        <DialogContent>
          <Typography sx={{ fontSize: 13.5, color: colors.textDim, mb: 1.5 }}>{tech?.count} detections in the last 30 days.</Typography>
          <Typography sx={{ fontSize: 11, fontWeight: 700, color: colors.textFaint, letterSpacing: "0.03em", mb: 0.6 }}>Suggested hunt query</Typography>
          <Box sx={{ p: 1.4, borderRadius: "10px", bgcolor: colors.terminal, color: "#9ef0ff", fontFamily: "ui-monospace, Consolas, monospace", fontSize: 12, wordBreak: "break-all" }}>{hunt}</Box>
        </DialogContent>
        <DialogActions sx={{ p: 2, pt: 0 }}>
          <Button component="a" href={`https://attack.mitre.org/techniques/${tech?.id}/`} target="_blank" rel="noreferrer">MITRE page</Button>
          <Button variant="contained" onClick={() => { navigate(`/search?q=${encodeURIComponent(hunt)}`); }}>Hunt in SIEM</Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}
