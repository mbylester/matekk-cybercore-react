import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Alert, Grid, Box, Typography, Tooltip, Dialog, DialogTitle, DialogContent, DialogActions, Button, Stack, TextField, Chip } from "@mui/material";
import GridIcon from "@mui/icons-material/GridViewOutlined";
import BoltIcon from "@mui/icons-material/BoltOutlined";
import ShieldIcon from "@mui/icons-material/ShieldOutlined";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import CopyIcon from "@mui/icons-material/ContentCopyRounded";
import Layout from "../components/Layout.jsx";
import DataSourceNotice from "../components/DataSourceNotice.jsx";
import StatCard from "../components/StatCard.jsx";
import Panel from "../components/Panel.jsx";
import { api } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors, tint } from "../theme.js";
import { useToast } from "../context/Toast.jsx";

export default function Mitre({ onOpenPalette }) {
  const [data, setData] = useState([]);
  const [coverage, setCoverage] = useState(null);
  const [coverageError, setCoverageError] = useState("");
  const { connected } = useLive();
  const [tech, setTech] = useState(null);
  const [query, setQuery] = useState("");
  const [observedOnly, setObservedOnly] = useState(false);
  const toast = useToast();
  const navigate = useNavigate();
  const hunt = `index=* mitre_technique="${tech?.id}" | stats count by src_ip, dest_ip, user`;
  useEffect(() => { api.mitre().then(setData).catch(() => {}); }, []);
  useEffect(() => {
    api.detectionCoverage()
      .then(setCoverage)
      .catch(error => setCoverageError(
        error instanceof Error ? error.message : "Could not load detection coverage."
      ));
  }, []);

  const all = data.flatMap(t => t.techniques.map(x => ({ ...x, tactic: t.tactic })));
  const observed = all.filter(x => x.count > 0);
  const max = Math.max(1, ...all.map(x => x.count));
  const top = [...observed].sort((a, b) => b.count - a.count)[0];
  const hit = data.filter(t => t.techniques.some(x => x.count > 0)).length;
  const visibleTactics = useMemo(() => data.map(t => ({
    ...t,
    techniques: t.techniques.filter(x =>
      (!observedOnly || x.count > 0) &&
      (`${x.id} ${x.name} ${t.tactic}`).toLowerCase().includes(query.trim().toLowerCase())
    )
  })).filter(t => t.techniques.length), [data, observedOnly, query]);

  async function copyHuntQuery() {
    try {
      await navigator.clipboard.writeText(hunt);
      toast("Hunt query copied");
    } catch {
      toast("Clipboard access is unavailable", { severity: "warning" });
    }
  }

  return (
    <Layout title="MITRE ATT&CK" subtitle="Demo activity view · repository rule and telemetry coverage below" connected={connected} onOpenPalette={onOpenPalette}>
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={4}><StatCard label="Techniques with sample activity" value={observed.length} hint={`of ${all.length} sample catalog entries`} icon={<GridIcon sx={{ fontSize: 16 }} />} tone={colors.accent} /></Grid>
        <Grid item xs={12} sm={4}><StatCard label="Tactics with sample activity" value={`${hit}/${data.length}`} hint="demo activity only" icon={<ShieldIcon sx={{ fontSize: 16 }} />} tone={colors.ok} /></Grid>
        <Grid item xs={12} sm={4}><StatCard label="Top sample technique" value={top?.id ?? "—"} hint={top ? `${top.name} · ${top.count} sample hits` : ""} icon={<BoltIcon sx={{ fontSize: 16 }} />} tone={colors.crit} /></Grid>
      </Grid>
      <Panel title="ATT&CK Sample Activity Heatmap" meta={`${visibleTactics.reduce((sum, t) => sum + t.techniques.length, 0)} sample entries · demo counts, not live detections`}>
        <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1.4} sx={{ mb: 1.7 }}>
          <Stack direction="row" gap={0.8}>
            <Chip size="small" label={`All (${all.length})`} onClick={() => setObservedOnly(false)} color={!observedOnly ? "primary" : "default"} variant={!observedOnly ? "filled" : "outlined"} />
            <Chip size="small" label={`Observed (${observed.length})`} onClick={() => setObservedOnly(true)} color={observedOnly ? "primary" : "default"} variant={observedOnly ? "filled" : "outlined"} />
          </Stack>
          <TextField size="small" value={query} onChange={event => setQuery(event.target.value)} placeholder="Search technique, ID or tactic" inputProps={{ "aria-label": "Search ATT&CK techniques" }}
            InputProps={{ startAdornment: <SearchIcon sx={{ mr: 1, color: colors.textFaint, fontSize: 18 }} /> }} sx={{ width: { xs: "100%", sm: 330 } }} />
        </Stack>
        <Box sx={{ display: "flex", gap: 1.2, overflowX: "auto", pb: 1 }}>
          {visibleTactics.map(t => (
            <Box key={t.tactic} sx={{ minWidth: 150, flex: 1 }}>
              <Box sx={{ fontSize: 10.5, fontWeight: 800, letterSpacing: "0.07em", textTransform: "uppercase", color: colors.accent, p: "6px 8px", mb: 1, borderBottom: `2px solid ${colors.accent}` }}>{t.tactic}</Box>
              {t.techniques.map(x => (
                <Tooltip key={x.id} title={`${x.id} · ${x.name} · ${x.count} sample activity hits`} arrow>
                  <Box onClick={() => setTech({ ...x, tactic: t.tactic })} sx={{ mb: 0.8, p: "8px 9px", borderRadius: "8px", cursor: "pointer", border: `1px solid ${tint(colors.crit, 15 + (x.count / max) * 40)}`,
                    bgcolor: tint(colors.crit, 6 + (x.count / max) * 55), transition: "transform .15s", "&:hover": { transform: "translateY(-2px)" } }}>
                    <Typography sx={{ fontSize: 10.5, fontFamily: "ui-monospace, Consolas, monospace", color: colors.textDim }}>{x.id}</Typography>
                    <Typography sx={{ fontSize: 12, fontWeight: 600, lineHeight: 1.25 }}>{x.name}</Typography>
                    <Typography sx={{ fontSize: 11, fontWeight: 800, color: colors.crit, mt: 0.4 }}>{x.count} sample hits</Typography>
                  </Box>
                </Tooltip>
              ))}
            </Box>
          ))}
        </Box>
        {!visibleTactics.length && <Typography sx={{ py: 3, textAlign: "center", color: colors.textFaint, fontSize: 13 }}>No techniques match this view.</Typography>}
      </Panel>
      <Panel
        title="Detection Rule & Telemetry Coverage"
        meta="Repository rules and Windows lab collector profile; not a detection-quality score"
      >
        {coverageError && <Alert severity="error" sx={{ mb: 1.5 }}>{coverageError}</Alert>}
        {coverage && (
          <>
            <Stack direction="row" gap={1} flexWrap="wrap" sx={{ mb: 1.5 }}>
              <Chip size="small" label={`${coverage.summary.covered} covered`} color="success" />
              <Chip size="small" label={`${coverage.summary.telemetry_only} telemetry only`} />
              <Chip size="small" label={`${coverage.summary.neither} neither`} color="warning" />
            </Stack>
            <Stack gap={0.9}>
              {coverage.techniques.map(item => (
                <Box key={item.id} sx={{
                  display: "grid",
                  gridTemplateColumns: { xs: "1fr", md: "minmax(190px, 1fr) repeat(3, auto)" },
                  alignItems: "center",
                  gap: 1,
                  p: 1,
                  border: `1px solid ${colors.panelBorder}`,
                  borderRadius: "8px"
                }}>
                  <Box>
                    <Typography sx={{ fontSize: 12.5, fontWeight: 700 }}>
                      {item.id} · {item.name}
                    </Typography>
                    <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
                      {item.rule_ids.length ? `Rule ${item.rule_ids.join(", ")}` : "No rule"} ·
                      {" "}{item.telemetry.filter(source => source.configured)
                        .map(source => `${source.channel} ${source.event_ids.join("/")}`)
                        .join("; ") || "No configured telemetry"}
                    </Typography>
                  </Box>
                  <Chip size="small" label={item.has_rule ? "Rule" : "No rule"} />
                  <Chip size="small" label={item.has_tests ? "Test" : "No test"} />
                  <Chip
                    size="small"
                    color={item.covered ? "success" : item.coverage_state === "neither" ? "warning" : "default"}
                    label={item.covered ? "Covered" : item.coverage_state.replaceAll("_", " ")}
                  />
                </Box>
              ))}
            </Stack>
            <Typography sx={{ mt: 1.5, fontSize: 11, color: colors.textFaint }}>
              {coverage.note}
            </Typography>
          </>
        )}
      </Panel>
      <Dialog open={!!tech} onClose={() => setTech(null)} fullWidth maxWidth="xs">
        <DialogTitle sx={{ pb: 0.5 }}>
          <Typography sx={{ fontSize: 11, fontWeight: 800, color: colors.accent, letterSpacing: "0.08em" }}>{tech?.tactic?.toUpperCase()}</Typography>
          {tech?.id} · {tech?.name}
        </DialogTitle>
        <DialogContent>
          <Typography sx={{ fontSize: 13.5, color: colors.textDim, mb: 1.5 }}>{tech?.count} sample activity hits in the demo data.</Typography>
          <Typography sx={{ fontSize: 10.5, fontWeight: 700, color: colors.textFaint, letterSpacing: "0.07em", mb: 0.6 }}>SUGGESTED HUNT QUERY</Typography>
          <Box sx={{ p: 1.4, borderRadius: "10px", bgcolor: colors.terminal, color: "#9ef0ff", fontFamily: "ui-monospace, Consolas, monospace", fontSize: 12, wordBreak: "break-all" }}>{hunt}</Box>
        </DialogContent>
        <DialogActions sx={{ p: 2, pt: 0 }}>
          <Button startIcon={<CopyIcon />} onClick={copyHuntQuery}>Copy query</Button>
          <Button component="a" href={`https://attack.mitre.org/techniques/${tech?.id}/`} target="_blank" rel="noreferrer">MITRE page</Button>
          <Button variant="contained" onClick={() => { navigate(`/search?q=${encodeURIComponent(hunt)}`); }}>Hunt in SIEM</Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}
