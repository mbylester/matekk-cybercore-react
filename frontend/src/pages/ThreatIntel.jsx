import { useEffect, useMemo, useState } from "react";
import { Grid, Chip, Stack, TextField } from "@mui/material";
import BugIcon from "@mui/icons-material/BugReportOutlined";
import WarnIcon from "@mui/icons-material/WarningAmberOutlined";
import FeedIcon from "@mui/icons-material/RssFeedOutlined";
import Layout from "../components/Layout.jsx";
import DataSourceNotice from "../components/DataSourceNotice.jsx";
import StatCard from "../components/StatCard.jsx";
import Panel from "../components/Panel.jsx";
import DataGrid, { Pill, Bar, riskColor } from "../components/DataGrid.jsx";
import { socApi } from "../services/socApi.js";
import { useLive } from "../context/LiveContext.jsx";
import EntityLink from "../components/EntityLink.jsx";
import { useEntity } from "../context/Entity.jsx";
import { colors } from "../theme.js";

const verdictColor = v => (v === "malicious" ? colors.crit : v === "suspicious" ? colors.warn : colors.ok);
const mono = { fontFamily: "ui-monospace, Consolas, monospace", fontSize: 12.5 };

export default function ThreatIntel({ onOpenPalette }) {
  const [iocs, setIocs] = useState([]);
  const [type, setType] = useState("All");
  const [q, setQ] = useState("");
  const { connected } = useLiveConnection();
  const { open } = useEntity();
  useEffect(() => { socApi.getIocs().then(result => setIocs(result.data)); }, []);

  const rows = useMemo(() => iocs.filter(i =>
    (type === "All" || i.type === type) &&
    (`${i.value} ${i.tags.join(" ")} ${i.source}`.toLowerCase().includes(q.toLowerCase()))
  ), [iocs, type, q]);

  const cols = [
    { key: "type", label: "Type", w: "90px", render: r => <Pill label={r.type} color={colors.accent2} /> },
    { key: "value", label: "Indicator", w: "minmax(260px,2.5fr)", render: r => <span style={mono}><EntityLink value={r.value} /></span> },
    { key: "score", label: "Reputation", w: "170px", render: r => <Bar value={r.score} color={riskColor(r.score)} /> },
    { key: "verdict", label: "Verdict", w: "120px", render: r => <Pill label={r.verdict} color={verdictColor(r.verdict)} /> },
    { key: "source", label: "Source", w: "120px" },
    { key: "tags", label: "Tags", w: "minmax(160px,1.4fr)", render: r => <Stack direction="row" gap={0.5} flexWrap="wrap">{r.tags.map(t => <Chip key={t} size="small" variant="outlined" label={t} sx={{ fontSize: 10.5, height: 20 }} />)}</Stack> },
    { key: "firstSeen", label: "First seen", w: "110px" }
  ];

  return (
    <Layout title="Threat Intelligence" subtitle="IOC watchlist · external enrichment is not connected" connected={connected} onOpenPalette={onOpenPalette}>
      <DataSourceNotice>
        These indicators and reputation values are bundled examples. No VirusTotal, AbuseIPDB, OTX, GreyNoise, or URLhaus lookup is performed.
      </DataSourceNotice>
      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={4}><StatCard label="Indicators tracked" value={iocs.length} hint="active in watchlist" icon={<BugIcon sx={{ fontSize: 16 }} />} tone={colors.accent} /></Grid>
        <Grid item xs={12} sm={4}><StatCard label="Malicious" value={iocs.filter(i => i.verdict === "malicious").length} hint="auto-blocked via SOAR" icon={<WarnIcon sx={{ fontSize: 16 }} />} tone={colors.crit} /></Grid>
        <Grid item xs={12} sm={4}><StatCard label="Intel feeds" value={new Set(iocs.map(i => i.source)).size} hint="connected sources" icon={<FeedIcon sx={{ fontSize: 16 }} />} tone={colors.ok} /></Grid>
      </Grid>
      <Panel title="IOC Watchlist" meta={`${rows.length} shown`}>
        <Stack direction={{ xs: "column", sm: "row" }} gap={1.5} sx={{ mb: 2 }} alignItems={{ sm: "center" }}>
          <Stack direction="row" gap={0.8} flexWrap="wrap">
            {["All", "IP", "Domain", "Hash", "URL"].map(t => (
              <Chip key={t} label={t} onClick={() => setType(t)} color={type === t ? "primary" : "default"} variant={type === t ? "filled" : "outlined"} size="small" />
            ))}
          </Stack>
          <TextField size="small" placeholder="Filter By Value, Tag, Or Source…" value={q} onChange={e => setQ(e.target.value)} aria-label="Filter Threat Indicators" sx={{ flex: 1, maxWidth: 360 }} />
        </Stack>
        <DataGrid cols={cols} rows={rows} minW={950} onRow={r => open(r.value)} />
      </Panel>
    </Layout>
  );
}
