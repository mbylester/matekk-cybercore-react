import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Paper, TextField, Button, Stack, Box, Typography, Table, TableHead, TableBody, TableRow, TableCell } from "@mui/material";
import Layout from "../components/Layout.jsx";
import { socApi } from "../services/socApi.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";
import DataSourceBadge from "../components/DataSourceBadge.jsx";

const SAVED = [
  { name: "Attacks Against My Host — Categorized", query: "index=* sourcetype=snort_alert_fast dst_ip=172.16.20.3 | eval tool_category=...", last: "11:00:51 AM" },
  { name: "Brute Force Detection", query: "index=main sourcetype=WinEventLog:Security EventCode=4625 | stats count by user src_ip", last: "02:14:03 AM" },
  { name: "Lateral Movement — SMB Fan-out", query: "index=main dest_port=445 | stats dc(dest_ip) by src_ip", last: "02:18:05 AM" }
];

export default function Search({ onOpenPalette }) {
  const [query, setQuery] = useState("index=* sourcetype=snort_alert_fast | stats count by src_ip");
  const [result, setResult] = useState(null);
  const { connected } = useLiveConnection();
  const [params] = useSearchParams();
  useEffect(() => {
    const q = params.get("q");
    if (q) { setQuery(q); socApi.getSearch(q).then(response => setResult(response.data)); }
  }, [params]);

  async function run() {
    const response = await socApi.getSearch(query);
    setResult(response.data);
  }

  return (
    <Layout title="Search" subtitle="SPL-style query box — backed by /api/search, swap in a real OpenSearch client"
      connected={connected} onOpenPalette={onOpenPalette}>
      <DataSourceNotice>
        Search currently returns fixed sample results. It does not query retained events or a live OpenSearch index.
      </DataSourceNotice>

      <Paper sx={{ p: "20px 22px", borderRadius: "16px", mb: 2.5, background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Stack direction="row" gap={1.2} sx={{ mb: 2.2 }}>
          <TextField
            fullWidth size="small" value={query} onChange={e => setQuery(e.target.value)}
            sx={{
              "& .MuiOutlinedInput-root": { fontFamily: "monospace", fontSize: 13.5, bgcolor: colors.bgSoft, borderRadius: "10px" },
              "& fieldset": { borderColor: colors.panelBorder }
            }}
          />
          <Button variant="contained" onClick={run}>Search</Button>
          <Button variant="outlined" sx={{ borderColor: colors.panelBorder, color: colors.textDim }} onClick={() => setQuery("")}>Clear</Button>
        </Stack>
        <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 1 }}><Typography sx={{ fontSize: 11, color: colors.warn, fontWeight: 800 }}>Demo query results</Typography><DataSourceBadge type="demo" /></Stack>
        <Box sx={{
          bgcolor: colors.bgSoft, border: `1px solid ${colors.panelBorder}`, borderRadius: "10px", p: "16px 18px",
          fontFamily: "monospace", fontSize: 12.5, color: colors.accent, whiteSpace: "pre-wrap", lineHeight: 1.8
        }}>
          {result
            ? `// OpenSearch query — ${result.tookMs}ms\nquery: ${result.query}\n\n` +
              "src_ip            count\n" + result.results.map(r => `${r.src_ip.padEnd(18)}${r.count}`).join("\n")
            : 'Press "Search" to run the query above against /api/search.'}
        </Box>
      </Paper>

      <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Typography sx={{ fontSize: 15, fontWeight: 700, mb: 2 }}>Saved Searches</Typography>
        <Table>
          <TableHead>
            <TableRow>
              {["Name", "Query", "Last run"].map(h => (
                <TableCell key={h} sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700, borderColor: colors.panelBorder }}>{h}</TableCell>
              ))}
            </TableRow>
          </TableHead>
          <TableBody>
            {SAVED.map(s => (
              <TableRow key={s.name} hover>
                <TableCell sx={{ fontSize: 13, borderColor: colors.panelBorder }}>{s.name}</TableCell>
                <TableCell sx={{ fontSize: 12, fontFamily: "monospace", color: colors.textFaint, borderColor: colors.panelBorder }}>{s.query}</TableCell>
                <TableCell sx={{ fontSize: 12, color: colors.textFaint, borderColor: colors.panelBorder }}>{s.last}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Paper>
    </Layout>
  );
}
