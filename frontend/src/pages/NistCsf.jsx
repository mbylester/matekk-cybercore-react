import { useEffect, useState } from "react";
import { Grid, Paper, Box, Typography, Table, TableHead, TableBody, TableRow, TableCell, Chip } from "@mui/material";
import Layout from "../components/Layout.jsx";
import { socApi } from "../services/socApi.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";
import DataSourceBadge from "../components/DataSourceBadge.jsx";

const MAPPING = [
  { tool: "Splunk (SIEM)", fn: "Detect", color: "info", role: "Log ingestion, correlation, alerting" },
  { tool: "Shuffle (SOAR)", fn: "Respond", color: "warning", role: "Enrichment, playbooks, automated actions" },
  { tool: "IRIS (DFIR)", fn: "Recover", color: "error", role: "Case management, post-incident review" },
  { tool: "MATEKK CYBERCORE", fn: "All functions", color: "default", role: "Unified front end tying the above together" }
];

export default function NistCsf({ onOpenPalette }) {
  const [functions, setFunctions] = useState([]);
  const { connected } = useLiveConnection();

  useEffect(() => { socApi.getCsf().then(result => setFunctions(result.data)); }, []);

  return (
    <Layout title="NIST Cybersecurity Framework 2.0" subtitle="How MATEKK CYBERCORE's modules map to each CSF function"
      connected={connected} onOpenPalette={onOpenPalette}>
      <DataSourceNotice>
        This is a reference mapping for the prototype, not an assessment of an organization’s NIST CSF implementation or compliance.
      </DataSourceNotice>

      <Paper sx={{ p: "20px 22px", borderRadius: "16px", mb: 2.5, background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Box sx={{ display: "flex", justifyContent: "space-between", alignItems: "center", mb: 2 }}><Typography sx={{ fontSize: 15, fontWeight: 700 }}>Function Coverage</Typography><DataSourceBadge type="demo" /></Box>
        <Grid container spacing={2}>
          {functions.map(f => (
            <Grid item xs={12} sm={6} md={4} key={f.key}>
              <Box sx={{ p: 2.2, borderRadius: "14px", border: `1px solid ${colors.panelBorder}`, borderTop: `3px solid ${f.color}`, bgcolor: colors.panel }}>
                <Typography sx={{ fontSize: 15, fontWeight: 700, color: f.color, mb: 1 }}>{f.name}</Typography>
                <Typography sx={{ fontSize: 12.5, color: colors.textDim, mb: 1.4, lineHeight: 1.6 }}>{f.desc}</Typography>
                <Box component="ul" sx={{ m: 0, pl: 2.2, color: colors.textDim, fontSize: 12.5, lineHeight: 1.8 }}>
                  {f.items.map(i => <li key={i}>{i}</li>)}
                </Box>
              </Box>
            </Grid>
          ))}
        </Grid>
      </Paper>

      <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Typography sx={{ fontSize: 15, fontWeight: 700, mb: 2 }}>Tool → Function Mapping</Typography>
        <Table>
          <TableHead>
            <TableRow>
              {["Tool", "Primary CSF Function", "Role"].map(h => (
                <TableCell key={h} sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700, borderColor: colors.panelBorder }}>{h}</TableCell>
              ))}
            </TableRow>
          </TableHead>
          <TableBody>
            {MAPPING.map(m => (
              <TableRow key={m.tool}>
                <TableCell sx={{ fontSize: 13, borderColor: colors.panelBorder }}>{m.tool}</TableCell>
                <TableCell sx={{ borderColor: colors.panelBorder }}><Chip size="small" label={m.fn} color={m.color} sx={{ fontWeight: 700 }} /></TableCell>
                <TableCell sx={{ fontSize: 13, color: colors.textDim, borderColor: colors.panelBorder }}>{m.role}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Paper>
    </Layout>
  );
}
