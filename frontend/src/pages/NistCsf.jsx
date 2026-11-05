import { useEffect, useState } from "react";
import { Grid, Paper, Box, Typography } from "@mui/material";
import Layout from "../components/Layout.jsx";
import DataSourceNotice from "../components/DataSourceNotice.jsx";
import { api } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

export default function NistCsf({ onOpenPalette }) {
  const [functions, setFunctions] = useState([]);
  const { connected } = useLiveConnection();

  useEffect(() => { api.csf().then(setFunctions).catch(() => {}); }, []);

  return (
    <Layout title="NIST Cybersecurity Framework 2.0" subtitle="How MATEKK CYBERCORE's modules map to each CSF function"
      connected={connected} onOpenPalette={onOpenPalette}>
      <DataSourceNotice>
        This is a reference mapping for the prototype, not an assessment of an organization’s NIST CSF implementation or compliance.
      </DataSourceNotice>

      <Paper sx={{ p: "20px 22px", borderRadius: "16px", mb: 2.5, background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <Typography sx={{ fontSize: 15, fontWeight: 700, mb: 2 }}>Function Coverage</Typography>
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

    </Layout>
  );
}
