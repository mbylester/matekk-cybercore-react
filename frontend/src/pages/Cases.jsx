import { useEffect, useState } from "react";
import { Paper, Chip, Drawer, Box, Typography, Button, Stack } from "@mui/material";
import Layout from "../components/Layout.jsx";
import CasesTable from "../components/CasesTable.jsx";
import { api } from "../api/client.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";
import { severityColor, statusColor } from "../lib/badges.js";

export default function Cases({ onOpenPalette }) {
  const [cases, setCases] = useState([]);
  const [selected, setSelected] = useState(null);
  const { connected } = useLive();

  useEffect(() => { api.cases().then(setCases).catch(() => {}); }, []);

  return (
    <Layout title="Cases" subtitle="Incident case management — mirrors an IRIS-style workflow"
      connected={connected} onOpenPalette={onOpenPalette}
      topRight={<Chip size="small" label={`${cases.length} cases`} sx={{ bgcolor: colors.panel, color: colors.textDim, border: `1px solid ${colors.panelBorder}` }} />}
    >
      <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <CasesTable data={cases} onRowClick={setSelected} />
      </Paper>

      <Drawer anchor="right" open={!!selected} onClose={() => setSelected(null)}
        PaperProps={{ sx: { width: { xs: "100vw", sm: 420 }, bgcolor: colors.bgSoft, borderLeft: `1px solid ${colors.panelBorder}`, p: "26px" } }}>
        {selected && (
          <>
            <Typography sx={{ fontSize: 11, letterSpacing: "0.1em", color: colors.textFaint, fontWeight: 700, mb: 0.5 }}>CASE {selected.id}</Typography>
            <Typography sx={{ fontSize: 17, fontWeight: 700, mb: 2 }}>{selected.title}</Typography>
            <Stack direction="row" gap={1} sx={{ mb: 2.5 }}>
              <Chip size="small" label={selected.severity} color={severityColor(selected.severity)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
              <Chip size="small" label={selected.status} color={statusColor(selected.status)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
            </Stack>
            <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1.8, mb: 3 }}>
              <Box><Typography sx={{ fontSize: 10.5, color: colors.textFaint, fontWeight: 700, mb: 0.4 }}>OWNER</Typography><Typography sx={{ fontSize: 13 }}>{selected.owner}</Typography></Box>
              <Box><Typography sx={{ fontSize: 10.5, color: colors.textFaint, fontWeight: 700, mb: 0.4 }}>OPENED</Typography><Typography sx={{ fontSize: 13 }}>{selected.opened}</Typography></Box>
            </Box>
            <Stack gap={1}>
              <Button variant="contained">Add Note</Button>
              <Button variant="outlined" sx={{ borderColor: colors.panelBorder, color: colors.textDim }}>Close Case</Button>
            </Stack>
          </>
        )}
      </Drawer>
    </Layout>
  );
}
