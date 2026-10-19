import { useEffect, useState } from "react";
import { Paper, Chip } from "@mui/material";
import Layout from "../components/Layout.jsx";
import CasesTable from "../components/CasesTable.jsx";
import CaseDrawer from "../components/CaseDrawer.jsx";
import { api } from "../api/client.js";
import { useLive } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

export default function Cases({ onOpenPalette }) {
  const [cases, setCases] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const { connected } = useLive();

  const loadCases = () => api.cases().then(setCases).catch(() => {});

  useEffect(() => { loadCases(); }, []);

  return (
    <Layout title="Cases" subtitle="Incident case management — mirrors an IRIS-style workflow"
      connected={connected} onOpenPalette={onOpenPalette}
      topRight={<Chip size="small" label={`${cases.length} cases`} sx={{ bgcolor: colors.panel, color: colors.textDim, border: `1px solid ${colors.panelBorder}` }} />}
    >
      <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <CasesTable data={cases} onRowClick={(row) => setSelectedId(row.id)} />
      </Paper>

      <CaseDrawer caseId={selectedId} open={!!selectedId} onClose={() => setSelectedId(null)} onChanged={loadCases} />
    </Layout>
  );
}
