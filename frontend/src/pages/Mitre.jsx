import { useEffect, useMemo, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Grid,
  Stack,
  TextField,
  Tooltip,
  Typography
} from "@mui/material";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import Layout from "../components/Layout.jsx";
import DataSourceNotice from "../components/DataSourceNotice.jsx";
import StatCard from "../components/StatCard.jsx";
import Panel from "../components/Panel.jsx";
import { api } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

const STATE_COLORS = {
  covered: "success",
  partial: "warning",
  rule_without_test: "warning",
  telemetry_only: "info",
  telemetry_unassessed: "default",
  neither: "default"
};

const TECHNIQUE_FAMILY_ALIASES = {
  "T1110.002": "T1110.001",
  "T1110.003": "T1110.001",
  "T1110.004": "T1110.001"
};

function stateLabel(state) {
  return (state || "unknown").replaceAll("_", " ");
}

function normalizeCoverageTechniques(techniques) {
  const byId = new Map((techniques || []).map(item => [item.id, item]));

  return (techniques || []).map(item => {
    const parentId = TECHNIQUE_FAMILY_ALIASES[item.id];
    if (!parentId) return item;

    const parent = byId.get(parentId);
    if (!parent) return item;

    const inherited = {
      ...(item.rule_ids?.length ? {} : { rule_ids: parent.rule_ids || [] }),
      ...(item.rules?.length ? {} : { rules: parent.rules || [] }),
      ...(item.coverage_state && item.coverage_state !== "telemetry_unassessed" ? {} : { coverage_state: parent.coverage_state || item.coverage_state }),
      ...(item.has_rule || item.has_telemetry ? {} : {
        has_rule: parent.has_rule ?? false,
        has_telemetry: parent.has_telemetry ?? false,
        covered: parent.covered ?? false
      }),
      ...(item.test_cases?.length ? {} : { test_cases: parent.test_cases || [] }),
      ...(item.telemetry?.length ? {} : { telemetry: parent.telemetry || [] })
    };

    return { ...item, ...inherited };
  });
}

export default function Mitre({ onOpenPalette }) {
  const [coverage, setCoverage] = useState(null);
  const [error, setError] = useState("");
  const [tech, setTech] = useState(null);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("all");
  const [refreshing, setRefreshing] = useState(false);
  const { connected } = useLiveConnection();

  async function refreshCoverage() {
    setRefreshing(true);
    setError("");
    try {
      setCoverage(await api.detectionCoverage());
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setRefreshing(false);
    }
  }

  useEffect(() => {
    let active = true;
    api.detectionCoverage().then(result => {
      if (active) setCoverage(result);
    }).catch(requestError => {
      if (active) setError(requestError.message);
    });
    return () => { active = false; };
  }, []);

  const techniques = useMemo(
    () => normalizeCoverageTechniques(coverage?.techniques ?? []),
    [coverage]
  );
  const ruleBacked = techniques.filter(item => item.has_rule);
  const fullyCovered = techniques.filter(item => item.covered);
  const collectorReady = ruleBacked.filter(item => item.has_telemetry);
  const staleDnsMapping = techniques.some(item =>
    item.id === "T1590.002" && item.rule_ids?.includes(5203)
  );
  const visibleTechniques = useMemo(() => techniques.filter(item => {
    const matchesFilter = filter === "all"
      || (filter === "rule-backed" && item.has_rule)
      || (filter === "covered" && item.covered);
    const searchable = [
      item.id,
      item.name,
      item.coverage_state,
      ...(item.rule_ids || []),
      ...(item.test_cases || []),
      ...(item.telemetry || []).flatMap(source => [
        source.channel,
        ...(source.event_ids || [])
      ])
    ].join(" ").toLowerCase();
    return matchesFilter && searchable.includes(query.trim().toLowerCase());
  }), [filter, query, techniques]);

  return (
    <Layout
      title="MITRE ATT&CK detection coverage"
      subtitle="Coverage derived from loaded rules, named tests, and checked-in collector profiles"
      connected={connected}
      onOpenPalette={onOpenPalette}
    >
      <DataSourceNotice>
        These are rule, test, and configured-telemetry checks—not observed attack counts or proof of detection effectiveness.
        A covered technique has at least one configured telemetry alternative; this does not mean every mapped rule is collected.
        Configured sources are not evidence that a collector is deployed or producing events.
      </DataSourceNotice>

      {error && <Alert severity="error" sx={{ mb: 2 }}>Could not load detection coverage: {error}</Alert>}
      {staleDnsMapping && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          The coverage API still maps rule 5203 to T1590.002. Restart or redeploy the backend with the current coverage changes, then refresh this report.
        </Alert>
      )}

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={4}>
          <StatCard label="Fully covered" value={coverage ? `${fullyCovered.length}/${techniques.length}` : "—"} hint="rule + test + configured telemetry" tone={colors.ok} source={coverage ? "live" : "demo"} />
        </Grid>
        <Grid item xs={12} sm={4}>
          <StatCard label="Rule-backed techniques" value={coverage ? ruleBacked.length : "—"} hint="ATT&CK IDs present in loaded rules" tone={colors.accent} source={coverage ? "live" : "demo"} />
        </Grid>
        <Grid item xs={12} sm={4}>
          <StatCard label="Collector configured" value={coverage ? collectorReady.length : "—"} hint="rule-backed techniques with a configured alternative" tone={colors.accent2} source={coverage ? "live" : "demo"} />
        </Grid>
      </Grid>

      <Stack direction="row" justifyContent="flex-end" sx={{ mb: 1 }}>
        <Button
          size="small"
          startIcon={<RefreshIcon />}
          onClick={refreshCoverage}
          disabled={refreshing}
        >
          Refresh coverage
        </Button>
      </Stack>
      <Panel title="Rule-backed coverage" meta={coverage?.profile || "Loading collector profile"} source={coverage ? "live" : "demo"}>
        <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1.4} sx={{ mb: 1.7 }}>
          <Stack direction="row" gap={0.8} flexWrap="wrap">
            {[
              ["all", `All (${techniques.length})`],
              ["rule-backed", `Rule-backed (${ruleBacked.length})`],
              ["covered", `Fully covered (${fullyCovered.length})`]
            ].map(([value, label]) => (
              <Chip
                key={value}
                size="small"
                label={label}
                onClick={() => setFilter(value)}
                color={filter === value ? "primary" : "default"}
                variant={filter === value ? "filled" : "outlined"}
              />
            ))}
          </Stack>
          <TextField
            size="small"
            value={query}
            onChange={event => setQuery(event.target.value)}
            placeholder="Search techniques, rules, or tests"
            inputProps={{ "aria-label": "Search rule-backed ATT&CK coverage" }}
            InputProps={{ startAdornment: <SearchIcon sx={{ mr: 1, color: colors.textFaint, fontSize: 18 }} /> }}
            sx={{ width: { xs: "100%", sm: 340 } }}
          />
        </Stack>

        {coverage && visibleTechniques.length > 0 && (
          <Stack spacing={1}>
            {visibleTechniques.map(item => (
              <Box
                key={item.id}
                component="button"
                type="button"
                onClick={() => setTech(item)}
                sx={{
                  width: "100%",
                  display: "grid",
                  gridTemplateColumns: { xs: "1fr", sm: "120px 1fr auto" },
                  gap: 1,
                  alignItems: "center",
                  textAlign: "left",
                  p: 1.2,
                  borderRadius: "10px",
                  border: `1px solid ${colors.panelBorder}`,
                  bgcolor: "transparent",
                  color: "inherit",
                  cursor: "pointer",
                  "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.06)" }
                }}
              >
                <Typography sx={{ fontSize: 12, fontFamily: "ui-monospace, Consolas, monospace", color: colors.accent, fontWeight: 700 }}>
                  {item.id}
                </Typography>
                <Box>
                  <Typography sx={{ fontSize: 13, fontWeight: 600 }}>{item.name}</Typography>
                  <Typography sx={{ fontSize: 11, color: colors.textFaint }}>
                    {item.rule_ids?.length ? `Rules: ${item.rule_ids.join(", ")}` : "No mapped detection rule"}
                  </Typography>
                </Box>
                <Tooltip title="Click for rule tests and required collector events">
                  <Chip size="small" color={STATE_COLORS[item.coverage_state] || "default"} label={stateLabel(item.coverage_state)} />
                </Tooltip>
              </Box>
            ))}
          </Stack>
        )}

        {!coverage && !error && (
          <Box sx={{ display: "flex", justifyContent: "center", py: 4 }}>
            <CircularProgress size={24} />
          </Box>
        )}
        {coverage && visibleTechniques.length === 0 && (
          <Typography sx={{ py: 3, textAlign: "center", color: colors.textFaint, fontSize: 13 }}>
            No coverage entries match this filter.
          </Typography>
        )}
      </Panel>

      <Dialog open={!!tech} onClose={() => setTech(null)} fullWidth maxWidth="sm">
        <DialogTitle>
          <Typography sx={{ fontSize: 11, fontWeight: 800, color: colors.accent, letterSpacing: "0.08em" }}>
            {tech?.id}
          </Typography>
          {tech?.name}
        </DialogTitle>
        <DialogContent>
          <Stack spacing={2}>
            <Box>
              <Typography sx={{ fontSize: 12, fontWeight: 700, mb: 0.6 }}>Coverage state</Typography>
              <Chip size="small" color={STATE_COLORS[tech?.coverage_state] || "default"} label={stateLabel(tech?.coverage_state)} />
              <Typography sx={{ fontSize: 12, color: colors.textDim, mt: 0.8 }}>
                Coverage requires a mapped rule, a named test, and at least one configured telemetry alternative. It does not establish that every mapped rule is collected.
              </Typography>
            </Box>
            <Box>
              <Typography sx={{ fontSize: 12, fontWeight: 700, mb: 0.6 }}>Mapped rules</Typography>
              {tech?.rules?.length
                ? tech.rules.map(rule => (
                  <Box key={rule.id} sx={{ mb: 1 }}>
                    <Typography sx={{ fontSize: 12, fontWeight: 600 }}>
                      Rule {rule.id} · severity {rule.severity} · {rule.platform} / {rule.source}
                    </Typography>
                    <Typography sx={{ fontSize: 12, color: colors.textDim }}>{rule.description}</Typography>
                    <Typography sx={{ fontSize: 11, color: colors.textFaint }}>
                      Required fields: {rule.required_fields.join(", ") || "not specified"}
                    </Typography>
                  </Box>
                ))
                : <Typography sx={{ fontSize: 12, color: colors.textDim }}>No loaded rule maps to this technique.</Typography>}
            </Box>
            <Box>
              <Typography sx={{ fontSize: 12, fontWeight: 700, mb: 0.6 }}>Test cases</Typography>
              {tech?.test_cases?.length
                ? tech.test_cases.map(test => <Typography key={test} sx={{ fontSize: 12, color: colors.textDim }}>{test}</Typography>)
                : <Typography sx={{ fontSize: 12, color: colors.textDim }}>No named detection tests.</Typography>}
            </Box>
            <Box>
              <Typography sx={{ fontSize: 12, fontWeight: 700, mb: 0.6 }}>Collector telemetry</Typography>
              {tech?.telemetry?.length
                ? tech.telemetry.map(source => (
                  <Typography key={`${source.channel}-${source.event_ids.join(",")}`} sx={{ fontSize: 12, color: colors.textDim }}>
                    {source.configured ? "Configured" : "Not configured"}: {source.channel} · {
                      source.event_ids.includes("*")
                        ? "all records"
                        : `Event IDs ${source.event_ids.join(", ")}`
                    }
                  </Typography>
                ))
                : <Typography sx={{ fontSize: 12, color: colors.textDim }}>No matching source is collected by this profile.</Typography>}
            </Box>
          </Stack>
        </DialogContent>
        <DialogActions sx={{ p: 2, pt: 0 }}>
          {tech && <Button component="a" href={`https://attack.mitre.org/techniques/${tech.id}/`} target="_blank" rel="noreferrer">MITRE page</Button>}
          <Button variant="contained" onClick={() => setTech(null)}>Close</Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}
