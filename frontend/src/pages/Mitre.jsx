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
  MenuItem,
  Stack,
  TextField,
  Tooltip,
  Typography
} from "@mui/material";
import SearchIcon from "@mui/icons-material/SearchOutlined";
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
  neither: "default",
  telemetry_unassessed: "default"
};

function stateLabel(state) {
  return (state || "unknown").replaceAll("_", " ");
}

function tacticLabel(tactic) {
  return tactic.split("-").map(word => `${word.charAt(0).toUpperCase()}${word.slice(1)}`).join(" ");
}

export default function Mitre({ onOpenPalette }) {
  const [coverage, setCoverage] = useState(null);
  const [error, setError] = useState("");
  const [tech, setTech] = useState(null);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("all");
  const [tacticFilter, setTacticFilter] = useState("all");
  const { connected } = useLiveConnection();

  useEffect(() => {
    let active = true;
    api.detectionCoverage()
      .then(result => {
        if (active) setCoverage(result);
      })
      .catch(requestError => {
        if (active) setError(requestError.message);
      });
    return () => { active = false; };
  }, []);

  const techniques = coverage?.techniques ?? [];
  const ruleBacked = techniques.filter(item => item.has_rule);
  const testAndTelemetryBacked = techniques.filter(item => item.covered);
  const independentlyValidated = techniques.filter(item => item.attack_validated);
  const collectorReady = ruleBacked.filter(item => item.has_telemetry);
  const tacticStats = useMemo(() => {
    const stats = new Map();
    for (const item of techniques) {
      const tactics = item.tactics?.length ? item.tactics : item.tactic ? [item.tactic] : [];
      for (const tactic of tactics) {
        const current = stats.get(tactic) || { total: 0, ruleBacked: 0 };
        current.total += 1;
        if (item.has_rule) current.ruleBacked += 1;
        stats.set(tactic, current);
      }
    }
    return [...stats.entries()].sort(([left], [right]) => left.localeCompare(right));
  }, [techniques]);

  const visibleTechniques = useMemo(() => techniques.filter(item => {
    const matchesFilter = filter === "all"
      || (filter === "rule-backed" && item.has_rule)
      || (filter === "covered" && item.covered)
      || (filter === "attack-validated" && item.attack_validated);
    const matchesTactic = tacticFilter === "all"
      || (item.tactics || [item.tactic]).includes(tacticFilter);
    const searchable = [
      item.id,
      item.name,
      item.tactic,
      ...(item.tactics || []),
      item.coverage_state,
      ...(item.rule_ids || []),
      ...(item.test_cases || []),
      ...(item.telemetry || []).flatMap(source => [
        source.channel,
        ...(source.event_ids || [])
      ])
    ].join(" ").toLowerCase();
    return matchesFilter && matchesTactic && searchable.includes(query.trim().toLowerCase());
  }), [filter, query, tacticFilter, techniques]);

  return (
    <Layout
      title="MITRE ATT&CK technique inventory"
      subtitle={`Enterprise ATT&CK v${coverage?.attack_release || "14.1"} · tactic-by-tactic detection evidence`}
      connected={connected}
      onOpenPalette={onOpenPalette}
    >
      <DataSourceNotice>
        This inventory includes all techniques in the pinned Enterprise ATT&CK release. Rule mappings are claims; “rule + tests + configured telemetry” is catalog evidence, not proof of detection effectiveness.
        Independent validation is counted only when reviewed evaluation evidence exists. Tactic totals may overlap when a technique is mapped to multiple tactics.
      </DataSourceNotice>

      {error && <Alert severity="error" sx={{ mb: 2 }}>Could not load detection coverage: {error}</Alert>}

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard label="ATT&CK techniques" value={coverage ? techniques.length : "—"} hint={`Complete Enterprise v${coverage?.attack_release || "14.1"} inventory`} tone={colors.accent} />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard label="Claimed" value={coverage ? `${ruleBacked.length}/${techniques.length}` : "—"} hint="valid ATT&CK mapping in loaded rules" tone={colors.accent2} />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard label="Rule + tests + telemetry" value={coverage ? `${testAndTelemetryBacked.length}/${techniques.length}` : "—"} hint={`${collectorReady.length} rule-backed techniques have configured telemetry`} tone={colors.ok} />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard label="Independently validated" value={coverage ? `${independentlyValidated.length}/${techniques.length}` : "—"} hint="reviewed evaluation evidence" tone={colors.textDim} />
        </Grid>
      </Grid>

      <Panel title="ATT&CK technique inventory" meta={`${tacticStats.length || "—"} tactics · ${coverage?.profile || "Loading collector profile"}`}>
        <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1.4} sx={{ mb: 1.7 }}>
          <Stack direction="row" gap={0.8} flexWrap="wrap">
            {[
              ["all", `All (${techniques.length})`],
              ["rule-backed", `Claimed (${ruleBacked.length})`],
              ["covered", `Rule + tests + telemetry (${testAndTelemetryBacked.length})`],
              ["attack-validated", `Independently validated (${independentlyValidated.length})`]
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
          <Stack direction={{ xs: "column", sm: "row" }} gap={1} sx={{ width: { xs: "100%", sm: "auto" } }}>
            <TextField
              select
              size="small"
              value={tacticFilter}
              onChange={event => setTacticFilter(event.target.value)}
              label="Tactic"
              inputProps={{ "aria-label": "Filter by ATT&CK tactic" }}
              sx={{ minWidth: { xs: "100%", sm: 220 } }}
            >
              <MenuItem value="all">All tactics ({tacticStats.length})</MenuItem>
              {tacticStats.map(([tactic, stats]) => (
                <MenuItem key={tactic} value={tactic}>
                  {tacticLabel(tactic)} · {stats.ruleBacked}/{stats.total} claimed
                </MenuItem>
              ))}
            </TextField>
            <TextField
              size="small"
              value={query}
              onChange={event => setQuery(event.target.value)}
              placeholder="Search techniques, rules, or tests"
              inputProps={{ "aria-label": "Search ATT&CK technique inventory" }}
              InputProps={{ startAdornment: <SearchIcon sx={{ mr: 1, color: colors.textFaint, fontSize: 18 }} /> }}
              sx={{ width: { xs: "100%", sm: 300 } }}
            />
          </Stack>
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
                    {(item.tactics || [item.tactic]).filter(Boolean).map(tacticLabel).join(", ")}
                    {item.rule_ids?.length ? ` · Rules: ${item.rule_ids.join(", ")}` : " · No mapped detection rule"}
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
                Rule + tests + configured telemetry is catalog evidence; it does not establish that every mapped rule is collected.
              </Typography>
            </Box>
            <Box>
              <Typography sx={{ fontSize: 12, fontWeight: 700, mb: 0.6 }}>Independent validation</Typography>
              <Chip
                size="small"
                color={tech?.attack_validated ? "success" : "default"}
                label={tech?.attack_validated ? "Reviewed evaluation recorded" : "Not independently validated"}
              />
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
                    {source.configured ? "Configured" : "Not configured"}: {source.channel} · Event IDs {source.event_ids.join(", ")}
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
