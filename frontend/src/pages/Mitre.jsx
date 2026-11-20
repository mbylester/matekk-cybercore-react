import { useEffect, useMemo, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Checkbox,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  Grid,
  LinearProgress,
  MenuItem,
  Stack,
  TextField,
  Tooltip,
  Typography
} from "@mui/material";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import DownloadIcon from "@mui/icons-material/DownloadOutlined";
import Layout from "../components/Layout.jsx";
import DataSourceNotice from "../components/DataSourceNotice.jsx";
import StatCard from "../components/StatCard.jsx";
import Panel from "../components/Panel.jsx";
import { api } from "../api/client.js";
import { useAuth } from "../context/AuthContext.jsx";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

const STATUS_COLORS = {
  fully_covered: "success",
  partial: "warning",
  rule_only: "warning",
  telemetry_only: "info",
  telemetry_unassessed: "default",
  test_missing: "warning",
  gap: "default",
  neither: "default",
  not_applicable: "default"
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

function coverageStatus(item) {
  if (item.status) return item.status;
  if (item.covered) return "fully_covered";
  if (item.has_rule && !item.has_tests) return "test_missing";
  if (item.has_rule && item.has_tests && !item.has_telemetry) return "rule_only";
  if (!item.has_rule && item.has_telemetry) return "telemetry_only";
  return "gap";
}

function csvCell(value) {
  return `"${String(value ?? "").replaceAll('"', '""')}"`;
}

function downloadFile(filename, contents, type) {
  const url = URL.createObjectURL(new Blob([contents], { type }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

function buildGapCsv(techniques) {
  const columns = [
    "technique_id",
    "name",
    "tactic",
    "has_rule",
    "has_test",
    "has_telemetry",
    "status",
    "data_source_needed",
    "platform"
  ];
  const rows = techniques
    .filter(item => item.status !== "fully_covered")
    .map(item => {
      const sourceNeeded = item.out_of_scope_reason
        || (item.telemetry || []).map(source => {
          const readiness = source.configured && source.rule_compatible
            ? "configured and rule-compatible"
            : source.configured
              ? "configured but rule-incompatible"
              : "not configured in selected profile";
          return `${source.channel} EventID ${(source.event_ids || []).join(",")}: ${readiness}`;
        }).join("; ")
        || "Unassessed: no technique-specific telemetry alternative is mapped.";
      return [
        item.id,
        item.name,
        item.tactic,
        item.has_rule,
        item.has_tests,
        item.has_telemetry,
        stateLabel(item.status),
        sourceNeeded,
        (item.platforms || []).join("; ") || "Unknown"
      ];
    });
  return [columns, ...rows].map(row => row.map(csvCell).join(",")).join("\r\n");
}

function buildNavigatorLayer(techniques) {
  return {
    name: "MATEKK CyberCore ATT&CK Coverage",
    versions: { attack: "16", navigator: "5.1.0", layer: "4.5" },
    domain: "enterprise-attack",
    description: "Scores reflect configured coverage and audited manual overrides; manual overrides are not independent attack validation. Gray disabled techniques are out of telemetry scope.",
    filters: { platforms: ["Windows", "Linux"] },
    sorting: 0,
    layout: { layout: "side", aggregateFunction: "average", showID: true, showName: true },
    hideDisabled: false,
    techniques: techniques.map(item => {
      const notApplicable = item.status === "not_applicable";
      const score = notApplicable ? 0
        : item.attack_validated ? 100
          : item.covered ? 40
            : item.has_rule || item.has_telemetry ? 20 : 0;
      const color = notApplicable ? "#808080"
        : item.attack_validated ? "#2ecc71"
          : item.covered || item.has_rule || item.has_telemetry ? "#f1c40f" : "#e74c3c";
      return {
        techniqueID: item.id,
        score,
        color,
        comment: `Rules: ${(item.rule_ids || []).join(", ") || "none"}; tests: ${item.has_tests ? "present" : "missing"}; configured telemetry: ${item.has_telemetry ? "present" : "missing"}; ${notApplicable ? `not applicable: ${item.out_of_scope_reason}` : item.manual_coverage_override ? `manual override via alert #${item.manual_coverage_override.alert_id}; not independently validated` : item.attack_validated ? "independently validated" : "not independently validated"}`,
        enabled: !notApplicable
      };
    }),
    gradient: { colors: ["#e74c3c", "#f1c40f", "#2ecc71"], minValue: 0, maxValue: 100 },
    legendItems: [
      { label: "No rule or telemetry coverage", color: "#e74c3c" },
      { label: "Rule/telemetry coverage; incomplete or unvalidated", color: "#f1c40f" },
      { label: "Independently validated", color: "#2ecc71" },
      { label: "Not applicable / out of telemetry scope", color: "#808080" }
    ],
    metadata: [],
    links: [],
    showTacticRowBackground: false,
    tacticRowBackground: "#dddddd",
    selectTechniquesAcrossTactics: true,
    selectSubtechniquesWithParent: false
  };
}

function tacticLabel(tactic) {
  return tactic.replaceAll("-", " ").replace(/\b\w/g, character => character.toUpperCase());
}

export default function Mitre({ onOpenPalette }) {
  const [coverage, setCoverage] = useState(null);
  const [error, setError] = useState("");
  const [tech, setTech] = useState(null);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("all");
  const [refreshing, setRefreshing] = useState(false);
  const [manualCoverageOpen, setManualCoverageOpen] = useState(false);
  const [eligibleAlerts, setEligibleAlerts] = useState([]);
  const [eligibleAlertsLoading, setEligibleAlertsLoading] = useState(false);
  const [selectedAlertId, setSelectedAlertId] = useState("");
  const [confirmTruePositive, setConfirmTruePositive] = useState(false);
  const [manualReason, setManualReason] = useState("");
  const [manualError, setManualError] = useState("");
  const [manualNotice, setManualNotice] = useState("");
  const [markingCoverage, setMarkingCoverage] = useState(false);
  const { roles = [] } = useAuth();
  const isAdmin = roles.includes("admin");
  const { connected } = useLiveConnection();

  async function refreshCoverage() {
    setRefreshing(true);
    setError("");
    try {
      const result = await api.detectionCoverage();
      setCoverage(result);
      setTech(current => current
        ? result.techniques?.find(item => item.id === current.id) || current
        : current);
      return result;
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setRefreshing(false);
    }
  }

  async function openManualCoverageDialog() {
    if (!tech) return;
    setManualCoverageOpen(true);
    setManualError("");
    setEligibleAlerts([]);
    setSelectedAlertId("");
    setConfirmTruePositive(false);
    setManualReason("");
    setEligibleAlertsLoading(true);
    try {
      const alerts = await api.eligibleCoverageAlerts(tech.id);
      setEligibleAlerts(alerts);
      if (alerts.length) setSelectedAlertId(String(alerts[0].id));
    } catch (requestError) {
      setManualError(requestError.message);
    } finally {
      setEligibleAlertsLoading(false);
    }
  }

  async function markCoverageManually() {
    if (!tech || !selectedAlertId) return;
    setMarkingCoverage(true);
    setManualError("");
    try {
      const record = await api.markCoverageManually(tech.id, {
        alert_id: Number(selectedAlertId),
        reason: manualReason.trim(),
        confirm_true_positive: confirmTruePositive
      });
      setManualNotice(`Manual full-coverage override recorded using alert #${record.alert_id}.`);
      setManualCoverageOpen(false);
      await refreshCoverage();
    } catch (requestError) {
      setManualError(requestError.message);
    } finally {
      setMarkingCoverage(false);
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
    () => normalizeCoverageTechniques(
      (coverage?.techniques ?? []).map(item => ({ ...item, status: coverageStatus(item) }))
    ),
    [coverage]
  );
  const inScopeTechniques = techniques.filter(item => item.status !== "not_applicable");
  const ruleBacked = inScopeTechniques.filter(item => item.has_rule);
  const fullyCovered = inScopeTechniques.filter(item => item.status === "fully_covered");
  const collectorReady = ruleBacked.filter(item => item.has_telemetry);
  const selectedCoverageAlert = eligibleAlerts.find(
    alert => String(alert.id) === selectedAlertId
  );
  const needsTruePositiveConfirmation = (
    !selectedCoverageAlert
    || selectedCoverageAlert.feedback_verdict !== "true_positive"
  );
  const staleDnsMapping = techniques.some(item =>
    item.id === "T1590.002" && item.rule_ids?.includes(5203)
  );
  const tacticStats = useMemo(() => {
    const stats = {};
    for (const item of techniques) {
      const itemTactics = item.tactics?.length ? item.tactics : [item.tactic].filter(Boolean);
      for (const tactic of itemTactics) {
        stats[tactic] ??= { total: 0, out_of_scope: 0, in_scope_total: 0, validated_covered: 0 };
        const tacticStat = stats[tactic];
        tacticStat.total += 1;
        if (item.status === "not_applicable") {
          tacticStat.out_of_scope += 1;
          continue;
        }
        tacticStat.in_scope_total += 1;
        if (item.status === "fully_covered") tacticStat.validated_covered += 1;
      }
    }
    for (const tacticStat of Object.values(stats)) {
      tacticStat.fully_covered_percentage = tacticStat.in_scope_total
        ? Math.round(tacticStat.validated_covered * 1000 / tacticStat.in_scope_total) / 10
        : null;
    }
    return stats;
  }, [techniques]);
  const notApplicable = techniques.filter(item => item.status === "not_applicable");
  const visibleTechniques = useMemo(() => techniques.filter(item => {
    const matchesFilter = filter === "all"
      || (filter === "rule-backed" && item.has_rule && item.status !== "not_applicable")
      || (filter === "covered" && item.status === "fully_covered")
      || (filter === "gaps" && item.status !== "fully_covered" && item.status !== "not_applicable")
      || (filter === "not-applicable" && item.status === "not_applicable");
    const searchable = [
      item.id,
      item.name,
      item.coverage_state,
      item.status,
      item.out_of_scope_reason,
      ...(item.rule_ids || []),
      ...(item.test_cases || []),
      ...(item.telemetry || []).flatMap(source => [
        source.channel,
        ...(source.event_ids || [])
      ])
    ].join(" ").toLowerCase();
    return matchesFilter && searchable.includes(query.trim().toLowerCase());
  }), [filter, query, techniques]);

  const downloadCsv = () => downloadFile(
    "attack-coverage-gap.csv",
    `\uFEFF${buildGapCsv(techniques)}`,
    "text/csv;charset=utf-8"
  );
  const downloadNavigator = () => downloadFile(
    "attack-navigator-layer.json",
    `${JSON.stringify(buildNavigatorLayer(techniques), null, 2)}\n`,
    "application/json"
  );

  return (
    <Layout
      title="MITRE ATT&CK detection coverage"
      subtitle={`Coverage derived from loaded rules, named tests, and collector profile (${coverage?.profile_name || "loading"})`}
      connected={connected}
      onOpenPalette={onOpenPalette}
    >
      <DataSourceNotice>
        Coverage includes rule/test/telemetry checks and explicitly labeled admin overrides from true-positive alerts; it is not proof of detection effectiveness.
        Standard coverage requires a configured event source, platform, event ID, and declared fields compatible with a mapped rule. A manual override does not fix those gaps or prove that a collector is deployed and producing events.
        {coverage?.profile_name === "linux" && " Linux audit records remain raw and are not counted as normalized process-creation telemetry."}
      </DataSourceNotice>

      {error && <Alert severity="error" sx={{ mb: 2 }}>Could not load detection coverage: {error}</Alert>}
      {staleDnsMapping && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          The coverage API still maps rule 5203 to T1590.002. Restart or redeploy the backend with the current coverage changes, then refresh this report.
        </Alert>
      )}

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard source="configured" label="Fully covered" value={coverage ? `${fullyCovered.length}/${inScopeTechniques.length}` : "—"} hint="configured coverage or manual alert override; N/A excluded" tone={colors.ok} />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard source="configured" label="Rule-backed techniques" value={coverage ? ruleBacked.length : "—"} hint="in-scope ATT&CK IDs present in loaded rules" tone={colors.accent} />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard source="configured" label="Collector configured" value={coverage ? collectorReady.length : "—"} hint="rule-backed techniques with a configured alternative" tone={colors.accent2} />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard source="configured" label="Not applicable" value={coverage ? notApplicable.length : "—"} hint="explicitly outside current endpoint/log telemetry" tone={colors.textFaint} />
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
      <Panel source="configured" title="ATT&CK coverage inventory" meta={coverage?.profile || "Loading collector profile"}>
        {coverage && (
          <Box sx={{ mb: 2.2 }}>
            <Typography sx={{ fontSize: 13, fontWeight: 700, mb: 1.2 }}>Fully covered by tactic</Typography>
            <Grid container spacing={1.2}>
              {Object.entries(tacticStats).map(([tactic, stats]) => (
                <Grid item xs={12} sm={6} md={4} key={tactic}>
                  <Box sx={{ p: 1.1, border: `1px solid ${colors.panelBorder}`, borderRadius: "10px" }}>
                    <Stack direction="row" justifyContent="space-between" sx={{ mb: 0.6 }}>
                      <Typography sx={{ fontSize: 11, fontWeight: 700 }}>{tacticLabel(tactic)}</Typography>
                      <Typography sx={{ fontSize: 11, color: colors.textDim }}>
                        {stats.in_scope_total
                          ? `${stats.validated_covered}/${stats.in_scope_total} (${stats.fully_covered_percentage}%)`
                          : "N/A"}
                      </Typography>
                    </Stack>
                    <LinearProgress
                      variant="determinate"
                      value={stats.in_scope_total ? stats.fully_covered_percentage : 0}
                      sx={{ height: 5, borderRadius: 4, bgcolor: "rgba(120,150,180,.15)", "& .MuiLinearProgress-bar": { bgcolor: colors.ok } }}
                    />
                    <Typography sx={{ fontSize: 10, color: colors.textFaint, mt: 0.5 }}>
                      {stats.in_scope_total
                        ? `${stats.out_of_scope} not applicable excluded from ${stats.in_scope_total} in-scope techniques`
                        : `${stats.out_of_scope} not applicable; no in-scope techniques`}
                    </Typography>
                  </Box>
                </Grid>
              ))}
            </Grid>
          </Box>
        )}
        <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1.4} sx={{ mb: 1.7 }}>
          <Stack direction="row" gap={0.8} flexWrap="wrap">
            {[
              ["all", `All (${techniques.length})`],
              ["rule-backed", `Rule-backed (${ruleBacked.length})`],
              ["covered", `Fully covered (${fullyCovered.length})`],
              ["gaps", `Gaps (${coverage ? inScopeTechniques.length - fullyCovered.length : 0})`],
              ["not-applicable", `Not applicable (${notApplicable.length})`]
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
          <Stack direction={{ xs: "column", sm: "row" }} spacing={0.8}>
            <TextField
              size="small"
              value={query}
              onChange={event => setQuery(event.target.value)}
              placeholder="Search techniques, rules, or tests"
              inputProps={{ "aria-label": "Search ATT&CK coverage" }}
              InputProps={{ startAdornment: <SearchIcon sx={{ mr: 1, color: colors.textFaint, fontSize: 18 }} /> }}
              sx={{ width: { xs: "100%", sm: 300 } }}
            />
            <Button size="small" startIcon={<DownloadIcon />} onClick={downloadCsv} disabled={!coverage}>CSV</Button>
            <Button size="small" startIcon={<DownloadIcon />} onClick={downloadNavigator} disabled={!coverage}>Navigator</Button>
          </Stack>
        </Stack>

        {coverage && visibleTechniques.length > 0 && (
          <Stack spacing={1}>
            {visibleTechniques.map(item => (
              <Box
                key={item.id}
                component="button"
                type="button"
                onClick={() => {
                  setTech(item);
                  setManualNotice("");
                }}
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
                    {item.out_of_scope_reason
                      ? item.out_of_scope_reason
                      : item.rule_ids?.length
                        ? `Rules: ${item.rule_ids.join(", ")}`
                        : "No mapped detection rule"}
                  </Typography>
                </Box>
                <Tooltip title="Click for rule tests, required collector events, and status explanation">
                  <Chip size="small" color={STATUS_COLORS[item.status] || "default"} label={stateLabel(item.status)} />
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
              <Chip size="small" color={STATUS_COLORS[tech?.status] || "default"} label={stateLabel(tech?.status)} />
              {manualNotice && <Alert severity="success" sx={{ mt: 1 }}>{manualNotice}</Alert>}
              {tech?.manual_coverage_override && (
                <Alert severity="warning" sx={{ mt: 1 }}>
                  Manually marked using true-positive alert #{tech.manual_coverage_override.alert_id}
                  {" "}for rule {tech.manual_coverage_override.rule_id}, by {tech.manual_coverage_override.actor_username}.
                  {" "}{tech.manual_coverage_override.reason}
                  {" "}This does not mean the telemetry/test gap is fixed and does not set attack_validated.
                </Alert>
              )}
              {tech?.attack_validated && tech?.validation_evidence && (
                <Alert severity="success" sx={{ mt: 1 }}>
                  Independently validated by {tech.validation_evidence.verified_by || "an admin"}
                  {tech.validation_evidence.run_id ? ` from evaluation run #${tech.validation_evidence.run_id}` : ""}.
                </Alert>
              )}
              {tech?.out_of_scope_reason && (
                <Typography sx={{ fontSize: 12, color: colors.textDim, mt: 0.8 }}>{tech.out_of_scope_reason}</Typography>
              )}
              <Typography sx={{ fontSize: 12, color: colors.textDim, mt: 0.8 }}>
                Standard coverage requires a mapped rule, a named test, and configured telemetry. An admin can manually mark this technique using a true-positive alert from a mapped rule; that audited override does not set attack_validated.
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
          {tech?.has_rule && !tech?.out_of_scope_reason && (
            <Button
              variant="outlined"
              onClick={openManualCoverageDialog}
              disabled={!isAdmin}
            >
              {tech.manual_coverage_override ? "Update manual coverage" : "Mark fully covered"}
            </Button>
          )}
          {tech && <Button component="a" href={`https://attack.mitre.org/techniques/${tech.id}/`} target="_blank" rel="noreferrer">MITRE page</Button>}
          <Button variant="contained" onClick={() => setTech(null)}>Close</Button>
        </DialogActions>
      </Dialog>

      <Dialog
        open={manualCoverageOpen}
        onClose={() => {
          if (!markingCoverage) setManualCoverageOpen(false);
        }}
        fullWidth
        maxWidth="sm"
      >
        <DialogTitle>Mark fully covered · {tech?.id}</DialogTitle>
        <DialogContent>
          <Stack spacing={1.5} sx={{ pt: 1 }}>
            <Alert severity="warning">
              This creates an audited manual coverage override from a real alert marked true positive for a rule mapped to this technique.
              It changes the dashboard coverage status, but does not fix missing configuration or set attack_validated.
            </Alert>
            {manualError && <Alert severity="error">{manualError}</Alert>}
            {eligibleAlertsLoading ? (
              <Box sx={{ display: "flex", justifyContent: "center", py: 2 }}>
                <CircularProgress size={24} />
              </Box>
            ) : eligibleAlerts.length ? (
              <TextField
                select
                label="Detected alert mapped to this technique"
                value={selectedAlertId}
                onChange={event => {
                  setSelectedAlertId(event.target.value);
                  setConfirmTruePositive(false);
                }}
                fullWidth
                size="small"
              >
                {eligibleAlerts.map(alert => (
                  <MenuItem key={alert.id} value={String(alert.id)}>
                    #{alert.id} · Rule {alert.rule_id} · {alert.hostname} · {alert.description}
                    {alert.feedback_verdict === "true_positive" ? " · True Positive" : " · Needs confirmation"}
                  </MenuItem>
                ))}
              </TextField>
            ) : (
              <>
                {!manualError && (
                  <Alert severity="warning">
                    No recorded alerts were found for rules {(tech?.rule_ids || []).map(id => `#${id}`).join(", ") || "mapped to this technique"}.
                    {" "}If you enter an alert ID, its rule must match one of these mappings.
                  </Alert>
                )}
                <TextField
                  label="Alert ID"
                  type="number"
                  value={selectedAlertId}
                  onChange={event => {
                    setSelectedAlertId(event.target.value);
                    setConfirmTruePositive(false);
                  }}
                  inputProps={{ min: 1, step: 1 }}
                  fullWidth
                  size="small"
                />
              </>
            )}
            {needsTruePositiveConfirmation && selectedAlertId && (
              <FormControlLabel
                control={(
                  <Checkbox
                    checked={confirmTruePositive}
                    onChange={event => setConfirmTruePositive(event.target.checked)}
                  />
                )}
                label="I confirm this real alert is a true positive for the selected technique."
              />
            )}
            <TextField
              label="Why does this alert demonstrate coverage?"
              value={manualReason}
              onChange={event => setManualReason(event.target.value)}
              helperText="This reason is stored in the audit log (at least 10 characters)."
              inputProps={{ maxLength: 2000 }}
              multiline
              minRows={2}
              fullWidth
              size="small"
            />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setManualCoverageOpen(false)} disabled={markingCoverage}>Cancel</Button>
          <Button
            variant="contained"
            onClick={markCoverageManually}
            disabled={
              !isAdmin
              || !selectedAlertId
              || manualReason.trim().length < 10
              || (needsTruePositiveConfirmation && !confirmTruePositive)
              || markingCoverage
            }
          >
            {markingCoverage ? "Marking…" : "Mark fully covered"}
          </Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}
