import { useEffect, useMemo, useState } from "react";
import {
  Alert,
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Grid,
  LinearProgress,
  Stack,
  TextField,
  Tooltip,
  Typography
} from "@mui/material";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import DownloadIcon from "@mui/icons-material/DownloadOutlined";
import ExpandMoreIcon from "@mui/icons-material/ExpandMoreRounded";
import Layout from "../components/Layout.jsx";
import DataSourceNotice from "../components/DataSourceNotice.jsx";
import StatCard from "../components/StatCard.jsx";
import Panel from "../components/Panel.jsx";
import { api } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";
import { getDetectionNextStep } from "../lib/mitreGuidance.js";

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

const DETECTABILITY_STATUS_COLORS = {
  passed: "success",
  failed: "error",
  partial: "warning",
  missing_fixture: "warning",
  no_fixtures: "warning",
  unavailable: "default",
  not_testable: "default"
};

function stateLabel(state) {
  return (state || "unknown").replaceAll("_", " ");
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

function buildEvidenceCsv(techniques) {
  const columns = [
    "technique_id",
    "name",
    "tactic",
    "platforms",
    "coverage_state",
    "rule_ids",
    "rule_titles",
    "named_test_references",
    "configured_telemetry",
    "compatible_telemetry",
    "required_fields",
    "coverage_reason",
    "limitation"
  ];
  const rows = techniques.map(item => {
    const telemetry = item.telemetry || [];
    const compatible = telemetry.filter(source => source.configured && source.rule_compatible);
    const reason = item.evidenceStatus === "fully_covered"
      ? "Mapped rule, named regression test reference, and compatible configured telemetry are present."
      : item.out_of_scope_reason
        || (!item.has_rule ? "No mapped detection rule." : !item.has_tests ? "No named detection test reference." : !compatible.length ? "No configured telemetry alternative is compatible with a mapped rule." : "Coverage criteria are incomplete; inspect telemetry and rule fields.");
    return [
      item.id, item.name, item.tactic, (item.platforms || []).join("; "), stateLabel(item.evidenceStatus),
      (item.rule_ids || []).join("; "), (item.rules || []).map(rule => `${rule.id}: ${rule.description}`).join("; "),
      (item.test_cases || []).join("; "),
      telemetry.filter(source => source.configured).map(source => `${source.channel} (${(source.event_ids || []).join(",")})`).join("; "),
      compatible.map(source => `${source.channel} (${(source.event_ids || []).join(",")}; rules ${(source.compatible_rule_ids || []).join(",")})`).join("; "),
      (item.rules || []).map(rule => `${rule.id}: ${(rule.required_fields || []).join(",")}`).join("; "),
      reason,
      "Catalog evidence only; test references are not execution results, and configured telemetry does not prove live collection or alerting."
    ];
  });
  return [columns, ...rows].map(row => row.map(csvCell).join(",")).join("\r\n");
}

function buildNavigatorLayer(techniques) {
  return {
    name: "MATEKK CyberCore ATT&CK Coverage",
    versions: { attack: "16", navigator: "5.1.0", layer: "4.5" },
    domain: "enterprise-attack",
    description: "Scores reflect loaded rules, named tests, and configured telemetry; this is not observed attack data. Gray disabled techniques are out of telemetry scope.",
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
        comment: `Rules: ${(item.rule_ids || []).join(", ") || "none"}; tests: ${item.has_tests ? "present" : "missing"}; configured telemetry: ${item.has_telemetry ? "present" : "missing"}; ${notApplicable ? `not applicable: ${item.out_of_scope_reason}` : item.attack_validated ? "independently validated" : "not independently validated"}`,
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
  const [detectabilityResult, setDetectabilityResult] = useState(null);
  const [detectabilityError, setDetectabilityError] = useState(null);
  const [testingTechniqueId, setTestingTechniqueId] = useState(null);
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

  async function runDetectabilityCheck(techniqueId) {
    setDetectabilityResult(null);
    setDetectabilityError(null);
    setTestingTechniqueId(techniqueId);
    try {
      setDetectabilityResult(await api.runTechniqueDetectabilityTest(techniqueId));
    } catch (requestError) {
      setDetectabilityError({ techniqueId, message: requestError.message });
    } finally {
      setTestingTechniqueId(null);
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

  const techniques = useMemo(() => {
    return (coverage?.techniques ?? []).map(item => {
      const evidenceStatus = coverageStatus(item);
      return { ...item, evidenceStatus, status: evidenceStatus };
    });
  }, [coverage]);
  const inScopeTechniques = techniques.filter(item => item.evidenceStatus !== "not_applicable");
  const ruleBacked = inScopeTechniques.filter(item => item.has_rule);
  const fullyCovered = inScopeTechniques.filter(item => item.evidenceStatus === "fully_covered");
  const collectorReady = ruleBacked.filter(item => item.has_telemetry);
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
        if (item.evidenceStatus === "not_applicable") {
          tacticStat.out_of_scope += 1;
          continue;
        }
        tacticStat.in_scope_total += 1;
        if (item.evidenceStatus === "fully_covered") tacticStat.validated_covered += 1;
      }
    }
    for (const tacticStat of Object.values(stats)) {
      tacticStat.fully_covered_percentage = tacticStat.in_scope_total
        ? Math.round(tacticStat.validated_covered * 1000 / tacticStat.in_scope_total) / 10
        : null;
    }
    return stats;
  }, [techniques]);
  const notApplicable = techniques.filter(item => item.evidenceStatus === "not_applicable");
  const nextStepActions = [
    {
      filter: "needs-tests",
      title: "Add positive and benign tests",
      count: ruleBacked.filter(item => !item.has_tests).length,
      detail: "Mapped detections still need named regression tests."
    },
    {
      filter: "needs-telemetry",
      title: "Configure compatible telemetry",
      count: ruleBacked.filter(item => !item.has_telemetry).length,
      detail: "Check collector configuration and confirm events arrive."
    },
    {
      filter: "needs-validation",
      title: "Verify an alert end to end",
      count: ruleBacked.filter(item =>
        item.has_tests && item.has_telemetry && !item.attack_validated
      ).length,
      detail: "Send a controlled lab event through ingestion and verify the alert."
    },
    {
      filter: "no-rule",
      title: "Prioritize unruled techniques",
      count: inScopeTechniques.filter(item => !item.has_rule).length,
      detail: "Select gaps relevant to the assets and telemetry in scope."
    }
  ];
  const visibleTechniques = useMemo(() => techniques.filter(item => {
    const matchesFilter = filter === "all"
      || (filter === "rule-backed" && item.has_rule && item.evidenceStatus !== "not_applicable")
      || (filter === "covered" && item.evidenceStatus === "fully_covered")
      || (filter === "gaps" && item.evidenceStatus !== "fully_covered" && item.evidenceStatus !== "not_applicable")
      || (filter === "not-applicable" && item.evidenceStatus === "not_applicable")
      || (
        filter === "needs-tests"
        && item.has_rule
        && !item.has_tests
        && item.evidenceStatus !== "not_applicable"
      )
      || (
        filter === "needs-telemetry"
        && item.has_rule
        && !item.has_telemetry
        && item.evidenceStatus !== "not_applicable"
      )
      || (
        filter === "needs-validation"
        && item.has_rule
        && item.has_tests
        && item.has_telemetry
        && !item.attack_validated
        && item.evidenceStatus !== "not_applicable"
      )
      || (
        filter === "no-rule"
        && !item.has_rule
        && item.evidenceStatus !== "not_applicable"
      );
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
    "attack-coverage-evidence.csv",
    `\uFEFF${buildEvidenceCsv(techniques)}`,
    "text/csv;charset=utf-8"
  );
  const downloadNavigator = () => downloadFile(
    "attack-navigator-layer.json",
    `${JSON.stringify(buildNavigatorLayer(techniques), null, 2)}\n`,
    "application/json"
  );

  const activeDetectabilityResult = detectabilityResult?.technique_id === tech?.id
    ? detectabilityResult
    : null;
  const compatibleTelemetry = (tech?.telemetry || []).filter(source => source.configured && source.rule_compatible);
  const coverageReason = tech?.evidenceStatus === "fully_covered"
    ? "This catalog entry has a mapped rule, at least one named regression test reference, and a configured telemetry source compatible with a mapped rule."
    : tech?.out_of_scope_reason
      || (!tech?.has_rule
        ? "No rule is mapped directly to this technique."
        : !tech?.has_tests
          ? "No named regression test reference is linked to this technique."
          : !compatibleTelemetry.length
            ? "No configured telemetry alternative satisfies a mapped rule for this profile."
            : "Evidence criteria are incomplete; review the source fields and telemetry gaps below.");

  return (
    <Layout
      title="MITRE ATT&CK detection coverage"
      subtitle={`Coverage derived from loaded rules, named tests, and collector profile (${coverage?.profile_name || "loading"})`}
      connected={connected}
      onOpenPalette={onOpenPalette}
    >
      <DataSourceNotice>
        These are rule, test, and configured-telemetry checks—not observed attack counts or proof of detection effectiveness.
        A covered technique has at least one configured event source, platform, event ID, and declared fields compatible with a mapped rule. This does not mean every mapped rule is collected or that a collector is deployed and producing events.
        {coverage?.profile_name === "linux" && " Linux audit records remain raw and are not counted as normalized process-creation telemetry."}
      </DataSourceNotice>

      {error && (
        <Alert
          severity="error"
          sx={{ mb: 2 }}
          action={
            <Button
              color="inherit"
              size="small"
              startIcon={<RefreshIcon />}
              onClick={refreshCoverage}
              disabled={refreshing}
            >
              {refreshing ? "Retrying" : "Retry"}
            </Button>
          }
        >
          Could not load detection coverage: {error}
        </Alert>
      )}
      {staleDnsMapping && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          The coverage API still maps rule 5203 to T1590.002. Restart or redeploy the backend with the current coverage changes, then refresh this report.
        </Alert>
      )}

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard source="configured" label="Evidence-backed" value={coverage ? `${fullyCovered.length}/${inScopeTechniques.length}` : "—"} hint="Mapped rule, named test reference, and compatible configured telemetry" tone={colors.ok} />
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

      {coverage && (
        <Panel title="What's next" meta="Prioritized actions from the current evidence" sx={{ mb: 2.5 }}>
          <Grid container spacing={1.2}>
            {nextStepActions.map(action => (
              <Grid item xs={12} sm={6} md={3} key={action.filter}>
                <Box sx={{
                  height: "100%",
                  display: "flex",
                  flexDirection: "column",
                  alignItems: "flex-start",
                  gap: 0.8,
                  p: 1.2,
                  border: `1px solid ${colors.panelBorder}`,
                  borderRadius: "10px"
                }}>
                  <Typography sx={{ fontSize: 12, fontWeight: 700 }}>{action.title}</Typography>
                  <Typography sx={{ fontSize: 22, lineHeight: 1, fontWeight: 800, color: colors.accent }}>
                    {action.count}
                  </Typography>
                  <Typography sx={{ flex: 1, fontSize: 11, color: colors.textDim }}>
                    {action.detail}
                    {action.filter === "needs-validation"
                      && " Synthetic matcher checks do not create or verify alerts."}
                  </Typography>
                  <Button
                    size="small"
                    variant={filter === action.filter ? "contained" : "outlined"}
                    disabled={action.count === 0}
                    onClick={() => {
                      setFilter(action.filter);
                      setQuery("");
                    }}
                  >
                    Show candidates
                  </Button>
                </Box>
              </Grid>
            ))}
          </Grid>
        </Panel>
      )}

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
      {coverage && (
        <Panel source="configured" title="Tactic coverage" meta="Fully covered techniques by ATT&CK tactic" sx={{ mb: 2.5 }}>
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
        </Panel>
      )}

      <Panel source="configured" title="ATT&CK technique inventory" meta={`${Object.keys(tacticStats).length || "—"} tactics · ${coverage?.profile || "Loading collector profile"}`}>
        <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1.4} sx={{ mb: 1.7 }}>
          <Stack direction="row" gap={0.8} flexWrap="wrap">
            {[
              ["all", `All (${techniques.length})`],
              ["rule-backed", `Rule-backed (${ruleBacked.length})`],
              ["covered", `Evidence-backed (${fullyCovered.length})`],
              ["gaps", `Evidence gaps (${coverage ? inScopeTechniques.length - fullyCovered.length : 0})`],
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
            <Button size="small" startIcon={<DownloadIcon />} onClick={downloadCsv} disabled={!coverage}>Evidence CSV</Button>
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
                    {item.out_of_scope_reason
                      ? item.out_of_scope_reason
                      : item.rule_ids?.length
                        ? `Rules: ${item.rule_ids.join(", ")}`
                        : "No mapped detection rule"}
                  </Typography>
                </Box>
                <Stack direction="row" justifyContent="flex-end" gap={0.6} flexWrap="wrap">
                  <Tooltip title="Click to inspect mapped rules, test references, and compatible collector telemetry">
                    <Chip
                      size="small"
                      color={STATUS_COLORS[item.status] || "default"}
                      label={stateLabel(item.status)}
                    />
                  </Tooltip>
                </Stack>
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

      <Dialog
        open={!!tech}
        onClose={() => setTech(null)}
        fullWidth
        maxWidth="md"
        PaperProps={{
          sx: {
            maxHeight: "90vh",
            borderRadius: "16px",
            border: `1px solid ${colors.panelBorder}`,
            backgroundImage: "none"
          }
        }}
      >
        <DialogTitle sx={{ px: { xs: 2, sm: 3 }, pt: 2.5, pb: 1.5 }}>
          <Stack direction="row" justifyContent="space-between" alignItems="flex-start" gap={2}>
            <Box>
              <Typography sx={{ fontSize: 11, fontWeight: 800, color: colors.accent, letterSpacing: "0.1em", textTransform: "uppercase" }}>
                ATT&CK technique · {tech?.id}
              </Typography>
              <Typography component="h2" sx={{ fontSize: { xs: 20, sm: 24 }, fontWeight: 800, mt: 0.4, lineHeight: 1.2 }}>
                {tech?.name}
              </Typography>
              <Typography sx={{ fontSize: 12, color: colors.textFaint, mt: 0.5 }}>
                {[tech?.tactic && tacticLabel(tech.tactic), ...(tech?.platforms || [])].filter(Boolean).join(" · ")}
              </Typography>
            </Box>
            <Stack alignItems="flex-end" spacing={0.7} sx={{ flexShrink: 0 }}>
              <Chip size="small" color={STATUS_COLORS[tech?.status] || "default"} label={stateLabel(tech?.status)} />
              <Typography sx={{ fontSize: 10, color: colors.textFaint }}>Catalog evidence</Typography>
            </Stack>
          </Stack>
        </DialogTitle>
        <DialogContent dividers sx={{ px: { xs: 2, sm: 3 }, py: 2, borderColor: colors.panelBorder }}>
          <Stack spacing={1.5}>
            <Box sx={{ p: 1.5, border: `1px solid ${colors.panelBorder}`, borderRadius: "12px", bgcolor: colors.panel2 }}>
              <Typography sx={{ fontSize: 13, fontWeight: 800, mb: 0.45 }}>Evidence assessment</Typography>
              <Typography sx={{ fontSize: 12, color: colors.textDim, lineHeight: 1.55 }}>{coverageReason}</Typography>
              {tech?.out_of_scope_reason && <Typography sx={{ fontSize: 12, color: colors.textDim, mt: 0.7 }}>{tech.out_of_scope_reason}</Typography>}
              <Grid container spacing={1} sx={{ mt: 0.8 }}>
                {[
                  { label: "Mapped rules", value: tech?.rules?.length || 0, detail: (tech?.rule_ids || []).join(", ") || "No direct mapping" },
                  { label: "Test references", value: tech?.test_cases?.length || 0, detail: tech?.has_tests ? "Linked in the test catalog" : "None linked" },
                  { label: "Compatible sources", value: compatibleTelemetry.length, detail: compatibleTelemetry.map(source => `${source.channel} · ${(source.event_ids || []).join(", ")}`).join("; ") || "None for this profile" }
                ].map(item => (
                  <Grid item xs={12} sm={4} key={item.label}>
                    <Box sx={{ height: "100%", p: 1, border: `1px solid ${colors.panelBorder}`, borderRadius: "9px", bgcolor: colors.panel }}>
                      <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.textFaint, textTransform: "uppercase", letterSpacing: "0.06em" }}>{item.label}</Typography>
                      <Typography sx={{ fontSize: 20, lineHeight: 1.2, fontWeight: 800, color: colors.accent, mt: 0.4 }}>{item.value}</Typography>
                      <Typography sx={{ fontSize: 10.5, color: colors.textDim, mt: 0.35, overflowWrap: "anywhere" }}>{item.detail}</Typography>
                    </Box>
                  </Grid>
                ))}
              </Grid>
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 1 }}>
                Catalog coverage is not proof of live event delivery or alert effectiveness. A compatible source may support only some of the mapped rules.
              </Typography>
            </Box>

            <Accordion defaultExpanded disableGutters elevation={0} sx={{ border: `1px solid ${colors.panelBorder}`, borderRadius: "10px !important", bgcolor: "transparent", "&:before": { display: "none" } }}>
              <AccordionSummary expandIcon={<ExpandMoreIcon />} sx={{ minHeight: 48, "& .MuiAccordionSummary-content": { my: 1 } }}>
                <Typography sx={{ fontSize: 13, fontWeight: 800 }}>Rule evidence <Typography component="span" sx={{ color: colors.textFaint, fontSize: 11, fontWeight: 600 }}>({tech?.rules?.length || 0})</Typography></Typography>
              </AccordionSummary>
              <AccordionDetails sx={{ pt: 0 }}>
                <Stack spacing={1}>
                  {tech?.rules?.length
                    ? tech.rules.map(rule => {
                      const logsource = Object.entries(rule.logsource || {})
                        .map(([key, value]) => `${key}=${Array.isArray(value) ? value.join(", ") : value}`)
                        .join(", ") || "Not specified";
                      const matchingSources = compatibleTelemetry.filter(source => (source.compatible_rule_ids || []).some(id => String(id) === String(rule.id)));
                      return (
                        <Box key={rule.id} sx={{ p: 1.2, border: `1px solid ${colors.panelBorder}`, borderRadius: "9px", bgcolor: colors.panel2 }}>
                          <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" alignItems={{ sm: "center" }} gap={0.8}>
                            <Box>
                              <Typography sx={{ fontSize: 12, fontWeight: 800 }}>Rule {rule.id} <Typography component="span" sx={{ fontSize: 10.5, fontWeight: 600, color: colors.textFaint }}>· Severity {rule.severity} · {rule.platform} / {rule.source}</Typography></Typography>
                              <Typography sx={{ fontSize: 12, color: colors.textDim, mt: 0.25 }}>{rule.description}</Typography>
                            </Box>
                            <Chip size="small" variant="outlined" color={matchingSources.length ? "success" : "warning"} label={matchingSources.length ? "Source compatible" : "No compatible source"} />
                          </Stack>
                          <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.8 }}>Log source: {logsource}</Typography>
                          <Typography sx={{ fontSize: 10.5, color: colors.textFaint, overflowWrap: "anywhere" }}>Required fields: {(rule.required_fields || []).join(", ") || "Not specified"}</Typography>
                          <Typography sx={{ fontSize: 10.5, color: matchingSources.length ? colors.textDim : colors.warn, mt: 0.3 }}>
                            {matchingSources.length ? `Compatible evidence: ${matchingSources.map(source => `${source.channel} · Event ${source.event_ids?.join(", ")}`).join("; ")}` : "This rule is mapped, but no configured source in the selected profile is declared compatible with it."}
                          </Typography>
                        </Box>
                      );
                    })
                    : <Typography sx={{ fontSize: 12, color: colors.textDim }}>No loaded rule maps directly to this technique.</Typography>}
                </Stack>
              </AccordionDetails>
            </Accordion>

            <Accordion disableGutters elevation={0} sx={{ border: `1px solid ${colors.panelBorder}`, borderRadius: "10px !important", bgcolor: "transparent", "&:before": { display: "none" } }}>
              <AccordionSummary expandIcon={<ExpandMoreIcon />} sx={{ minHeight: 48, "& .MuiAccordionSummary-content": { my: 1 } }}>
                <Typography sx={{ fontSize: 13, fontWeight: 800 }}>Test references <Typography component="span" sx={{ color: colors.textFaint, fontSize: 11, fontWeight: 600 }}>({tech?.test_cases?.length || 0})</Typography></Typography>
              </AccordionSummary>
              <AccordionDetails sx={{ pt: 0 }}>
                <Typography sx={{ fontSize: 11, color: colors.textFaint, mb: 0.8 }}>These names indicate linked tests; they do not show that a test ran or passed.</Typography>
                {tech?.test_cases?.length
                  ? <Stack direction="row" gap={0.7} flexWrap="wrap">{tech.test_cases.map(test => <Chip key={test} size="small" variant="outlined" label={test} sx={{ maxWidth: "100%", "& .MuiChip-label": { overflowWrap: "anywhere", whiteSpace: "normal", py: 0.4 } }} />)}</Stack>
                  : <Typography sx={{ fontSize: 12, color: colors.textDim }}>No named test references are linked.</Typography>}
              </AccordionDetails>
            </Accordion>

            <Accordion disableGutters elevation={0} sx={{ border: `1px solid ${colors.panelBorder}`, borderRadius: "10px !important", bgcolor: "transparent", "&:before": { display: "none" } }}>
              <AccordionSummary expandIcon={<ExpandMoreIcon />} sx={{ minHeight: 48, "& .MuiAccordionSummary-content": { my: 1 } }}>
                <Typography sx={{ fontSize: 13, fontWeight: 800 }}>Collector sources <Typography component="span" sx={{ color: colors.textFaint, fontSize: 11, fontWeight: 600 }}>({tech?.telemetry?.length || 0})</Typography></Typography>
              </AccordionSummary>
              <AccordionDetails sx={{ pt: 0 }}>
                {tech?.telemetry?.length
                  ? <Stack spacing={0.8}>{tech.telemetry.map(source => (
                    <Box key={`${source.channel}-${source.event_ids.join(",")}`} sx={{ p: 1, border: `1px solid ${colors.panelBorder}`, borderRadius: "9px" }}>
                      <Stack direction="row" justifyContent="space-between" alignItems="center" gap={1} flexWrap="wrap">
                        <Typography sx={{ fontSize: 12, fontWeight: 700 }}>{source.channel} <Typography component="span" sx={{ fontSize: 10.5, color: colors.textFaint }}>· {source.event_ids.includes("*") ? "All records" : `Event ${source.event_ids.join(", ")}`}</Typography></Typography>
                        <Chip size="small" color={source.configured && source.rule_compatible ? "success" : source.configured ? "warning" : "default"} variant="outlined" label={!source.configured ? "Not configured" : source.rule_compatible ? "Configured · compatible" : "Configured · incompatible"} />
                      </Stack>
                      <Typography sx={{ fontSize: 10.5, color: colors.textDim, mt: 0.45 }}>{source.rule_compatible ? `Compatible rules: ${(source.compatible_rule_ids || []).join(", ") || "Not listed"}` : "No mapped rule is compatible with this source."}</Typography>
                      {source.field_contract && <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.25 }}>{source.field_contract}</Typography>}
                      {source.fields?.length > 0 && <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>Field contract: {source.fields.includes("*") ? "Event fields passed through; individual field availability depends on the event schema." : source.fields.join(", ")}</Typography>}
                    </Box>
                  ))}</Stack>
                  : <Typography sx={{ fontSize: 12, color: colors.textDim }}>No telemetry alternatives are mapped for this technique.</Typography>}
              </AccordionDetails>
            </Accordion>

            <Accordion disableGutters elevation={0} sx={{ border: `1px solid ${colors.panelBorder}`, borderRadius: "10px !important", bgcolor: "transparent", "&:before": { display: "none" } }}>
              <AccordionSummary expandIcon={<ExpandMoreIcon />} sx={{ minHeight: 48, "& .MuiAccordionSummary-content": { my: 1 } }}>
                <Typography sx={{ fontSize: 13, fontWeight: 800 }}>Synthetic rule check <Typography component="span" sx={{ color: colors.textFaint, fontSize: 11, fontWeight: 600 }}>· Not an alert</Typography></Typography>
              </AccordionSummary>
              <AccordionDetails sx={{ pt: 0 }}>
              <Stack spacing={1}>
              <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1}>
                <Typography sx={{ fontSize: 11, color: colors.textDim, maxWidth: 600 }}>
                  Fixture checks test single-event Sigma rules. Correlation rules need a separate multi-event check. This does not send events through collectors or verify alert delivery.
                </Typography>
                <Button
                  size="small"
                  variant="outlined"
                  onClick={() => tech && runDetectabilityCheck(tech.id)}
                  disabled={!tech || testingTechniqueId !== null}
                >
                  {testingTechniqueId === tech?.id ? <CircularProgress size={16} /> : "Run check"}
                </Button>
              </Stack>
              <Box sx={{ p: 1, border: `1px solid ${colors.panelBorder}`, borderRadius: "9px", bgcolor: colors.panel2 }}>
                <Typography sx={{ fontSize: 10, fontWeight: 800, color: colors.textFaint, textTransform: "uppercase", letterSpacing: "0.06em", mb: 0.3 }}>Recommended next step</Typography>
                <Typography sx={{ fontSize: 11, color: colors.textDim }}>{getDetectionNextStep(tech, activeDetectabilityResult)}</Typography>
              </Box>
              {detectabilityError && detectabilityError.techniqueId === tech?.id && <Alert severity="error">{detectabilityError.message}</Alert>}
              {activeDetectabilityResult && (
                <Box>
                  <Stack direction="row" spacing={0.7} flexWrap="wrap" sx={{ mb: 0.8 }}>
                    <Chip size="small" color={DETECTABILITY_STATUS_COLORS[activeDetectabilityResult.status] || "default"} label={stateLabel(activeDetectabilityResult.status)} />
                    <Chip size="small" variant="outlined" label={`${activeDetectabilityResult.summary.passed_rules} passed`} />
                    <Chip size="small" variant="outlined" label={`${activeDetectabilityResult.summary.failed_rules} failed`} />
                    <Chip size="small" variant="outlined" label={`${activeDetectabilityResult.summary.untestable_rules} untestable`} />
                  </Stack>
                  {activeDetectabilityResult.checked_at && <Typography sx={{ fontSize: 10, color: colors.textFaint, mb: 0.8 }}>Checked: {new Date(activeDetectabilityResult.checked_at).toLocaleString()}</Typography>}
                  <Stack spacing={0.7}>{activeDetectabilityResult.rules.map(result => (
                    <Box key={result.rule_id} sx={{ p: 0.9, border: `1px solid ${colors.panelBorder}`, borderRadius: "8px" }}>
                      <Stack direction="row" justifyContent="space-between" alignItems="center" gap={1}>
                        <Typography sx={{ fontSize: 11, fontWeight: 700 }}>Rule {result.rule_id}{result.title ? ` · ${result.title}` : ""}</Typography>
                        <Chip size="small" color={DETECTABILITY_STATUS_COLORS[result.status] || "default"} label={stateLabel(result.status)} />
                      </Stack>
                      {result.reason && <Typography sx={{ fontSize: 11, color: colors.textDim }}>{result.reason}</Typography>}
                      {result.positive && <Typography sx={{ fontSize: 11, color: colors.textDim }}>Positive {result.positive.fixture_id}: {result.positive.matched === null ? "Fixture missing" : result.positive.matched ? "Matched" : "Did not match"}</Typography>}
                      {result.negative && <Typography sx={{ fontSize: 11, color: colors.textDim }}>Benign {result.negative.fixture_id}: {result.negative.matched === null ? "Fixture missing" : result.negative.matched ? "Matched" : "Did not match"}</Typography>}
                    </Box>
                  ))}</Stack>
                  <Typography sx={{ fontSize: 10, color: colors.textFaint, mt: 0.6 }}>{activeDetectabilityResult.scope}</Typography>
                </Box>
              )}
              </Stack>
              </AccordionDetails>
            </Accordion>
          </Stack>
        </DialogContent>
        <DialogActions sx={{ px: { xs: 2, sm: 3 }, py: 1.5 }}>
          {tech && <Button component="a" href={`https://attack.mitre.org/techniques/${tech.id}/`} target="_blank" rel="noreferrer">ATT&CK reference</Button>}
          <Button variant="contained" onClick={() => setTech(null)}>Close</Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}
