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

function evaluationVerificationIssue(run, techniqueId) {
  if (!run) return "Select an evaluation run.";
  if (!["atomic_lab", "public_labeled", "mixed_labeled"].includes(run.dataset_kind)) {
    return "This run's dataset type cannot validate ATT&CK techniques.";
  }
  if (!run.positive_test_ids?.length || !run.negative_test_ids?.length) {
    return "The run must include positive and benign test identifiers.";
  }

  const report = run.report;
  if (report?.validation_status !== "metrics_available") {
    return "The run does not have enough labeled samples to calculate metrics.";
  }
  if (!Number.isInteger(report.labeled_attack_events) || report.labeled_attack_events < 10) {
    return "At least 10 labeled attack samples are required.";
  }
  if (!Number.isInteger(report.labeled_benign_events) || report.labeled_benign_events < 10) {
    return "At least 10 labeled benign samples are required.";
  }

  const metrics = report.per_technique?.[techniqueId];
  if (
    !metrics
    || metrics.sample_thresholds_met !== true
    || !Number.isInteger(metrics.attempted)
    || metrics.attempted < 10
  ) {
    return "The run does not have 10 qualifying attempts for this technique.";
  }
  if (!Number.isFinite(metrics.precision) || metrics.precision < 0.9) {
    return "The technique must meet at least 0.90 precision.";
  }
  if (!Number.isFinite(metrics.recall) || metrics.recall < 0.8) {
    return "The technique must meet at least 0.80 recall.";
  }
  return "";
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
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("all");
  const [refreshing, setRefreshing] = useState(false);
  const [validationOpen, setValidationOpen] = useState(false);
  const [evaluationRuns, setEvaluationRuns] = useState([]);
  const [evaluationRunsLoading, setEvaluationRunsLoading] = useState(false);
  const [selectedRunId, setSelectedRunId] = useState("");
  const [evaluationRun, setEvaluationRun] = useState(null);
  const [evaluationRunLoading, setEvaluationRunLoading] = useState(false);
  const [verificationReason, setVerificationReason] = useState("");
  const [validationError, setValidationError] = useState("");
  const [validationNotice, setValidationNotice] = useState("");
  const [verifyingEvaluation, setVerifyingEvaluation] = useState(false);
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

  async function openValidationDialog() {
    setValidationOpen(true);
    setValidationError("");
    setValidationNotice("");
    setEvaluationRuns([]);
    setEvaluationRun(null);
    setSelectedRunId("");
    setVerificationReason("");
    setEvaluationRunsLoading(true);
    try {
      const runs = await api.listEvaluationRuns(100);
      setEvaluationRuns(runs);
      if (runs.length) setSelectedRunId(String(runs[0].id));
    } catch (requestError) {
      setValidationError(requestError.message);
    } finally {
      setEvaluationRunsLoading(false);
    }
  }

  async function verifyEvaluation() {
    if (!tech || !evaluationRun) return;
    setVerifyingEvaluation(true);
    setValidationError("");
    try {
      await api.verifyEvaluationRun(evaluationRun.id, {
        technique_ids: [tech.id],
        minimum_precision: 0.9,
        minimum_recall: 0.8,
        minimum_samples: 10,
        reason: verificationReason.trim()
      });
      setValidationNotice(`Attack validation recorded from evaluation run #${evaluationRun.id}.`);
      setValidationOpen(false);
      await refreshCoverage();
    } catch (requestError) {
      setValidationError(requestError.message);
    } finally {
      setVerifyingEvaluation(false);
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

  useEffect(() => {
    if (!validationOpen || !selectedRunId) {
      setEvaluationRun(null);
      setEvaluationRunLoading(false);
      return undefined;
    }

    let active = true;
    setEvaluationRun(null);
    setEvaluationRunLoading(true);
    setValidationError("");
    api.getEvaluationRun(selectedRunId)
      .then(result => {
        if (active) setEvaluationRun(result);
      })
      .catch(requestError => {
        if (active) setValidationError(requestError.message);
      })
      .finally(() => {
        if (active) setEvaluationRunLoading(false);
      });

    return () => { active = false; };
  }, [validationOpen, selectedRunId]);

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
  const evaluationIssue = evaluationVerificationIssue(evaluationRun, tech?.id);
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
        These are rule, test, and configured-telemetry checks—not observed attack counts or proof of detection effectiveness.
        A covered technique has at least one configured event source, platform, event ID, and declared fields compatible with a mapped rule. This does not mean every mapped rule is collected or that a collector is deployed and producing events.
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
          <StatCard source="configured" label="Fully covered" value={coverage ? `${fullyCovered.length}/${inScopeTechniques.length}` : "—"} hint="rule + test + configured telemetry; N/A excluded" tone={colors.ok} />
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
                  setValidationNotice("");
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
              {validationNotice && <Alert severity="success" sx={{ mt: 1 }}>{validationNotice}</Alert>}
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
          {tech?.has_rule && !tech?.out_of_scope_reason && !tech?.attack_validated && (
            <Button variant="outlined" onClick={openValidationDialog} disabled={!isAdmin}>
              {isAdmin ? "Verify evaluation" : "Admin verification"}
            </Button>
          )}
          {tech && <Button component="a" href={`https://attack.mitre.org/techniques/${tech.id}/`} target="_blank" rel="noreferrer">MITRE page</Button>}
          <Button variant="contained" onClick={() => setTech(null)}>Close</Button>
        </DialogActions>
      </Dialog>

      <Dialog
        open={validationOpen}
        onClose={() => {
          if (!verifyingEvaluation) setValidationOpen(false);
        }}
        fullWidth
        maxWidth="sm"
      >
        <DialogTitle>Verify evaluation · {tech?.id}</DialogTitle>
        <DialogContent>
          <Stack spacing={1.5} sx={{ pt: 1 }}>
            <Alert severity="info">
              This records reviewed attack-validation evidence; it does not override missing or incompatible test and telemetry coverage.
              Verification requires at least 10 labeled attack and 10 benign samples, precision ≥ 0.90, and recall ≥ 0.80.
            </Alert>
            {validationError && <Alert severity="error">{validationError}</Alert>}
            {evaluationRunsLoading ? (
              <Box sx={{ display: "flex", justifyContent: "center", py: 2 }}>
                <CircularProgress size={24} />
              </Box>
            ) : evaluationRuns.length ? (
              <TextField
                select
                label="Evaluation run"
                value={selectedRunId}
                onChange={event => setSelectedRunId(event.target.value)}
                fullWidth
                size="small"
              >
                {evaluationRuns.map(run => (
                  <MenuItem key={run.id} value={String(run.id)}>
                    #{run.id} · {run.run_name} · {run.dataset_name}
                  </MenuItem>
                ))}
              </TextField>
            ) : !validationError ? (
              <Alert severity="warning">
                No evaluation runs are available. Submit an eligible attack evaluation run before verifying this technique.
              </Alert>
            ) : null}
            {evaluationRunLoading && (
              <Box sx={{ display: "flex", justifyContent: "center", py: 1 }}>
                <CircularProgress size={20} />
              </Box>
            )}
            {evaluationRun && (
              <Alert severity={evaluationIssue ? "warning" : "success"}>
                {evaluationIssue || `Run #${evaluationRun.id} meets the verification thresholds for ${tech?.id}.`}
              </Alert>
            )}
            <TextField
              label="Review reason"
              value={verificationReason}
              onChange={event => setVerificationReason(event.target.value)}
              helperText="Explain what evidence was reviewed (at least 10 characters)."
              inputProps={{ maxLength: 2000 }}
              multiline
              minRows={2}
              fullWidth
              size="small"
            />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setValidationOpen(false)} disabled={verifyingEvaluation}>Cancel</Button>
          <Button
            variant="contained"
            onClick={verifyEvaluation}
            disabled={
              !isAdmin
              || !evaluationRun
              || Boolean(evaluationIssue)
              || verificationReason.trim().length < 10
              || verifyingEvaluation
            }
          >
            {verifyingEvaluation ? "Verifying…" : "Verify evaluation"}
          </Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}
