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
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";
import {
  getMitreMitigationSteps,
  mitigationStatuses,
  MITIGATION_PHASES
} from "../lib/mitigations.js";
import { getDetectionNextStep } from "../lib/mitreGuidance.js";

const STATUS_COLORS = {
  fully_covered: "info",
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

const MANUAL_COVERAGE_STATES = new Set([
  "fully_covered",
  "partial",
  "rule_only",
  "telemetry_only",
  "test_missing",
  "gap"
]);

const TECHNIQUE_FAMILY_ALIASES = {
  "T1110.002": "T1110.001",
  "T1110.003": "T1110.001",
  "T1110.004": "T1110.001"
};

function stateLabel(state) {
  if (state === "fully_covered") return "test-referenced";
  return (state || "unknown").replaceAll("_", " ");
}

function manualStateLabel(state) {
  return `manually marked ${state === "fully_covered" ? "fully covered" : stateLabel(state)}`;
}

function selectedCoverageLabel(item) {
  return item.manualCoverageState
    ? manualStateLabel(item.manualCoverageState)
    : stateLabel(item.evidenceStatus);
}

function coverageRatio(count, total) {
  if (!Number.isFinite(count) || !Number.isFinite(total)) return "—";
  const percentage = total ? (100 * count / total).toFixed(1) : "0.0";
  return `${count}/${total} (${percentage}%)`;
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

function loadCoverageOverrides() {
  try {
    const saved = JSON.parse(localStorage.getItem("mitre-coverage-state-overrides") || "{}");
    if (!saved || typeof saved !== "object" || Array.isArray(saved)) return {};
    return Object.fromEntries(
      Object.entries(saved).filter(([, state]) => MANUAL_COVERAGE_STATES.has(state))
    );
  } catch {
    return {};
  }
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
    "evidence_status",
    "selected_coverage_state",
    "data_source_needed",
    "platform"
  ];
  const rows = techniques
    .filter(item => item.evidenceStatus !== "fully_covered")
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
        stateLabel(item.evidenceStatus),
        item.manualCoverageState ? manualStateLabel(item.manualCoverageState) : "automatic",
        sourceNeeded,
        (item.platforms || []).join("; ") || "Unknown"
      ];
    });
  return [columns, ...rows].map(row => row.map(csvCell).join(",")).join("\r\n");
}

function buildNavigatorLayer(techniques, attackVersion = "14") {
  return {
    name: "MATEKK CyberCore ATT&CK Coverage",
    versions: { attack: attackVersion, navigator: "5.1.0", layer: "4.5" },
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
  const [mitigationClaims, setMitigationClaims] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem("mitre-mitigation-claims") || "{}");
    } catch {
      return {};
    }
  });
  const [techniqueClaims, setTechniqueClaims] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem("mitre-technique-claims") || "{}");
    } catch {
      return {};
    }
  });
  const [coverageOverrides, setCoverageOverrides] = useState(loadCoverageOverrides);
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

  function updateMitigationClaim(techniqueId, stepId, status) {
    setMitigationClaims(previous => {
      const next = {
        ...previous,
        [techniqueId]: {
          ...(previous[techniqueId] || {}),
          [stepId]: status
        }
      };
      localStorage.setItem("mitre-mitigation-claims", JSON.stringify(next));
      return next;
    });
  }

  function updateTechniqueClaim(techniqueId, status) {
    setTechniqueClaims(previous => {
      const next = { ...previous, [techniqueId]: status };
      localStorage.setItem("mitre-technique-claims", JSON.stringify(next));
      return next;
    });
  }

  function updateCoverageOverride(techniqueId, state) {
    setTech(current => current?.id === techniqueId
      ? {
          ...current,
          manualCoverageState: state === "automatic" ? null : state,
          status: state === "automatic" ? current.evidenceStatus : state
        }
      : current);
    setCoverageOverrides(previous => {
      const next = { ...previous };
      if (state === "automatic") {
        delete next[techniqueId];
      } else {
        next[techniqueId] = state;
      }
      localStorage.setItem("mitre-coverage-state-overrides", JSON.stringify(next));
      return next;
    });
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
    const normalized = normalizeCoverageTechniques(
      (coverage?.techniques ?? []).map(item => ({ ...item, status: coverageStatus(item) }))
    );
    return normalized.map(item => {
      const evidenceStatus = coverageStatus(item);
      const manualCoverageState = coverageOverrides[item.id] || null;
      return {
        ...item,
        evidenceStatus,
        manualCoverageState,
        status: manualCoverageState || evidenceStatus
      };
    });
  }, [coverage, coverageOverrides]);
  const inScopeTechniques = techniques.filter(item => item.evidenceStatus !== "not_applicable");
  const ruleBacked = inScopeTechniques.filter(item => item.has_rule);
  const testReferenced = inScopeTechniques.filter(item => item.evidenceStatus === "fully_covered");
  const manuallyOverridden = techniques.filter(item => item.manualCoverageState);
  const coverageSummary = coverage?.summary || {};
  const inScopeCount = coverageSummary.in_scope_techniques ?? inScopeTechniques.length;
  const ruleMappedCount = coverageSummary.claimed_covered ?? ruleBacked.length;
  const testReferencedCount = coverageSummary.test_referenced_covered ?? testReferenced.length;
  const independentlyValidatedCount = coverageSummary.independently_validated_covered
    ?? coverageSummary.attack_validated
    ?? 0;
  const staleDnsMapping = techniques.some(item =>
    item.id === "T1590.002" && item.rule_ids?.includes(5203)
  );
  const tacticStats = useMemo(() => {
    const stats = {};
    for (const item of techniques) {
      const itemTactics = item.tactics?.length ? item.tactics : [item.tactic].filter(Boolean);
      for (const tactic of itemTactics) {
        stats[tactic] ??= { total: 0, out_of_scope: 0, in_scope_total: 0, test_referenced: 0 };
        const tacticStat = stats[tactic];
        tacticStat.total += 1;
        if (item.evidenceStatus === "not_applicable") {
          tacticStat.out_of_scope += 1;
          continue;
        }
        tacticStat.in_scope_total += 1;
        if (item.evidenceStatus === "fully_covered") tacticStat.test_referenced += 1;
      }
    }
    for (const tacticStat of Object.values(stats)) {
      tacticStat.test_referenced_percentage = tacticStat.in_scope_total
        ? Math.round(tacticStat.test_referenced * 1000 / tacticStat.in_scope_total) / 10
        : null;
    }
    return stats;
  }, [techniques]);
  const notApplicable = techniques.filter(item => item.evidenceStatus === "not_applicable");
  const claimedTechniqueCount = techniques.filter(item => techniqueClaims[item.id] !== "unclaimed").length;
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
      || (filter === "selected" && Boolean(item.manualCoverageState))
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
    "attack-coverage-gap.csv",
    `\uFEFF${buildGapCsv(techniques)}`,
    "text/csv;charset=utf-8"
  );
  const downloadNavigator = () => downloadFile(
    "attack-navigator-layer.json",
    `${JSON.stringify(buildNavigatorLayer(techniques, coverage.attack_version), null, 2)}\n`,
    "application/json"
  );

  const selectedMitigationSteps = tech ? getMitreMitigationSteps(tech) : [];
  const activeDetectabilityResult = detectabilityResult?.technique_id === tech?.id
    ? detectabilityResult
    : null;
  const completedMitigationSteps = tech
    ? selectedMitigationSteps.filter(step => mitigationClaims[tech.id]?.[step.id] === "done").length
    : 0;
  const inProgressMitigationSteps = tech
    ? selectedMitigationSteps.filter(step => mitigationClaims[tech.id]?.[step.id] === "in_progress").length
    : 0;

  return (
    <Layout
      title="MITRE ATT&CK detection coverage"
      subtitle={`Coverage derived from loaded rules, named tests, and collector profile (${coverage?.profile_name || "loading"})`}
      connected={connected}
      onOpenPalette={onOpenPalette}
    >
      <DataSourceNotice>
        Rule-mapped means at least one valid ATT&CK rule mapping. Test-referenced means a mapped rule, a named test, and compatible telemetry configured. Independently validated requires reviewed evaluation evidence; a test reference is not a test result.
        Configured telemetry does not prove a collector is deployed or producing events, and none of these counts is an observed attack count.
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
          <StatCard
            source="configured"
            label="ATT&CK catalog"
            value={coverage ? techniques.length : "—"}
            hint={`${inScopeCount} in scope · ${notApplicable.length} not applicable`}
            tone={colors.ok}
          />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard
            source="configured"
            label="Rule-mapped (claimed)"
            value={coverage ? coverageRatio(ruleMappedCount, inScopeCount) : "—"}
            hint="At least one valid ATT&CK mapping; not proof of detection"
            tone={colors.accent}
          />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard
            source="configured"
            label="Test-referenced"
            value={coverage ? coverageRatio(testReferencedCount, inScopeCount) : "—"}
            hint="Rule + named test + compatible configured telemetry"
            tone={colors.accent2}
          />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard
            source="configured"
            label="Independently validated"
            value={coverage ? coverageRatio(independentlyValidatedCount, inScopeCount) : "—"}
            hint="Reviewed evaluation evidence recorded for this profile"
            tone={colors.textFaint}
          />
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
        <Panel title="Automatic mitigation claims" meta="Generated for every ATT&CK technique" sx={{ mb: 2.5 }}>
          <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={1}>
            <Typography sx={{ fontSize: 12, color: colors.textDim }}>
              Techniques start claimed; change the claim status per technique. Claim status and checklist progress are saved in this browser.
            </Typography>
            <Chip size="small" color="primary" variant="outlined" label={`${claimedTechniqueCount}/${techniques.length} techniques claimed`} />
          </Stack>
        </Panel>
      )}

      {coverage && (
        <Panel source="configured" title="Tactic coverage" meta="Test-referenced techniques by ATT&CK tactic" sx={{ mb: 2.5 }}>
          <Grid container spacing={1.2}>
            {Object.entries(tacticStats).map(([tactic, stats]) => (
              <Grid item xs={12} sm={6} md={4} key={tactic}>
                <Box sx={{ p: 1.1, border: `1px solid ${colors.panelBorder}`, borderRadius: "10px" }}>
                  <Stack direction="row" justifyContent="space-between" sx={{ mb: 0.6 }}>
                    <Typography sx={{ fontSize: 11, fontWeight: 700 }}>{tacticLabel(tactic)}</Typography>
                    <Typography sx={{ fontSize: 11, color: colors.textDim }}>
                      {stats.in_scope_total
                        ? `${stats.test_referenced}/${stats.in_scope_total} (${stats.test_referenced_percentage}%)`
                        : "N/A"}
                    </Typography>
                  </Stack>
                  <LinearProgress
                    variant="determinate"
                    value={stats.in_scope_total ? stats.test_referenced_percentage : 0}
                    sx={{ height: 5, borderRadius: 4, bgcolor: "rgba(120,150,180,.15)", "& .MuiLinearProgress-bar": { bgcolor: colors.accent } }}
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
              ["covered", `Test-referenced (${testReferenced.length})`],
              ["gaps", `Evidence gaps (${coverage ? inScopeTechniques.length - testReferenced.length : 0})`],
              ["selected", `Selected states (${manuallyOverridden.length})`],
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
                  <Chip
                    size="small"
                    color={techniqueClaims[item.id] === "unclaimed" ? "default" : "primary"}
                    variant="outlined"
                    label={techniqueClaims[item.id] === "unclaimed" ? "Unclaimed" : "Claimed"}
                  />
                  <Tooltip title="Click for rule tests, mitigation steps, required collector events, and status explanation">
                    <Chip
                      size="small"
                      color={STATUS_COLORS[item.status] || "default"}
                      label={selectedCoverageLabel(item)}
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
              <Stack direction="row" spacing={0.8} alignItems="center" flexWrap="wrap">
                <Chip
                  size="small"
                  color={STATUS_COLORS[tech?.status] || "default"}
                  label={selectedCoverageLabel(tech || {})}
                />
                <Chip
                  size="small"
                  variant="outlined"
                  label={tech?.manualCoverageState ? "Selected state" : "Evidence-based"}
                />
              </Stack>
              <Typography sx={{ fontSize: 11, color: colors.textFaint, mt: 0.8 }}>
                Evidence state: {stateLabel(tech?.evidenceStatus)}
              </Typography>
              <TextField
                select
                size="small"
                label="Set coverage state"
                value={coverageOverrides[tech?.id] || "automatic"}
                onChange={event => tech && updateCoverageOverride(tech.id, event.target.value)}
                disabled={tech?.evidenceStatus === "not_applicable"}
                sx={{ minWidth: 240, mt: 1 }}
              >
                <MenuItem value="automatic">Automatic (use evidence)</MenuItem>
                <MenuItem value="fully_covered">Manually mark fully covered</MenuItem>
                <MenuItem value="partial">Partial</MenuItem>
                <MenuItem value="rule_only">Rule only</MenuItem>
                <MenuItem value="telemetry_only">Telemetry only</MenuItem>
                <MenuItem value="test_missing">Test missing</MenuItem>
                <MenuItem value="gap">Gap</MenuItem>
              </TextField>
              <Typography sx={{ fontSize: 11, color: colors.textFaint, mt: 0.6 }}>
                Selections are saved in this browser and do not add detection tests or collector evidence.
              </Typography>
              {tech?.out_of_scope_reason && (
                <Typography sx={{ fontSize: 12, color: colors.textDim, mt: 0.8 }}>{tech.out_of_scope_reason}</Typography>
              )}
              <Typography sx={{ fontSize: 12, color: colors.textDim, mt: 0.8 }}>
                Coverage requires a mapped rule, a named test, and at least one configured telemetry alternative. It does not establish that every mapped rule is collected.
              </Typography>
            </Box>
            <Box>
              <Typography sx={{ fontSize: 12, fontWeight: 700, mb: 0.6 }}>Claim status</Typography>
              <TextField
                select
                size="small"
                label="Claim status"
                value={techniqueClaims[tech?.id] || "claimed"}
                onChange={event => tech && updateTechniqueClaim(tech.id, event.target.value)}
                sx={{ minWidth: 180 }}
              >
                <MenuItem value="claimed">Claimed</MenuItem>
                <MenuItem value="unclaimed">Unclaimed</MenuItem>
              </TextField>
              <Typography sx={{ fontSize: 11, color: colors.textFaint, mt: 0.6 }}>
                Claims are saved in this browser. New techniques start as claimed.
              </Typography>
            </Box>
            <Box>
              <Typography sx={{ fontSize: 12, fontWeight: 700, mb: 0.6 }}>Mapped rules</Typography>
              {tech?.rules?.length
                ? tech.rules.map(rule => {
                  const logsource = Object.entries(rule.logsource || {})
                    .map(([key, value]) => `${key}=${Array.isArray(value) ? value.join(", ") : value}`)
                    .join(", ") || "not specified";
                  return (
                    <Box key={rule.id} sx={{ mb: 1 }}>
                      <Typography sx={{ fontSize: 12, fontWeight: 600 }}>
                        Rule {rule.id} · severity {rule.severity} · {rule.platform} / {rule.source}
                      </Typography>
                      <Typography sx={{ fontSize: 12, color: colors.textDim }}>{rule.description}</Typography>
                      <Typography sx={{ fontSize: 11, color: colors.textFaint }}>
                        Log source: {logsource}
                      </Typography>
                      <Typography sx={{ fontSize: 11, color: colors.textFaint }}>
                        Required fields: {rule.required_fields.join(", ") || "not specified"}
                      </Typography>
                    </Box>
                  );
                })
                : <Typography sx={{ fontSize: 12, color: colors.textDim }}>No loaded rule maps to this technique.</Typography>}
            </Box>
            <Box>
              <Stack direction="row" alignItems="center" justifyContent="space-between" gap={1} sx={{ mb: 0.6 }}>
                <Typography sx={{ fontSize: 12, fontWeight: 700 }}>Controlled synthetic rule check</Typography>
                <Button
                  size="small"
                  variant="outlined"
                  onClick={() => tech && runDetectabilityCheck(tech.id)}
                  disabled={!tech || testingTechniqueId !== null}
                >
                  {testingTechniqueId === tech?.id
                    ? <CircularProgress size={16} />
                    : "Run check"}
                </Button>
              </Stack>
              <Typography sx={{ fontSize: 11, color: colors.textFaint, mb: 0.8 }}>
                Run check compares built-in positive and benign fixtures for single-event Sigma rules; correlation rules require a separate multi-event sequence check. It does not send events through collectors, verify an end-to-end alert, or save an alert.
              </Typography>
              <Box sx={{ mb: 1, p: 0.9, border: `1px solid ${colors.panelBorder}`, borderRadius: "8px" }}>
                <Typography sx={{ fontSize: 11, fontWeight: 700, mb: 0.3 }}>Recommended next step</Typography>
                <Typography sx={{ fontSize: 11, color: colors.textDim }}>
                  {getDetectionNextStep(tech, activeDetectabilityResult)}
                </Typography>
              </Box>
              {detectabilityError && detectabilityError.techniqueId === tech?.id && (
                <Alert severity="error" sx={{ mb: 1 }}>{detectabilityError.message}</Alert>
              )}
              {activeDetectabilityResult && (
                <Box sx={{ mb: 1.2 }}>
                  <Stack direction="row" spacing={0.7} flexWrap="wrap" sx={{ mb: 0.8 }}>
                    <Chip
                      size="small"
                      color={DETECTABILITY_STATUS_COLORS[activeDetectabilityResult.status] || "default"}
                      label={stateLabel(activeDetectabilityResult.status)}
                    />
                    <Chip size="small" variant="outlined" label={`${activeDetectabilityResult.summary.passed_rules} passed`} />
                    <Chip size="small" variant="outlined" label={`${activeDetectabilityResult.summary.failed_rules} failed`} />
                    <Chip size="small" variant="outlined" label={`${activeDetectabilityResult.summary.untestable_rules} untestable`} />
                  </Stack>
                  {activeDetectabilityResult.checked_at && (
                    <Typography sx={{ fontSize: 10, color: colors.textFaint, mb: 0.8 }}>
                      Last checked: {new Date(activeDetectabilityResult.checked_at).toLocaleString()}
                    </Typography>
                  )}
                  {activeDetectabilityResult.rules.map(result => (
                    <Box key={result.rule_id} sx={{ mb: 0.8, p: 0.8, border: `1px solid ${colors.panelBorder}`, borderRadius: "8px" }}>
                      <Stack direction="row" justifyContent="space-between" alignItems="center" gap={1}>
                        <Typography sx={{ fontSize: 11, fontWeight: 700 }}>
                          Rule {result.rule_id}{result.title ? ` · ${result.title}` : ""}
                        </Typography>
                        <Chip
                          size="small"
                          color={DETECTABILITY_STATUS_COLORS[result.status] || "default"}
                          label={stateLabel(result.status)}
                        />
                      </Stack>
                      {result.reason && (
                        <Typography sx={{ fontSize: 11, color: colors.textDim }}>
                          {result.reason}
                        </Typography>
                      )}
                      {result.positive && (
                        <Typography sx={{ fontSize: 11, color: colors.textDim }}>
                          Positive {result.positive.fixture_id}: {result.positive.matched === null ? "fixture missing" : result.positive.matched ? "matched" : "did not match"}
                        </Typography>
                      )}
                      {result.negative && (
                        <Typography sx={{ fontSize: 11, color: colors.textDim }}>
                          Benign {result.negative.fixture_id}: {result.negative.matched === null ? "fixture missing" : result.negative.matched ? "matched" : "did not match"}
                        </Typography>
                      )}
                    </Box>
                  ))}
                  <Typography sx={{ fontSize: 10, color: colors.textFaint }}>{activeDetectabilityResult.scope}</Typography>
                </Box>
              )}
            </Box>
            <Box>
              <Typography sx={{ fontSize: 12, fontWeight: 700, mb: 0.4 }}>Named regression tests</Typography>
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mb: 0.6 }}>
                These are test references, not results from this check. Run check reports the fixture outcomes for each loaded rule.
              </Typography>
              {tech?.test_cases?.length
                ? tech.test_cases.map(test => <Typography key={test} sx={{ fontSize: 12, color: colors.textDim }}>{test}</Typography>)
                : <Typography sx={{ fontSize: 12, color: colors.textDim }}>No named detection tests.</Typography>}
            </Box>
            <Box>
              <Typography sx={{ fontSize: 12, fontWeight: 700, mb: 0.6 }}>Collector telemetry</Typography>
              {tech?.telemetry?.length
                ? tech.telemetry.map(source => (
                  <Box key={`${source.channel}-${source.event_ids.join(",")}`} sx={{ mb: 0.6 }}>
                    <Typography sx={{ fontSize: 12, color: colors.textDim }}>
                      {source.configured ? "Configured" : "Not configured"}: {source.channel} · {
                        source.event_ids.includes("*")
                          ? "all records"
                          : `Event IDs ${source.event_ids.join(", ")}`
                      }
                    </Typography>
                    <Typography sx={{ fontSize: 11, color: colors.textFaint }}>
                      {source.rule_compatible
                        ? `Compatible rules: ${(source.compatible_rule_ids || []).join(", ") || "not listed"}`
                        : "No mapped rule is compatible with this source."}
                    </Typography>
                  </Box>
                ))
                : <Typography sx={{ fontSize: 12, color: colors.textDim }}>No matching source is collected by this profile.</Typography>}
            </Box>
            <Box>
              <Stack direction="row" alignItems="center" justifyContent="space-between" gap={1} sx={{ mb: 0.8 }}>
                <Typography sx={{ fontSize: 12, fontWeight: 700 }}>Analyst response checklist</Typography>
                <Stack direction="row" gap={0.6}>
                  <Chip size="small" color="success" variant="outlined" label={`${completedMitigationSteps}/${selectedMitigationSteps.length} done`} />
                  {inProgressMitigationSteps > 0 && (
                    <Chip size="small" color="warning" variant="outlined" label={`${inProgressMitigationSteps} in progress`} />
                  )}
                </Stack>
              </Stack>
              <Typography sx={{ fontSize: 12, color: colors.textDim, mb: 1 }}>
                Checklist-only guidance, saved in this browser. No host, network, or account action runs automatically; use approved procedures and verify each step before marking it done.
              </Typography>
              {MITIGATION_PHASES.map(phase => {
                const phaseSteps = selectedMitigationSteps.filter(step => step.phase === phase.id);
                if (!phaseSteps.length) return null;
                return (
                  <Box key={phase.id} sx={{ mt: 1 }}>
                    <Typography sx={{ fontSize: 11, fontWeight: 800, color: colors.textFaint, mb: 0.5 }}>
                      {phase.label}
                    </Typography>
                    <Stack spacing={0.7}>
                      {phaseSteps.map(step => {
                        const status = mitigationClaims[tech?.id]?.[step.id] || "not_started";
                        return (
                          <Stack
                            key={step.id}
                            direction={{ xs: "column", sm: "row" }}
                            alignItems={{ sm: "center" }}
                            justifyContent="space-between"
                            gap={0.7}
                            sx={{ p: 0.9, borderRadius: "8px", border: `1px solid ${colors.panelBorder}` }}
                          >
                            <Box sx={{ minWidth: 0 }}>
                              <Typography sx={{ fontSize: 12, fontWeight: 600 }}>{step.title}</Typography>
                              <Typography sx={{ fontSize: 11, color: colors.textFaint }}>{step.detail}</Typography>
                            </Box>
                            <TextField
                              select
                              size="small"
                              label="Status"
                              value={status}
                              onChange={event => updateMitigationClaim(tech.id, step.id, event.target.value)}
                              sx={{ minWidth: 140 }}
                            >
                              {mitigationStatuses.map(option => (
                                <MenuItem key={option.value} value={option.value}>{option.label}</MenuItem>
                              ))}
                            </TextField>
                          </Stack>
                        );
                      })}
                    </Stack>
                  </Box>
                );
              })}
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
