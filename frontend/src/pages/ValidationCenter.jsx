import { useCallback, useEffect, useMemo, useState } from "react";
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
  Divider,
  Grid,
  MenuItem,
  Paper,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Tooltip,
  Typography
} from "@mui/material";
import { useSearchParams } from "react-router-dom";
import AddIcon from "@mui/icons-material/AddRounded";
import NetworkCheckIcon from "@mui/icons-material/NetworkCheckRounded";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import VerifiedIcon from "@mui/icons-material/VerifiedOutlined";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import StatCard from "../components/StatCard.jsx";
import { api } from "../api/client.js";
import { getIdentity } from "../auth/keycloak.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";
import { COVERAGE_LABEL, coverageFigure } from "../lib/coverage.js";

const DATASET_KINDS = [
  { value: "atomic_lab", label: "Isolated lab evaluation" },
  { value: "public_labeled", label: "Public labeled dataset" },
  { value: "mixed_labeled", label: "Mixed labeled dataset" },
  { value: "benign_baseline", label: "Benign baseline only" },
  { value: "synthetic_fixture", label: "Made-up sample data" },
  { value: "other", label: "Other (not eligible for verification)" }
];

const VERIFIABLE_DATASET_KINDS = new Set([
  "atomic_lab",
  "public_labeled",
  "mixed_labeled"
]);

const EMPTY_RUN_FORM = {
  run_name: "",
  dataset_name: "",
  dataset_kind: "atomic_lab",
  positive_test_ids: "",
  negative_test_ids: "",
  report: ""
};

const EMPTY_VERIFY_FORM = {
  technique_ids: "",
  minimum_precision: "0.9",
  minimum_recall: "0.8",
  minimum_samples: "10",
  reason: ""
};

function splitIdentifiers(value) {
  return [...new Set(value.split(/[\n,;]+/).map(item => item.trim()).filter(Boolean))];
}

function percentage(value) {
  return typeof value === "number" && Number.isFinite(value)
    ? `${(value * 100).toFixed(1)}%`
    : "—";
}

function count(value) {
  return typeof value === "number" && Number.isFinite(value)
    ? value.toLocaleString()
    : "—";
}

function seconds(value) {
  return typeof value === "number" && Number.isFinite(value)
    ? `${value.toFixed(2)} s`
    : "—";
}

function dateTime(value) {
  if (!value) return "Unknown date";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Unknown date" : date.toLocaleString();
}

function datasetKindLabel(value) {
  return DATASET_KINDS.find(item => item.value === value)?.label || value || "Unknown";
}

function MetricTable({ title, rows, type }) {
  const isTechnique = type === "technique";
  const fields = isTechnique
    ? ["attempted", "detected", "true_positives", "false_positives", "false_negatives"]
    : ["attack_events", "true_positives", "false_positives", "false_negatives"];

  return (
    <Panel source="live" title={title} meta={`${rows.length.toLocaleString()} entries`}>
      {!rows.length ? (
        <Typography sx={{ fontSize: 12, color: colors.textFaint }}>
          This report contains no {isTechnique ? "per-technique" : "per-rule"} metrics.
        </Typography>
      ) : (
        <TableContainer sx={{ maxHeight: 420 }}>
          <Table size="small" stickyHeader>
            <TableHead>
              <TableRow>
                <TableCell>{isTechnique ? "ATT&CK technique" : "Rule ID"}</TableCell>
                {fields.map(field => <TableCell key={field} align="right">{field.replaceAll("_", " ")}</TableCell>)}
                <TableCell align="right">Precision</TableCell>
                <TableCell align="right">Recall</TableCell>
                <TableCell>Sample status</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.map(([id, metrics]) => (
                <TableRow key={id} hover>
                  <TableCell sx={{ fontWeight: 700 }}>{id}</TableCell>
                  {fields.map(field => <TableCell key={field} align="right">{count(metrics?.[field])}</TableCell>)}
                  <TableCell align="right">{percentage(metrics?.precision)}</TableCell>
                  <TableCell align="right">{percentage(metrics?.recall)}</TableCell>
                  <TableCell>
                    <Chip
                      size="small"
                      color={metrics?.sample_thresholds_met ? "success" : "default"}
                      label={metrics?.sample_thresholds_met ? "minimum met" : "insufficient / unknown"}
                    />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      )}
    </Panel>
  );
}

export default function ValidationCenter({ onOpenPalette }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const requestedRunId = searchParams.get("run");
  const validRequestedRunId = /^[1-9]\d*$/.test(requestedRunId || "")
    ? requestedRunId
    : "";
  const { connected } = useLiveConnection();
  const isAdmin = getIdentity().roles.some(role => role.toLowerCase() === "admin");
  const [runs, setRuns] = useState([]);
  const [coverage, setCoverage] = useState(null);
  const [matrix, setMatrix] = useState(null);
  const [selectedRunId, setSelectedRunId] = useState("");
  const [selectedRun, setSelectedRun] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [runLoading, setRunLoading] = useState(false);
  const [pageError, setPageError] = useState("");
  const [detailError, setDetailError] = useState("");
  const [notice, setNotice] = useState("");
  const [runDialogOpen, setRunDialogOpen] = useState(false);
  const [runForm, setRunForm] = useState(EMPTY_RUN_FORM);
  const [runError, setRunError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [verifyDialogOpen, setVerifyDialogOpen] = useState(false);
  const [verifyForm, setVerifyForm] = useState(EMPTY_VERIFY_FORM);
  const [verifyError, setVerifyError] = useState("");
  const [verifying, setVerifying] = useState(false);
  const [pipelineCheck, setPipelineCheck] = useState(null);
  const [pipelineCheckError, setPipelineCheckError] = useState("");
  const [checkingPipeline, setCheckingPipeline] = useState(false);

  const refresh = useCallback(async () => {
    setRefreshing(true);
    const [runsResult, coverageResult, matrixResult] = await Promise.allSettled([
      api.detectionEvaluations(50),
      api.detectionCoverage(),
      api.mitreMatrix()
    ]);

    const failures = [];
    if (runsResult.status === "fulfilled") {
      const nextRuns = Array.isArray(runsResult.value) ? runsResult.value : [];
      setRuns(nextRuns);
      setSelectedRunId(current => {
        if (validRequestedRunId) return validRequestedRunId;
        if (nextRuns.some(run => String(run.id) === current)) return current;
        return nextRuns[0] ? String(nextRuns[0].id) : "";
      });
    } else {
      failures.push("Evaluation runs could not be loaded.");
    }

    if (coverageResult.status === "fulfilled") {
      setCoverage(coverageResult.value);
    } else {
      failures.push("ATT&CK evidence could not be loaded.");
    }

    if (matrixResult.status === "fulfilled") {
      setMatrix(matrixResult.value);
    } else {
      failures.push("The number of covered techniques could not be loaded.");
    }

    setPageError(failures.join(" "));
    setLoading(false);
    setRefreshing(false);
  }, [validRequestedRunId]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  useEffect(() => {
    if (!selectedRunId) {
      setSelectedRun(null);
      setDetailError("");
      return undefined;
    }
    let active = true;
    setRunLoading(true);
    setDetailError("");
    api.detectionEvaluation(selectedRunId)
      .then(result => {
        if (active) {
          setSelectedRun(result);
          setRuns(current => (
            current.some(run => String(run.id) === String(result.id))
              ? current
              : [result, ...current]
          ));
        }
      })
      .catch(() => {
        if (active) {
          setSelectedRun(null);
          setDetailError("Evaluation details could not be loaded.");
        }
      })
      .finally(() => {
        if (active) setRunLoading(false);
      });
    return () => { active = false; };
  }, [selectedRunId]);

  function selectRun(runId) {
    const selected = String(runId);
    setSelectedRunId(selected);
    const nextParams = new URLSearchParams(searchParams);
    nextParams.set("run", selected);
    setSearchParams(nextParams, { replace: true });
  }

  const report = selectedRun?.report || {};
  const summary = coverage?.summary || {};
  const figure = coverageFigure(matrix);
  const verifiedTechniques = useMemo(
    () => (coverage?.techniques || []).filter(item => item.attack_validated),
    [coverage]
  );
  const unverifiedWithEvidence = useMemo(
    () => (coverage?.techniques || [])
      .filter(item => item.has_rule && item.has_tests && item.has_telemetry && !item.attack_validated),
    [coverage]
  );
  const perTechnique = useMemo(
    () => Object.entries(report.per_technique || {}).sort(([left], [right]) => left.localeCompare(right)),
    [report]
  );
  const perRule = useMemo(
    () => Object.entries(report.per_rule || {}).sort(([left], [right]) => left.localeCompare(right)),
    [report]
  );

  const reportHasSynthetic = report.synthetic_records_included === true
    || selectedRun?.dataset_kind === "synthetic_fixture";
  const canVerifyRun = Boolean(
    isAdmin
    && selectedRun
    && VERIFIABLE_DATASET_KINDS.has(selectedRun.dataset_kind)
    && report.validation_status === "metrics_available"
    && !reportHasSynthetic
  );

  async function submitRun(event) {
    event.preventDefault();
    setRunError("");
    let parsedReport;
    try {
      if (new Blob([runForm.report]).size > 1_000_000) {
        throw new Error("The report cannot exceed 1 MB.");
      }
      parsedReport = JSON.parse(runForm.report);
      if (!parsedReport || typeof parsedReport !== "object" || Array.isArray(parsedReport)) {
        throw new Error("The report must be a JSON object.");
      }
    } catch (error) {
      setRunError(error instanceof SyntaxError ? "Enter a valid JSON evaluation report." : error.message);
      return;
    }

    const positiveIds = splitIdentifiers(runForm.positive_test_ids);
    const negativeIds = splitIdentifiers(runForm.negative_test_ids);
    if (!positiveIds.length || !negativeIds.length) {
      setRunError("At least one positive and one benign test identifier are required.");
      return;
    }

    setSubmitting(true);
    try {
      const created = await api.submitDetectionEvaluation({
        run_name: runForm.run_name,
        dataset_name: runForm.dataset_name,
        dataset_kind: runForm.dataset_kind,
        report: parsedReport,
        positive_test_ids: positiveIds,
        negative_test_ids: negativeIds
      });
      setRunDialogOpen(false);
      setRunForm(EMPTY_RUN_FORM);
      setNotice(`Evaluation “${created.run_name}” was recorded.`);
      setSelectedRunId(String(created.id));
      await refresh();
    } catch (error) {
      setRunError(error.message || "Evaluation could not be recorded.");
    } finally {
      setSubmitting(false);
    }
  }

  async function verifyRun(event) {
    event.preventDefault();
    setVerifyError("");
    const techniqueIds = splitIdentifiers(verifyForm.technique_ids);
    if (!techniqueIds.length) {
      setVerifyError("Enter at least one ATT&CK technique ID from this report.");
      return;
    }
    setVerifying(true);
    try {
      const updated = await api.verifyDetectionEvaluation(selectedRun.id, {
        technique_ids: techniqueIds,
        minimum_precision: Number(verifyForm.minimum_precision),
        minimum_recall: Number(verifyForm.minimum_recall),
        minimum_samples: Number(verifyForm.minimum_samples),
        reason: verifyForm.reason
      });
      setSelectedRun(updated);
      setVerifyDialogOpen(false);
      setNotice(`Reviewer verification recorded for ${updated.verified_techniques.length} technique(s).`);
      await refresh();
    } catch (error) {
      setVerifyError(error.message || "Evaluation could not be verified.");
    } finally {
      setVerifying(false);
    }
  }

  function openVerification() {
    setVerifyError("");
    setVerifyForm(EMPTY_VERIFY_FORM);
    setVerifyDialogOpen(true);
  }

  async function runPipelineCheck() {
    setCheckingPipeline(true);
    setPipelineCheck(null);
    setPipelineCheckError("");
    try {
      setPipelineCheck(await api.runDetectionPipelineValidation());
    } catch (error) {
      setPipelineCheckError(error.message || "The live pipeline check could not be started.");
    } finally {
      setCheckingPipeline(false);
    }
  }

  return (
    <Layout
      title="Detection Validation"
      subtitle="Check how well your rules detect known attack samples"
      connected={connected}
      onOpenPalette={onOpenPalette}
      topRight={(
        <Stack direction="row" gap={1}>
          <Button
            size="small"
            onClick={() => { setNotice(""); refresh(); }}
            disabled={refreshing}
            startIcon={refreshing ? <CircularProgress size={14} /> : <RefreshIcon />}
          >
            Refresh
          </Button>
          <Button size="small" variant="contained" onClick={() => { setRunError(""); setRunDialogOpen(true); }} startIcon={<AddIcon />}>
            Record evaluation
          </Button>
        </Stack>
      )}
    >
      <Stack gap={2}>
        {pageError && <Alert severity="warning">{pageError}</Alert>}
        {notice && <Alert severity="success" onClose={() => setNotice("")}>{notice}</Alert>}
        <Alert severity="info">
          “Techniques covered” counts rules that are on. Tests and reviewed evaluations show how well those rules work.
          Results describe only the data they were run on.
          Made-up samples cannot be used to verify ATT&amp;CK techniques.
        </Alert>

        <Panel source="live" title="Check the path from log collection to alert" meta="Sends one marked test event">
          <Stack gap={1.25}>
            <Alert severity="warning" sx={{ py: 0.15 }}>
              Sends a marked test event through the log collector and checks for the resulting alert.
              It uses reserved example addresses, sends nothing outside your network, and does not show how well real attacks are detected.
            </Alert>
            <Box>
              <Button
                variant="contained"
                size="small"
                disabled={checkingPipeline}
                onClick={runPipelineCheck}
                startIcon={checkingPipeline ? <CircularProgress size={15} color="inherit" /> : <NetworkCheckIcon />}
              >
                {checkingPipeline ? "Checking collector to alert path…" : "Run end-to-end check"}
              </Button>
            </Box>
            {pipelineCheckError && <Alert severity="error">{pipelineCheckError}</Alert>}
            {pipelineCheck && (
              <Box sx={{ p: 1.4, border: `1px solid ${colors.panelBorder}`, borderRadius: "10px", bgcolor: colors.bgSoft }}>
                <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" gap={0.75} alignItems={{ sm: "center" }}>
                  <Typography sx={{ fontSize: 12, fontWeight: 700 }}>
                    {pipelineCheck.status === "passed" ? "Pipeline check passed" : "Pipeline check needs attention"}
                  </Typography>
                  <Chip size="small" color="warning" label="Test event" />
                </Stack>
                <Stack gap={0.75} sx={{ mt: 1.15 }}>
                  {(pipelineCheck.steps || []).map(step => (
                    <Stack key={step.name} direction="row" gap={0.8} alignItems="flex-start">
                      <Chip
                        size="small"
                        color={step.status === "passed" ? "success" : step.status === "failed" ? "error" : "default"}
                        label={step.status}
                        sx={{ minWidth: 68, textTransform: "capitalize" }}
                      />
                      <Typography sx={{ fontSize: 11.5, color: colors.textDim, pt: 0.25 }}>
                        <Box component="span" sx={{ color: colors.text, fontWeight: 700 }}>{step.name}: </Box>{step.detail}
                      </Typography>
                    </Stack>
                  ))}
                </Stack>
                {pipelineCheck.alert && (
                  <Typography sx={{ mt: 1.1, fontSize: 11, color: colors.textFaint }}>
                    Alert #{pipelineCheck.alert.id} · {pipelineCheck.alert.hostname} · {pipelineCheck.alert.mitre_technique || pipelineCheck.technique_id}
                    {" · "}{pipelineCheck.alert.source_ip || "source IP missing"} → {pipelineCheck.alert.target_ip || "destination IP missing"}
                  </Typography>
                )}
                <Typography sx={{ mt: 0.8, fontSize: 10.5, color: colors.textFaint }}>
                  Run {pipelineCheck.id} · {dateTime(pipelineCheck.checked_at)} · {pipelineCheck.note}
                </Typography>
              </Box>
            )}
          </Stack>
        </Panel>

        <Grid container spacing={1.5}>
          <Grid item xs={6} md={3}>
            <Box role="group" aria-label={COVERAGE_LABEL} sx={{ height: "100%" }}>
              <StatCard source={figure || loading ? "live" : "unavailable"} label={COVERAGE_LABEL} value={figure?.value ?? "—"} hint={figure?.environment ?? "Could not be loaded"} loading={loading} />
            </Box>
          </Grid>
          <Grid item xs={6} md={3}>
            <StatCard source="live" label="Techniques with tests" value={count(summary.test_referenced_covered)} hint="Named tests and log sources set up" tone={colors.accent2} loading={loading} />
          </Grid>
          <Grid item xs={6} md={3}>
            <StatCard source="live" label="Independently verified" value={count(summary.independently_validated_covered)} hint="Admin-reviewed evaluation runs" tone={colors.ok} loading={loading} />
          </Grid>
          <Grid item xs={6} md={3}>
            <StatCard source="live" label="Recorded evaluations" value={count(runs.length)} hint="Most recent 50 runs" loading={loading} />
          </Grid>
        </Grid>

        <Grid container spacing={1.5} alignItems="stretch">
          <Grid item xs={12} lg={4}>
            <Panel source="live" title="Evaluation runs" meta={`${runs.length} loaded`}>
              {loading && !runs.length ? (
                <Stack direction="row" gap={1} alignItems="center"><CircularProgress size={18} /><Typography sx={{ fontSize: 12 }}>Loading evaluation runs…</Typography></Stack>
              ) : runs.length ? (
                <Stack gap={1} sx={{ maxHeight: 640, overflow: "auto", pr: 0.5 }}>
                  {runs.map(run => (
                    <Paper
                      key={run.id}
                      component="button"
                      type="button"
                      onClick={() => selectRun(run.id)}
                      aria-pressed={String(run.id) === selectedRunId}
                      sx={{
                        width: "100%",
                        textAlign: "left",
                        cursor: "pointer",
                        p: 1.4,
                        bgcolor: String(run.id) === selectedRunId ? "rgba(var(--accent-rgb),0.08)" : colors.bgSoft,
                        borderColor: String(run.id) === selectedRunId ? colors.accent : colors.panelBorder
                      }}
                    >
                      <Stack direction="row" justifyContent="space-between" gap={1} alignItems="flex-start">
                        <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{run.run_name}</Typography>
                        {run.verified_techniques?.length > 0 && (
                          <Chip size="small" color="success" icon={<VerifiedIcon />} label={`${run.verified_techniques.length} verified`} />
                        )}
                      </Stack>
                      <Typography sx={{ mt: 0.5, fontSize: 11, color: colors.textDim }}>
                        {run.dataset_name} · {datasetKindLabel(run.dataset_kind)}
                      </Typography>
                      <Typography sx={{ mt: 0.35, fontSize: 10.5, color: colors.textFaint }}>
                        {dateTime(run.created_at)} · submitted by {run.submitted_by_username || "unknown"}
                      </Typography>
                    </Paper>
                  ))}
                </Stack>
              ) : (
                <Typography sx={{ fontSize: 12, color: colors.textFaint }}>
                  No evaluation runs are recorded. Run the labeled-data evaluator, then record its JSON report here.
                </Typography>
              )}
            </Panel>
          </Grid>

          <Grid item xs={12} lg={8}>
            <Stack gap={1.5}>
              <Panel
                source="live"
                title={selectedRun?.run_name || "Evaluation details"}
                meta={selectedRun ? `Recorded ${dateTime(selectedRun.created_at)}` : "Select an evaluation run"}
              >
                {detailError && <Alert severity="warning" sx={{ mb: 1.5 }}>{detailError}</Alert>}
                {runLoading && <CircularProgress size={20} />}
                {!runLoading && !selectedRun && !detailError && (
                  <Typography sx={{ fontSize: 12, color: colors.textFaint }}>
                    Select a run to review its dataset, metrics, and verification evidence.
                  </Typography>
                )}
                {selectedRun && !runLoading && (
                  <Stack gap={1.5}>
                    <Stack direction={{ xs: "column", sm: "row" }} gap={1} alignItems={{ sm: "center" }} justifyContent="space-between">
                      <Box>
                        <Typography sx={{ fontSize: 12, color: colors.textDim }}>
                          {selectedRun.dataset_name} · {datasetKindLabel(selectedRun.dataset_kind)}
                        </Typography>
                        <Typography sx={{ fontSize: 11, color: colors.textFaint, mt: 0.3 }}>
                          Test IDs: {selectedRun.positive_test_ids.length} positive · {selectedRun.negative_test_ids.length} benign · submitted by {selectedRun.submitted_by_username || "unknown"}
                        </Typography>
                      </Box>
                      {canVerifyRun && (
                        <Button size="small" variant="outlined" onClick={openVerification} startIcon={<VerifiedIcon />}>
                          Review &amp; verify
                        </Button>
                      )}
                    </Stack>
                    {reportHasSynthetic && (
                      <Alert severity="warning">
                        This run includes made-up samples. It is useful for regression checks, but cannot independently verify coverage.
                      </Alert>
                    )}
                    {!VERIFIABLE_DATASET_KINDS.has(selectedRun.dataset_kind) && !reportHasSynthetic && (
                      <Alert severity="info">
                        This dataset type can be recorded for context, but is not eligible for ATT&amp;CK verification.
                      </Alert>
                    )}
                    {selectedRun.verified_techniques?.length > 0 && (
                      <Alert severity="success">
                        Reviewer-verified techniques: {selectedRun.verified_techniques.join(", ")}.
                        {" "}Reviewed by {selectedRun.verified_by_username || "unknown"} on {dateTime(selectedRun.verified_at)}.
                        {selectedRun.verification_reason ? ` Reason: ${selectedRun.verification_reason}` : ""}
                      </Alert>
                    )}
                    <Alert severity={report.validation_status === "metrics_available" ? "info" : "warning"}>
                      {report.validation_message || `Report status: ${report.validation_status || "unknown"}.`}
                    </Alert>
                    {report.validation_status === "metrics_available" && (
                      <Grid container spacing={1}>
                        {[
                          ["Labeled attack events", count(report.labeled_attack_events)],
                          ["Labeled benign events", count(report.labeled_benign_events)],
                          ["True positives", count(report.true_positives)],
                          ["False positives", count(report.false_positives)],
                          ["False negatives", count(report.false_negatives)],
                          ["Precision / recall", `${percentage(report.precision)} / ${percentage(report.recall)}`],
                          ["False-positive rate", percentage(report.false_positive_rate)],
                          ["Mean time to detect", seconds(report.mean_time_to_detect_seconds)]
                        ].map(([label, value]) => (
                          <Grid item xs={6} sm={3} key={label}>
                            <Box sx={{ p: 1.1, border: `1px solid ${colors.panelBorder}`, borderRadius: "9px", height: "100%" }}>
                              <Typography sx={{ fontSize: 10, color: colors.textFaint }}>{label}</Typography>
                              <Typography sx={{ mt: 0.35, fontSize: 15, fontWeight: 700 }}>{value}</Typography>
                            </Box>
                          </Grid>
                        ))}
                      </Grid>
                    )}
                    <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
                      Matching: {report.matching || "Not specified"} · made-up samples included: {report.synthetic_records_included === true ? "yes" : report.synthetic_records_included === false ? "no" : "not recorded"}
                    </Typography>
                  </Stack>
                )}
              </Panel>

              {selectedRun && !runLoading && report.validation_status === "metrics_available" && (
                <Grid container spacing={1.5}>
                  <Grid item xs={12}>
                    <MetricTable title="Per-technique results" rows={perTechnique} type="technique" />
                  </Grid>
                  <Grid item xs={12}>
                    <MetricTable title="Per-rule results" rows={perRule} type="rule" />
                  </Grid>
                </Grid>
              )}
            </Stack>
          </Grid>
        </Grid>

        <Panel source="live" title="Evidence for each technique" meta={coverage ? `ATT&CK ${coverage.attack_version || ""}` : "Loading"}>
          <Alert severity="info" sx={{ mb: 1.5 }}>
            A technique is verified only after an admin reviews an evaluation run for it.
          </Alert>
          <Grid container spacing={2}>
            <Grid item xs={12} md={6}>
              <Typography sx={{ fontSize: 12, fontWeight: 700, mb: 1 }}>
                Verified techniques ({verifiedTechniques.length})
              </Typography>
              {verifiedTechniques.length ? (
                <Stack direction="row" gap={0.75} flexWrap="wrap">
                  {verifiedTechniques.map(item => (
                    <Tooltip
                      key={item.id}
                      title={item.validation_evidence
                        ? `Run ${item.validation_evidence.run_id}; dataset ${item.validation_evidence.dataset_name}; reviewer ${item.validation_evidence.verified_by}`
                        : item.name}
                    >
                      <Chip size="small" color="success" icon={<VerifiedIcon />} label={item.id} />
                    </Tooltip>
                  ))}
                </Stack>
              ) : (
                <Typography sx={{ fontSize: 11, color: colors.textFaint }}>
                  No techniques have reviewer-verified evaluation evidence yet.
                </Typography>
              )}
            </Grid>
            <Grid item xs={12} md={6}>
              <Typography sx={{ fontSize: 12, fontWeight: 700, mb: 1 }}>
                Has tests, not yet independently verified ({unverifiedWithEvidence.length})
              </Typography>
              {unverifiedWithEvidence.length ? (
                <Stack direction="row" gap={0.75} flexWrap="wrap">
                  {unverifiedWithEvidence.slice(0, 12).map(item => (
                    <Tooltip key={item.id} title={`${item.name} · rules ${(item.rule_ids || []).join(", ")}`}>
                      <Chip size="small" variant="outlined" label={item.id} />
                    </Tooltip>
                  ))}
                </Stack>
              ) : (
                <Typography sx={{ fontSize: 11, color: colors.textFaint }}>
                  No unverified techniques with both test references and configured telemetry were returned.
                </Typography>
              )}
            </Grid>
          </Grid>
          <Divider sx={{ my: 1.5, borderColor: colors.panelBorder }} />
          <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>
            Showing up to 12 candidates; the ATT&amp;CK page lists every technique.
          </Typography>
        </Panel>
      </Stack>

      <Dialog open={runDialogOpen} onClose={() => !submitting && setRunDialogOpen(false)} fullWidth maxWidth="md">
        <Box component="form" onSubmit={submitRun}>
          <DialogTitle>Record an evaluation run</DialogTitle>
          <DialogContent>
            <Stack gap={1.5} sx={{ pt: 1 }}>
              <Alert severity="info">
                Generate the report with <code>detection_metrics.py</code>, in the server’s tools folder. Record the source dataset and positive/benign test IDs; a submitted report is not independently verified until an admin reviews it.
              </Alert>
              {runError && <Alert severity="error">{runError}</Alert>}
              <TextField
                required
                label="Run name"
                value={runForm.run_name}
                onChange={event => setRunForm(current => ({ ...current, run_name: event.target.value }))}
                inputProps={{ maxLength: 128 }}
              />
              <TextField
                required
                label="Dataset name, version, or provenance"
                value={runForm.dataset_name}
                onChange={event => setRunForm(current => ({ ...current, dataset_name: event.target.value }))}
                inputProps={{ maxLength: 256 }}
              />
              <TextField
                select
                label="Dataset type"
                value={runForm.dataset_kind}
                onChange={event => setRunForm(current => ({ ...current, dataset_kind: event.target.value }))}
              >
                {DATASET_KINDS.map(kind => <MenuItem key={kind.value} value={kind.value}>{kind.label}</MenuItem>)}
              </TextField>
              {(runForm.dataset_kind === "synthetic_fixture" || runForm.dataset_kind === "benign_baseline") && (
                <Alert severity="warning">
                  {runForm.dataset_kind === "synthetic_fixture"
                    ? "Made-up samples can be recorded to spot regressions, but cannot validate ATT&CK coverage."
                    : "A benign-only baseline is useful for false-positive analysis, but has no positive samples and cannot validate ATT&CK coverage."}
                </Alert>
              )}
              <Grid container spacing={1.5}>
                <Grid item xs={12} md={6}>
                  <TextField
                    required
                    fullWidth
                    multiline
                    minRows={2}
                    label="Positive / attack test IDs"
                    helperText="Separate IDs with commas or new lines."
                    value={runForm.positive_test_ids}
                    onChange={event => setRunForm(current => ({ ...current, positive_test_ids: event.target.value }))}
                  />
                </Grid>
                <Grid item xs={12} md={6}>
                  <TextField
                    required
                    fullWidth
                    multiline
                    minRows={2}
                    label="Benign / negative test IDs"
                    helperText="Separate IDs with commas or new lines."
                    value={runForm.negative_test_ids}
                    onChange={event => setRunForm(current => ({ ...current, negative_test_ids: event.target.value }))}
                  />
                </Grid>
              </Grid>
              <TextField
                required
                fullWidth
                multiline
                minRows={9}
                label="Evaluation report JSON"
                placeholder={'{\n  "validation_status": "metrics_available",\n  "labeled_attack_events": 10,\n  "labeled_benign_events": 10,\n  "per_technique": {}\n}'}
                value={runForm.report}
                onChange={event => setRunForm(current => ({ ...current, report: event.target.value }))}
                inputProps={{ spellCheck: false, style: { fontFamily: "monospace", fontSize: 12 } }}
              />
            </Stack>
          </DialogContent>
          <DialogActions sx={{ px: 3, pb: 2 }}>
            <Button onClick={() => setRunDialogOpen(false)} disabled={submitting}>Cancel</Button>
            <Button type="submit" variant="contained" disabled={submitting}>
              {submitting ? <CircularProgress size={18} /> : "Save evaluation"}
            </Button>
          </DialogActions>
        </Box>
      </Dialog>

      <Dialog open={verifyDialogOpen} onClose={() => !verifying && setVerifyDialogOpen(false)} fullWidth maxWidth="sm">
        <Box component="form" onSubmit={verifyRun}>
          <DialogTitle>Review and verify techniques</DialogTitle>
          <DialogContent>
            <Stack gap={1.5} sx={{ pt: 1 }}>
              <Alert severity="warning">
                Verification is an admin attestation that the submitted dataset and report were reviewed. Confirm provenance and test quality before proceeding.
              </Alert>
              {verifyError && <Alert severity="error">{verifyError}</Alert>}
              <TextField
                required
                label="ATT&CK technique IDs"
                helperText={`Choose IDs present in this run: ${perTechnique.map(([id]) => id).join(", ") || "none"}`}
                value={verifyForm.technique_ids}
                onChange={event => setVerifyForm(current => ({ ...current, technique_ids: event.target.value }))}
              />
              <Grid container spacing={1.5}>
                <Grid item xs={12} sm={4}>
                  <TextField
                    required
                    type="number"
                    label="Minimum precision"
                    inputProps={{ min: 0.8, max: 1, step: 0.01 }}
                    value={verifyForm.minimum_precision}
                    onChange={event => setVerifyForm(current => ({ ...current, minimum_precision: event.target.value }))}
                  />
                </Grid>
                <Grid item xs={12} sm={4}>
                  <TextField
                    required
                    type="number"
                    label="Minimum recall"
                    inputProps={{ min: 0.8, max: 1, step: 0.01 }}
                    value={verifyForm.minimum_recall}
                    onChange={event => setVerifyForm(current => ({ ...current, minimum_recall: event.target.value }))}
                  />
                </Grid>
                <Grid item xs={12} sm={4}>
                  <TextField
                    required
                    type="number"
                    label="Minimum samples"
                    inputProps={{ min: 10, max: 10000, step: 1 }}
                    value={verifyForm.minimum_samples}
                    onChange={event => setVerifyForm(current => ({ ...current, minimum_samples: event.target.value }))}
                  />
                </Grid>
              </Grid>
              <TextField
                required
                multiline
                minRows={3}
                label="Review rationale"
                helperText="Record what evidence and provenance you reviewed (at least 10 characters)."
                value={verifyForm.reason}
                onChange={event => setVerifyForm(current => ({ ...current, reason: event.target.value }))}
                inputProps={{ maxLength: 2000 }}
              />
            </Stack>
          </DialogContent>
          <DialogActions sx={{ px: 3, pb: 2 }}>
            <Button onClick={() => setVerifyDialogOpen(false)} disabled={verifying}>Cancel</Button>
            <Button type="submit" variant="contained" disabled={verifying}>
              {verifying ? <CircularProgress size={18} /> : "Record verification"}
            </Button>
          </DialogActions>
        </Box>
      </Dialog>
    </Layout>
  );
}
