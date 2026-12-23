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
  MenuItem,
  Stack,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TablePagination,
  TableRow,
  TextField,
  Typography
} from "@mui/material";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import CollapsibleFilters from "../components/CollapsibleFilters.jsx";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import DemoDataBanner from "../components/DemoDataBanner.jsx";
import RuleTable from "../components/RuleTable.jsx";
import SuppressionForm from "../components/SuppressionForm.jsx";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { useAuth } from "../context/AuthContext.jsx";
import { useToast } from "../context/Toast.jsx";
import { socApi } from "../services/socApi.js";

const ENVIRONMENTS = ["dev", "test", "prod"];
const SEVERITIES = ["critical", "high", "medium", "low", "varies"];
const LIFECYCLE_STATUSES = ["experimental", "testing", "stable", "deprecated"];
const EMPTY_RESOURCE = { data: [], source: "unavailable", error: null, errorCode: null };
const RULE_TUNING_FIELDS = ["threshold", "window_seconds", "allowlist", "min_confidence"];

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function alertTime(alert) {
  return alert.ts || alert.time || alert.timestamp || alert.created_at || alert.createdAt || null;
}

function buildTuning(rule, draft) {
  const tuning = {};
  const fields = rule.tuning_fields || [];

  for (const field of fields) {
    if (field === "allowlist") {
      let parsed;
      try {
        parsed = JSON.parse(draft.allowlist || "{}");
      } catch {
        throw new Error("Allowlist must be valid JSON.");
      }
      if (!isRecord(parsed)) throw new Error("Allowlist must be a JSON object.");
      for (const [name, values] of Object.entries(parsed)) {
        if (!name.trim() || !Array.isArray(values) || !values.length
          || values.some(value => typeof value !== "string" || !value.trim())) {
          throw new Error("Each allowlist field must contain a non-empty array of strings.");
        }
      }
      tuning.allowlist = parsed;
      continue;
    }

    if (!RULE_TUNING_FIELDS.includes(field) || draft[field] === "" || draft[field] == null) continue;
    const value = Number(draft[field]);
    if (!Number.isInteger(value)) throw new Error(`${field} must be a whole number.`);
    if (field === "threshold" && value < 2) throw new Error("Threshold must be at least 2.");
    if (field === "window_seconds" && (value < 1 || value > 86400)) {
      throw new Error("Window must be between 1 and 86400 seconds.");
    }
    if (field === "min_confidence" && (value < 0 || value > 100)) {
      throw new Error("Minimum confidence must be between 0 and 100.");
    }
    tuning[field] = value;
  }
  return tuning;
}

function formatValue(value) {
  if (value === null || value === undefined || value === "") return "—";
  return String(value);
}

function formatFixture(result) {
  if (!result) return "Not run";
  if (result.matched === null || result.matched === undefined) {
    return `${result.fixture_id || "Fixture"}: unavailable`;
  }
  return `${result.fixture_id || "Fixture"}: ${result.matched ? "matched" : "not matched"}`;
}

export default function DetectionRules({ onOpenPalette }) {
  const { connected } = useLiveConnection();
  const identity = useAuth();
  const toast = useToast();
  const canAdmin = identity.roles?.some(role => String(role).toLowerCase() === "admin") || false;
  const [environment, setEnvironment] = useState("dev");
  const [rulesResource, setRulesResource] = useState({ ...EMPTY_RESOURCE });
  const [rules, setRules] = useState([]);
  const [rulesLoading, setRulesLoading] = useState(true);
  const [suppressionsResource, setSuppressionsResource] = useState({ ...EMPTY_RESOURCE });
  const [suppressionsLoading, setSuppressionsLoading] = useState(true);
  const [coverageResource, setCoverageResource] = useState({
    data: { techniques: [] }, source: "unavailable", error: null, errorCode: null
  });
  const [activityResource, setActivityResource] = useState({ ...EMPTY_RESOURCE });
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [lifecycleFilter, setLifecycleFilter] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [platformFilter, setPlatformFilter] = useState("");
  const [enabledFilter, setEnabledFilter] = useState("");
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(25);
  const [updatingId, setUpdatingId] = useState(null);
  const [pendingChange, setPendingChange] = useState(null);
  const [reason, setReason] = useState("");
  const [reasonError, setReasonError] = useState("");
  const [savingChange, setSavingChange] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState(null);
  const [tuningDraft, setTuningDraft] = useState({});
  const [suppressionRule, setSuppressionRule] = useState(null);
  const [suppressionToRevoke, setSuppressionToRevoke] = useState(null);
  const [revokingSuppression, setRevokingSuppression] = useState(false);
  const [historyDialog, setHistoryDialog] = useState(null);
  const [testDialog, setTestDialog] = useState(null);

  const loadRules = useCallback(async () => {
    setRulesLoading(true);
    try {
      const result = await socApi.getDetectionRules(environment);
      const data = Array.isArray(result.data) ? result.data : [];
      setRulesResource({ ...result, data });
      setRules(data);
    } catch (error) {
      const failed = {
        data: [],
        source: "error",
        error: error instanceof Error ? error.message : String(error),
        errorCode: error?.code || null
      };
      setRulesResource(failed);
      setRules([]);
    } finally {
      setRulesLoading(false);
    }
  }, [environment]);

  const loadSuppressions = useCallback(async () => {
    setSuppressionsLoading(true);
    try {
      const result = await socApi.getSuppressions();
      setSuppressionsResource({
        ...result,
        data: Array.isArray(result.data) ? result.data : []
      });
    } catch (error) {
      setSuppressionsResource({
        data: [],
        source: "error",
        error: error instanceof Error ? error.message : String(error),
        errorCode: error?.code || null
      });
    } finally {
      setSuppressionsLoading(false);
    }
  }, []);

  const loadCoverage = useCallback(async () => {
    try {
      const result = await socApi.getDetectionCoverage();
      setCoverageResource({
        ...result,
        data: isRecord(result.data) ? result.data : { techniques: [] }
      });
    } catch (error) {
      setCoverageResource({
        data: { techniques: [] },
        source: "error",
        error: error instanceof Error ? error.message : String(error),
        errorCode: error?.code || null
      });
    }
  }, []);

  const loadActivity = useCallback(async () => {
    try {
      const result = await socApi.getDetectionRuleActivity();
      setActivityResource({
        ...result,
        data: Array.isArray(result.data) ? result.data : []
      });
    } catch (error) {
      setActivityResource({
        data: [],
        source: "error",
        error: error instanceof Error ? error.message : String(error),
        errorCode: error?.code || null
      });
    }
  }, []);

  useEffect(() => {
    void loadRules();
  }, [loadRules]);

  useEffect(() => {
    void loadSuppressions();
    void loadCoverage();
    void loadActivity();
  }, [loadSuppressions, loadCoverage, loadActivity]);

  const techniqueIdsByRule = useMemo(() => {
    const result = new Map();
    for (const technique of coverageResource.data?.techniques || []) {
      for (const ruleId of technique.rule_ids || []) {
        const key = String(ruleId);
        result.set(key, [...(result.get(key) || []), technique.id]);
      }
    }
    return result;
  }, [coverageResource.data]);

  const activityByRule = useMemo(() => {
    const result = new Map();
    for (const alert of activityResource.data || []) {
      const ruleId = alert.rule_id ?? alert.ruleId;
      if (ruleId === null || ruleId === undefined) continue;
      const key = String(ruleId);
      const current = result.get(key) || { hit_count: 0, last_fired: null };
      const timestamp = alertTime(alert);
      const parsed = timestamp ? new Date(timestamp) : null;
      const previous = current.last_fired ? new Date(current.last_fired) : null;
      result.set(key, {
        hit_count: current.hit_count + 1,
        last_fired: parsed && !Number.isNaN(parsed.getTime())
          && (!previous || parsed > previous)
          ? parsed.toISOString()
          : current.last_fired
      });
    }
    return result;
  }, [activityResource.data]);

  const tableRules = useMemo(() => rules.map(rule => ({
    ...rule,
    technique_ids: techniqueIdsByRule.get(String(rule.rule_id ?? rule.id)) || [],
    ...(activityByRule.get(String(rule.rule_id ?? rule.id)) || { hit_count: 0, last_fired: null })
  })), [rules, techniqueIdsByRule, activityByRule]);

  const sources = useMemo(
    () => [...new Set(tableRules.map(rule => rule.source).filter(Boolean))].sort(),
    [tableRules]
  );
  const platforms = useMemo(
    () => [...new Set(tableRules.map(rule => rule.platform).filter(Boolean))].sort(),
    [tableRules]
  );
  const suppressions = suppressionsResource.data || [];
  const canEditRules = canAdmin && rulesResource.source !== "demo";
  const canEditSuppressions = canAdmin && suppressionsResource.source !== "demo";
  const hasSupportingDemoData = [
    suppressionsResource.source,
    coverageResource.source,
    activityResource.source
  ].includes("demo");

  const filteredRules = useMemo(() => {
    const query = search.trim().toLowerCase();
    return tableRules.filter(rule => {
      const id = String(rule.rule_id ?? rule.id);
      const matchesSearch = !query
        || id.toLowerCase().includes(query)
        || String(rule.title || "").toLowerCase().includes(query);
      const matchesSeverity = !severityFilter || rule.severity === severityFilter;
      const matchesLifecycle = !lifecycleFilter || rule.status === lifecycleFilter;
      const matchesSource = !sourceFilter || rule.source === sourceFilter;
      const matchesPlatform = !platformFilter || rule.platform === platformFilter;
      const matchesEnabled = !enabledFilter
        || (enabledFilter === "enabled" ? rule.enabled : !rule.enabled);
      return matchesSearch && matchesSeverity && matchesLifecycle && matchesSource && matchesPlatform && matchesEnabled;
    });
  }, [tableRules, search, severityFilter, lifecycleFilter, sourceFilter, platformFilter, enabledFilter]);

  useEffect(() => {
    setPage(0);
  }, [environment, search, severityFilter, lifecycleFilter, sourceFilter, platformFilter, enabledFilter, rowsPerPage]);

  const rulesPending = rulesLoading && !rules.length;
  const pageCount = Math.ceil(filteredRules.length / rowsPerPage);
  const currentPage = Math.min(page, Math.max(0, pageCount - 1));
  const visibleRules = filteredRules.slice(
    currentPage * rowsPerPage,
    currentPage * rowsPerPage + rowsPerPage
  );

  function requestToggle(rule, enabled) {
    const ruleId = rule.rule_id ?? rule.id;
    setRules(current => current.map(item => (
      String(item.rule_id ?? item.id) === String(ruleId) ? { ...item, enabled } : item
    )));
    setPendingChange({
      kind: "toggle",
      rule,
      enabled,
      tuning: rule.tuning || {},
      previousEnabled: rule.enabled
    });
    setReason("");
    setReasonError("");
    setUpdatingId(ruleId);
    return { ok: true, applied: true };
  }

  function startTuning(rule) {
    const tuning = rule.tuning || {};
    setEditingRuleId(rule.rule_id ?? rule.id);
    setTuningDraft({
      threshold: tuning.threshold ?? "",
      window_seconds: tuning.window_seconds ?? "",
      min_confidence: tuning.min_confidence ?? "",
      allowlist: JSON.stringify(tuning.allowlist || {}, null, 2)
    });
  }

  function saveTuning(rule) {
    try {
      const tuning = buildTuning(rule, tuningDraft);
      setPendingChange({
        kind: "tuning",
        rule,
        enabled: rule.enabled,
        tuning,
        previousEnabled: rule.enabled
      });
      setReason("");
      setReasonError("");
      setUpdatingId(rule.rule_id ?? rule.id);
    } catch (error) {
      toast(error instanceof Error ? error.message : String(error), { severity: "error" });
    }
  }

  function cancelRuleChange() {
    if (pendingChange?.kind === "toggle") {
      const ruleId = pendingChange.rule.rule_id ?? pendingChange.rule.id;
      setRules(current => current.map(rule => (
        String(rule.rule_id ?? rule.id) === String(ruleId)
          ? { ...rule, enabled: pendingChange.previousEnabled }
          : rule
      )));
    }
    setPendingChange(null);
    setUpdatingId(null);
    setReason("");
    setReasonError("");
  }

  async function confirmRuleChange() {
    const normalizedReason = reason.trim();
    if (normalizedReason.length < 10) {
      setReasonError("Enter a reason with at least 10 characters.");
      return;
    }
    if (!pendingChange) return;
    setSavingChange(true);
    const ruleId = pendingChange.rule.rule_id ?? pendingChange.rule.id;
    const result = await socApi.updateDetectionRule(ruleId, {
      environment: pendingChange.rule.environment || environment,
      enabled: pendingChange.enabled,
      tuning: pendingChange.tuning,
      reason: normalizedReason
    });
    setSavingChange(false);
    setPendingChange(null);
    setUpdatingId(null);

    if (!result.ok || !result.applied) {
      if (pendingChange.kind === "toggle") {
        setRules(current => current.map(rule => (
          String(rule.rule_id ?? rule.id) === String(ruleId)
            ? { ...rule, enabled: pendingChange.previousEnabled }
            : rule
        )));
      }
      toast(result.error || "The server did not apply this rule change.", { severity: "error" });
      return;
    }

    setEditingRuleId(null);
    toast(`Rule ${ruleId} updated.`, { severity: "success" });
    await loadRules();
  }

  async function createSuppression(body) {
    const result = await socApi.createSuppression(body);
    if (!result.ok || !result.applied) {
      toast(result.error || "Suppression was not created.", { severity: "error" });
      return result;
    }
    setSuppressionRule(null);
    toast("Suppression created.", { severity: "success" });
    await loadSuppressions();
    return result;
  }

  async function confirmRevokeSuppression() {
    if (!suppressionToRevoke) return;
    setRevokingSuppression(true);
    const result = await socApi.revokeSuppression(suppressionToRevoke.id);
    setRevokingSuppression(false);
    if (!result.ok || !result.applied) {
      toast(result.error || "Suppression was not revoked.", { severity: "error" });
      return;
    }
    setSuppressionToRevoke(null);
    toast("Suppression revoked.", { severity: "success" });
    await loadSuppressions();
  }

  async function openHistory(rule) {
    const historyState = {
      rule,
      data: [],
      source: "unavailable",
      error: null,
      errorCode: null,
      loading: true
    };
    setHistoryDialog(historyState);
    const result = await socApi.getRuleHistory(rule.rule_id ?? rule.id, environment);
    setHistoryDialog({
      rule,
      ...result,
      data: Array.isArray(result.data) ? result.data : [],
      loading: false
    });
  }

  async function runRuleTest(rule, techniqueId) {
    const testState = {
      rule,
      techniqueId,
      data: null,
      source: "unavailable",
      error: null,
      errorCode: null,
      loading: true
    };
    setTestDialog(testState);
    const result = await socApi.testRule(techniqueId);
    setTestDialog({ ...testState, ...result, loading: false });
  }

  const activeRuleName = pendingChange?.rule?.title || "Detection rule";

  return (
    <Layout
      title="Detection Rules"
      subtitle="Manage rule state, tuning, and scoped suppressions"
      connected={connected}
      onOpenPalette={onOpenPalette}
    >
      {!canAdmin && (
        <Alert severity="info" sx={{ mb: 2 }}>
          You can inspect rules and run technique tests. Rule changes, history, and suppression management require an admin role.
        </Alert>
      )}
      {canAdmin && rulesResource.source === "demo" && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          Rule controls are disabled while the rule list is demo data. They become available when the server is back.
        </Alert>
      )}
      {hasSupportingDemoData && rulesResource.source !== "demo" && (
        <DemoDataBanner source="demo" sx={{ mb: 2 }} />
      )}

      <Panel
        title="Detection rule inventory"
        source={rulesPending ? "loading" : rulesResource.source}
        meta={rulesPending ? "Loading rules…" : `${filteredRules.length} of ${rules.length} rules · ${environment}`}
        action={(
          <Stack direction="row" spacing={1} alignItems="center">
            <TextField
              select
              size="small"
              label="Environment"
              value={environment}
              onChange={event => setEnvironment(event.target.value)}
              sx={{ minWidth: 105 }}
            >
              {ENVIRONMENTS.map(value => <MenuItem key={value} value={value}>{value}</MenuItem>)}
            </TextField>
            <Button
              size="small"
              onClick={() => {
                void loadRules();
                void loadSuppressions();
                void loadCoverage();
                void loadActivity();
              }}
              disabled={rulesLoading || suppressionsLoading}
              startIcon={<RefreshIcon />}
            >
              Refresh
            </Button>
          </Stack>
        )}
      >
        <Stack spacing={1.5}>
          <Stack direction={{ xs: "column", md: "row" }} flexWrap={{ md: "wrap" }} useFlexGap spacing={1.25}>
            <TextField
              size="small"
              label="Search rules"
              value={search}
              onChange={event => setSearch(event.target.value)}
              inputProps={{ "aria-label": "Search rules by ID or title" }}
              sx={{ flex: 1, minWidth: { md: 200 } }}
            />
            <CollapsibleFilters activeCount={[severityFilter, lifecycleFilter, sourceFilter, platformFilter, enabledFilter].filter(Boolean).length}>
            <Stack direction={{ xs: "column", md: "row" }} flexWrap={{ md: "wrap" }} useFlexGap spacing={1.25}>
            <TextField
              select
              size="small"
              label="Severity"
              value={severityFilter}
              onChange={event => setSeverityFilter(event.target.value)}
              sx={{ minWidth: 150 }}
            >
              <MenuItem value="">All severities</MenuItem>
              {SEVERITIES.map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value}</MenuItem>)}
            </TextField>
            <TextField
              select
              size="small"
              label="Lifecycle"
              value={lifecycleFilter}
              onChange={event => setLifecycleFilter(event.target.value)}
              sx={{ minWidth: 150 }}
            >
              <MenuItem value="">All lifecycles</MenuItem>
              {LIFECYCLE_STATUSES.map(value => <MenuItem key={value} value={value} sx={{ textTransform: "capitalize" }}>{value}</MenuItem>)}
            </TextField>
            <TextField
              select
              size="small"
              label="Source"
              value={sourceFilter}
              onChange={event => setSourceFilter(event.target.value)}
              sx={{ minWidth: 150 }}
            >
              <MenuItem value="">All sources</MenuItem>
              {sources.map(value => <MenuItem key={value} value={value}>{value}</MenuItem>)}
            </TextField>
            <TextField
              select
              size="small"
              label="Platform"
              value={platformFilter}
              onChange={event => setPlatformFilter(event.target.value)}
              sx={{ minWidth: 150 }}
            >
              <MenuItem value="">All platforms</MenuItem>
              {platforms.map(value => <MenuItem key={value} value={value}>{value}</MenuItem>)}
            </TextField>
            <TextField
              select
              size="small"
              label="Enabled state"
              value={enabledFilter}
              onChange={event => setEnabledFilter(event.target.value)}
              sx={{ minWidth: 150 }}
            >
              <MenuItem value="">All states</MenuItem>
              <MenuItem value="enabled">Enabled</MenuItem>
              <MenuItem value="disabled">Disabled</MenuItem>
            </TextField>
            </Stack>
            </CollapsibleFilters>
          </Stack>
          {activityResource.error && (
            <Alert
              severity="warning"
              action={<Button color="inherit" size="small" onClick={() => void loadActivity()}>Retry</Button>}
            >
              Hit counts and last-fired times are unavailable: {activityResource.error}
            </Alert>
          )}
          {coverageResource.error && (
            <Alert
              severity="warning"
              action={<Button color="inherit" size="small" onClick={() => void loadCoverage()}>Retry</Button>}
            >
              ATT&CK mappings could not be loaded: {coverageResource.error}
            </Alert>
          )}
          {suppressionsLoading ? (
            <Skeleton height={36} aria-label="Loading suppressions" />
          ) : suppressionsResource.error ? (
            <Alert
              severity={suppressionsResource.errorCode === "directory_not_configured" ? "warning" : "error"}
              action={<Button color="inherit" size="small" onClick={() => void loadSuppressions()}>Retry</Button>}
            >
              {suppressionsResource.errorCode === "directory_not_configured" && (
                <strong>User directory not configured: </strong>
              )}
              {suppressionsResource.error}
            </Alert>
          ) : suppressionsResource.source !== "demo" && !suppressions.length ? (
            <Alert severity="info">No suppressions yet.</Alert>
          ) : null}
          <RuleTable
            rules={visibleRules}
            suppressions={suppressions}
            loading={rulesLoading}
            emptyMessage={rules.length ? "No rules match the current filters." : "No detection rules found."}
            error={rulesResource.error}
            errorCode={rulesResource.errorCode}
            source={rulesResource.source}
            onRetry={() => void loadRules()}
            onToggle={requestToggle}
            updatingId={updatingId}
            canAdmin={canEditRules}
            editingRuleId={editingRuleId}
            tuningDraft={tuningDraft}
            onStartTuning={startTuning}
            onChangeTuning={(field, value) => setTuningDraft(current => ({ ...current, [field]: value }))}
            onSaveTuning={saveTuning}
            onCancelTuning={() => setEditingRuleId(null)}
            onAddSuppression={canEditSuppressions ? setSuppressionRule : undefined}
            onRevokeSuppression={canEditSuppressions ? setSuppressionToRevoke : undefined}
            suppressionsEditable={canEditSuppressions}
            onHistory={canAdmin ? openHistory : undefined}
            onTest={runRuleTest}
          />
          {!rulesPending && (
            <TablePagination
              component="div"
              count={filteredRules.length}
              page={currentPage}
              onPageChange={(_, nextPage) => setPage(nextPage)}
              rowsPerPage={rowsPerPage}
              rowsPerPageOptions={[10, 25, 50, 100]}
              onRowsPerPageChange={event => {
                setRowsPerPage(Number(event.target.value));
                setPage(0);
              }}
            />
          )}
          <Typography variant="caption" color="text.secondary">
            You can only tune the settings each rule supports.
          </Typography>
        </Stack>
      </Panel>

      <Dialog
        open={Boolean(pendingChange)}
        onClose={savingChange ? undefined : cancelRuleChange}
        fullWidth
        maxWidth="sm"
      >
        <DialogTitle>
          {pendingChange?.kind === "toggle" ? "Confirm rule state change" : "Confirm tuning change"}
        </DialogTitle>
        <DialogContent>
          <Typography sx={{ mb: 1.5 }}>
            {activeRuleName} · rule {pendingChange?.rule?.rule_id ?? pendingChange?.rule?.id}
            {pendingChange?.kind === "toggle"
              ? ` will be ${pendingChange.enabled ? "enabled" : "disabled"}.`
              : " will use the submitted tuning."}
          </Typography>
          <TextField
            autoFocus
            fullWidth
            multiline
            minRows={2}
            label="Reason (at least 10 characters)"
            value={reason}
            onChange={event => {
              setReason(event.target.value);
              setReasonError("");
            }}
            error={Boolean(reasonError)}
            helperText={reasonError || "This reason is recorded in rule history."}
            inputProps={{ maxLength: 1000 }}
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={cancelRuleChange} disabled={savingChange}>Cancel</Button>
          <Button
            variant="contained"
            onClick={() => void confirmRuleChange()}
            disabled={savingChange || reason.trim().length < 10}
            startIcon={savingChange ? <CircularProgress size={14} /> : null}
          >
            Save change
          </Button>
        </DialogActions>
      </Dialog>

      <Dialog
        open={Boolean(suppressionRule)}
        onClose={() => setSuppressionRule(null)}
        fullWidth
        maxWidth="sm"
      >
        <DialogTitle>Create rule suppression</DialogTitle>
        <DialogContent>
          <SuppressionForm
            key={suppressionRule?.rule_id ?? suppressionRule?.id ?? "suppression"}
            rules={rules}
            initialRuleId={suppressionRule?.rule_id ?? suppressionRule?.id ?? ""}
            loading={suppressionsLoading}
            error={suppressionsResource.error}
            errorCode={suppressionsResource.errorCode}
            source={suppressionsResource.source}
            onRetry={() => void loadSuppressions()}
            canAdmin={canAdmin}
            onSubmit={createSuppression}
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setSuppressionRule(null)}>Close</Button>
        </DialogActions>
      </Dialog>

      <Dialog
        open={Boolean(suppressionToRevoke)}
        onClose={revokingSuppression ? undefined : () => setSuppressionToRevoke(null)}
        fullWidth
        maxWidth="xs"
      >
        <DialogTitle>Revoke suppression?</DialogTitle>
        <DialogContent>
          <Typography>
            Revoke rule {suppressionToRevoke?.rule_id} for {suppressionToRevoke?.hostname} / {suppressionToRevoke?.user_name}?
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
            Reason: {suppressionToRevoke?.reason || "Not recorded"}
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setSuppressionToRevoke(null)} disabled={revokingSuppression}>Cancel</Button>
          <Button
            color="error"
            variant="contained"
            onClick={() => void confirmRevokeSuppression()}
            disabled={revokingSuppression}
            startIcon={revokingSuppression ? <CircularProgress size={14} /> : null}
          >
            Revoke
          </Button>
        </DialogActions>
      </Dialog>

      <Dialog
        open={Boolean(historyDialog)}
        onClose={() => setHistoryDialog(null)}
        fullWidth
        maxWidth="md"
      >
        <DialogTitle>
          Rule history · {historyDialog?.rule?.title} ({historyDialog?.rule?.rule_id ?? historyDialog?.rule?.id})
        </DialogTitle>
        <DialogContent>
          <DemoDataBanner source={historyDialog?.source} sx={{ mb: 1 }} />
          {historyDialog?.error && (
            <Alert
              severity="error"
              action={<Button color="inherit" size="small" onClick={() => void openHistory(historyDialog.rule)}>Retry</Button>}
              sx={{ mb: 1 }}
            >
              {historyDialog.error}
            </Alert>
          )}
          {historyDialog?.loading ? <CircularProgress size={20} /> : !historyDialog?.error && (
            <Box sx={{ overflowX: "auto" }}>
              <Table size="small" aria-label="Detection rule change history">
                <TableHead>
                  <TableRow>
                    <TableCell>Changed at</TableCell>
                    <TableCell>Actor</TableCell>
                    <TableCell>Enabled</TableCell>
                    <TableCell>Tuning</TableCell>
                    <TableCell>Reason</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {(historyDialog?.data || []).map(entry => (
                    <TableRow key={entry.id} hover>
                      <TableCell sx={{ whiteSpace: "nowrap" }}>{formatValue(entry.changed_at)}</TableCell>
                      <TableCell>{formatValue(entry.changed_by_username)}</TableCell>
                      <TableCell>{entry.enabled ? "Enabled" : "Disabled"}</TableCell>
                      <TableCell sx={{ maxWidth: 260, overflowWrap: "anywhere" }}>
                        {JSON.stringify(entry.tuning || {})}
                      </TableCell>
                      <TableCell sx={{ minWidth: 220 }}>{formatValue(entry.reason)}</TableCell>
                    </TableRow>
                  ))}
                  {!historyDialog?.data?.length && (
                    <TableRow><TableCell colSpan={5} align="center">No rule changes recorded yet.</TableCell></TableRow>
                  )}
                </TableBody>
              </Table>
            </Box>
          )}
        </DialogContent>
        <DialogActions><Button onClick={() => setHistoryDialog(null)}>Close</Button></DialogActions>
      </Dialog>

      <Dialog
        open={Boolean(testDialog)}
        onClose={() => setTestDialog(null)}
        fullWidth
        maxWidth="md"
      >
        <DialogTitle>
          Technique test · {testDialog?.techniqueId}
        </DialogTitle>
        <DialogContent>
          <DemoDataBanner source={testDialog?.source} sx={{ mb: 1 }} />
          {testDialog?.error && <Alert severity="error" sx={{ mb: 1 }}>{testDialog.error}</Alert>}
          {testDialog?.error && (
            <Button
              size="small"
              onClick={() => void runRuleTest(testDialog.rule, testDialog.techniqueId)}
              sx={{ mb: 1 }}
            >
              Retry test
            </Button>
          )}
          {testDialog?.loading ? <CircularProgress size={20} /> : testDialog?.data && (
            <Stack spacing={1.5}>
              {testDialog.data.scope && <Typography variant="body2">{testDialog.data.scope}</Typography>}
              {testDialog.source === "demo" && (
                <Alert severity="warning">This is a demo result; no technique test was run.</Alert>
              )}
              {testDialog.source !== "demo" && (
                <Alert severity="info">
                  Result: {testDialog.data.status || "unknown"} ·
                  {" "}{testDialog.data.summary?.tested_rules ?? testDialog.data.rules?.length ?? 0} rules tested ·
                  {" "}{testDialog.data.alert_created ? "an alert was created" : "no alert was created"}
                </Alert>
              )}
              <Box sx={{ overflowX: "auto" }}>
                <Table size="small" aria-label="Technique test results">
                  <TableHead>
                    <TableRow>
                      <TableCell>Rule</TableCell>
                      <TableCell>Result</TableCell>
                      <TableCell>Positive fixture</TableCell>
                      <TableCell>Negative fixture</TableCell>
                      <TableCell>Notes</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {(testDialog.data.rules || []).map((item, index) => (
                      <TableRow key={`${item.rule_id}-${index}`}>
                        <TableCell>{item.rule_id} · {item.title || "Untitled rule"}</TableCell>
                        <TableCell>
                          <Chip
                            size="small"
                            label={item.status || "unknown"}
                            color={item.status === "passed" ? "success" : item.status === "failed" ? "error" : "default"}
                          />
                        </TableCell>
                        <TableCell>{formatFixture(item.positive)}</TableCell>
                        <TableCell>{formatFixture(item.negative)}</TableCell>
                        <TableCell>{item.reason || "—"}</TableCell>
                      </TableRow>
                    ))}
                    {!testDialog.data.rules?.length && (
                      <TableRow><TableCell colSpan={5} align="center">No test details returned.</TableCell></TableRow>
                    )}
                  </TableBody>
                </Table>
              </Box>
            </Stack>
          )}
        </DialogContent>
        <DialogActions><Button onClick={() => setTestDialog(null)}>Close</Button></DialogActions>
      </Dialog>
    </Layout>
  );
}
