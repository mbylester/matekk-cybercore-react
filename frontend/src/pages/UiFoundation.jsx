import { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Typography
} from "@mui/material";
import DownloadIcon from "@mui/icons-material/DownloadRounded";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import ResourceState from "../components/ResourceState.jsx";
import DemoDataBanner from "../components/DemoDataBanner.jsx";
import AuditTable from "../components/AuditTable.jsx";
import EntityTimeline from "../components/EntityTimeline.jsx";
import HostGraphsPanel from "../components/HostGraphsPanel.jsx";
import HostSparkline from "../components/HostSparkline.jsx";
import RuleTable from "../components/RuleTable.jsx";
import SavedSearchesPanel from "../components/SavedSearchesPanel.jsx";
import SuppressionForm from "../components/SuppressionForm.jsx";
import UserManagementTable from "../components/UserManagementTable.jsx";
import { socApi } from "../services/socApi.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { useAuth } from "../context/AuthContext.jsx";
import { colors } from "../theme.js";

const EMPTY_RESOURCE = { data: null, source: "unavailable", error: null };
const HOST_SOURCE_TYPES = ["firewall", "process", "log", "web_server", "syslog", "fim", "demo-alert"];

const RESOURCE_READERS = [
  { key: "collector", label: "Collector status", load: () => socApi.getCollectorStatus(), fallback: null },
  { key: "audit", label: "Audit log", load: () => socApi.getAuditLog(100), fallback: [], array: true },
  { key: "rules", label: "Detection rules", load: () => socApi.getDetectionRules("dev"), fallback: [], array: true },
  { key: "suppressions", label: "Suppressions", load: () => socApi.getSuppressions(), fallback: [], array: true },
  { key: "savedSearches", label: "Saved searches", load: () => socApi.getSavedSearches(), fallback: [], array: true },
  {
    key: "users",
    label: "User directory",
    load: () => socApi.getUsers(),
    fallback: { users: [], roles: [] },
    transform: value => ({
      users: Array.isArray(value?.users) ? value.users : [],
      roles: Array.isArray(value?.roles) ? value.roles : []
    })
  }
];

function initialResources() {
  return {
    collector: { ...EMPTY_RESOURCE },
    audit: { ...EMPTY_RESOURCE, data: [] },
    rules: { ...EMPTY_RESOURCE, data: [] },
    suppressions: { ...EMPTY_RESOURCE, data: [] },
    savedSearches: { ...EMPTY_RESOURCE, data: [] },
    users: { ...EMPTY_RESOURCE, data: { users: [], roles: [] } },
    graphs: { ...EMPTY_RESOURCE },
    timeline: { ...EMPTY_RESOURCE, data: [] }
  };
}

function errorText(error) {
  return error instanceof Error ? error.message : String(error);
}

async function readResource(reader) {
  try {
    const result = await reader.load();
    let data = result.data;
    if (data !== null && reader.array) data = Array.isArray(data) ? data : [];
    if (data !== null && reader.transform) data = reader.transform(data);
    return { ...result, data };
  } catch (error) {
    return {
      data: null,
      source: "error",
      error: errorText(error)
    };
  }
}

function displayTime(value) {
  if (!value) return "Not reported";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? "Not reported" : parsed.toLocaleString();
}

export default function UiFoundation({ onOpenPalette }) {
  const { connected } = useLiveConnection();
  const identity = useAuth();
  const canAdmin = identity.roles?.some(role => String(role).toLowerCase() === "admin") || false;
  const [resources, setResources] = useState(initialResources);
  const [coreLoading, setCoreLoading] = useState(true);
  const [hostName, setHostName] = useState("SRVDC-01");
  const [range, setRange] = useState("1h");
  const [sourceType, setSourceType] = useState("");
  const [graphLoading, setGraphLoading] = useState(false);
  const [timelineLoading, setTimelineLoading] = useState(false);
  const [graphsLoaded, setGraphsLoaded] = useState(false);
  const [timelineLoaded, setTimelineLoaded] = useState(false);
  const [notice, setNotice] = useState(null);
  const [searchRun, setSearchRun] = useState(null);
  const [ruleChange, setRuleChange] = useState(null);
  const [ruleReason, setRuleReason] = useState("");
  const [ruleReasonError, setRuleReasonError] = useState("");
  const [updatingRuleId, setUpdatingRuleId] = useState(null);
  const [savingRule, setSavingRule] = useState(false);
  const ruleChangeResolver = useRef(null);

  const loadCoreData = useCallback(async () => {
    setCoreLoading(true);
    const next = {};
    for (const reader of RESOURCE_READERS) {
      next[reader.key] = await readResource(reader);
    }
    setResources(current => ({ ...current, ...next }));
    setCoreLoading(false);
  }, []);

  useEffect(() => {
    void loadCoreData();
  }, [loadCoreData]);

  async function refreshResource(key) {
    const reader = RESOURCE_READERS.find(item => item.key === key);
    if (!reader) return null;
    const result = await readResource(reader);
    setResources(current => ({ ...current, [key]: result }));
    return result;
  }

  async function loadGraphs(nextRange = range) {
    const hostname = hostName.trim();
    if (!hostname) {
      setNotice({ severity: "error", message: "Enter a hostname before loading graphs." });
      return;
    }
    setGraphLoading(true);
    try {
      const result = await socApi.getHostGraphs(hostname, nextRange);
      setResources(current => ({ ...current, graphs: result }));
      setGraphsLoaded(true);
    } catch (error) {
      setResources(current => ({
        ...current,
        graphs: { data: null, source: "error", error: errorText(error) }
      }));
    } finally {
      setGraphLoading(false);
    }
  }

  async function loadTimeline() {
    const hostname = hostName.trim();
    if (!hostname) {
      setNotice({ severity: "error", message: "Enter a hostname before loading its timeline." });
      return;
    }
    setTimelineLoading(true);
    try {
      const result = await socApi.getHostEvents(hostname, { limit: 50, offset: 0 });
      const events = result.data?.events || result.data?.results || [];
      setResources(current => ({
        ...current,
        timeline: { ...result, data: Array.isArray(events) ? events : [] }
      }));
      setTimelineLoaded(true);
    } catch (error) {
      setResources(current => ({
        ...current,
        timeline: { data: null, source: "error", error: errorText(error) }
      }));
    } finally {
      setTimelineLoading(false);
    }
  }

  function changeHost(value) {
    setHostName(value);
    setGraphsLoaded(false);
    setTimelineLoaded(false);
    setResources(current => ({
      ...current,
      graphs: { ...EMPTY_RESOURCE },
      timeline: { ...EMPTY_RESOURCE, data: [] }
    }));
  }

  function requestRuleChange(rule, enabled) {
    return new Promise(resolve => {
      ruleChangeResolver.current = resolve;
      setRuleReason("");
      setRuleReasonError("");
      setRuleChange({ rule, enabled });
      setUpdatingRuleId(rule.rule_id ?? rule.id);
    });
  }

  function cancelRuleChange() {
    ruleChangeResolver.current?.();
    ruleChangeResolver.current = null;
    setRuleChange(null);
    setUpdatingRuleId(null);
  }

  async function confirmRuleChange() {
    const reason = ruleReason.trim();
    if (reason.length < 10) {
      setRuleReasonError("Enter a reason with at least 10 characters.");
      return;
    }
    const { rule, enabled } = ruleChange;
    const ruleId = rule.rule_id ?? rule.id;
    setSavingRule(true);
    const result = await socApi.updateDetectionRule(ruleId, {
      environment: rule.environment || "dev",
      enabled,
      tuning: rule.tuning || {},
      reason
    });
    const failure = result.ok === false || result.applied === false || result.error;
    ruleChangeResolver.current?.(result);
    ruleChangeResolver.current = null;
    setRuleChange(null);
    setUpdatingRuleId(null);
    setSavingRule(false);
    if (failure) {
      setNotice({ severity: "error", message: result.error || "The server did not apply this rule change." });
      return;
    }
    setNotice({ severity: "success", message: `Rule ${ruleId} updated.` });
    await refreshResource("rules");
  }

  async function saveSuppression(body) {
    const result = await socApi.createSuppression(body);
    if (!result.ok || !result.applied) return result;
    setNotice({ severity: "success", message: "Suppression saved." });
    await refreshResource("suppressions");
    return result;
  }

  async function revokeSuppression(suppression) {
    const result = await socApi.revokeSuppression(suppression.id);
    if (!result.ok || !result.applied) {
      setNotice({ severity: "error", message: result.error || "The server did not revoke the suppression." });
      return;
    }
    setNotice({ severity: "success", message: "Suppression revoked." });
    await refreshResource("suppressions");
  }

  async function saveSearch(body) {
    const result = await socApi.saveSearch(body);
    if (!result.ok || !result.applied) return result;
    setNotice({ severity: "success", message: "Saved search stored." });
    await refreshResource("savedSearches");
    return result;
  }

  async function runSearch(search) {
    const result = await socApi.runSavedSearch(search.id);
    if (!result.ok || !result.applied) return result;
    const matches = result.data?.total ?? result.data?.results?.length ?? 0;
    setSearchRun({ name: search.name, matches, source: result.source });
    return result;
  }

  async function updateUser(user, body) {
    const result = await socApi.updateUser(user.id || user.sub, body);
    if (!result.ok || !result.applied) return result;
    setNotice({ severity: "success", message: "User role update applied by Keycloak." });
    await refreshResource("users");
    return result;
  }

  async function exportReport() {
    const result = await socApi.exportPDF("detection_rules", {
      title: "CyberCore detection rules report",
      filters: { environment: "dev" }
    });
    if (!result.data) {
      setNotice({ severity: "error", message: result.error || "Report export returned no file." });
      return;
    }
    const url = URL.createObjectURL(result.data);
    const link = document.createElement("a");
    link.href = url;
    link.download = "cybercore-phase-1-foundation.pdf";
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    setNotice({
      severity: result.source === "demo" ? "warning" : "success",
      message: result.source === "demo"
        ? "Downloaded a labeled demo PDF; it was not generated by the report API."
        : "Downloaded the report generated by the API."
    });
  }

  const errors = useMemo(() => Object.entries(resources)
    .filter(([, result]) => result.error)
    .map(([key, result]) => `${key}: ${result.error}`), [resources]);
  const hasDemoData = Object.values(resources).some(resource => resource.source === "demo");
  const hostEvents = resources.timeline.data || [];
  const sourceTypes = [...new Set(hostEvents.map(event => event.source_type || event.sourceType).filter(Boolean))];
  const hostSeries = resources.graphs.data?.series || [];
  const hostSparkline = hostSeries.map(bucket => Number(bucket.count) || 0);
  const suppressions = resources.suppressions.data || [];
  const users = resources.users.data || { users: [], roles: [] };

  return (
    <Layout
      title="Phase 1 UI Foundation"
      subtitle="Interactive surface for the shared SOC components and their API contracts"
      connected={connected}
      onOpenPalette={onOpenPalette}
      topRight={(
        <Stack direction="row" gap={1}>
          <Button size="small" onClick={() => void loadCoreData()} disabled={coreLoading} startIcon={coreLoading ? <CircularProgress size={14} /> : <RefreshIcon />}>
            Refresh
          </Button>
          <Button size="small" variant="contained" onClick={() => void exportReport()} startIcon={<DownloadIcon />}>
            Export PDF
          </Button>
        </Stack>
      )}
    >
      <Stack spacing={2}>
        <Alert severity="info">
          This Phase 1 workbench exercises shared components. Demo data is visibly labeled, authorization failures remain errors, and writes are never simulated as successful.
        </Alert>
        {hasDemoData && <DemoDataBanner source="demo" />}
        {errors.length > 0 && (
          <Alert severity="error">
            Some live reads failed and are not being replaced with demo data.
            <Box component="ul" sx={{ my: 0.75, pl: 2.5 }}>
              {errors.slice(0, 6).map(error => <li key={error}>{error}</li>)}
            </Box>
          </Alert>
        )}
        {notice && (
          <Alert severity={notice.severity} onClose={() => setNotice(null)}>
            {notice.message}
          </Alert>
        )}

        <Grid container spacing={2}>
          <Grid item xs={12} md={6}>
            <Panel title="Collector status" source={resources.collector.source} meta="Persisted agent heartbeat summary">
              <ResourceState
                loading={coreLoading}
                error={resources.collector.error}
                errorCode={resources.collector.errorCode}
                source={resources.collector.source}
                onRetry={() => void refreshResource("collector")}
                empty={!resources.collector.data}
              >
                <Stack direction="row" alignItems="center" justifyContent="space-between" gap={2}>
                  <Box>
                    <Typography sx={{ fontSize: 24, fontWeight: 800, textTransform: "capitalize" }}>
                      {resources.collector.data?.state || "Unknown"}
                    </Typography>
                    <Typography variant="caption" color="text.secondary">
                      {resources.collector.data?.activeAgents ?? 0} active of {resources.collector.data?.totalAgents ?? 0} agents
                    </Typography>
                  </Box>
                  <Chip label={`${resources.collector.data?.disconnectedAgents ?? 0} disconnected`} size="small" />
                </Stack>
                <Typography variant="caption" color="text.secondary" sx={{ display: "block", mt: 1 }}>
                  Last heartbeat: {displayTime(resources.collector.data?.lastUpdate)}
                </Typography>
              </ResourceState>
            </Panel>
          </Grid>
          <Grid item xs={12} md={6}>
            <Panel title="Host activity sparkline" source={resources.graphs.source} meta={hostName}>
              <Stack direction="row" alignItems="center" justifyContent="space-between" gap={2}>
                <Box>
                  <Typography sx={{ fontSize: 24, fontWeight: 800 }}>
                    {resources.graphs.data?.totalEvents?.toLocaleString?.() ?? "—"}
                  </Typography>
                  <Typography variant="caption" color="text.secondary">events in selected range</Typography>
                </Box>
                <HostSparkline
                  data={hostSparkline}
                  label={`${hostName} recent event volume`}
                  loading={graphLoading}
                  error={resources.graphs.error}
                  errorCode={resources.graphs.errorCode}
                  source={resources.graphs.source}
                  onRetry={() => void loadGraphs()}
                />
              </Stack>
            </Panel>
          </Grid>
        </Grid>

        <Grid container spacing={2}>
          <Grid item xs={12} lg={7}>
            <Panel title="Detection rules" source={resources.rules.source} meta={`${resources.rules.data?.length || 0} loaded · dev environment`}>
              <RuleTable
                rules={resources.rules.data || []}
                loading={coreLoading}
                error={resources.rules.error}
                errorCode={resources.rules.errorCode}
                source={resources.rules.source}
                onRetry={() => void refreshResource("rules")}
                onToggle={requestRuleChange}
                updatingId={updatingRuleId}
                canAdmin={canAdmin}
              />
            </Panel>
          </Grid>
          <Grid item xs={12} lg={5}>
            <Panel title="Create suppression" source={resources.suppressions.source} meta="Requires an authorized API write">
              <SuppressionForm
                rules={resources.rules.data || []}
                loading={coreLoading}
                error={resources.suppressions.error}
                errorCode={resources.suppressions.errorCode}
                source={resources.suppressions.source}
                onRetry={() => void refreshResource("suppressions")}
                canAdmin={canAdmin}
                onSubmit={saveSuppression}
              />
            </Panel>
          </Grid>
        </Grid>

        <Panel title="Suppressions" source={resources.suppressions.source} meta={`${suppressions.length} records`}>
          <ResourceState
            loading={coreLoading}
            error={resources.suppressions.error}
            errorCode={resources.suppressions.errorCode}
            source={resources.suppressions.source}
            onRetry={() => void refreshResource("suppressions")}
            empty={!suppressions.length}
            emptyMessage="No suppressions yet"
          >
            <Box sx={{ overflowX: "auto" }}>
              <Table size="small" aria-label="Active detection suppressions">
                <TableHead>
                  <TableRow>
                    <TableCell>Rule</TableCell>
                    <TableCell>Host</TableCell>
                    <TableCell>User</TableCell>
                    <TableCell>Status</TableCell>
                    <TableCell>Reason / expiry</TableCell>
                    <TableCell align="right">Action</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {suppressions.map(suppression => (
                    <TableRow key={suppression.id}>
                      <TableCell>{suppression.rule_id}</TableCell>
                      <TableCell>{suppression.hostname}</TableCell>
                      <TableCell>{suppression.user_name}</TableCell>
                      <TableCell>
                        <Chip
                          size="small"
                          label={suppression.expired ? "Expired" : suppression.active === false ? "Revoked" : "Active"}
                        />
                      </TableCell>
                      <TableCell sx={{ minWidth: 180 }}>
                        <Typography variant="body2">{suppression.reason}</Typography>
                        <Typography variant="caption" color="text.secondary">{displayTime(suppression.expires_at)}</Typography>
                      </TableCell>
                      <TableCell align="right">
                        <Button
                          size="small"
                          color="error"
                          disabled={!canAdmin || suppression.active === false || suppression.expired}
                          title={canAdmin ? undefined : "This action requires an admin role."}
                          onClick={() => void revokeSuppression(suppression)}
                        >
                          Revoke
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Box>
          </ResourceState>
        </Panel>

        <Panel
          title="Host graphs"
          source={resources.graphs.source}
          meta={`${hostName} · ${range}`}
          action={(
            <Stack direction="row" spacing={1} alignItems="center">
              <TextField
                size="small"
                label="Hostname"
                value={hostName}
                onChange={event => changeHost(event.target.value)}
                sx={{ width: 170 }}
              />
              <Button size="small" onClick={() => void loadGraphs()} disabled={graphLoading}>
                {graphLoading ? <CircularProgress size={15} /> : "Load graphs"}
              </Button>
            </Stack>
          )}
        >
          <HostGraphsPanel
            data={resources.graphs.data}
            range={range}
            loading={graphLoading}
            error={resources.graphs.error}
            errorCode={resources.graphs.errorCode}
            source={resources.graphs.source}
            onRetry={() => void loadGraphs()}
            onRangeChange={value => {
              setRange(value);
              if (graphsLoaded) void loadGraphs(value);
            }}
          />
        </Panel>

        <Panel
          title="Entity event timeline"
          source={resources.timeline.source}
          meta={`${hostName} · latest 50`}
          action={(
            <Button size="small" onClick={() => void loadTimeline()} disabled={timelineLoading}>
              {timelineLoading ? <CircularProgress size={15} /> : "Load timeline"}
            </Button>
          )}
        >
          <EntityTimeline
            events={hostEvents}
            loading={timelineLoading}
            error={resources.timeline.error}
            errorCode={resources.timeline.errorCode}
            source={resources.timeline.source}
            onRetry={() => void loadTimeline()}
            sourceType={sourceType}
            onSourceTypeChange={setSourceType}
            sourceTypes={sourceTypes.length ? sourceTypes : HOST_SOURCE_TYPES}
          />
        </Panel>

        <Grid container spacing={2}>
          <Grid item xs={12} lg={7}>
            <Panel title="Saved searches" source={resources.savedSearches.source} meta="User-scoped PostgreSQL storage">
              <SavedSearchesPanel
                searches={resources.savedSearches.data || []}
                loading={coreLoading}
                error={resources.savedSearches.error}
                errorCode={resources.savedSearches.errorCode}
                source={resources.savedSearches.source}
                onRetry={() => void refreshResource("savedSearches")}
                onSave={saveSearch}
                onRun={runSearch}
              />
              {searchRun && (
                <Alert severity="success" sx={{ mt: 1.5 }}>
                  “{searchRun.name}” returned {searchRun.matches} rows ({searchRun.source}).
                </Alert>
              )}
            </Panel>
          </Grid>
          <Grid item xs={12} lg={5}>
            <Panel title="Audit trail" source={resources.audit.source} meta={`latest ${resources.audit.data?.length || 0}`}>
              <AuditTable
                entries={resources.audit.data || []}
                loading={coreLoading}
                error={resources.audit.error}
                errorCode={resources.audit.errorCode}
                source={resources.audit.source}
                onRetry={() => void refreshResource("audit")}
              />
            </Panel>
          </Grid>
        </Grid>

        <Panel title="Identity directory" source={resources.users.source} meta="Role writes remain guarded by backend configuration">
          <UserManagementTable
            users={users.users || []}
            roles={users.roles?.length ? users.roles : ["viewer", "analyst", "admin"]}
            loading={coreLoading}
            error={resources.users.error}
            errorCode={resources.users.errorCode}
            source={resources.users.source}
            onRetry={() => void refreshResource("users")}
            canAdmin={canAdmin}
            onUpdate={updateUser}
          />
        </Panel>
      </Stack>

      <Dialog open={Boolean(ruleChange)} onClose={cancelRuleChange} fullWidth maxWidth="sm">
        <DialogTitle>{ruleChange?.enabled ? "Enable detection rule" : "Disable detection rule"}</DialogTitle>
        <DialogContent>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
            Rule {ruleChange?.rule?.rule_id ?? ruleChange?.rule?.id}. The API requires a reason and admin authorization.
          </Typography>
          <TextField
            autoFocus
            fullWidth
            multiline
            minRows={2}
            label="Reason (at least 10 characters)"
            value={ruleReason}
            onChange={event => {
              setRuleReason(event.target.value);
              setRuleReasonError("");
            }}
            error={Boolean(ruleReasonError)}
            helperText={ruleReasonError}
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={cancelRuleChange} disabled={savingRule}>Cancel</Button>
          <Button onClick={() => void confirmRuleChange()} variant="contained" disabled={!ruleChange || savingRule || ruleReason.trim().length < 10}>
            Save change
          </Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}
