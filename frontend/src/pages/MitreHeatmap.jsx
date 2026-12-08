import { memo, useCallback, useEffect, useMemo, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Chip,
  Drawer,
  FormControl,
  FormControlLabel,
  IconButton,
  InputLabel,
  MenuItem,
  Select,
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
import DownloadIcon from "@mui/icons-material/DownloadRounded";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import SearchIcon from "@mui/icons-material/SearchRounded";
import CloseIcon from "@mui/icons-material/CloseRounded";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import ResourceState from "../components/ResourceState.jsx";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { socApi } from "../services/socApi.js";
import { colors } from "../theme.js";
import {
  buildMitreCoverageCsv,
  filterMitreTactics,
  getUnknownTechniqueRows,
  MITRE_EFFECTIVENESS_DISCLAIMER,
  MITRE_SOURCES,
  parseMitreFilters,
  updateMitreSearchParams
} from "./mitreHeatmapHelpers.js";
import { useSearchParams } from "react-router-dom";

const EMPTY_RESOURCE = {
  data: null,
  source: "unavailable",
  error: null,
  errorCode: null,
  status: null
};
const SOURCE_LABELS = {
  sigma: "Sigma",
  correlation: "Correlation",
  "threat-intel": "Threat intel"
};
const STATE_STYLE = {
  covered: { label: "Mapped", color: colors.ok, background: "rgba(52,211,153,.08)" },
  partial: { label: "Partial", color: colors.warn, background: "rgba(251,191,36,.08)" },
  none: { label: "No rule", color: colors.textFaint, background: "rgba(119,144,171,.07)" }
};
const PARTIAL_REASON_LABELS = {
  all_mapped_rules_disabled: "all mapped rules are disabled",
  scope_suppression_active: "a scope-specific suppression is active",
  subtechnique_mapping_incomplete: "some listed sub-techniques lack an enabled rule"
};

function stateDescription(technique) {
  const counts = `${technique.enabled_rule_count} enabled, ${technique.disabled_rule_count} disabled`;
  if (technique.coverage_state === "covered") return `Mapped rule coverage; ${counts}.`;
  if (technique.coverage_state === "partial") {
    const reasons = technique.partial_reasons
      ?.map(reason => PARTIAL_REASON_LABELS[reason] || reason)
      .join(", ") || "incomplete mapping";
    return `Partial mapping: ${reasons}; ${counts}.`;
  }
  return "No rule maps to this technique under the selected source filters.";
}

const TechniqueCell = memo(function TechniqueCell({ technique, tactic, selected, onSelect }) {
  const style = STATE_STYLE[technique.coverage_state] || STATE_STYLE.none;
  return (
    <Tooltip describeChild title={stateDescription(technique)}>
      <Button
        onClick={() => onSelect(technique.id)}
        aria-label={`${technique.id}, ${technique.name}, ${tactic}, ${style.label}, ${technique.mapped_rule_ids.length} mapped rules`}
        aria-pressed={selected}
        sx={{
          display: "block",
          width: "100%",
          minWidth: 0,
          minHeight: 65,
          p: 0.9,
          borderRadius: "8px",
          textAlign: "left",
          textTransform: "none",
          color: colors.text,
          border: `1px solid ${selected ? colors.accent : colors.panelBorder}`,
          borderLeft: `3px solid ${style.color}`,
          background: selected ? "rgba(var(--accent-rgb),.12)" : style.background,
          "&:hover": {
            background: "rgba(var(--accent-rgb),.12)",
            borderColor: colors.accent
          }
        }}
      >
        <Stack direction="row" alignItems="center" justifyContent="space-between" gap={0.5}>
          <Typography sx={{ font: "700 10px Consolas, monospace", color: style.color }}>
            {technique.id}
          </Typography>
          <Typography sx={{ fontSize: 9, color: colors.textFaint }}>
            {technique.mapped_rule_ids.length ? `${technique.mapped_rule_ids.length} rules` : "—"}
          </Typography>
        </Stack>
        <Typography
          sx={{
            mt: 0.35,
            fontSize: 10,
            lineHeight: 1.25,
            color: colors.textDim,
            display: "-webkit-box",
            WebkitLineClamp: 2,
            WebkitBoxOrient: "vertical",
            overflow: "hidden"
          }}
        >
          {technique.name}
        </Typography>
      </Button>
    </Tooltip>
  );
});

function stateChip(state) {
  const style = STATE_STYLE[state] || STATE_STYLE.none;
  return (
    <Chip
      size="small"
      label={style.label}
      sx={{
        height: 22,
        color: style.color,
        borderColor: style.color,
        bgcolor: style.background,
        fontSize: 10,
        fontWeight: 800
      }}
      variant="outlined"
    />
  );
}

function tuningSummary(tuning = {}) {
  const values = [];
  if (tuning.threshold !== null && tuning.threshold !== undefined) {
    values.push(`threshold ${tuning.threshold}`);
  }
  if (tuning.window_seconds !== null && tuning.window_seconds !== undefined) {
    values.push(`${tuning.window_seconds}s`);
  }
  if (tuning.min_confidence !== null && tuning.min_confidence !== undefined) {
    values.push(`confidence ${tuning.min_confidence}%`);
  }
  if (tuning.allowlist_fields?.length) {
    values.push(`allowlist ${tuning.allowlist_fields.length} fields / ${tuning.allowlist_value_count} values`);
  }
  return values.length ? values.join(" · ") : "No tuning overrides";
}

function downloadText(filename, content, type) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function Metric({ label, value, hint, color }) {
  return (
    <Box
      sx={{
        p: 1.45,
        minHeight: 92,
        borderRadius: "10px",
        border: `1px solid ${colors.panelBorder}`,
        background: "linear-gradient(145deg, rgba(var(--accent-rgb),.055), transparent 70%)"
      }}
    >
      <Typography sx={{ color: colors.textFaint, fontSize: 10, fontWeight: 800, letterSpacing: ".1em", textTransform: "uppercase" }}>
        {label}
      </Typography>
      <Typography sx={{ mt: 0.4, color, fontSize: 24, lineHeight: 1.1, fontWeight: 800, fontVariantNumeric: "tabular-nums" }}>
        {value}
      </Typography>
      <Typography sx={{ mt: 0.25, color: colors.textDim, fontSize: 10 }}>
        {hint}
      </Typography>
    </Box>
  );
}

export default function MitreHeatmap({ onOpenPalette }) {
  const { connected } = useLiveConnection();
  const [searchParams, setSearchParams] = useSearchParams();
  const filters = useMemo(() => parseMitreFilters(searchParams), [searchParams]);
  const [matrixResource, setMatrixResource] = useState({ ...EMPTY_RESOURCE });
  const [detailResource, setDetailResource] = useState({ ...EMPTY_RESOURCE });
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [retryKey, setRetryKey] = useState(0);
  const [exportError, setExportError] = useState("");

  const serverFilterKey = JSON.stringify({
    sources: filters.sources,
    environment: filters.environment,
    includeSubtechniques: filters.includeSubtechniques
  });
  const serverFilters = useMemo(() => ({
    sources: filters.sources,
    environment: filters.environment,
    includeSubtechniques: filters.includeSubtechniques
  }), [serverFilterKey]);

  const updateFilters = useCallback(patch => {
    setSearchParams(current => updateMitreSearchParams(
      current,
      parseMitreFilters(current),
      patch
    ));
  }, [setSearchParams]);

  useEffect(() => {
    let active = true;
    setLoading(true);
    socApi.getMitreMatrix(serverFilters).then(result => {
      if (!active) return;
      setMatrixResource(result.ok === false
        ? { ...result, data: null }
        : result);
    }).catch(error => {
      if (!active) return;
      setMatrixResource({
        ...EMPTY_RESOURCE,
        source: "error",
        error: error instanceof Error ? error.message : String(error),
        errorCode: error?.code || null
      });
    }).finally(() => {
      if (active) setLoading(false);
    });
    return () => { active = false; };
  }, [serverFilters, retryKey]);

  useEffect(() => {
    if (!filters.techniqueId) {
      setDetailResource({ ...EMPTY_RESOURCE });
      setDetailLoading(false);
      return undefined;
    }
    let active = true;
    setDetailLoading(true);
    socApi.getMitreTechnique(filters.techniqueId, serverFilters).then(result => {
      if (!active) return;
      setDetailResource(result.ok === false
        ? { ...result, data: null }
        : result);
    }).catch(error => {
      if (!active) return;
      setDetailResource({
        ...EMPTY_RESOURCE,
        source: "error",
        error: error instanceof Error ? error.message : String(error),
        errorCode: error?.code || null
      });
    }).finally(() => {
      if (active) setDetailLoading(false);
    });
    return () => { active = false; };
  }, [filters.techniqueId, serverFilters]);

  const matrix = matrixResource.data;
  const visibleTactics = useMemo(
    () => filterMitreTactics(matrix?.tactics || [], filters),
    [matrix, filters]
  );
  const visibleCount = visibleTactics.reduce((total, tactic) => total + tactic.techniques.length, 0);
  const source = matrixResource.source || "unavailable";
  const selectedTechnique = detailResource.data?.technique || null;

  const selectTechnique = useCallback(id => {
    updateFilters({ techniqueId: id });
  }, [updateFilters]);

  const closeDetail = useCallback(() => {
    updateFilters({ techniqueId: "" });
  }, [updateFilters]);

  const exportCsv = () => {
    if (!matrix) return;
    const demo = source === "demo";
    downloadText(
      `${demo ? "DEMO-" : ""}mitre-attack-coverage.csv`,
      buildMitreCoverageCsv(matrix, filters, source),
      "text/csv;charset=utf-8"
    );
  };

  const exportNavigator = async () => {
    setExportError("");
    const result = await socApi.getMitreNavigator({
      ...serverFilters,
      state: filters.state,
      query: filters.query
    });
    if (result.ok === false || result.error) {
      setExportError(result.error || "Navigator export failed.");
      return;
    }
    const demo = result.source === "demo";
    const layer = result.data;
    if (demo) {
      layer.name = `DEMO DATA - ${layer.name}`;
      layer.description = `DEMO DATA - synthetic sample only; not live coverage. ${layer.description}`;
    }
    downloadText(
      `${demo ? "DEMO-" : ""}mitre-attack-navigator-layer.json`,
      `${JSON.stringify(layer, null, 2)}\n`,
      "application/json"
    );
  };

  const summary = matrix?.summary || {};
  const mappedCount = (summary.covered || 0) + (summary.partial || 0);
  const unknownTechniqueRows = getUnknownTechniqueRows(matrix || {});

  return (
    <Layout
      title="ATT&CK coverage matrix"
      subtitle="Pinned Enterprise v14.1 reference · analyst-visible rule mappings"
      connected={connected}
      onOpenPalette={onOpenPalette}
    >
      <Stack spacing={2}>
        <Alert severity="info" sx={{ border: `1px solid ${colors.panelBorder}` }}>
          {MITRE_EFFECTIVENESS_DISCLAIMER} A mapping does not prove telemetry is collected or alerts fire.
          Scope-specific suppressions and incomplete parent/sub-technique mappings are marked partial.
        </Alert>

        {exportError && <Alert severity="error" onClose={() => setExportError("")}>{exportError}</Alert>}

        <ResourceState
          loading={loading}
          error={matrixResource.error}
          errorCode={matrixResource.errorCode}
          source={source}
          onRetry={() => setRetryKey(value => value + 1)}
          empty={!loading && !matrix && !matrixResource.error}
          emptyMessage="No ATT&CK matrix data is available."
        >
          {matrix && (
            <Stack spacing={2}>
              <Panel
                title="Coverage at a glance"
                meta={`ATT&CK ${matrix.attack_release} · ${summary.total_techniques || 0} techniques · ${summary.total_rules || 0} rules · ${matrix.cache_ttl_seconds ?? "demo"}s cache`}
                source={source}
                action={
                  <Stack direction="row" gap={0.7} flexWrap="wrap">
                    <Button
                      size="small"
                      startIcon={<DownloadIcon />}
                      onClick={exportCsv}
                      disabled={loading}
                    >
                      CSV
                    </Button>
                    <Button
                      size="small"
                      startIcon={<DownloadIcon />}
                      onClick={exportNavigator}
                      disabled={loading}
                    >
                      Navigator layer
                    </Button>
                    <Button
                      size="small"
                      startIcon={<RefreshIcon />}
                      onClick={() => setRetryKey(value => value + 1)}
                      disabled={loading}
                    >
                      Refresh
                    </Button>
                  </Stack>
                }
              >
                <Box sx={{
                  display: "grid",
                  gridTemplateColumns: { xs: "repeat(2, minmax(0, 1fr))", lg: "repeat(4, minmax(0, 1fr))" },
                  gap: 1
                }}>
                  <Metric label="Mapped" value={mappedCount} hint="covered + partial" color={colors.accent} />
                  <Metric label="Covered" value={summary.covered ?? 0} hint="enabled mapped rules" color={colors.ok} />
                  <Metric label="Uncovered" value={summary.none ?? 0} hint="no rule in selected sources" color={colors.textFaint} />
                  <Metric
                    label="Sub-techniques mapped"
                    value={`${summary.subtechnique_percentage ?? 0}%`}
                    hint={`${summary.subtechniques_with_rules ?? 0} of ${summary.subtechnique_total ?? 0}`}
                    color={colors.warn}
                  />
                </Box>
                <Stack direction="row" gap={1} flexWrap="wrap" sx={{ mt: 1.3 }}>
                  {Object.entries(STATE_STYLE).map(([state, style]) => (
                    <Stack key={state} direction="row" alignItems="center" gap={0.5}>
                      {stateChip(state)}
                      <Typography sx={{ color: colors.textFaint, fontSize: 10 }}>
                        {state === "covered" ? "enabled rule mapping" : state === "partial" ? "disabled, suppressed, or incomplete" : "no matching rule"}
                      </Typography>
                    </Stack>
                  ))}
                </Stack>
              </Panel>

              <Panel
                title="Filter the matrix"
                meta="Filters are reflected in the URL"
                source={source}
              >
                <Box sx={{
                  display: "grid",
                  gridTemplateColumns: { xs: "1fr", md: "2fr 1fr 1fr 1fr" },
                  gap: 1.1,
                  alignItems: "center"
                }}>
                  <TextField
                    size="small"
                    label="Search technique, rule ID, or name"
                    value={filters.query}
                    onChange={event => updateFilters({ query: event.target.value })}
                    InputProps={{
                      startAdornment: <SearchIcon sx={{ color: colors.textFaint, mr: 1, fontSize: 18 }} />
                    }}
                  />
                  <FormControl size="small">
                    <InputLabel id="mitre-sources-label">Rule source</InputLabel>
                    <Select
                      labelId="mitre-sources-label"
                      multiple
                      value={filters.sources}
                      label="Rule source"
                      renderValue={selected => selected.map(value => SOURCE_LABELS[value]).join(", ")}
                      onChange={event => updateFilters({ sources: event.target.value })}
                    >
                      {MITRE_SOURCES.map(item => (
                        <MenuItem key={item} value={item}>
                          <Checkbox checked={filters.sources.includes(item)} size="small" />
                          {SOURCE_LABELS[item]}
                        </MenuItem>
                      ))}
                    </Select>
                  </FormControl>
                  <FormControl size="small">
                    <InputLabel id="mitre-environment-label">Environment</InputLabel>
                    <Select
                      labelId="mitre-environment-label"
                      value={filters.environment}
                      label="Environment"
                      onChange={event => updateFilters({ environment: event.target.value })}
                    >
                      {["dev", "test", "prod"].map(item => (
                        <MenuItem key={item} value={item}>{item.toUpperCase()}</MenuItem>
                      ))}
                    </Select>
                  </FormControl>
                  <FormControl size="small">
                    <InputLabel id="mitre-state-label">Coverage state</InputLabel>
                    <Select
                      labelId="mitre-state-label"
                      value={filters.state}
                      label="Coverage state"
                      onChange={event => updateFilters({ state: event.target.value })}
                    >
                      <MenuItem value="all">All states</MenuItem>
                      <MenuItem value="covered">Mapped</MenuItem>
                      <MenuItem value="partial">Partial</MenuItem>
                      <MenuItem value="none">No rule</MenuItem>
                    </Select>
                  </FormControl>
                </Box>
                <Stack direction={{ xs: "column", sm: "row" }} alignItems={{ sm: "center" }} justifyContent="space-between" gap={0.8} sx={{ mt: 0.5 }}>
                  <FormControlLabel
                    control={
                      <Checkbox
                        size="small"
                        checked={filters.includeSubtechniques}
                        onChange={event => updateFilters({ includeSubtechniques: event.target.checked })}
                      />
                    }
                    label={<Typography sx={{ fontSize: 11, color: colors.textDim }}>Include sub-techniques</Typography>}
                  />
                  <Typography sx={{ fontSize: 10, color: colors.textFaint }}>
                    {visibleCount} cells · {matrix.source_rule_counts && Object.entries(matrix.source_rule_counts)
                      .map(([sourceName, count]) => `${SOURCE_LABELS[sourceName]} ${count}`)
                      .join(" / ")}
                  </Typography>
                </Stack>
              </Panel>

              {summary.unmapped_rule_count > 0 && (
                <Alert severity="warning">
                  {summary.unmapped_rule_count} selected rule(s) have no valid ATT&CK mapping.
                  {matrix.unknown_mappings?.length > 0
                    ? ` Unknown IDs are reported separately (${matrix.unknown_mappings.map(item => item.technique_id).join(", ")}); they were not added to the pinned technique universe.`
                    : " Unmapped rules are listed in the matrix API response and Navigator layer description."}
                </Alert>
              )}
              {(matrix.unmapped_rules?.length > 0 || unknownTechniqueRows.length > 0) && (
                <Panel
                  title="Unmapped rules and unknown IDs"
                  meta={`${matrix.unmapped_rules?.length || 0} unmapped rule(s) · ${unknownTechniqueRows.length} unknown ID(s)`}
                  source={source}
                >
                  <Stack spacing={0.65}>
                    {(matrix.unmapped_rules || []).map(rule => (
                      <Stack
                        key={`${rule.source}-${rule.rule_id}`}
                        direction={{ xs: "column", sm: "row" }}
                        justifyContent="space-between"
                        gap={0.5}
                        sx={{ py: 0.55, borderBottom: `1px solid ${colors.panelBorder}` }}
                      >
                        <Typography sx={{ fontSize: 11, color: colors.textDim }}>
                          <Box component="span" sx={{ mr: 0.8, color: colors.accent, font: "700 10px Consolas, monospace" }}>
                            {rule.rule_id}
                          </Box>
                          {rule.title}
                        </Typography>
                        <Typography sx={{ fontSize: 10, color: colors.textFaint }}>
                          {SOURCE_LABELS[rule.source] || rule.source}
                          {rule.unknown_technique_ids?.length
                            ? ` · unknown: ${rule.unknown_technique_ids.join(", ")}`
                            : ""}
                        </Typography>
                      </Stack>
                    ))}
                    {unknownTechniqueRows.map(item => (
                      <Typography key={item.techniqueId} sx={{ fontSize: 10, color: colors.warn }}>
                        Unknown technique ID {item.techniqueId}, referenced by rules {item.ruleIds.join(", ")}.
                      </Typography>
                    ))}
                  </Stack>
                </Panel>
              )}

              {visibleCount === 0 ? (
                <Panel title="No matching techniques" source={source}>
                  <Typography sx={{ color: colors.textDim, fontSize: 12 }}>
                    Change the text or coverage-state filter to see matching ATT&CK entries.
                  </Typography>
                </Panel>
              ) : (
                <Panel
                  title="Technique matrix"
                  meta={`${visibleTactics.length} tactic columns · select a cell for mapped-rule detail`}
                  source={source}
                  sx={{ p: 0, overflow: "hidden" }}
                >
                  <Box
                    role="region"
                    aria-label="Scrollable ATT&CK tactic matrix"
                    tabIndex={0}
                    sx={{ overflowX: "auto", px: 1.5, pb: 1.5 }}
                  >
                    <Box sx={{
                      display: "grid",
                      gridTemplateColumns: `repeat(${visibleTactics.length}, minmax(176px, 1fr))`,
                      minWidth: `${visibleTactics.length * 190}px`,
                      gap: 0.8
                    }}>
                      {visibleTactics.map(tactic => (
                        <Box
                          key={tactic.id}
                          component="section"
                          aria-label={`${tactic.name} tactic`}
                          sx={{ minWidth: 0 }}
                        >
                          <Stack
                            direction="row"
                            alignItems="center"
                            justifyContent="space-between"
                            sx={{
                              position: "sticky",
                              top: 0,
                              zIndex: 1,
                              p: 0.9,
                              mb: 0.7,
                              borderBottom: `2px solid ${colors.accent}`,
                              bgcolor: colors.panel
                            }}
                          >
                            <Typography sx={{ fontSize: 11, fontWeight: 800 }}>{tactic.name}</Typography>
                            <Typography sx={{ font: "10px Consolas, monospace", color: colors.textFaint }}>
                              {String(tactic.order).padStart(2, "0")}
                            </Typography>
                          </Stack>
                          <Stack gap={0.55}>
                            {tactic.techniques.map(technique => (
                              <TechniqueCell
                                key={technique.id}
                                technique={technique}
                                tactic={tactic.name}
                                selected={filters.techniqueId === technique.id}
                                onSelect={selectTechnique}
                              />
                            ))}
                          </Stack>
                        </Box>
                      ))}
                    </Box>
                  </Box>
                </Panel>
              )}

              <Panel
                title="Snapshot and methodology"
                meta={`ATT&CK ${matrix.attack_release} · ${matrix.source_snapshot?.revision || "pinned snapshot"}`}
                source={source}
              >
                <Typography sx={{ color: colors.textDim, fontSize: 11, lineHeight: 1.65 }}>
                  This matrix uses the offline ATT&CK Enterprise snapshot shipped with the backend. A parent technique rolls up rules mapped to itself and its listed sub-techniques; parent coverage is partial while any listed sub-technique lacks an enabled, unsuppressed rule. Active suppressions are summarized by rule only; hostnames and usernames are not returned. Last-fired and alert-hit aggregates are not queried because the alerts table has no rule-ID index.
                  Source counts classify Sigma metadata, correlation engines, and the dedicated threat-intelligence rule. Threat-intelligence matches have no ATT&CK behavior mapping unless an explicit technique is added to the source rule.
                </Typography>
              </Panel>
            </Stack>
          )}
        </ResourceState>
      </Stack>

      <Drawer
        anchor="right"
        open={Boolean(filters.techniqueId)}
        onClose={closeDetail}
        PaperProps={{
          sx: {
            width: { xs: "100%", sm: 620 },
            maxWidth: "100%",
            p: 2.2,
            bgcolor: colors.bgSoft,
            borderLeft: `1px solid ${colors.panelBorder}`
          }
        }}
      >
        <Stack direction="row" alignItems="flex-start" justifyContent="space-between" gap={1} sx={{ mb: 1.5 }}>
          <Box>
            <Typography sx={{ color: colors.accent, font: "700 11px Consolas, monospace", letterSpacing: ".1em" }}>
              TECHNIQUE DETAIL
            </Typography>
            <Typography variant="h6" sx={{ mt: 0.3 }}>
              {selectedTechnique?.id || filters.techniqueId}
            </Typography>
            <Typography sx={{ color: colors.textDim, fontSize: 12 }}>
              {selectedTechnique?.name || "Loading technique detail"}
            </Typography>
          </Box>
          <Tooltip title="Close detail">
            <IconButton aria-label="Close technique detail" onClick={closeDetail} size="small">
              <CloseIcon />
            </IconButton>
          </Tooltip>
        </Stack>
        <ResourceState
          loading={detailLoading}
          error={detailResource.error}
          errorCode={detailResource.errorCode}
          source={detailResource.source || source}
          onRetry={() => setRetryKey(value => value + 1)}
          empty={!detailLoading && !detailResource.error && !detailResource.data?.technique}
          emptyMessage="This technique is not present in the pinned snapshot or selected matrix."
        >
          {detailResource.data?.technique && (
            <Stack spacing={1.5}>
              <Panel title="Mapping state" source={detailResource.source || source}>
                <Stack direction="row" alignItems="center" gap={0.8} flexWrap="wrap">
                  {stateChip(selectedTechnique.coverage_state)}
                  <Chip size="small" variant="outlined" label={selectedTechnique.tactics.join(", ")} />
                  {selectedTechnique.is_subtechnique && (
                    <Chip size="small" variant="outlined" label={`Sub-technique of ${selectedTechnique.parent_id}`} />
                  )}
                </Stack>
                <Typography sx={{ mt: 1, color: colors.textDim, fontSize: 11 }}>
                  Platforms: {selectedTechnique.platforms.join(", ") || "Not specified in snapshot"}
                </Typography>
                <Typography sx={{ mt: 0.6, color: colors.textDim, fontSize: 11 }}>
                  Direct rules: {detailResource.data.mapping.direct_rule_ids.join(", ") || "none"}
                  {" · "}Parent roll-up rules: {detailResource.data.mapping.rollup_rule_ids.join(", ") || "none"}
                </Typography>
                {selectedTechnique.subtechnique_summary && (
                  <Typography sx={{ mt: 0.6, color: colors.warn, fontSize: 11 }}>
                    {selectedTechnique.subtechnique_summary.with_enabled_rules} of {selectedTechnique.subtechnique_summary.total} listed sub-techniques have enabled, unsuppressed rules.
                  </Typography>
                )}
              </Panel>
              <Panel title="Mapped rules" meta={`${detailResource.data.rules.length} rule(s)`} source={detailResource.source || source}>
                <ResourceState
                  loading={false}
                  empty={detailResource.data.rules.length === 0}
                  emptyMessage="No rules map to this technique under the current source filter."
                >
                  <TableContainer sx={{ maxHeight: "55vh" }}>
                    <Table size="small" stickyHeader aria-label="ATT&CK mapped rules">
                      <TableHead>
                        <TableRow>
                          {["Rule", "Source", "Platform", "State", "Tuning", "Last fired"].map(label => (
                            <TableCell key={label} sx={{ fontSize: 10, fontWeight: 800 }}>{label}</TableCell>
                          ))}
                        </TableRow>
                      </TableHead>
                      <TableBody>
                        {detailResource.data.rules.map(rule => (
                          <TableRow key={rule.rule_id} hover>
                            <TableCell sx={{ minWidth: 180 }}>
                              <Typography sx={{ font: "700 10px Consolas, monospace", color: colors.accent }}>
                                {rule.rule_id}
                              </Typography>
                              <Typography sx={{ fontSize: 10, color: colors.textDim }}>{rule.title}</Typography>
                              {rule.active_suppression_count > 0 && (
                                <Chip
                                  size="small"
                                  color="warning"
                                  label={`${rule.active_suppression_count} scoped suppression(s)`}
                                  sx={{ mt: 0.4, height: 18, fontSize: 9 }}
                                />
                              )}
                            </TableCell>
                            <TableCell sx={{ fontSize: 10 }}>
                              {SOURCE_LABELS[rule.source] || rule.source}
                              <Typography component="span" sx={{ display: "block", color: colors.textFaint, fontSize: 9 }}>
                                input: {rule.engine_source || "—"}
                              </Typography>
                            </TableCell>
                            <TableCell sx={{ fontSize: 10 }}>{rule.platform || "—"}</TableCell>
                            <TableCell>{stateChip(rule.enabled ? "covered" : "partial")}</TableCell>
                            <TableCell sx={{ minWidth: 150, fontSize: 10, color: colors.textDim }}>
                              {tuningSummary(rule.tuning)}
                            </TableCell>
                            <TableCell sx={{ fontSize: 10, color: colors.textFaint }}>Not queried</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </TableContainer>
                  <Typography sx={{ mt: 1, color: colors.textFaint, fontSize: 10 }}>
                    Alert activity is intentionally not queried: the alerts table has no rule-ID index, and scanning it could be expensive. A dash is not evidence that a rule has never fired.
                  </Typography>
                </ResourceState>
              </Panel>
            </Stack>
          )}
        </ResourceState>
      </Drawer>
    </Layout>
  );
}
