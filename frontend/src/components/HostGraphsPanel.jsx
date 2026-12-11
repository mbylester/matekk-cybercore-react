import { useMemo, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Grid,
  Paper,
  Stack,
  ToggleButton,
  ToggleButtonGroup,
  Typography
} from "@mui/material";
import DownloadIcon from "@mui/icons-material/DownloadRounded";
import TableChartIcon from "@mui/icons-material/TableChartRounded";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis
} from "recharts";
import { useNavigate } from "react-router-dom";
import { colors } from "../theme.js";
import { useEntity } from "../context/Entity.jsx";
import EntityLink from "./EntityLink.jsx";
import ResourceState from "./ResourceState.jsx";
import TimeRangeChart from "./TimeRangeChart.jsx";
import HostSparkline from "./HostSparkline.jsx";
import {
  buildChartCsv,
  exportChartPng,
  safeFilename,
  toAlertScatterPoints,
  toVolumeChartRows
} from "./hostGraphsUtils.js";

const severityColors = {
  critical: colors.crit,
  high: colors.warn,
  medium: colors.accent2,
  low: colors.ok
};
function downloadCsv(filename, rows, columns, demo) {
  const blob = new Blob([buildChartCsv(rows, columns, { demo })], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

function ChartCard({
  title,
  rows = [],
  columns = [],
  emptyMessage = "No values in this range",
  demo = false,
  headerAction = null,
  note = null,
  children
}) {
  const [exportError, setExportError] = useState("");
  const [exporting, setExporting] = useState(false);
  const [chartNode, setChartNode] = useState(null);
  const filename = safeFilename(title.toLowerCase().replace(/\s+/g, "-"));

  async function exportPng() {
    setExportError("");
    setExporting(true);
    try {
      await exportChartPng(chartNode, `${filename}${demo ? "-DEMO" : ""}.png`, { demo, title });
    } catch (error) {
      setExportError(error instanceof Error ? error.message : "PNG export failed.");
    } finally {
      setExporting(false);
    }
  }

  return (
    <Box sx={{ minWidth: 0 }}>
      <Box sx={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 1, mb: 1 }}>
        <Typography variant="subtitle2">{title}</Typography>
        <Stack direction="row" spacing={0.5} alignItems="center">
          {headerAction}
          <Button
            size="small"
            startIcon={<TableChartIcon />}
            disabled={!rows.length}
            onClick={() => downloadCsv(`${filename}${demo ? "-DEMO" : ""}.csv`, rows, columns, demo)}
            aria-label={`Export ${title} as CSV`}
            sx={{ minWidth: 0, px: 0.8, fontSize: 10 }}
          >
            CSV
          </Button>
          <Button
            size="small"
            startIcon={<DownloadIcon />}
            disabled={!rows.length || exporting}
            onClick={exportPng}
            aria-label={`Export ${title} as PNG`}
            sx={{ minWidth: 0, px: 0.8, fontSize: 10 }}
          >
            PNG
          </Button>
        </Stack>
      </Box>
      {note}
      {exportError && <Typography role="alert" color="error" variant="caption">{exportError}</Typography>}
      <ResourceState empty={!rows.length} emptyMessage={emptyMessage}>
        <Box ref={setChartNode} sx={{ minWidth: 0 }}>
          {children}
        </Box>
      </ResourceState>
    </Box>
  );
}

function AlertTooltip({ active, payload }) {
  const alert = payload?.[0]?.payload;
  if (!active || !alert) return null;
  return (
    <Paper sx={{ p: 1, border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel, maxWidth: 280 }}>
      <Typography variant="caption" display="block">{new Date(alert.time).toLocaleString()}</Typography>
      <Typography variant="body2" sx={{ fontWeight: 700, color: severityColors[alert.severity] }}>
        {alert.severity} · {alert.title || `Rule ${alert.ruleId}`}
      </Typography>
    </Paper>
  );
}

export default function HostGraphsPanel({
  data = null,
  range = "24h",
  onRangeChange,
  loading = false,
  error = null,
  errorCode = null,
  source = "recorded",
  onRetry,
  onOpenAlert
}) {
  const navigate = useNavigate();
  const { open } = useEntity();
  const [showSeverity, setShowSeverity] = useState(false);
  const series = data?.series || [];
  const sources = data?.bySource || [];
  const severities = (data?.bySeverity || []).filter(item => item.count > 0);
  const processes = data?.topProcesses || [];
  const sourceIps = data?.topSourceIps || [];
  const ports = data?.topDestinationPorts || [];
  const alerts = data?.alertTimeline || [];
  const portHints = data?.portScanHints || [];
  const hasData = Number(data?.totalEvents || 0) > 0 || Number(data?.totalAlerts || 0) > 0;
  const demo = source === "demo" || data?.mode === "demo";

  const volumeRows = useMemo(() => toVolumeChartRows(series), [series]);
  const alertPoints = useMemo(() => toAlertScatterPoints(alerts), [alerts]);
  const volumeSeries = showSeverity
    ? [
      { key: "critical", label: "Critical", color: severityColors.critical },
      { key: "high", label: "High", color: severityColors.high },
      { key: "medium", label: "Medium", color: severityColors.medium },
      { key: "low", label: "Low", color: severityColors.low }
    ]
    : [{ key: "count", label: "Events", color: colors.accent }];
  const displayedSeries = showSeverity
    ? volumeRows.map(point => ({ ...point, count: point.critical + point.high + point.medium + point.low }))
    : series;

  function openAlert(alert) {
    if (demo || !alert?.id) return;
    if (onOpenAlert) onOpenAlert(alert);
    else navigate(`/alerts?id=${encodeURIComponent(alert.id)}`);
  }

  return (
    <ResourceState
      loading={loading}
      error={error}
      errorCode={errorCode}
      source={source}
      onRetry={onRetry}
      empty={!hasData}
      emptyMessage="No telemetry is available for this host and time range"
    >
      <Grid container spacing={2}>
        <Grid item xs={12}>
          <ChartCard
            title="Event volume"
            rows={volumeRows}
            columns={[
              { key: "time", label: "Time" },
              { key: "events", label: "Events" },
              { key: "critical", label: "Critical events" },
              { key: "high", label: "High events" },
              { key: "medium", label: "Medium events" },
              { key: "low", label: "Low events" }
            ]}
            demo={demo}
            headerAction={
              <Stack direction="row" alignItems="center" spacing={1}>
                <HostSparkline
                  data={series.map(point => point.count || 0)}
                  label="Event volume trend"
                  source="recorded"
                />
                <ToggleButtonGroup
                  size="small"
                  exclusive
                  value={showSeverity ? "severity" : "volume"}
                  onChange={(_, value) => value && setShowSeverity(value === "severity")}
                  aria-label="Event chart display"
                >
                  <ToggleButton value="volume" sx={{ px: 0.8, py: 0.25, fontSize: 10 }}>Volume</ToggleButton>
                  <ToggleButton value="severity" sx={{ px: 0.8, py: 0.25, fontSize: 10 }}>By severity</ToggleButton>
                </ToggleButtonGroup>
              </Stack>
            }
          >
            <TimeRangeChart
              data={displayedSeries}
              range={range}
              onRangeChange={onRangeChange}
              height={230}
              valueKey="count"
              series={volumeSeries}
            />
          </ChartCard>
        </Grid>
        <Grid item xs={12} md={6}>
          <ChartCard
            title="Events by source"
            rows={sources}
            columns={[{ key: "source", label: "Source type" }, { key: "count", label: "Events" }]}
            emptyMessage="No source types were reported for this host"
            demo={demo}
          >
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={sources} margin={{ top: 8, right: 8, bottom: 4, left: -18 }}>
                <CartesianGrid stroke={colors.panelBorder} strokeDasharray="3 5" vertical={false} />
                <XAxis dataKey="source" tick={{ fill: colors.textFaint, fontSize: 10 }} />
                <YAxis allowDecimals={false} tick={{ fill: colors.textFaint, fontSize: 10 }} />
                <Tooltip />
                <Bar dataKey="count" fill={colors.accent} radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </ChartCard>
        </Grid>
        <Grid item xs={12} md={6}>
          <ChartCard
            title="Alert severity"
            rows={severities}
            columns={[{ key: "severity", label: "Severity" }, { key: "count", label: "Alerts" }]}
            emptyMessage="No alerts were reported for this host"
            demo={demo}
          >
            <ResponsiveContainer width="100%" height={220}>
              <PieChart>
                <Pie data={severities} dataKey="count" nameKey="severity" innerRadius={52} outerRadius={82} paddingAngle={3}>
                  {severities.map(entry => <Cell key={entry.severity} fill={severityColors[entry.severity] || colors.accent} />)}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </ChartCard>
        </Grid>
        <Grid item xs={12} md={6}>
          <ChartCard
            title="Top processes"
            rows={processes}
            columns={[{ key: "value", label: "Process name" }, { key: "count", label: "Events" }]}
            emptyMessage="No process-bearing events in this range"
            demo={demo}
          >
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={processes} layout="vertical" margin={{ top: 4, right: 12, bottom: 4, left: 10 }}>
                <CartesianGrid stroke={colors.panelBorder} strokeDasharray="3 5" horizontal={false} />
                <XAxis type="number" allowDecimals={false} tick={{ fill: colors.textFaint, fontSize: 10 }} />
                <YAxis type="category" dataKey="value" width={115} tick={{ fill: colors.textFaint, fontSize: 10 }} />
                <Tooltip />
                <Bar dataKey="count" fill={colors.accent} radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </ChartCard>
        </Grid>
        <Grid item xs={12} md={6}>
          <ChartCard
            title="Top source IPs"
            rows={sourceIps}
            columns={[{ key: "value", label: "Source IP" }, { key: "count", label: "Events" }]}
            emptyMessage="No source IPs were reported for this host"
            demo={demo}
            note={sourceIps.length > 0 && (
              <Stack direction="row" flexWrap="wrap" spacing={1} sx={{ mb: 0.5 }}>
                {sourceIps.map(item => (
                  <EntityLink key={item.value} value={item.value} entityType="ip">
                    <Button size="small" sx={{ fontFamily: "monospace", fontSize: 10, minWidth: 0, px: 0.5 }}>
                      {item.value}
                    </Button>
                  </EntityLink>
                ))}
              </Stack>
            )}
          >
            <ResponsiveContainer width="100%" height={220}>
              <BarChart
                data={sourceIps}
                layout="vertical"
                margin={{ top: 4, right: 12, bottom: 4, left: 10 }}
                onClick={event => {
                  const value = event?.activePayload?.[0]?.payload?.value;
                  if (value) open(value, "ip");
                }}
              >
                <CartesianGrid stroke={colors.panelBorder} strokeDasharray="3 5" horizontal={false} />
                <XAxis type="number" allowDecimals={false} tick={{ fill: colors.textFaint, fontSize: 10 }} />
                <YAxis type="category" dataKey="value" width={115} tick={{ fill: colors.textFaint, fontSize: 10 }} />
                <Tooltip />
                <Bar dataKey="count" fill={colors.accent2} radius={[0, 4, 4, 0]} cursor="pointer" />
              </BarChart>
            </ResponsiveContainer>
          </ChartCard>
        </Grid>
        <Grid item xs={12} md={6}>
          <ChartCard
            title="Top destination ports"
            rows={ports}
            columns={[{ key: "value", label: "Destination port" }, { key: "count", label: "Events" }]}
            emptyMessage="No destination ports were reported for this host"
            demo={demo}
            note={
              <Stack spacing={0.75} sx={{ mb: 1 }}>
                <Typography variant="caption" color="text.secondary">
                  Port-scan hint: {Number(data?.portScanThreshold || 20)} or more distinct destination ports from one source. This is a lead, not a verdict.
                </Typography>
                {portHints.map(hint => (
                  <Alert key={hint.sourceIp} severity="warning" sx={{ py: 0, "& .MuiAlert-message": { py: 0.4 } }}>
                    <Typography variant="caption">
                      <EntityLink value={hint.sourceIp} entityType="ip" /> contacted {hint.distinctPorts} distinct ports
                    </Typography>
                  </Alert>
                ))}
              </Stack>
            }
          >
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={ports} layout="vertical" margin={{ top: 4, right: 12, bottom: 4, left: 10 }}>
                <CartesianGrid stroke={colors.panelBorder} strokeDasharray="3 5" horizontal={false} />
                <XAxis type="number" allowDecimals={false} tick={{ fill: colors.textFaint, fontSize: 10 }} />
                <YAxis type="category" dataKey="value" width={115} tick={{ fill: colors.textFaint, fontSize: 10 }} />
                <Tooltip />
                <Bar dataKey="count" fill={colors.warn} radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </ChartCard>
        </Grid>
        <Grid item xs={12}>
          <ChartCard
            title="Alert timeline"
            rows={alerts}
            columns={[
              { key: "id", label: "Alert ID" },
              { key: "time", label: "Timestamp" },
              { key: "severity", label: "Severity" },
              { key: "ruleId", label: "Rule ID" },
              { key: "title", label: "Alert title" },
              { key: "caseId", label: "Case ID" }
            ]}
            emptyMessage={Number(data?.totalAlerts || 0) > 0
              ? "Alert count is available, but no alert details were returned"
              : "No alerts were reported for this host"}
            demo={demo}
            note={(data?.alertsTruncated || alerts.some(alert => alert.titleRedacted)) && (
              <Stack spacing={0.25} sx={{ mb: 0.5 }}>
                {data?.alertsTruncated && (
                  <Typography variant="caption" color="text.secondary">
                    Showing the 250 newest alerts. Use Alerts for the complete history.
                  </Typography>
                )}
                {alerts.some(alert => alert.titleRedacted) && (
                  <Typography variant="caption" color="text.secondary">
                    Some values were redacted from alert summaries.
                  </Typography>
                )}
              </Stack>
            )}
          >
            <ResponsiveContainer width="100%" height={260}>
              <ScatterChart margin={{ top: 12, right: 18, bottom: 12, left: 0 }}>
                <CartesianGrid stroke={colors.panelBorder} strokeDasharray="3 5" />
                <XAxis
                  type="number"
                  dataKey="timeValue"
                  domain={["dataMin", "dataMax"]}
                  tickFormatter={value => new Date(value).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                  tick={{ fill: colors.textFaint, fontSize: 10 }}
                  name="Time"
                />
                <YAxis
                  type="number"
                  dataKey="severityValue"
                  domain={[0.5, 4.5]}
                  ticks={[1, 2, 3, 4]}
                  tickFormatter={value => ({ 1: "Low", 2: "Medium", 3: "High", 4: "Critical" })[value]}
                  tick={{ fill: colors.textFaint, fontSize: 10 }}
                  width={62}
                  name="Severity"
                />
                <ZAxis range={[70, 70]} />
                <Tooltip content={<AlertTooltip />} />
                <Scatter
                  data={alertPoints}
                  name="Alerts"
                  onClick={event => openAlert(event?.payload || event)}
                  cursor={demo ? "default" : "pointer"}
                >
                  {alertPoints.map(alert => (
                    <Cell key={alert.id} fill={severityColors[alert.severity] || colors.accent} />
                  ))}
                </Scatter>
              </ScatterChart>
            </ResponsiveContainer>
          </ChartCard>
        </Grid>
      </Grid>
    </ResourceState>
  );
}
