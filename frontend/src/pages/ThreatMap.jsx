import { useCallback, useEffect, useMemo, useState } from "react";
import { Link as RouterLink } from "react-router-dom";
import { Alert, Box, Button, Chip, CircularProgress, Grid, Stack, Tab, Tabs, TextField, Typography } from "@mui/material";
import PublicIcon from "@mui/icons-material/TimelineRounded";
import DeviceIcon from "@mui/icons-material/DevicesOutlined";
import SourceIcon from "@mui/icons-material/TravelExploreOutlined";
import Layout from "../components/Layout.jsx";
import DataSourceNotice from "../components/DataSourceNotice.jsx";
import NetworkMap from "../components/NetworkMap.jsx";
import LiveFeed from "../components/LiveFeed.jsx";
import Panel from "../components/Panel.jsx";
import StatCard from "../components/StatCard.jsx";
import { Pill } from "../components/DataGrid.jsx";
import { api, detectionAgentApi } from "../api/client.js";
import { useLiveConnection, useLiveEvents } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

const severityColor = severity => severity === "critical" || severity === "high"
  ? colors.crit
  : severity === "medium" ? colors.warn : colors.ok;

function normalizeAlert(alert) {
  const level = Number(alert.level || 0);
  const matchedEvents = Array.isArray(alert.matched_events) ? alert.matched_events : [];
  const latest = matchedEvents.at(-1) || {};
  const fields = alert.matched_fields || {};
  return {
    ...alert,
    id: String(alert.id),
    sourceIp: alert.source_ip || latest.source_ip || fields.source_ip || fields.src_ip || null,
    targetIp: alert.target_ip || latest.target_ip || fields.destination_ip || fields.dst_ip || null,
    host: alert.hostname || latest.hostname || alert.agent_name || "Unknown host",
    techniqueId: alert.mitre_technique || null,
    timestamp: latest.event_time || alert.ts || null,
    severity: alert.severity || (level >= 12 ? "critical" : level >= 8 ? "high" : level >= 5 ? "medium" : "low")
  };
}

function compact(value, max = 18) {
  const text = String(value || "");
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function createAlertGraph(alerts, techniques) {
  const recent = alerts.slice(0, 60);
  const hostRows = new Map();
  const sourceRows = new Map();
  const techniqueRows = new Map();
  const edges = new Map();
  const flows = new Map();
  const flowActiveSince = Date.now() - 5 * 60 * 1000;
  const addEdge = (left, right) => edges.set([left, right].sort().join("|") , [left, right]);

  for (const alert of recent) {
    const hostId = `host:${alert.host}:${alert.targetIp || ""}`;
    const host = hostRows.get(hostId) || {
      id: hostId, kind: "core", label: compact(alert.host, 18), name: alert.host,
      ip: alert.targetIp, x: 52, y: 20, alerts: []
    };
    host.alerts.push(alert);
    hostRows.set(hostId, host);

    if (alert.sourceIp) {
      const sourceId = `source:${alert.sourceIp}`;
      const source = sourceRows.get(sourceId) || {
        id: sourceId, kind: "hostile", label: compact(alert.sourceIp, 16), name: alert.sourceIp,
        ip: alert.sourceIp, x: 16, y: 20, alerts: []
      };
      source.alerts.push(alert);
      sourceRows.set(sourceId, source);
      addEdge(sourceId, hostId);
      const eventTime = Date.parse(alert.timestamp || "");
      if (alert.targetIp && Number.isFinite(eventTime) && eventTime >= flowActiveSince && eventTime <= Date.now()) {
        const flowId = `${sourceId}->${hostId}`;
        const flow = flows.get(flowId) || { from: sourceId, to: hostId, count: 0 };
        flow.count += 1;
        flows.set(flowId, flow);
      }
    }

    if (alert.techniqueId) {
      const technique = techniques.get(alert.techniqueId);
      const techniqueId = `technique:${alert.techniqueId}`;
      const row = techniqueRows.get(techniqueId) || {
        id: techniqueId, kind: "technique", label: alert.techniqueId, name: technique?.name || alert.techniqueId,
        techniqueId: alert.techniqueId, x: 86, y: 20, alerts: []
      };
      row.alerts.push(alert);
      techniqueRows.set(techniqueId, row);
      addEdge(hostId, techniqueId);
    }
  }

  const place = (rows, x) => [...rows.values()].sort((a, b) => b.alerts.length - a.alerts.length).slice(0, 8)
    .map((node, index, all) => ({ ...node, x, y: all.length === 1 ? 50 : 12 + index * (76 / (all.length - 1)) }));
  const nodes = [...place(sourceRows, 17), ...place(hostRows, 50), ...place(techniqueRows, 83)];
  const included = new Set(nodes.map(node => node.id));
  const links = [...edges.values()].filter(([left, right]) => included.has(left) && included.has(right));
  const flowLinks = [...flows.values()].filter(flow => included.has(flow.from) && included.has(flow.to));
  return { nodes, links, flowLinks, alertCount: recent.length };
}

export default function ThreatMap({ onOpenPalette }) {
  const [alerts, setAlerts] = useState([]);
  const [techniques, setTechniques] = useState(new Map());
  const [tab, setTab] = useState(0);
  const [selectedNode, setSelectedNode] = useState(null);
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const { connected } = useLiveConnection();
  const { lines, alertCreated } = useLiveEvents();

  const load = useCallback(async (showLoading = false) => {
    if (showLoading) setLoading(true);
    setError("");
    try {
      const records = await detectionAgentApi.alerts({ limit: 200, include_synthetic: false });
      setAlerts((Array.isArray(records) ? records : []).map(normalizeAlert).sort((a, b) => new Date(b.timestamp || 0) - new Date(a.timestamp || 0)));
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not load detection alerts.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    load(true);
    api.detectionCoverage().then(data => {
      if (!active) return;
      const items = Array.isArray(data?.techniques) ? data.techniques : [];
      setTechniques(new Map(items.map(item => [item.id, item])));
    }).catch(() => {});
    const interval = setInterval(() => load(), 5000);
    return () => { active = false; clearInterval(interval); };
  }, [load]);

  useEffect(() => {
    if (!alertCreated) return undefined;
    const refresh = setTimeout(() => load(), 100);
    return () => clearTimeout(refresh);
  }, [alertCreated, load]);

  const graph = useMemo(() => createAlertGraph(alerts, techniques), [alerts, techniques]);
  const selected = selectedNode ? graph.nodes.find(node => node.id === selectedNode.id) : null;
  const uniqueSources = new Set(alerts.map(alert => alert.sourceIp).filter(Boolean));
  const uniqueHosts = new Set(alerts.map(alert => alert.host).filter(host => host && host !== "Unknown host"));
  const searchableAlerts = alerts.filter(alert => {
    const text = `${alert.title || alert.description || ""} ${alert.rule_id || ""} ${alert.host} ${alert.sourceIp || ""} ${alert.targetIp || ""} ${alert.techniqueId || ""}`.toLowerCase();
    return text.includes(query.trim().toLowerCase());
  });
  const mappedAlertCount = alerts.filter(alert => alert.techniqueId).length;

  return (
    <Layout title="Threat Map" subtitle="Observed alert paths, affected hosts, and ATT&CK mappings" connected={connected} onOpenPalette={onOpenPalette}>
      <DataSourceNotice>
        This view is built from recorded detection alerts and their event fields. A source IP, host, or ATT&CK mapping appears only when present in the alert record. Rule matches are leads for investigation, not confirmation of an attack; this page does not infer attacker geography.
      </DataSourceNotice>

      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={4}><StatCard source="recorded" label="Recorded alerts" value={alerts.length.toLocaleString()} hint="non-synthetic records returned by the detections API" icon={<PublicIcon sx={{ fontSize: 16 }} />} tone={colors.accent} /></Grid>
        <Grid item xs={12} sm={4}><StatCard source="recorded" label="Observed source IPs" value={uniqueSources.size} hint="source values recorded in alerts" icon={<SourceIcon sx={{ fontSize: 16 }} />} tone={colors.warn} /></Grid>
        <Grid item xs={12} sm={4}><StatCard source="recorded" label="Affected hosts" value={uniqueHosts.size} hint={`${mappedAlertCount} alerts include an ATT&CK ID`} icon={<DeviceIcon sx={{ fontSize: 16 }} />} tone={colors.ok} /></Grid>
      </Grid>

      <Tabs value={tab} onChange={(_, value) => setTab(value)} sx={{ mb: 2 }}>
        <Tab label="Alert activity" />
        <Tab label="Alert topology" />
      </Tabs>

      {tab === 0 && (
        <Grid container spacing={2} sx={{ mb: 2.5 }}>
          <Grid item xs={12} lg={8}>
            <Panel source="recorded" title="Recent detection alerts" meta="Select an alert to open its evidence">
              <TextField size="small" value={query} onChange={event => setQuery(event.target.value)} placeholder="Search rule, host, source IP, or ATT&CK ID" fullWidth sx={{ mb: 1.5 }} />
              <Stack gap={0.8} sx={{ maxHeight: 520, overflowY: "auto", pr: 0.4 }}>
                {searchableAlerts.slice(0, 30).map(alert => {
                  const technique = alert.techniqueId ? techniques.get(alert.techniqueId) : null;
                  return (
                    <Box key={alert.id} sx={{ p: 1.2, border: `1px solid ${colors.panelBorder}`, borderRadius: "9px", bgcolor: colors.panel }}>
                      <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" alignItems={{ sm: "center" }} gap={1}>
                        <Box sx={{ minWidth: 0 }}>
                          <Stack direction="row" gap={0.8} alignItems="center" flexWrap="wrap">
                            <Typography sx={{ fontSize: 12.5, fontWeight: 700 }}>{alert.description || alert.title || `Rule ${alert.rule_id || "match"}`}</Typography>
                            <Pill label={alert.severity} color={severityColor(alert.severity)} />
                          </Stack>
                          <Typography sx={{ mt: 0.45, fontSize: 11, color: colors.textFaint }}>
                            {alert.sourceIp || "Source IP not recorded"} → {alert.host}{alert.targetIp ? ` (${alert.targetIp})` : ""} · Rule {alert.rule_id || "unknown"}
                          </Typography>
                          {alert.techniqueId ? (
                            <Button component="a" href={`https://attack.mitre.org/techniques/${alert.techniqueId.replace(".", "/")}/`} target="_blank" rel="noreferrer" size="small" sx={{ mt: 0.25, px: 0, minWidth: 0, textTransform: "none" }}>
                              {alert.techniqueId} · {technique?.name || "ATT&CK technique"}
                            </Button>
                          ) : <Typography sx={{ mt: 0.45, fontSize: 10.5, color: colors.textFaint }}>No ATT&CK technique recorded on this alert</Typography>}
                        </Box>
                        <Button component={RouterLink} to={`/alerts?id=${encodeURIComponent(alert.id)}`} size="small" variant="outlined" sx={{ flex: "none" }}>Open alert</Button>
                      </Stack>
                    </Box>
                  );
                })}
                {!loading && !searchableAlerts.length && <Typography sx={{ py: 3, textAlign: "center", color: colors.textFaint, fontSize: 12 }}>No recorded alerts match this search.</Typography>}
                {loading && <Stack alignItems="center" sx={{ py: 3 }}><CircularProgress size={22} /></Stack>}
              </Stack>
            </Panel>
          </Grid>
          <Grid item xs={12} lg={4}>
            <Panel title="Live event stream" meta={connected ? "Connected" : "Reconnecting"}><LiveFeed lines={lines} height={410} /></Panel>
          </Grid>
        </Grid>
      )}

      {tab === 1 && (
        <Grid container spacing={2} sx={{ mb: 2.5 }}>
          <Grid item xs={12} lg={8}>
            <Panel source="recorded" title="Observed alert topology" meta={`Auto-updating · ${graph.flowLinks.length} IP flows · source → host → ATT&CK`}>
              {graph.nodes.length ? <NetworkMap nodes={graph.nodes} links={graph.links} flowLinks={graph.flowLinks} onSelect={setSelectedNode} selectedId={selected?.id} /> : (
                <Box sx={{ height: 360, display: "grid", placeItems: "center", border: `1px solid ${colors.panelBorder}`, borderRadius: "12px" }}>
                  <Typography sx={{ color: colors.textFaint, fontSize: 12, textAlign: "center", px: 2 }}>Topology will appear when recorded alerts include host or ATT&CK context. No links are invented for missing fields.</Typography>
                </Box>
              )}
              {selected ? (
                <Box sx={{ mt: 1.5, p: 1.4, border: `1px solid ${colors.panelBorder}`, borderRadius: "8px" }}>
                  <Stack direction="row" justifyContent="space-between" alignItems="center" gap={1} flexWrap="wrap">
                    <Box>
                      <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{selected.name}</Typography>
                      <Typography sx={{ fontSize: 11, color: colors.textFaint, mt: 0.25 }}>
                        {selected.kind === "hostile" ? "Observed source IP" : selected.kind === "technique" ? `ATT&CK technique · ${selected.techniqueId}` : "Affected host"}
                        {selected.ip ? ` · ${selected.ip}` : ""} · {selected.alerts.length} linked alert{selected.alerts.length === 1 ? "" : "s"}
                      </Typography>
                    </Box>
                    {selected.techniqueId && <Button component="a" href={`https://attack.mitre.org/techniques/${selected.techniqueId.replace(".", "/")}/`} target="_blank" rel="noreferrer" size="small">ATT&CK page</Button>}
                  </Stack>
                  <Stack direction="row" gap={0.7} flexWrap="wrap" sx={{ mt: 1 }}>
                    {selected.alerts.slice(0, 8).map(alert => <Chip key={alert.id} component={RouterLink} to={`/alerts?id=${encodeURIComponent(alert.id)}`} clickable size="small" variant="outlined" label={`Alert ${alert.id} · Rule ${alert.rule_id || "?"}`} />)}
                  </Stack>
                </Box>
              ) : <Typography sx={{ fontSize: 11.5, color: colors.textFaint, mt: 1 }}>Select a recorded source, host, or ATT&CK node to inspect the linked alerts.</Typography>}
              <Typography sx={{ mt: 1, fontSize: 10.5, color: graph.flowLinks.length ? colors.crit : colors.textFaint }}>
                {graph.flowLinks.length
                  ? "Moving dots show source → destination IP pairs in alerts from the last 5 minutes."
                  : "Flow dots appear when a recent alert records both source IP and destination IP."}
              </Typography>
            </Panel>
          </Grid>
          <Grid item xs={12} lg={4}>
            <Panel title="Live event stream"><LiveFeed lines={lines} height={360} /></Panel>
            <Alert severity="info" sx={{ mt: 1.5 }}>
              Links show fields shared by recorded alerts. A missing source IP stays unlinked; the diagram does not claim a verified network route.
            </Alert>
          </Grid>
        </Grid>
      )}
    </Layout>
  );
}
