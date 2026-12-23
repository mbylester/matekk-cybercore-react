import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link as RouterLink } from "react-router-dom";
import { Alert, Box, Button, CircularProgress, Grid, Stack, Tab, Tabs, TextField, Typography } from "@mui/material";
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

const LIVE_FLOW_DURATION_MS = 10_000;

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
    sourceIp: alert.source_ip || latest.source_ip || fields.source_ip || fields.src_ip || fields.SourceIp || fields.SourceAddress || fields.SourceNetworkAddress || fields.IpAddress || null,
    targetIp: alert.target_ip || latest.target_ip || fields.destination_ip || fields.dst_ip || fields.DestinationIp || fields.DestinationAddress || fields.host_ip || latest.host_ip || null,
    host: alert.hostname || latest.hostname || alert.agent_name || null,
    sourceType: alert.source_type || alert.source || latest.source_type || latest.source || null,
    techniqueId: alert.mitre_technique || null,
    timestamp: latest.event_time || alert.ts || alert.time || null,
    severity: alert.severity || (level >= 12 ? "critical" : level >= 8 ? "high" : level >= 5 ? "medium" : "low")
  };
}

function timestampMs(value) {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value < 100_000_000_000 ? value * 1000 : value;
  }
  const parsed = Date.parse(value || "");
  return Number.isFinite(parsed) ? parsed : null;
}

function formatTimestamp(value) {
  const milliseconds = timestampMs(value);
  return milliseconds === null ? "Timestamp not recorded" : new Date(milliseconds).toLocaleString();
}

function compact(value, max = 18) {
  const text = String(value || "");
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function createAlertGraph(alerts, techniques, inventory, liveFlowAlerts) {
  const alertsById = new Map(alerts.map(alert => [alert.id, alert]));
  const liveIds = new Set(liveFlowAlerts.map(alert => alert.id));
  const recentLive = [...liveFlowAlerts]
    .sort((a, b) => b.liveReceivedAt - a.liveReceivedAt)
    .map(alert => ({ ...alertsById.get(alert.id), ...alert }));
  const recent = [...recentLive, ...alerts.filter(alert => !liveIds.has(alert.id))].slice(0, 60);
  const hostRows = new Map();
  const neighborRows = new Map();
  const sourceRows = new Map();
  const targetRows = new Map();
  const techniqueRows = new Map();
  const edges = new Map();
  const flows = new Map();
  const addEdge = (from, to, relation = "observed") => {
    edges.set(`${from}|${to}|${relation}`, { from, to, relation });
  };
  const addAlert = (node, alert) => {
    if (!node.alerts.some(item => item.id === alert.id)) node.alerts.push(alert);
  };

  for (const alert of recent) {
    let hostId = null;
    let targetId = null;
    let sourceId = null;
    let techniqueNodeId = null;

    if (alert.host) {
      hostId = `host:${alert.host}`;
      const host = hostRows.get(hostId) || {
        id: hostId, kind: "core", label: compact(alert.host, 15), name: alert.host,
        x: 62, y: 20, alerts: []
      };
      addAlert(host, alert);
      hostRows.set(hostId, host);
    }

    if (alert.targetIp) {
      targetId = `target:${alert.targetIp}`;
      const target = targetRows.get(targetId) || {
        id: targetId, kind: "destination", label: compact(alert.targetIp, 15), name: alert.targetIp,
        ip: alert.targetIp, x: 39, y: 20, alerts: []
      };
      addAlert(target, alert);
      targetRows.set(targetId, target);
    }

    if (alert.sourceIp) {
      sourceId = `source:${alert.sourceIp}`;
      const source = sourceRows.get(sourceId) || {
        id: sourceId, kind: "hostile", label: compact(alert.sourceIp, 15), name: alert.sourceIp,
        ip: alert.sourceIp, x: 14, y: 20, alerts: []
      };
      addAlert(source, alert);
      sourceRows.set(sourceId, source);
      if (targetId) addEdge(sourceId, targetId);
      const webHostId = alert.sourceType === "web_server" ? hostId : null;
      const flowTargetId = webHostId || targetId;
      if (flowTargetId && Number.isFinite(alert.liveReceivedAt)) {
        const flowId = `${sourceId}->${flowTargetId}`;
        const kind = webHostId ? "web-observed" : "ip-pair";
        const flow = flows.get(flowId);
        if (!flow || alert.liveReceivedAt >= flow.liveReceivedAt) {
          flows.set(flowId, {
            from: sourceId,
            to: flowTargetId,
            kind,
            liveReceivedAt: alert.liveReceivedAt,
            triggerKey: `${alert.id}:${alert.liveReceivedAt}`
          });
        }
      }
    }

    if (targetId && hostId) addEdge(targetId, hostId, "target-host");
    if (sourceId && hostId) {
      addEdge(sourceId, hostId, alert.sourceType === "web_server" ? "web-observed" : "co-observed");
    }

    if (alert.techniqueId) {
      const technique = techniques.get(alert.techniqueId);
      const techniqueId = `technique:${alert.techniqueId}`;
      const row = techniqueRows.get(techniqueId) || {
        id: techniqueId, kind: "technique", label: alert.techniqueId, name: technique?.name || alert.techniqueId,
        techniqueId: alert.techniqueId, x: 87, y: 20, alerts: []
      };
      addAlert(row, alert);
      techniqueRows.set(techniqueId, row);
      if (hostId) addEdge(hostId, techniqueId, "host-technique");
      else if (targetId) addEdge(targetId, techniqueId, "co-observed");
      else if (sourceId) addEdge(sourceId, techniqueId, "co-observed");
    }
  }

  const snapshotAvailable = inventory?.available === true;
  const collectorHostname = snapshotAvailable ? inventory.collector_hostname : null;
  const neighbors = snapshotAvailable && Array.isArray(inventory.devices) ? inventory.devices : [];
  let collectorId = null;
  if (collectorHostname) {
    collectorId = `host:${collectorHostname}`;
    const collector = hostRows.get(collectorId) || {
      id: collectorId, kind: "core", label: compact(collectorHostname, 15), name: collectorHostname,
      x: 68, y: 20, alerts: []
    };
    collector.inventoryCollector = true;
    hostRows.set(collectorId, collector);
  }
  for (const device of neighbors) {
    if (!device?.ip) continue;
    const hostMatch = device.hostname && hostRows.get(`host:${device.hostname}`);
    const targetMatch = targetRows.get(`target:${device.ip}`);
    const matchingNode = targetMatch || hostMatch;
    if (matchingNode) {
      matchingNode.networkNeighbor = device;
      if (collectorId && collectorId !== matchingNode.id) addEdge(collectorId, matchingNode.id, "neighbor");
      continue;
    }
    const id = `neighbor:${device.ip}`;
    const node = neighborRows.get(id) || {
      id, kind: "neighbor", label: compact(device.hostname || device.ip, 15),
      name: device.hostname || device.ip, ip: device.ip, x: 29, y: 20, alerts: [],
      networkNeighbor: device
    };
    neighborRows.set(id, node);
    if (collectorId) addEdge(collectorId, id, "neighbor");
  }

  const place = (rows, x) => [...rows.values()].sort((a, b) => b.alerts.length - a.alerts.length).slice(0, 7)
    .map((node, index, all) => ({ ...node, x, y: all.length === 1 ? 50 : 12 + index * (76 / (all.length - 1)) }));
  const nodes = [
    ...place(sourceRows, 10),
    ...place(neighborRows, 29),
    ...place(targetRows, 48),
    ...place(hostRows, 68),
    ...place(techniqueRows, 89)
  ];
  const included = new Set(nodes.map(node => node.id));
  const links = [...edges.values()].filter(edge => included.has(edge.from) && included.has(edge.to));
  const flowLinks = [...flows.values()].filter(flow => included.has(flow.from) && included.has(flow.to));
  return { nodes, links, flowLinks, alertCount: recent.length };
}

export default function ThreatMap({ onOpenPalette }) {
  const [alerts, setAlerts] = useState([]);
  const [liveFlowAlerts, setLiveFlowAlerts] = useState([]);
  const [inventory, setInventory] = useState({ available: false, devices: [] });
  const [inventoryError, setInventoryError] = useState("");
  const [techniques, setTechniques] = useState(new Map());
  const [tab, setTab] = useState(1);
  const [selectedNode, setSelectedNode] = useState(null);
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState(null);
  const seenAlertIdsRef = useRef(null);
  const alertCreatedKeyRef = useRef(null);
  const liveFlowTimersRef = useRef(new Map());
  const { connected } = useLiveConnection();
  const { lines, alertCreated } = useLiveEvents();

  const enqueueLiveAlert = useCallback(alert => {
    const normalized = normalizeAlert(alert);
    if (seenAlertIdsRef.current) seenAlertIdsRef.current.add(normalized.id);
    if (!normalized.sourceIp || (
      !normalized.targetIp
      && !(normalized.sourceType === "web_server" && normalized.host)
    )) return;

    const liveReceivedAt = Date.now();
    const liveAlert = { ...normalized, liveReceivedAt };
    const previousTimer = liveFlowTimersRef.current.get(liveAlert.id);
    if (previousTimer) clearTimeout(previousTimer);
    setLiveFlowAlerts(current => [
      ...current.filter(item => item.id !== liveAlert.id),
      liveAlert
    ].slice(-60));
    liveFlowTimersRef.current.set(liveAlert.id, setTimeout(() => {
      setLiveFlowAlerts(current => current.filter(item => (
        item.id !== liveAlert.id || item.liveReceivedAt !== liveReceivedAt
      )));
      liveFlowTimersRef.current.delete(liveAlert.id);
    }, LIVE_FLOW_DURATION_MS));
  }, []);

  useEffect(() => () => {
    for (const timer of liveFlowTimersRef.current.values()) clearTimeout(timer);
    liveFlowTimersRef.current.clear();
  }, []);

  const load = useCallback(async (showLoading = false) => {
    if (showLoading) setLoading(true);
    setError("");
    try {
      const records = await detectionAgentApi.alerts({ limit: 1000, include_synthetic: false });
      const normalized = (Array.isArray(records) ? records : [])
        .map(normalizeAlert)
        .sort((a, b) => (timestampMs(b.timestamp) || 0) - (timestampMs(a.timestamp) || 0));
      const knownIds = seenAlertIdsRef.current;
      if (knownIds) {
        normalized.filter(alert => !knownIds.has(alert.id)).forEach(enqueueLiveAlert);
      }
      const nextKnownIds = new Set([...(knownIds || []), ...normalized.map(alert => alert.id)]);
      if (nextKnownIds.size > 5000) {
        seenAlertIdsRef.current = new Set([...nextKnownIds].slice(-2500));
      } else {
        seenAlertIdsRef.current = nextKnownIds;
      }
      setAlerts(normalized);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not load detection alerts.");
    } finally {
      setLoading(false);
      setLastUpdated(new Date());
    }
  }, [enqueueLiveAlert]);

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
    let active = true;
    const refreshInventory = () => api.networkInventory()
      .then(data => {
        if (!active) return;
        setInventory(data || { available: false, devices: [] });
        setInventoryError("");
      })
      .catch(requestError => {
        if (active) setInventoryError(requestError instanceof Error ? requestError.message : "Network inventory is unavailable.");
      });
    refreshInventory();
    const interval = setInterval(refreshInventory, 30000);
    return () => { active = false; clearInterval(interval); };
  }, []);

  useEffect(() => {
    if (!alertCreated) return undefined;
    const alertId = String(alertCreated.alert?.id || "");
    const eventTimestamp = Number(alertCreated.ts);
    const eventKey = `${alertId}:${eventTimestamp}`;
    if (!alertId || eventKey === alertCreatedKeyRef.current) return undefined;
    alertCreatedKeyRef.current = eventKey;
    const eventAge = Date.now() - eventTimestamp;
    if (eventAge >= 0 && eventAge <= LIVE_FLOW_DURATION_MS) {
      enqueueLiveAlert(alertCreated.alert);
    }
    const refresh = setTimeout(() => load(), 100);
    return () => clearTimeout(refresh);
  }, [alertCreated, enqueueLiveAlert, load]);

  const graph = useMemo(
    () => createAlertGraph(alerts, techniques, inventory, liveFlowAlerts),
    [alerts, techniques, inventory, liveFlowAlerts]
  );
  const selected = selectedNode ? graph.nodes.find(node => node.id === selectedNode.id) : null;
  const hasWebHostFlows = graph.flowLinks.some(flow => flow.kind === "web-observed");
  const hasIpPairFlows = graph.flowLinks.some(flow => flow.kind === "ip-pair");
  const uniqueSources = new Set(alerts.map(alert => alert.sourceIp).filter(Boolean));
  const uniqueTargets = new Set(alerts.map(alert => alert.targetIp).filter(Boolean));
  const uniqueHosts = new Set(alerts.map(alert => alert.host).filter(Boolean));
  const searchableAlerts = alerts.filter(alert => {
    const text = `${alert.title || alert.description || ""} ${alert.rule_id || ""} ${alert.host} ${alert.sourceIp || ""} ${alert.targetIp || ""} ${alert.techniqueId || ""}`.toLowerCase();
    return text.includes(query.trim().toLowerCase());
  });
  const mappedAlertCount = alerts.filter(alert => alert.techniqueId).length;

  return (
    <Layout title="Threat Map" subtitle="Observed alert paths, affected hosts, and ATT&CK mappings" connected={connected} onOpenPalette={onOpenPalette}>
      <DataSourceNotice>
        Alert nodes use recorded, non-synthetic detections. Green neighbor nodes come from the passive Windows neighbor-table snapshot and connect only to its named collector or an exact matching alert host/IP. Recent web-server alerts can animate from their recorded client IP to the reporting host even when the destination IP is missing; this is an association in the HTTP event, not a packet trace or the client’s private IP.
      </DataSourceNotice>

      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={6} md={3}><StatCard source="recorded" loading={loading && !alerts.length} label="Recorded alerts" value={alerts.length.toLocaleString()} hint="newest non-synthetic records loaded" icon={<PublicIcon sx={{ fontSize: 16 }} />} tone={colors.accent} /></Grid>
        <Grid item xs={6} md={3}><StatCard source="recorded" loading={loading && !alerts.length} label="Source IPs" value={uniqueSources.size} hint="source values recorded on alerts" icon={<SourceIcon sx={{ fontSize: 16 }} />} tone={colors.warn} /></Grid>
        <Grid item xs={6} md={3}><StatCard source="recorded" loading={loading && !alerts.length} label="Destination IPs" value={uniqueTargets.size} hint="destination values recorded on alerts" icon={<SourceIcon sx={{ fontSize: 16 }} />} tone={colors.accent2} /></Grid>
        <Grid item xs={6} md={3}><StatCard source="recorded" loading={loading && !alerts.length} label="Affected hosts" value={uniqueHosts.size} hint={`${mappedAlertCount} alerts include an ATT&CK ID`} icon={<DeviceIcon sx={{ fontSize: 16 }} />} tone={colors.ok} /></Grid>
      </Grid>

      <Tabs value={tab} onChange={(_, value) => setTab(value)} sx={{ mb: 2 }}>
        <Tab label="Alert activity" />
        <Tab label="Alert topology" />
      </Tabs>

      {tab === 0 && (
        <Grid container spacing={2} sx={{ mb: 2.5 }}>
          <Grid item xs={12} lg={8}>
            <Panel source="recorded" title="Recent detection alerts" meta={`Newest ${alerts.length} · refreshed ${lastUpdated ? lastUpdated.toLocaleTimeString() : "loading"}`}>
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
                            {alert.sourceIp || "Source IP not recorded"} → {alert.targetIp || "Destination IP not recorded"} · {alert.host || "Host not recorded"} · Rule {alert.rule_id || "unknown"}
                          </Typography>
                          <Typography sx={{ mt: 0.35, fontSize: 10.5, color: colors.textFaint }}>
                            Event time: {formatTimestamp(alert.timestamp)}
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
            <Panel title="Telemetry feed" meta={connected ? "Connected" : "Reconnecting"}><LiveFeed lines={lines} height={410} />
              <Typography sx={{ mt: 1, fontSize: 10.5, color: colors.textFaint }}>Raw telemetry is shown here; only persisted non-synthetic alerts populate the map.</Typography>
            </Panel>
          </Grid>
        </Grid>
      )}

      {tab === 1 && (
        <Grid container spacing={2} sx={{ mb: 2.5 }}>
          <Grid item xs={12} lg={8}>
            <Panel source="recorded" title="Observed alert topology" meta={loading && !alerts.length ? "Loading alerts…" : `${connected ? "Live event stream connected" : "Live event stream reconnecting"} · 5s fallback refresh · neighbor snapshot ${inventory.available && inventory.snapshot_at ? formatTimestamp(inventory.snapshot_at) : "unavailable"} · ${graph.nodes.length} nodes`}>
              {graph.nodes.length ? <NetworkMap nodes={graph.nodes} links={graph.links} flowLinks={graph.flowLinks} onSelect={setSelectedNode} selectedId={selected?.id} live={connected} /> : (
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
                        {selected.kind === "hostile" ? "Observed source IP" : selected.kind === "destination" ? "Observed destination IP" : selected.kind === "technique" ? `ATT&CK technique · ${selected.techniqueId}` : selected.kind === "neighbor" ? "Passive network neighbor" : selected.inventoryCollector ? "Neighbor-table collector host" : "Affected host"}
                        {selected.ip ? ` · ${selected.ip}` : ""} · {selected.alerts.length} linked alert{selected.alerts.length === 1 ? "" : "s"}
                      </Typography>
                    </Box>
                    {selected.techniqueId && <Button component="a" href={`https://attack.mitre.org/techniques/${selected.techniqueId.replace(".", "/")}/`} target="_blank" rel="noreferrer" size="small">ATT&CK page</Button>}
                  </Stack>
                  {selected.networkNeighbor && <Typography sx={{ mt: 0.8, fontSize: 10.5, color: colors.textFaint, overflowWrap: "anywhere" }}>
                    Neighbor snapshot · {selected.networkNeighbor.state || "state unknown"} · MAC {selected.networkNeighbor.mac || "not recorded"} · {selected.networkNeighbor.vendor || "vendor unknown"} · {selected.networkNeighbor.interface || "interface not recorded"}
                  </Typography>}
                  {selected.inventoryCollector && inventory.snapshot_at && <Typography sx={{ mt: 0.5, fontSize: 10.5, color: colors.textFaint }}>Snapshot recorded {formatTimestamp(inventory.snapshot_at)}</Typography>}
                  <Stack gap={0.7} sx={{ mt: 1, maxHeight: 220, overflowY: "auto" }}>
                    {selected.alerts.slice(0, 8).map(alert => <Box key={alert.id} component={RouterLink} to={`/alerts?id=${encodeURIComponent(alert.id)}`} sx={{ p: 0.9, borderRadius: 1, border: `1px solid ${colors.panelBorder}`, color: "inherit", textDecoration: "none", "&:hover": { borderColor: colors.accent } }}>
                      <Typography sx={{ fontSize: 10.5, fontWeight: 700 }}>Alert {alert.id} · {formatTimestamp(alert.timestamp)}</Typography>
                      <Typography sx={{ mt: 0.25, fontSize: 10.5, color: colors.textFaint }}>{alert.sourceIp || "Source IP missing"} → {alert.targetIp || "Destination IP missing"} · {alert.host || "Host missing"} · {alert.techniqueId || "ATT&CK unmapped"}</Typography>
                    </Box>)}
                  </Stack>
                </Box>
              ) : <Typography sx={{ fontSize: 11.5, color: colors.textFaint, mt: 1 }}>Select a recorded source, host, or ATT&CK node to inspect the linked alerts.</Typography>}
              <Stack direction="row" gap={1.2} flexWrap="wrap" sx={{ mt: 1 }}>
                {[[colors.crit, "Source IP"], [colors.accent2, "Destination IP"], [colors.accent, "Host"], [colors.warn, "ATT&CK"], [colors.ok, "Neighbor inventory"]].map(([color, label]) => <Stack key={label} direction="row" gap={0.5} alignItems="center"><Box sx={{ width: 7, height: 7, borderRadius: "50%", bgcolor: color }} /><Typography sx={{ fontSize: 10, color: colors.textFaint }}>{label}</Typography></Stack>)}
                <Typography sx={{ fontSize: 10, color: colors.textFaint }}>Solid = fields co-recorded in an alert · dashed = neighbor snapshot or co-observation</Typography>
              </Stack>
              <Typography sx={{ mt: 0.6, fontSize: 10.5, color: graph.flowLinks.length ? colors.crit : colors.textFaint }}>
                {graph.flowLinks.length
                  ? [
                    hasWebHostFlows && "New web alerts light the client IP → reporting-host curve for 10 seconds.",
                    hasIpPairFlows && "Recorded IP-pair links light for 10 seconds."
                  ].filter(Boolean).join(" ")
                  : "New alerts update this map automatically; eligible links light for 10 seconds."}
              </Typography>
              <Typography sx={{ mt: 0.4, fontSize: 10.5, color: colors.textFaint }}>
                Live event updates arrive over the alert stream without leaving this page.
              </Typography>
              <Typography sx={{ mt: 0.4, fontSize: 10.5, color: colors.textFaint }}>
                Drag nodes to rearrange the topology; curved links follow your layout.
              </Typography>
            </Panel>
          </Grid>
          <Grid item xs={12} lg={4}>
            <Panel title="Telemetry & inventory" meta={connected ? "Alert feed connected" : "Alert feed reconnecting"}><LiveFeed lines={lines} height={330} />
              <Typography sx={{ mt: 1, fontSize: 10.5, color: colors.textFaint }}>Alert data refreshes every 5 seconds. The passive neighbor snapshot refreshes every 30 seconds.</Typography>
              {inventoryError && <Alert severity="warning" sx={{ mt: 1 }}>{inventoryError}</Alert>}
              {!inventory.available && !inventoryError && <Typography sx={{ mt: 1, fontSize: 10.5, color: colors.textFaint }}>No neighbor snapshot is available. Alert-based topology remains active; local neighbor nodes appear after the Windows collector records a snapshot.</Typography>}
            </Panel>
            <Alert severity="info" sx={{ mt: 1.5 }}>
              Links show fields shared by recorded alerts. A missing source IP stays unlinked; the diagram does not claim a verified network route.
            </Alert>
          </Grid>
        </Grid>
      )}
    </Layout>
  );
}
