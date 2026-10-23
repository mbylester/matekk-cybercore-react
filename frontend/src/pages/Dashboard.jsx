import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Alert as MuiAlert, Grid, Paper, Box, Typography, Skeleton, Stack, ToggleButton, ToggleButtonGroup, IconButton, Tooltip } from "@mui/material";
import FolderIcon from "@mui/icons-material/FolderOpenOutlined";
import WarnIcon from "@mui/icons-material/WarningAmberOutlined";
import SpeedIcon from "@mui/icons-material/SpeedOutlined";
import BoltIcon from "@mui/icons-material/BoltOutlined";
import PauseIcon from "@mui/icons-material/PauseOutlined";
import PlayIcon from "@mui/icons-material/PlayArrowOutlined";
import Layout from "../components/Layout.jsx";
import StatCard from "../components/StatCard.jsx";
import VolumeChart from "../components/VolumeChart.jsx";
import SeverityDonut from "../components/SeverityDonut.jsx";
import ThreatGauge from "../components/ThreatGauge.jsx";
import LiveFeed from "../components/LiveFeed.jsx";
import AlertsTable from "../components/AlertsTable.jsx";
import CasesTable from "../components/CasesTable.jsx";
import AlertDetailDrawer from "../components/AlertDetailDrawer.jsx";
import { useLive } from "../context/LiveContext.jsx";
import GeoMap from "../components/GeoMap.jsx";
import { useEntity } from "../context/Entity.jsx";
import Panel from "../components/Panel.jsx";
import { Bar, riskColor } from "../components/DataGrid.jsx";
import { colors } from "../theme.js";
import { socApi } from "../services/socApi.js";
import { useAlerts } from "../hooks/useAlerts.js";
import { useCases } from "../hooks/useCases.js";
import { useCollectorStatus } from "../hooks/useCollectorStatus.js";
import { alertsPerDay, countBySeverity, groupDuplicateAlerts, openAlerts, unacknowledgedCritical } from "../utils/selectors.js";
import DataSourceBadge from "../components/DataSourceBadge.jsx";

export default function Dashboard({ onOpenPalette }) {
  const [stats, setStats] = useState(null);
  const [selected, setSelected] = useState(null);
  const [feedFilter, setFeedFilter] = useState("all");
  const [feedPaused, setFeedPaused] = useState(false);
  const [pausedLines, setPausedLines] = useState([]);
  const navigate = useNavigate();
  const { open: openEntity } = useEntity();
  const [ov, setOv] = useState(null);
  const [geo, setGeo] = useState({ target: null, origins: [] });
  const [analysts, setAnalysts] = useState([]);
  const [mitre, setMitre] = useState([]);
  const { data: alerts, source: alertSource, error: alertError, loading: alertsLoading, setData: setAlerts } = useAlerts();
  const { data: cases, loading: casesLoading } = useCases();
  const { data: collectorData, source: collectorSource, error: collectorError } = useCollectorStatus();
  const { connected, collectorActive, lines, lastUpdate } = useLive();

  useEffect(() => {
    if (!feedPaused) setPausedLines(lines);
  }, [feedPaused, lines]);

  useEffect(() => {
    socApi.getStats().then(result => setStats(result.data));
    socApi.getAnalysts().then(result => setAnalysts(result.data));
    socApi.getOverview().then(result => setOv(result.data));
    socApi.getGeo().then(result => setGeo(result.data));
    socApi.getMitre().then(result => setMitre(result.data));
  }, []);

  useEffect(() => {
    if (!lastUpdate) return;
    setAlerts(prev => prev.map(a => a.id === lastUpdate.alert.id ? { ...a, ...lastUpdate.alert } : a));
  }, [lastUpdate]);

  const topTech = mitre.flatMap(t => t.techniques.map(x => ({ ...x, tactic: t.tactic }))).sort((a, b) => b.count - a.count).slice(0, 5);
  const open = useMemo(() => openAlerts(alerts), [alerts]);
  const severityCounts = useMemo(() => countBySeverity(open), [open]);
  const volume = useMemo(() => alertsPerDay(alerts), [alerts]);
  const criticalUnacknowledged = unacknowledgedCritical(alerts).length;
  const filteredFeed = useMemo(() => {
    const current = feedPaused ? pausedLines : lines;
    return current.filter(line => feedFilter === "all" || line.source === "live");
  }, [feedFilter, feedPaused, lines, pausedLines]);

  function toggleFeedPaused() {
    if (!feedPaused) setPausedLines(lines);
    setFeedPaused(value => !value);
  }

  async function handleStatusChange(id, status) {
    const updated = await socApi.updateAlertStatus(id, status);
    setAlerts(prev => prev.map(a => a.id === id ? { ...a, ...updated } : a));
    setSelected(updated);
  }

  function selectFeedLine(line) {
    const alert = alerts.find(item =>
      (line.alertId && item.id === String(line.alertId))
      || [item.attacker, item.target, item.id].some(value => value && line.text?.includes(value))
    );
    if (alert) setSelected(alert);
  }

  const collectorStatus = { ...collectorData, source: collectorSource, error: collectorData?.error || collectorError };

  return (
    <Layout title="Dashboard" subtitle="Unified view across SIEM detections, SOAR cases, and NIST CSF coverage"
      connected={connected} collectorStatus={collectorStatus} onOpenPalette={onOpenPalette}>

      {alertSource === "demo" && <MuiAlert severity="warning" sx={{ mb: 2 }}>Backend offline. Showing demo data only.</MuiAlert>}
      {alerts.length === 0 && !alertsLoading && <MuiAlert severity="info" sx={{ mb: 2 }}>No alerts detected. {collectorStatus.state === "monitoring" ? "Collector is monitoring." : `Collector status: ${collectorStatus.state}.`}</MuiAlert>}
      {ov && (
        <Paper sx={{ p: "14px 20px", mb: 2.5, borderRadius: "16px", display: "flex", alignItems: "center", gap: 2, flexWrap: "wrap",
          borderColor: ov.posture.level === "CRITICAL" ? colors.crit : ov.posture.level === "ELEVATED" ? colors.warn : colors.ok,
          background: `linear-gradient(90deg, color-mix(in srgb, ${ov.posture.level === "CRITICAL" ? colors.crit : ov.posture.level === "ELEVATED" ? colors.warn : colors.ok} 12%, transparent), transparent)` }}>
          <Box>
            <Stack direction="row" gap={1} alignItems="center"><Typography sx={{ fontSize: 11, fontWeight: 800, letterSpacing: "0.03em", color: colors.textFaint }}>Security posture</Typography><DataSourceBadge type="demo" /></Stack>
            <Typography sx={{ fontSize: 22, fontWeight: 800, color: ov.posture.level === "CRITICAL" ? colors.crit : ov.posture.level === "ELEVATED" ? colors.warn : colors.ok }}>{ov.posture.level.toLowerCase().replace(/^\w/, letter => letter.toUpperCase())} · {ov.posture.score}/100</Typography>
          </Box>
          <Box sx={{ flex: 1 }} />
          {[
            [`${criticalUnacknowledged} critical alerts unacknowledged`, "/alerts?severity=critical&status=new", colors.crit],
            [`${ov.posture.isolated} host isolated`, "/assets", colors.warn],
            [`${ov.posture.playbookRunsToday} playbook runs today`, "/playbooks", colors.accent]
          ].map(([t, to, c], index) => (
            <Box key={t} onClick={() => navigate(to)} sx={{ px: 1.5, py: 0.7, borderRadius: "20px", fontSize: 12.5, fontWeight: 700, cursor: "pointer", color: c, border: `1px solid ${c}`, "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.08)" } }}>
              {index === 0 && <DataSourceBadge type={alertSource} />} {t}
            </Box>
          ))}
        </Paper>
      )}

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard to="/cases" trend={ov?.trends.casesOpen} label="Open Cases" value={stats?.casesOpen ?? "—"} hint={`of ${stats?.casesTotal ?? "—"} total`} icon={<FolderIcon sx={{ fontSize: 16 }} />} tone={colors.accent} glow="rgba(var(--accent-rgb),0.3)" loading={!stats} />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard to="/alerts?status=investigating" trend={ov?.trends.alertsAssigned} label="Assigned Alerts" value={alertsLoading ? "—" : alerts.filter(a => a.status === "investigating").length} hint="awaiting triage" icon={<WarnIcon sx={{ fontSize: 16 }} />} tone={colors.warn} glow="rgba(255,182,72,0.3)" source={alertSource} loading={alertsLoading} />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard to="/mitre" trend={ov?.trends.mttd} label="Mean Time to Detect" value={stats ? `${stats.mttdMinutes}m` : "—"} hint="rolling 30 days" icon={<SpeedIcon sx={{ fontSize: 16 }} />} tone={colors.ok} glow="rgba(52,211,153,0.3)" loading={!stats} />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard to="/playbooks" trend={ov?.trends.mttr} label="Mean Time to Respond" value={stats ? `${stats.mttrMinutes}m` : "—"} hint="rolling 30 days" icon={<BoltIcon sx={{ fontSize: 16 }} />} tone={colors.crit} glow="rgba(255,92,122,0.3)" loading={!stats} />
        </Grid>
      </Grid>

      {ov && (
        <Grid container spacing={1.5} sx={{ mb: 2.5 }}>
          {[
            ["Threats blocked today", ov.mini.blockedToday.toLocaleString(), colors.ok, "/threat-map"],
            ["Assets at risk", ov.mini.assetsAtRisk, colors.crit, "/assets"],
            ["Malicious IOCs", ov.mini.iocMatches, colors.crit, "/threat-intel"],
            ["Auto-resolved", `${ov.mini.autoResolvedPct}%`, colors.accent, "/playbooks"],
            ["SLA breaches", ov.mini.slaBreaches, colors.warn, "/cases"],
            ["Unique attackers", ov.mini.uniqueAttackers, colors.accent2, "/threat-map"]
          ].map(([l, v, c, to]) => (
            <Grid item xs={6} sm={4} md={2} key={l}>
              <Paper onClick={() => navigate(to)} sx={{ p: "12px 14px", borderRadius: "12px", cursor: "pointer", "&:hover": { transform: "translateY(-2px)" }, transition: "transform .15s" }}>
                <Stack direction="row" alignItems="center" justifyContent="space-between" gap={0.5}>
                  <Typography sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700, letterSpacing: "0.02em" }}>{l}</Typography>
                  <DataSourceBadge type="demo" />
                </Stack>
                <Typography sx={{ fontSize: 22, fontWeight: 800, color: c }}>{v}</Typography>
              </Paper>
            </Grid>
          ))}
        </Grid>
      )}

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} md={7}>
          <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
            <PanelHead title="Alert Volume — Last 7 Days" meta="From alerts" source={alertSource} />
            {alertsLoading ? <Skeleton variant="rounded" height={140} /> : <Box onClick={() => navigate("/alerts?range=7d")} sx={{ cursor: "pointer" }}><VolumeChart data={volume} /></Box>}
          </Paper>
        </Grid>
        <Grid item xs={12} md={5}>
          <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
            <PanelHead title="Severity Mix" meta="Open alerts" source={alertSource} />
            {alertsLoading ? <Skeleton variant="rounded" height={150} /> : <SeverityDonut alerts={open} counts={severityCounts} />}
          </Paper>
        </Grid>
      </Grid>

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} md={5}>
          <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
            <PanelHead title="Threat Level" meta="Composite score" />
            {stats ? <ThreatGauge value={stats.threatLevel ?? 0} /> : <Skeleton variant="rounded" height={150} />}
          </Paper>
        </Grid>
        <Grid item xs={12} md={7}>
          <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
            <Box sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", mb: 2, gap: 1 }}>
              <Stack direction="row" gap={1} alignItems="center"><Typography sx={{ fontSize: 15, fontWeight: 700 }}>{connected && collectorActive ? "Live Operations Feed" : "Demo Operations Feed"}</Typography><DataSourceBadge type={connected && collectorActive ? "live" : "demo"} /></Stack>
              <Stack direction="row" gap={1} alignItems="center">
                <ToggleButtonGroup size="small" exclusive value={feedFilter} onChange={(_, value) => value && setFeedFilter(value)}>
                  <ToggleButton value="all">All</ToggleButton><ToggleButton value="live">Live only</ToggleButton>
                </ToggleButtonGroup>
                <Tooltip title={feedPaused ? "Resume feed" : "Pause feed"}>
                  <IconButton size="small" onClick={toggleFeedPaused} aria-label={feedPaused ? "Resume feed" : "Pause feed"}>
                    {feedPaused ? <PlayIcon fontSize="small" /> : <PauseIcon fontSize="small" />}
                  </IconButton>
                </Tooltip>
              </Stack>
            </Box>
            <LiveFeed lines={filteredFeed} onSelect={selectFeedLine} height={168} />
          </Paper>
        </Grid>
      </Grid>

      {ov && (<>
        <Grid container spacing={2} sx={{ mb: 2.5 }}>
          <Grid item xs={12} md={7}>
            <Panel title="Global Attack Origins" meta="Click to open the full Threat Map">
              <Box onClick={() => navigate("/threat-map")} sx={{ cursor: "pointer" }}>
                <GeoMap uid="mini" compact origins={geo.origins} target={geo.target} />
              </Box>
            </Panel>
          </Grid>
          <Grid item xs={12} md={5}>
            <Panel title="Kill Chain Progress" meta="Detections by attack stage">
              {ov.killChain.map((k, i) => (
                <Box key={k.stage} onClick={() => navigate("/mitre")} sx={{ display: "grid", gridTemplateColumns: "26px 150px 1fr", alignItems: "center", gap: 1, mb: 1, cursor: "pointer", "&:hover": { opacity: 0.8 } }}>
                  <Box sx={{ width: 22, height: 22, borderRadius: "50%", bgcolor: "rgba(var(--accent-rgb),0.14)", color: colors.accent, fontSize: 11, fontWeight: 800, display: "flex", alignItems: "center", justifyContent: "center" }}>{i + 1}</Box>
                  <Typography sx={{ fontSize: 12.5 }}>{k.stage}</Typography>
                  <Bar value={k.count} max={Math.max(...ov.killChain.map(x => x.count))} color={riskColor(k.count * 6)} />
                </Box>
              ))}
            </Panel>
          </Grid>
        </Grid>

        <Grid container spacing={2} sx={{ mb: 2.5 }}>
          <Grid item xs={12} md={4}>
            <Panel title="Top Attackers" meta="Click for Entity 360">
              {ov.topAttackers.map(a => (
                <Box key={a.ip} onClick={() => openEntity(a.ip)} sx={{ display: "grid", gridTemplateColumns: "1fr 90px", alignItems: "center", gap: 1, mb: 1, p: "6px 8px", borderRadius: "8px", cursor: "pointer", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                  <Box><Typography sx={{ fontSize: 13, fontWeight: 700, fontFamily: "ui-monospace, Consolas, monospace", color: colors.accent }}>{a.ip}</Typography>
                  <Typography sx={{ fontSize: 11, color: colors.textFaint }}>{a.country} · {a.type}</Typography></Box>
                  <Bar value={a.count} max={ov.topAttackers[0].count} color={colors.crit} />
                </Box>
              ))}
            </Panel>
          </Grid>
          <Grid item xs={12} md={4}>
            <Panel title="Most Targeted Assets" meta="Click for Entity 360">
              {ov.topTargets.map(a => (
                <Box key={a.ip} onClick={() => openEntity(a.ip)} sx={{ display: "grid", gridTemplateColumns: "1fr 90px", alignItems: "center", gap: 1, mb: 1, p: "6px 8px", borderRadius: "8px", cursor: "pointer", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                  <Box><Typography sx={{ fontSize: 13, fontWeight: 700 }}>{a.hostname}</Typography>
                  <Typography sx={{ fontSize: 11, color: colors.textFaint }}>{a.ip} · risk {a.risk}</Typography></Box>
                  <Bar value={a.count} max={ov.topTargets[0].count} color={riskColor(a.risk)} />
                </Box>
              ))}
            </Panel>
          </Grid>
          <Grid item xs={12} md={4}>
            <Panel title="Alerts by Source" meta="Open alerts">
              {ov.bySource.map(b => (
                <Box key={b.name} onClick={() => navigate("/alerts")} sx={{ display: "grid", gridTemplateColumns: "90px 1fr", alignItems: "center", gap: 1, mb: 1.4, cursor: "pointer" }}>
                  <Typography sx={{ fontSize: 13, color: colors.textDim }}>{b.name}</Typography>
                  <Bar value={b.value} max={ov.bySource[0].value} color={colors.accent2} />
                </Box>
              ))}
            </Panel>
          </Grid>
        </Grid>
      </>)}

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} md={6}>
          <Panel title="Analyst Workload & SLA" meta="Current shift">
            {analysts.map(a => (
              <Box key={a.name} onClick={() => navigate("/cases")} sx={{ display: "grid", gridTemplateColumns: "130px 1fr 90px", alignItems: "center", gap: 1.5, mb: 1, p: "6px 8px", borderRadius: "8px", cursor: "pointer", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                <Box><Typography sx={{ fontSize: 13, fontWeight: 600 }}>{a.name}</Typography><Typography sx={{ fontSize: 11, color: colors.textFaint }}>{a.role}</Typography></Box>
                <Bar value={a.sla} color={a.sla >= 95 ? colors.ok : a.sla >= 90 ? colors.warn : colors.crit} />
                <Typography sx={{ fontSize: 11.5, color: colors.textDim, textAlign: "right" }}>{a.open} open · {a.resolved} done</Typography>
              </Box>
            ))}
          </Panel>
        </Grid>
        <Grid item xs={12} md={6}>
          <Panel title="Top ATT&CK Techniques" meta="Last 30 days">
            {topTech.map(t => (
              <Box key={t.id} onClick={() => navigate("/mitre")} sx={{ display: "grid", gridTemplateColumns: "60px 1fr 140px", alignItems: "center", gap: 1.5, mb: 1, p: "6px 8px", borderRadius: "8px", cursor: "pointer", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.07)" } }}>
                <Typography sx={{ fontSize: 12, fontFamily: "ui-monospace, Consolas, monospace", color: colors.accent, fontWeight: 700 }}>{t.id}</Typography>
                <Box><Typography sx={{ fontSize: 13, fontWeight: 600 }}>{t.name}</Typography><Typography sx={{ fontSize: 11, color: colors.textFaint }}>{t.tactic}</Typography></Box>
                <Bar value={t.count} max={12} color={riskColor(t.count * 8)} />
              </Box>
            ))}
          </Panel>
        </Grid>
      </Grid>

      {ov && (
        <Panel title="Alert Activity Heatmap" meta="Last 7 days by hour (UTC) · darker = more alerts" sx={{ mb: 2.5 }}>
          <Box sx={{ overflowX: "auto" }}>
            <Box sx={{ minWidth: 640 }}>
              <Box sx={{ display: "grid", gridTemplateColumns: "42px repeat(24, 1fr)", gap: "3px", mb: "3px" }}>
                <span />{Array.from({ length: 24 }, (_, h) => <Typography key={h} sx={{ fontSize: 9.5, color: colors.textFaint, textAlign: "center" }}>{h % 3 === 0 ? String(h).padStart(2, "0") : ""}</Typography>)}
              </Box>
              {ov.heatmap.map((row, d) => (
                <Box key={d} sx={{ display: "grid", gridTemplateColumns: "42px repeat(24, 1fr)", gap: "3px", mb: "3px" }}>
                  <Typography sx={{ fontSize: 11, color: colors.textFaint }}>{["Fri", "Sat", "Sun", "Mon", "Tue", "Wed", "Thu"][d]}</Typography>
                  {row.map((v, h) => (
                    <Box key={h} title={`${v} alerts · ${String(h).padStart(2, "0")}:00`} onClick={() => navigate("/alerts")}
                      sx={{ height: 20, borderRadius: "4px", cursor: "pointer", bgcolor: `color-mix(in srgb, ${v > 10 ? "var(--crit)" : "var(--accent)"} ${Math.min(95, 8 + v * 8)}%, transparent)`, "&:hover": { outline: `1px solid ${colors.accent}` } }} />
                  ))}
                </Box>
              ))}
            </Box>
          </Box>
        </Panel>
      )}

      <Paper sx={{ p: "20px 22px", borderRadius: "16px", mb: 2.5, background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <PanelHead title="Recent Alerts" meta="From alerts" source={alertSource} />
        {alertsLoading ? <Skeleton variant="rounded" height={220} /> : <AlertsTable data={groupDuplicateAlerts(alerts.slice(0, 6))} onRowClick={setSelected} />}
      </Paper>

      <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))` }}>
        <PanelHead title="Open Cases" meta="Demo cases" />
        {casesLoading ? <Skeleton variant="rounded" height={180} /> : <CasesTable data={cases} />}
      </Paper>

      <AlertDetailDrawer alert={selected} alerts={alerts} source={alertSource} onClose={() => setSelected(null)} onSelectRelated={setSelected}
        onStatusChange={status => handleStatusChange(selected.id, status)} />
    </Layout>
  );
}

function PanelHead({ title, meta, source = "demo" }) {
  return (
    <Box sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", mb: 2 }}>
      <Typography sx={{ fontSize: 15, fontWeight: 700 }}>{title}</Typography>
      <Stack direction="row" gap={1} alignItems="center"><Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>{meta}</Typography><DataSourceBadge type={source} /></Stack>
    </Box>
  );
}
