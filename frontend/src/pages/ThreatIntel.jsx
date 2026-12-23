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
  MenuItem,
  Stack,
  TextField,
  Typography
} from "@mui/material";
import BugIcon from "@mui/icons-material/BugReportOutlined";
import WarnIcon from "@mui/icons-material/WarningAmberOutlined";
import FeedIcon from "@mui/icons-material/RssFeedOutlined";
import RefreshIcon from "@mui/icons-material/RefreshRounded";
import Layout from "../components/Layout.jsx";
import DataSourceNotice from "../components/DataSourceNotice.jsx";
import StatCard from "../components/StatCard.jsx";
import Panel from "../components/Panel.jsx";
import DataGrid, { Pill, Bar, riskColor } from "../components/DataGrid.jsx";
import IpEnrichmentDetails from "../components/IpEnrichmentDetails.jsx";
import { api } from "../api/client.js";
import { useLiveConnection } from "../context/LiveContext.jsx";
import EntityLink from "../components/EntityLink.jsx";
import { useEntity } from "../context/Entity.jsx";
import { colors } from "../theme.js";

const verdictColor = value => (
  value === "malicious" ? colors.crit : value === "suspicious" ? colors.warn : colors.ok
);
const mono = { fontFamily: "ui-monospace, Consolas, monospace", fontSize: 12.5 };

function sourceAfterLoad(previous, succeeded) {
  if (succeeded) return "recorded";
  return previous === "recorded" || previous === "stale" ? "stale" : "unavailable";
}

function normalizeIndicator(indicator) {
  if (indicator.type && indicator.value) {
    return {
      type: indicator.type,
      value: indicator.value,
      score: indicator.confidence ?? indicator.score ?? 50,
      verdict: indicator.verdict || ((indicator.confidence ?? 50) >= 80 ? "malicious" : "suspicious"),
      source: indicator.source || "analyst_manual",
      tags: Array.isArray(indicator.tags) ? indicator.tags : [],
      firstSeen: indicator.firstSeen || indicator.firstSeenAt || indicator.expiresAt || "—"
    };
  }
  return indicator;
}

export default function ThreatIntel({ onOpenPalette }) {
  const [indicators, setIndicators] = useState([]);
  const [indicatorsSource, setIndicatorsSource] = useState("loading");
  const [feeds, setFeeds] = useState([]);
  const [feedsSource, setFeedsSource] = useState("loading");
  const [integrationStatus, setIntegrationStatus] = useState(null);
  const [integrationSource, setIntegrationSource] = useState("loading");
  const [type, setType] = useState("All");
  const [q, setQ] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [addOpen, setAddOpen] = useState(false);
  const [lookupValue, setLookupValue] = useState("");
  const [lookupResult, setLookupResult] = useState(null);
  const [actionError, setActionError] = useState("");
  const [actionBusy, setActionBusy] = useState(false);
  const [newIndicator, setNewIndicator] = useState({
    type: "ip",
    value: "",
    confidence: 70,
    expires_at: "",
    tags: ""
  });
  const { connected } = useLiveConnection();
  const { open } = useEntity();

  async function load() {
    setLoading(true);
    setError("");
    const results = await Promise.allSettled([
      api.threatIntelIndicators(null, 250),
      api.threatIntelFeeds(),
      api.integrationStatus()
    ]);
    if (results[0].status === "fulfilled") setIndicators(results[0].value.map(normalizeIndicator));
    if (results[1].status === "fulfilled") setFeeds(results[1].value);
    if (results[2].status === "fulfilled") setIntegrationStatus(results[2].value);
    setIndicatorsSource(previous => sourceAfterLoad(previous, results[0].status === "fulfilled"));
    setFeedsSource(previous => sourceAfterLoad(previous, results[1].status === "fulfilled"));
    setIntegrationSource(previous => sourceAfterLoad(previous, results[2].status === "fulfilled"));
    const failures = results.filter(result => result.status === "rejected");
    if (failures.length) setError("Some threat-intelligence services could not be loaded.");
    setLoading(false);
  }

  useEffect(() => { load(); }, []);

  const rows = useMemo(() => {
    return indicators.filter(item =>
      (type === "All" || item.type?.toLowerCase() === type.toLowerCase()) &&
      (`${item.value} ${(item.tags || []).join(" ")} ${item.source || ""}`.toLowerCase().includes(q.toLowerCase()))
    );
  }, [indicators, type, q]);

  async function addIndicator() {
    setActionBusy(true);
    setActionError("");
    try {
      const body = {
        type: newIndicator.type,
        value: newIndicator.value,
        confidence: Number(newIndicator.confidence),
        tags: newIndicator.tags.split(",").map(tag => tag.trim()).filter(Boolean)
      };
      if (newIndicator.expires_at) body.expires_at = new Date(newIndicator.expires_at).toISOString();
      await api.addThreatIntelIndicator(body);
      setAddOpen(false);
      setNewIndicator({ type: "ip", value: "", confidence: 70, expires_at: "", tags: "" });
      await load();
    } catch (requestError) {
      setActionError(requestError.message);
    } finally {
      setActionBusy(false);
    }
  }

  async function lookupIndicator(provider) {
    setActionBusy(true);
    setActionError("");
    setLookupResult(null);
    try {
      const lookup = provider === "VirusTotal" ? api.lookupVirusTotal : api.lookupAbuseIPDB;
      setLookupResult(await lookup(lookupValue));
    } catch (requestError) {
      setActionError(requestError.message);
    } finally {
      setActionBusy(false);
    }
  }

  async function syncFeed(feedId) {
    setActionBusy(true);
    setActionError("");
    try {
      await api.syncThreatIntelFeed(feedId);
      await load();
    } catch (requestError) {
      setActionError(requestError.message);
    } finally {
      setActionBusy(false);
    }
  }

  const cols = [
    { key: "type", label: "Type", w: "90px", render: r => <Pill label={r.type} color={colors.accent2} /> },
    { key: "value", label: "Indicator", w: "minmax(260px,2.5fr)", render: r => <span style={mono}><EntityLink value={r.value} /></span> },
    { key: "score", label: "Confidence", w: "170px", render: r => <Bar value={r.score} color={riskColor(r.score)} /> },
    { key: "verdict", label: "Verdict", w: "120px", render: r => <Pill label={r.verdict} color={verdictColor(r.verdict)} /> },
    { key: "source", label: "Source", w: "120px" },
    { key: "tags", label: "Tags", w: "minmax(160px,1.4fr)", render: r => <Stack direction="row" gap={0.5} flexWrap="wrap">{(r.tags || []).map(t => <Chip key={t} size="small" variant="outlined" label={t} sx={{ fontSize: 10.5, height: 20 }} />)}</Stack> },
    { key: "firstSeen", label: "First seen", w: "110px" }
  ];

  return (
    <Layout title="Threat Intelligence" subtitle="IOC operations · feeds · enrichment" connected={connected} onOpenPalette={onOpenPalette}>
      <DataSourceNotice>
        External indicators are loaded only from configured feeds or explicit analyst actions. AbuseIPDB and VirusTotal lookups require public IPs and server-side credentials.
      </DataSourceNotice>
      {error && <Alert severity="warning" sx={{ mb: 2 }}>{error}</Alert>}

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid item xs={12} sm={4}><StatCard source={indicatorsSource} loading={indicatorsSource === "loading"} label="Indicators tracked" value={rows.length} hint="active watchlist view" icon={<BugIcon sx={{ fontSize: 16 }} />} tone={colors.accent} /></Grid>
        <Grid item xs={12} sm={4}><StatCard source={indicatorsSource} loading={indicatorsSource === "loading"} label="High-confidence" value={rows.filter(item => (item.score ?? 0) >= 80).length} hint="confidence 80 or higher" icon={<WarnIcon sx={{ fontSize: 16 }} />} tone={colors.crit} /></Grid>
        <Grid item xs={12} sm={4}><StatCard source={feedsSource} loading={feedsSource === "loading"} label="Intel feeds" value={feeds.filter(feed => feed.enabled).length} hint={`${feeds.filter(feed => feed.lastStatus === "succeeded").length} recently successful`} icon={<FeedIcon sx={{ fontSize: 16 }} />} tone={colors.ok} /></Grid>
      </Grid>

      <Panel title="External enrichment" meta="AbuseIPDB · VirusTotal" sx={{ mb: 2.5 }} source={integrationSource}>
        <Stack direction={{ xs: "column", sm: "row" }} gap={1} alignItems={{ sm: "center" }}>
          <TextField
            size="small"
            label="Public IP address"
            value={lookupValue}
            onChange={event => setLookupValue(event.target.value)}
            sx={{ maxWidth: 360, flex: 1 }}
          />
          <Button
            variant="contained"
            disabled={!lookupValue.trim() || actionBusy || !integrationStatus?.threatIntel?.providers?.abuseipdb?.configured}
            onClick={() => lookupIndicator("AbuseIPDB")}
          >
            Look up with AbuseIPDB
          </Button>
          <Button
            variant="outlined"
            disabled={!lookupValue.trim() || actionBusy || !integrationStatus?.threatIntel?.providers?.virustotal?.configured}
            onClick={() => lookupIndicator("VirusTotal")}
          >
            Look up with VirusTotal
          </Button>
        </Stack>
        <Typography sx={{ mt: 1, fontSize: 11.5, color: colors.textFaint }}>
          Each lookup sends this public IP to the selected provider. Lookups are never automatic.
          VirusTotal may retain or share lookup data under its policies.
          {!integrationStatus?.threatIntel?.providers?.abuseipdb?.configured && " AbuseIPDB has no access key yet. See Integrations to set it up."}
          {!integrationStatus?.threatIntel?.providers?.virustotal?.configured && " VirusTotal has no access key yet. See Integrations to set it up."}
        </Typography>
        {lookupResult && <IpEnrichmentDetails result={lookupResult} />}
        {actionError && <Alert severity="error" sx={{ mt: 1.5 }}>{actionError}</Alert>}
      </Panel>

      <Panel title="Configured feeds" meta={`${feeds.length} configured`} sx={{ mb: 2.5 }} source={feedsSource}>
        {feeds.length ? (
          <Grid container spacing={1.2}>
            {feeds.map(feed => (
              <Grid item xs={12} md={6} key={feed.id}>
                <Box sx={{ p: 1.4, borderRadius: "10px", border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel }}>
                  <Stack direction="row" justifyContent="space-between" alignItems="flex-start" gap={1}>
                    <Box>
                      <Typography sx={{ fontSize: 13, fontWeight: 700 }}>{feed.name}</Typography>
                      <Typography sx={{ fontSize: 11, color: colors.textFaint }}>
                        {feed.format} · {feed.lastStatus || "never synchronized"}
                        {feed.indicatorCount != null ? ` · ${feed.indicatorCount} indicators` : ""}
                      </Typography>
                    </Box>
                    <Button
                      size="small"
                      variant="outlined"
                      startIcon={actionBusy ? <CircularProgress size={13} /> : <RefreshIcon />}
                      disabled={!feed.enabled || !feed.configured || actionBusy}
                      onClick={() => syncFeed(feed.id)}
                    >
                      Sync
                    </Button>
                  </Stack>
                </Box>
              </Grid>
            ))}
          </Grid>
        ) : (
          <Typography sx={{ color: colors.textFaint, fontSize: 12 }}>
            No feeds configured. An administrator can add them in the server settings (THREAT_INTEL_FEEDS).
          </Typography>
        )}
      </Panel>

      <Panel title="IOC Watchlist" meta={`${rows.length} shown`} source={indicatorsSource}>
        <Stack direction={{ xs: "column", sm: "row" }} gap={1.5} sx={{ mb: 2 }} alignItems={{ sm: "center" }}>
          <Stack direction="row" gap={0.8} flexWrap="wrap">
            {["All", "IP", "Domain", "Hash", "URL"].map(t => (
              <Chip key={t} label={t} onClick={() => setType(t)} color={type === t ? "primary" : "default"} variant={type === t ? "filled" : "outlined"} size="small" />
            ))}
          </Stack>
          <TextField size="small" placeholder="Filter by value, tag or source…" value={q} onChange={e => setQ(e.target.value)} sx={{ flex: 1, maxWidth: 360 }} />
          <Button variant="outlined" onClick={() => setAddOpen(true)}>Add indicator</Button>
        </Stack>
        {loading ? (
          <Box sx={{ py: 4, textAlign: "center" }}><CircularProgress size={24} /></Box>
        ) : (
          <DataGrid cols={cols} rows={rows} minW={950} onRow={r => open(r.value)} />
        )}
      </Panel>

      <Dialog open={addOpen} onClose={() => setAddOpen(false)} fullWidth maxWidth="sm">
        <DialogTitle>Add threat indicator</DialogTitle>
        <DialogContent>
          <Stack spacing={1.5} sx={{ mt: 1 }}>
            <TextField select label="Type" value={newIndicator.type} onChange={event => setNewIndicator(current => ({ ...current, type: event.target.value }))}>
              <MenuItem value="ip">IP address</MenuItem>
              <MenuItem value="domain">Domain</MenuItem>
              <MenuItem value="url">URL</MenuItem>
              <MenuItem value="hash">Hash</MenuItem>
            </TextField>
            <TextField label="Indicator value" value={newIndicator.value} onChange={event => setNewIndicator(current => ({ ...current, value: event.target.value }))} />
            <TextField
              label="Confidence"
              type="number"
              value={newIndicator.confidence}
              onChange={event => setNewIndicator(current => ({ ...current, confidence: event.target.value }))}
              inputProps={{ min: 0, max: 100 }}
            />
            <TextField label="Tags" placeholder="phishing, c2, ransomware" value={newIndicator.tags} onChange={event => setNewIndicator(current => ({ ...current, tags: event.target.value }))} />
            <TextField
              label="Expiry"
              type="datetime-local"
              value={newIndicator.expires_at}
              onChange={event => setNewIndicator(current => ({ ...current, expires_at: event.target.value }))}
              InputLabelProps={{ shrink: true }}
            />
            {actionError && <Alert severity="error">{actionError}</Alert>}
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setAddOpen(false)}>Cancel</Button>
          <Button variant="contained" disabled={!newIndicator.value.trim() || actionBusy} onClick={addIndicator}>Add indicator</Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}
