import { createContext, lazy, Suspense, useCallback, useContext, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Accordion, AccordionDetails, AccordionSummary, Alert as MuiAlert, Dialog, DialogActions, DialogContent, DialogTitle, Drawer, Box, Typography, Chip, Stack, Button, IconButton, Divider, CircularProgress, TextField, Tabs, Tab } from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import CopyIcon from "@mui/icons-material/ContentCopy";
import BlockIcon from "@mui/icons-material/GppBadOutlined";
import HostIcon from "@mui/icons-material/LockOutlined";
import CaseIcon from "@mui/icons-material/CreateNewFolderOutlined";
import SearchIcon from "@mui/icons-material/ManageSearchOutlined";
import ExpandMoreIcon from "@mui/icons-material/ExpandMoreRounded";
import { socApi } from "../services/socApi.js";
import { api } from "../api/client.js";
import { useToast } from "./Toast.jsx";
import { Pill, Bar, riskColor } from "../components/DataGrid.jsx";
import { severityColor } from "../lib/badges.js";
import { entityType } from "../lib/entity.js";
import { colors, tint } from "../theme.js";
import IpEnrichmentDetails from "../components/IpEnrichmentDetails.jsx";
import EntityTimeline from "../components/EntityTimeline.jsx";

const HostGraphsPanel = lazy(() => import("../components/HostGraphsPanel.jsx"));

const Ctx = createContext({ open: () => {} });
export const useEntity = () => useContext(Ctx);
const mono = { fontFamily: "ui-monospace, Consolas, monospace" };

const Sec = ({ title, children }) => (
  <Box sx={{ mb: 2.6 }}>
    <Typography sx={{ fontSize: 11, letterSpacing: "0.03em", color: colors.textFaint, fontWeight: 700, mb: 1.1 }}>{title}</Typography>
    {children}
  </Box>
);
const KV = ({ k, v }) => (
  <Box><Typography sx={{ fontSize: 11, color: colors.textFaint }}>{k}</Typography><Typography sx={{ fontSize: 13, fontWeight: 600 }}>{v}</Typography></Box>
);

export function EntityProvider({ children }) {
  const [value, setValue] = useState(null);
  const [entityKind, setEntityKind] = useState(null);
  const [entityTab, setEntityTab] = useState("overview");
  const [data, setData] = useState(null);
  const [busy, setBusy] = useState(false);
  const [confirmAction, setConfirmAction] = useState(null);
  const [actionError, setActionError] = useState("");
  const [integrationStatus, setIntegrationStatus] = useState(null);
  const [responseActions, setResponseActions] = useState([]);
  const [hostGraphs, setHostGraphs] = useState({ data: null, source: "unavailable", error: null, errorCode: null });
  const [hostRange, setHostRange] = useState("24h");
  const [hostTelemetryOpen, setHostTelemetryOpen] = useState(false);
  const [hostTelemetryLoading, setHostTelemetryLoading] = useState(false);
  const [hostTelemetryLoaded, setHostTelemetryLoaded] = useState(false);
  const [intelResult, setIntelResult] = useState(null);
  const [virusTotalResult, setVirusTotalResult] = useState(null);
  const [intelBusy, setIntelBusy] = useState(false);
  const [virusTotalBusy, setVirusTotalBusy] = useState(false);
  const [intelError, setIntelError] = useState("");
  const [virusTotalError, setVirusTotalError] = useState("");
  const [responseReason, setResponseReason] = useState("");
  const [confirmationText, setConfirmationText] = useState("");
  const navigate = useNavigate();
  const toast = useToast();
  const open = useCallback((entity, explicitType, initialTab = "overview") => {
    const nextValue = typeof entity === "object" && entity !== null
      ? entity.value
      : entity;
    const nextType = explicitType
      || (typeof entity === "object" && entity !== null ? entity.type : null);
    setEntityKind(nextType ? String(nextType).toLowerCase() : null);
    setEntityTab(initialTab === "timeline" ? "timeline" : "overview");
    setValue(String(nextValue ?? ""));
  }, []);
  const close = () => { setValue(null); setData(null); setEntityKind(null); };
  const openResponseConfirmation = action => {
    setResponseReason("");
    setConfirmationText("");
    setActionError("");
    setConfirmAction(action);
  };
  const closeResponseConfirmation = () => {
    if (busy) return;
    setConfirmAction(null);
    setResponseReason("");
    setConfirmationText("");
  };

  useEffect(() => {
    if (!value) return;
    setData(null);
    setHostGraphs({ data: null, source: "unavailable", error: null, errorCode: null });
    setHostRange("24h");
    setHostTelemetryOpen(false);
    setHostTelemetryLoaded(false);
    setIntelResult(null);
    setVirusTotalResult(null);
    setIntelError("");
    setVirusTotalError("");
    setIntegrationStatus(null);
    setResponseActions([]);
    socApi.getEntity(value).then(result => setData(result.data)).catch(() => toast("Could not load entity details", { severity: "error" }));
    api.integrationStatus()
      .then(setIntegrationStatus)
      .catch(error => setActionError(error instanceof Error ? error.message : "Could not load integration status."));
    api.soarResponseActions(value, 10)
      .then(setResponseActions)
      .catch(() => setResponseActions([]));
  }, [value]);

  const type = entityKind
    ? entityKind === "ip" ? "IP" : entityKind === "user" ? "User" : entityKind === "host" ? "Host" : entityKind
    : entityType(value || "");
  const timelineEntityType = type === "IP"
    ? "ip"
    : type === "User"
      ? "user"
      : ["Host", "Domain"].includes(type)
        ? "host"
        : String(type).toLowerCase();
  const hostName = data?.asset?.hostname
    || data?.alerts?.find(alert => alert.hostname)?.hostname
    || (type === "Host" ? value : null);
  const maxSev = data?.alerts?.some(a => a.severity === "critical") ? "critical" : data?.alerts?.some(a => a.severity === "medium") ? "medium" : "low";

  async function loadHostTelemetry(hostname = hostName, range = hostRange) {
    if (!hostname) return;
    setHostTelemetryLoading(true);
    try {
      const graphs = await socApi.getHostGraphs(hostname, range);
      setHostGraphs(graphs);
    } catch (error) {
      const failure = {
        data: null,
        source: "error",
        error: error instanceof Error ? error.message : String(error),
        errorCode: error?.code || null
      };
      setHostGraphs(failure);
    } finally {
      setHostTelemetryLoading(false);
      setHostTelemetryLoaded(true);
    }
  }

  async function enrichPublicIp() {
    setBusy(true);
    setIntelBusy(true);
    try {
      setIntelError("");
      setIntelResult(await api.lookupAbuseIPDB(value));
    } catch (error) {
      setIntelError(error instanceof Error ? error.message : "AbuseIPDB lookup failed.");
    } finally {
      setBusy(false);
      setIntelBusy(false);
    }
  }

  async function enrichPublicIpVirusTotal() {
    setBusy(true);
    setVirusTotalBusy(true);
    try {
      setVirusTotalError("");
      setVirusTotalResult(await api.lookupVirusTotal(value));
    } catch (error) {
      setVirusTotalError(error instanceof Error ? error.message : "VirusTotal lookup failed.");
    } finally {
      setBusy(false);
      setVirusTotalBusy(false);
    }
  }

  async function executeResponseAction() {
    if (!confirmAction || confirmationText !== "EXECUTE" || responseReason.trim().length < 10) return;
    setBusy(true);
    try {
      const action = confirmAction === "block" ? "block_ip" : "isolate_host";
      const target = action === "block_ip" ? value : data.asset?.hostname;
      const result = await api.executeResponseAction({
        action,
        target,
        reason: responseReason.trim(),
        confirmation: confirmationText
      });
      setActionError("");
      const message = result.dry_run
        ? `Request ${result.request_id} recorded as a dry run.`
        : result.approval_status === "pending"
          ? `Request ${result.request_id} is waiting for a second approver.`
          : `Request ${result.request_id} status: ${result.status}.`;
      toast(message, { severity: result.dry_run ? "info" : "warning" });
      setResponseActions(await api.soarResponseActions(value, 10));
      setResponseReason("");
      setConfirmationText("");
      setConfirmAction(null);
    } catch (error) {
      setActionError(`Response action was not accepted: ${error.message}`);
    } finally {
      setBusy(false);
    }
  }
  async function createCase() {
    setBusy(true);
    try {
      const c = await socApi.createCase({ title: `Investigate ${type} ${value}`, severity: maxSev });
      toast(`Demo case ${c.id} created`, { action: <Button color="inherit" size="small" onClick={() => { navigate(`/cases?case=${encodeURIComponent(c.id)}`); close(); }}>View case</Button> });
    } catch (error) {
      setActionError(`Could not create case: ${error.message}`);
    } finally { setBusy(false); }
  }
  const hunt = () => { navigate(`/search?q=${encodeURIComponent(`index=* "${value}" | stats count by sourcetype, src_ip, dest_ip`)}`); close(); };

  return (
    <Ctx.Provider value={{ open }}>
      {children}
      <Drawer anchor="right" open={!!value} onClose={close} PaperProps={{ sx: { width: { xs: "100%", sm: 760, md: 900 }, p: { xs: 2, sm: 3 }, bgcolor: colors.bgSoft, borderLeft: `1px solid ${colors.panelBorder}`, overflowX: "hidden" } }}>
        <Stack direction="row" justifyContent="space-between" alignItems="flex-start" sx={{ mb: 2 }}>
          <Box sx={{ minWidth: 0 }}>
            <Typography sx={{ fontSize: 11, color: colors.accent, fontWeight: 800, letterSpacing: "0.04em" }}>Entity 360 · {type}</Typography>
            <Stack direction="row" alignItems="center" gap={0.5}>
              <Typography sx={{ fontSize: 20, fontWeight: 800, wordBreak: "break-all", ...mono }}>{value}</Typography>
              <IconButton size="small" onClick={() => { navigator.clipboard?.writeText(value); toast("Copied", { severity: "info" }); }}><CopyIcon sx={{ fontSize: 15 }} /></IconButton>
            </Stack>
          </Box>
          <IconButton size="small" onClick={close} sx={{ border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel }}><CloseIcon fontSize="small" /></IconButton>
        </Stack>

        <Tabs
          value={entityTab}
          onChange={(_, tab) => setEntityTab(tab)}
          aria-label="Entity context views"
          sx={{ mb: 2, borderBottom: `1px solid ${colors.panelBorder}` }}
        >
          <Tab value="overview" label="Overview" />
          <Tab value="timeline" label="Event Timeline" />
        </Tabs>

        {!data && entityTab === "overview" ? <Box sx={{ display: "flex", justifyContent: "center", py: 6 }}><CircularProgress size={26} /></Box> : (<>
          {data && <Box sx={{ display: entityTab === "overview" ? "block" : "none" }}>
          <Sec title="Risk score">
            <Bar value={data.risk} color={riskColor(data.risk)} />
            <Stack direction="row" gap={0.8} sx={{ mt: 1 }}>
              {data.blocked && <Pill label="Reference blocklist" color={colors.crit} />}
              {data.asset?.status === "isolated" && <Pill label="Sample status: isolated" color={colors.warn} />}
              {!data.ioc && !data.asset && data.alerts.length === 0 && <Pill label="No known activity" color={colors.ok} />}
            </Stack>
          </Sec>

          {data.ioc && (
            <Sec title="Threat intelligence">
              <Box sx={{ p: 1.6, borderRadius: "12px", border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel, display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1.4 }}>
                <KV k="Verdict" v={<Pill label={data.ioc.verdict} color={data.ioc.verdict === "malicious" ? colors.crit : data.ioc.verdict === "suspicious" ? colors.warn : colors.ok} />} />
                <KV k="Source" v={data.ioc.source} />
                <KV k="First seen" v={data.ioc.firstSeen} />
                <KV k="Reputation" v={`${data.ioc.score}/100`} />
                <Stack direction="row" gap={0.5} flexWrap="wrap" sx={{ gridColumn: "1 / -1" }}>{data.ioc.tags.map(t => <Chip key={t} size="small" variant="outlined" label={t} sx={{ height: 20, fontSize: 10.5 }} />)}</Stack>
              </Box>
            </Sec>
          )}

          {type === "IP" && (
            data.ipScope === "public" ? (
              <Sec title="Public-IP enrichment">
                <MuiAlert severity="info" sx={{ mb: 1.2 }}>
                  Each lookup sends the selected IP address to that provider. Nothing is sent automatically. VirusTotal may retain or share lookup data under its policies.
                </MuiAlert>
                <Stack direction="row" gap={1} flexWrap="wrap">
                  <Button
                    size="small"
                    variant="outlined"
                    disabled={busy || !integrationStatus?.threatIntel?.providers?.abuseipdb?.configured}
                    onClick={enrichPublicIp}
                    startIcon={intelBusy ? <CircularProgress size={14} /> : null}
                  >
                    {intelBusy ? "Looking up…" : "Look up with AbuseIPDB"}
                  </Button>
                  <Button
                    size="small"
                    variant="outlined"
                    disabled={busy || !integrationStatus?.threatIntel?.providers?.virustotal?.configured}
                    onClick={enrichPublicIpVirusTotal}
                    startIcon={virusTotalBusy ? <CircularProgress size={14} /> : null}
                  >
                    {virusTotalBusy ? "Looking up…" : "Look up with VirusTotal"}
                  </Button>
                </Stack>
                {!integrationStatus?.threatIntel?.providers?.abuseipdb?.configured && (
                  <Typography sx={{ mt: 0.8, fontSize: 11.5, color: colors.textFaint }}>
                    Configure ABUSEIPDB_API_KEY on the backend to enable AbuseIPDB.
                  </Typography>
                )}
                {!integrationStatus?.threatIntel?.providers?.virustotal?.configured && (
                  <Typography sx={{ mt: 0.8, fontSize: 11.5, color: colors.textFaint }}>
                    Configure VIRUSTOTAL_API_KEY on the backend to enable VirusTotal.
                  </Typography>
                )}
                {intelError && <MuiAlert severity="error" sx={{ mt: 1 }}>{intelError}</MuiAlert>}
                {virusTotalError && <MuiAlert severity="error" sx={{ mt: 1 }}>{virusTotalError}</MuiAlert>}
                {intelResult && <IpEnrichmentDetails result={intelResult} />}
                {virusTotalResult && <IpEnrichmentDetails result={virusTotalResult} />}
              </Sec>
            ) : (
              <Sec title="Non-public IP · local detection">
                <MuiAlert severity="info">
                  This IP is non-public and is not sent to external reputation providers. It can still be detected from locally collected events; matching detections appear under Related alerts.
                </MuiAlert>
              </Sec>
            )
          )}

          {data.asset && (
            <Sec title="Asset">
              <Box sx={{ p: 1.6, borderRadius: "12px", border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel, display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1.4 }}>
                <KV k="Hostname" v={data.asset.hostname} /><KV k="IP" v={data.asset.ip} />
                <KV k="OS" v={data.asset.os} /><KV k="Owner" v={data.asset.owner} />
                <KV k="Agent" v={data.asset.agent} /><KV k="Status" v={<Pill label={data.asset.status} color={data.asset.status === "online" ? colors.ok : data.asset.status === "isolated" ? colors.crit : colors.textFaint} />} />
              </Box>
            </Sec>
          )}

          <Sec title={`Related alerts (${data.alerts.length})`}>
            {data.alerts.length === 0 ? <Typography sx={{ fontSize: 13, color: colors.textFaint }}>No alerts involve this entity.</Typography> :
              <Stack gap={0.8}>
                {data.alerts.slice(0, 6).map(a => (
                  <Box key={a.id} onClick={() => { navigate(`/alerts?id=${a.id}`); close(); }}
                    sx={{ p: "9px 12px", borderRadius: "10px", cursor: "pointer", border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel, "&:hover": { borderColor: colors.accent } }}>
                    <Stack direction="row" justifyContent="space-between" alignItems="center" gap={1}>
                      <Typography sx={{ fontSize: 12.5, fontWeight: 600 }} noWrap>#{a.id} · {a.classification}</Typography>
                      <Chip size="small" label={a.severity} color={severityColor(a.severity)} sx={{ fontWeight: 700, textTransform: "capitalize", height: 20 }} />
                    </Stack>
                    <Typography sx={{ fontSize: 11.5, color: colors.textFaint, ...mono }} noWrap>{a.attacker} → {a.target}</Typography>
                  </Box>
                ))}
              </Stack>}
          </Sec>

          {hostName && (
            <Accordion
              expanded={hostTelemetryOpen}
              onChange={(_, expanded) => {
                setHostTelemetryOpen(expanded);
                if (expanded && !hostTelemetryLoaded) void loadHostTelemetry(hostName);
              }}
              disableGutters
              sx={{ mb: 2, border: `1px solid ${colors.panelBorder}`, borderRadius: "10px !important", bgcolor: colors.panel, "&::before": { display: "none" } }}
            >
              <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                <Typography sx={{ fontSize: 13, fontWeight: 700 }}>Host telemetry · {hostName}</Typography>
              </AccordionSummary>
              <AccordionDetails>
                <Suspense fallback={<CircularProgress size={18} />}>
                  <HostGraphsPanel
                    data={hostGraphs.data}
                    range={hostRange}
                    loading={hostTelemetryLoading}
                    error={hostGraphs.error}
                    errorCode={hostGraphs.errorCode}
                    source={hostGraphs.source}
                    onRetry={() => void loadHostTelemetry(hostName)}
                    onRangeChange={range => {
                      setHostRange(range);
                      void loadHostTelemetry(hostName, range);
                    }}
                  />
                </Suspense>
              </AccordionDetails>
            </Accordion>
          )}

          <Divider sx={{ my: 2 }} />
          <MuiAlert severity="info" sx={{ mb: 1.5 }}>
            Requests are checked by the backend. Real response actions require a second authorized approver; synthetic or dry-run requests are recorded without dispatch. Accepted means queued, not completed.
          </MuiAlert>
          {actionError && <MuiAlert severity="error" sx={{ mb: 1.5 }}>{actionError}</MuiAlert>}
          <Typography sx={{ fontSize: 11, letterSpacing: "0.03em", color: colors.textFaint, fontWeight: 700, mb: 1.2 }}>Response actions</Typography>
          <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1 }}>
            {type === "IP" && <Button variant="outlined" color="error" startIcon={<BlockIcon />} disabled={busy || !data.alerts.length} onClick={() => openResponseConfirmation("block")}>Request IP block</Button>}
            {data.asset && <Button variant="outlined" color="error" startIcon={<HostIcon />} disabled={busy || data.asset.status === "offline"} onClick={() => openResponseConfirmation("isolate")}>Request host isolation</Button>}
            <Button variant="outlined" startIcon={<SearchIcon />} onClick={hunt}>Hunt in SIEM</Button>
            <Button variant="contained" startIcon={<CaseIcon />} disabled={busy} onClick={createCase}>Create case</Button>
          </Box>
          <Box sx={{ mt: 1.5 }}>
            {!responseActions.length
              ? <Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>No SOAR response actions recorded for this entity.</Typography>
              : <Stack gap={0.7}>{responseActions.map(action => (
                <Box key={action.request_id} sx={{ p: 1, borderRadius: 1, border: `1px solid ${colors.panelBorder}`, bgcolor: colors.panel }}>
                  <Stack direction="row" justifyContent="space-between" alignItems="center" gap={1}>
                    <Typography sx={{ fontSize: 12, fontWeight: 700 }}>{action.action.replaceAll("_", " ")} · {action.target}</Typography>
                    <Pill label={action.status.replaceAll("_", " ")} color={action.status === "completed" ? colors.ok : action.status === "failed" || action.status === "denied" ? colors.crit : colors.warn} />
                  </Stack>
                  <Typography sx={{ mt: 0.4, fontSize: 10.5, color: colors.textFaint, ...mono }}>Request {action.request_id}{action.expires_at ? ` · expires ${new Date(action.expires_at).toLocaleString()}` : ""}</Typography>
                </Box>
              ))}</Stack>}
          </Box>
          </Box>}
          <Box sx={{ display: entityTab === "timeline" ? "block" : "none" }}>
            <EntityTimeline
              entityType={timelineEntityType}
              entityValue={value}
              active={entityTab === "timeline"}
              onOpenSearch={url => {
                navigate(url);
                close();
              }}
            />
          </Box>
        </>)}
      </Drawer>
      <Dialog open={Boolean(confirmAction)} onClose={closeResponseConfirmation} fullWidth maxWidth="xs">
        <DialogTitle>{confirmAction === "block" ? "Request IP block?" : "Request host isolation?"}</DialogTitle>
        <DialogContent>
          <Typography sx={{ fontSize: 13, color: colors.textDim }}>
            {confirmAction === "block"
              ? `Request an IP block for ${value}? This can interrupt network access and requires approval.`
              : `Request isolation for ${data?.asset?.hostname}? This can interrupt network access and requires approval.`}
          </Typography>
          <MuiAlert severity="warning" sx={{ mt: 1.5 }}>
            The backend will validate this target. Include a reason and type EXECUTE to confirm. A second authorized user must approve real actions.
          </MuiAlert>
          <Stack gap={1.2} sx={{ mt: 1.5 }}>
            <TextField
              multiline
              minRows={2}
              label="Reason for response"
              value={responseReason}
              onChange={event => setResponseReason(event.target.value)}
              inputProps={{ "aria-label": "Reason for response action" }}
            />
            <TextField
              label="Type EXECUTE to confirm"
              value={confirmationText}
              onChange={event => setConfirmationText(event.target.value)}
              inputProps={{ "aria-label": "Type EXECUTE to confirm response action" }}
            />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button disabled={busy} onClick={closeResponseConfirmation}>Cancel</Button>
          <Button disabled={busy || confirmationText !== "EXECUTE" || responseReason.trim().length < 10} color="error" onClick={() => void executeResponseAction()}>
            {busy ? "Submitting…" : "Submit request"}
          </Button>
        </DialogActions>
      </Dialog>
    </Ctx.Provider>
  );
}
