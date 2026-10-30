import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Alert as MuiAlert, Dialog, DialogActions, DialogContent, DialogTitle, Drawer, Box, Typography, Chip, Stack, Button, IconButton, Divider, CircularProgress, TextField } from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import CopyIcon from "@mui/icons-material/ContentCopy";
import BlockIcon from "@mui/icons-material/GppBadOutlined";
import HostIcon from "@mui/icons-material/LockOutlined";
import CaseIcon from "@mui/icons-material/CreateNewFolderOutlined";
import SearchIcon from "@mui/icons-material/ManageSearchOutlined";
import { socApi } from "../services/socApi.js";
import { api } from "../api/client.js";
import { useToast } from "./Toast.jsx";
import { Pill, Bar, riskColor } from "../components/DataGrid.jsx";
import { severityColor } from "../lib/badges.js";
import { entityType } from "../lib/entity.js";
import { colors, tint } from "../theme.js";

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
  const [data, setData] = useState(null);
  const [busy, setBusy] = useState(false);
  const [confirmAction, setConfirmAction] = useState(null);
  const [actionError, setActionError] = useState("");
  const [integrationStatus, setIntegrationStatus] = useState(null);
  const [intelResult, setIntelResult] = useState(null);
  const [intelBusy, setIntelBusy] = useState(false);
  const [intelError, setIntelError] = useState("");
  const [responseReason, setResponseReason] = useState("");
  const [confirmationText, setConfirmationText] = useState("");
  const navigate = useNavigate();
  const toast = useToast();
  const open = useCallback(v => setValue(v), []);
  const close = () => { setValue(null); setData(null); };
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
    setIntelResult(null);
    setIntelError("");
    setIntegrationStatus(null);
    socApi.getEntity(value).then(result => setData(result.data)).catch(() => toast("Could not load entity details", { severity: "error" }));
    api.integrationStatus()
      .then(setIntegrationStatus)
      .catch(error => setActionError(error instanceof Error ? error.message : "Could not load integration status."));
  }, [value]);

  const type = entityType(value || "");
  const maxSev = data?.alerts?.some(a => a.severity === "critical") ? "critical" : data?.alerts?.some(a => a.severity === "medium") ? "medium" : "low";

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
      toast(`${result.provider} accepted the request. Verify the workflow run and target state there.`, { severity: "warning" });
      setResponseReason("");
      setConfirmationText("");
      setConfirmAction(null);
    } catch (error) {
      setActionError(`Response action outcome is unconfirmed: ${error.message} Verify the n8n execution before retrying.`);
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
      <Drawer anchor="right" open={!!value} onClose={close} PaperProps={{ sx: { width: { xs: "100%", sm: 460 }, p: 3, bgcolor: colors.bgSoft, borderLeft: `1px solid ${colors.panelBorder}` } }}>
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

        {!data ? <Box sx={{ display: "flex", justifyContent: "center", py: 6 }}><CircularProgress size={26} /></Box> : (<>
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
            <Sec title="AbuseIPDB public-IP enrichment">
              <MuiAlert severity="info" sx={{ mb: 1.2 }}>
                This lookup sends the selected IP address to AbuseIPDB. It is never automatic; private, reserved, and non-public IPs are rejected.
              </MuiAlert>
              <Button
                size="small"
                variant="outlined"
                disabled={intelBusy || !integrationStatus?.threatIntel?.configured}
                onClick={enrichPublicIp}
                startIcon={intelBusy ? <CircularProgress size={14} /> : null}
              >
                {intelBusy ? "Looking up…" : "Look up public IP"}
              </Button>
              {!integrationStatus?.threatIntel?.configured && (
                <Typography sx={{ mt: 0.8, fontSize: 11.5, color: colors.textFaint }}>
                  Configure ABUSEIPDB_API_KEY on the backend to enable lookups.
                </Typography>
              )}
              {intelError && <MuiAlert severity="error" sx={{ mt: 1 }}>{intelError}</MuiAlert>}
              {intelResult && (
                <Box sx={{ mt: 1.2, p: 1.4, borderRadius: "10px", bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
                  <Stack direction="row" justifyContent="space-between" gap={1}>
                    <KV k="Source" v={intelResult.source} />
                    <KV k="Confidence" v={`${intelResult.confidence}/100`} />
                  </Stack>
                  <Typography sx={{ mt: 1, fontSize: 11, color: colors.textFaint }}>
                    Looked up {new Date(intelResult.lookedUpAt).toLocaleString()} · expires {new Date(intelResult.expiresAt).toLocaleString()}
                    {intelResult.cached ? " · cached result" : ""}
                  </Typography>
                  <Box component="pre" sx={{ mt: 1, mb: 0, whiteSpace: "pre-wrap", overflowWrap: "anywhere", fontSize: 11 }}>
                    {JSON.stringify(intelResult.evidence, null, 2)}
                  </Box>
                </Box>
              )}
            </Sec>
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

          <Divider sx={{ my: 2 }} />
          <MuiAlert severity={integrationStatus?.response?.configured ? "warning" : "info"} sx={{ mb: 1.5 }}>
            {integrationStatus?.response?.configured
              ? "Requests are sent to the configured n8n webhook. IPs must be present in a detection alert and hosts must have a registered agent. A successful response means accepted, not completed; verify the workflow and resulting target state in n8n."
              : "Response actions are disabled until a valid n8n webhook is configured on the backend."}
          </MuiAlert>
          {actionError && <MuiAlert severity="error" sx={{ mb: 1.5 }}>{actionError}</MuiAlert>}
          <Typography sx={{ fontSize: 11, letterSpacing: "0.03em", color: colors.textFaint, fontWeight: 700, mb: 1.2 }}>Response actions</Typography>
          <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1 }}>
            {type === "IP" && <Button variant="outlined" color="error" startIcon={<BlockIcon />} disabled={busy || !integrationStatus?.response?.configured} onClick={() => openResponseConfirmation("block")}>Request IP block</Button>}
            {data.asset && <Button variant="outlined" color="error" startIcon={<HostIcon />} disabled={busy || !integrationStatus?.response?.configured || data.asset.status === "offline"} onClick={() => openResponseConfirmation("isolate")}>Request host isolation</Button>}
            <Button variant="outlined" startIcon={<SearchIcon />} onClick={hunt}>Hunt in SIEM</Button>
            <Button variant="contained" startIcon={<CaseIcon />} disabled={busy} onClick={createCase}>Create case</Button>
          </Box>
        </>)}
      </Drawer>
      <Dialog open={Boolean(confirmAction)} onClose={closeResponseConfirmation} fullWidth maxWidth="xs">
        <DialogTitle>{confirmAction === "block" ? "Request IP block?" : "Request host isolation?"}</DialogTitle>
        <DialogContent>
          <Typography sx={{ fontSize: 13, color: colors.textDim }}>
            {confirmAction === "block"
              ? `Send an IP block request for ${value} to n8n? This can interrupt network access.`
              : `Send a host isolation request for ${data?.asset?.hostname} to n8n? This can interrupt network access.`}
          </Typography>
          <MuiAlert severity="warning" sx={{ mt: 1.5 }}>
            This can trigger a real response workflow. Include a reason and type EXECUTE to confirm. n8n acceptance does not guarantee completion.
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
            {busy ? "Submitting…" : "Submit to n8n"}
          </Button>
        </DialogActions>
      </Dialog>
    </Ctx.Provider>
  );
}
