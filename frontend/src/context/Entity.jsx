import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Alert as MuiAlert, Dialog, DialogActions, DialogContent, DialogTitle, Drawer, Box, Typography, Chip, Stack, Button, IconButton, Divider, CircularProgress } from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import CopyIcon from "@mui/icons-material/ContentCopy";
import BlockIcon from "@mui/icons-material/GppBadOutlined";
import HostIcon from "@mui/icons-material/LockOutlined";
import CaseIcon from "@mui/icons-material/CreateNewFolderOutlined";
import SearchIcon from "@mui/icons-material/ManageSearchOutlined";
import { socApi } from "../services/socApi.js";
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
  const navigate = useNavigate();
  const toast = useToast();
  const open = useCallback(v => setValue(v), []);
  const close = () => { setValue(null); setData(null); };

  useEffect(() => {
    if (!value) return;
    setData(null);
    socApi.getEntity(value).then(result => setData(result.data)).catch(() => toast("Could not load entity details", { severity: "error" }));
  }, [value]);

  const type = entityType(value || "");
  const maxSev = data?.alerts?.some(a => a.severity === "critical") ? "critical" : data?.alerts?.some(a => a.severity === "medium") ? "medium" : "low";

  async function block() {
    setBusy(true);
    try {
      const result = await socApi.toggleBlock(value);
      setData(current => ({ ...current, blocked: result.blocked }));
      setActionError("");
      toast(`${result.blocked ? "Block" : "Unblock"} simulated for ${value}`, { severity: "warning" });
    } catch (error) {
      setActionError(`Could not update block status: ${error.message}`);
    } finally {
      setBusy(false);
      setConfirmAction(null);
    }
  }
  async function isolate() {
    setBusy(true);
    try {
      const asset = await socApi.isolateAsset(data.asset.id);
      setData(current => ({ ...current, asset }));
      setActionError("");
      toast(`${asset.hostname} ${asset.status === "isolated" ? "isolation" : "restore"} simulated`, { severity: "warning" });
    } catch (error) {
      setActionError(`Could not update asset containment: ${error.message}`);
    } finally {
      setBusy(false);
      setConfirmAction(null);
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
              {data.blocked && <Pill label="Blocked at firewall" color={colors.crit} />}
              {data.asset?.status === "isolated" && <Pill label="Host isolated" color={colors.warn} />}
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
          <MuiAlert severity="warning" sx={{ mb: 1.5 }}>Response actions use the local demo API only. No real firewall or EDR operation will occur.</MuiAlert>
          {actionError && <MuiAlert severity="error" sx={{ mb: 1.5 }}>{actionError}</MuiAlert>}
          <Typography sx={{ fontSize: 11, letterSpacing: "0.03em", color: colors.textFaint, fontWeight: 700, mb: 1.2 }}>Response actions</Typography>
          <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1 }}>
            {type !== "Host" && <Button variant="outlined" color={data.blocked ? "success" : "error"} startIcon={<BlockIcon />} disabled={busy} onClick={() => setConfirmAction("block")}>{data.blocked ? "Unblock" : "Block"}</Button>}
            {data.asset && <Button variant="outlined" color={data.asset.status === "isolated" ? "success" : "error"} startIcon={<HostIcon />} disabled={busy || data.asset.status === "offline"} onClick={() => setConfirmAction("isolate")}>{data.asset.status === "isolated" ? "Restore host" : "Isolate host"}</Button>}
            <Button variant="outlined" startIcon={<SearchIcon />} onClick={hunt}>Hunt in SIEM</Button>
            <Button variant="contained" startIcon={<CaseIcon />} disabled={busy} onClick={createCase}>Create case</Button>
          </Box>
        </>)}
      </Drawer>
      <Dialog open={Boolean(confirmAction)} onClose={() => !busy && setConfirmAction(null)} fullWidth maxWidth="xs">
        <DialogTitle>{confirmAction === "block" ? `${data?.blocked ? "Unblock" : "Block"} indicator?` : `${data?.asset?.status === "isolated" ? "Restore" : "Isolate"} host?`}</DialogTitle>
        <DialogContent>
          <Typography sx={{ fontSize: 13, color: colors.textDim }}>
            {confirmAction === "block"
              ? `This changes the demo blocklist for ${value}. A real firewall rule could affect network access.`
              : `This changes the demo EDR state for ${data?.asset?.hostname}. A real isolation would interrupt its network access.`}
          </Typography>
          <MuiAlert severity="warning" sx={{ mt: 1.5 }}>Simulation only. No real security control will be changed.</MuiAlert>
        </DialogContent>
        <DialogActions>
          <Button disabled={busy} onClick={() => setConfirmAction(null)}>Cancel</Button>
          <Button disabled={busy} color="error" onClick={() => confirmAction === "block" ? void block() : void isolate()}>
            {busy ? "Updating…" : "Confirm"}
          </Button>
        </DialogActions>
      </Dialog>
    </Ctx.Provider>
  );
}
