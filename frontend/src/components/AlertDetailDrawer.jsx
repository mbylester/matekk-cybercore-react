import { Drawer, Box, Typography, Chip, Stack, Button, IconButton, Divider } from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import EntityLink from "./EntityLink.jsx";
import { colors } from "../theme.js";
import { severityColor, statusColor } from "../lib/badges.js";

export default function AlertDetailDrawer({ alert, onClose, onStatusChange, readOnly = false }) {
  if (!alert) return null;

  return (
    <Drawer anchor="right" open={!!alert} onClose={onClose}
      PaperProps={{ sx: { width: { xs: "100vw", sm: 440 }, bgcolor: colors.bgSoft, borderLeft: `1px solid ${colors.panelBorder}`, p: "26px" } }}
    >
      <Stack direction="row" justifyContent="space-between" alignItems="flex-start" sx={{ mb: 2 }}>
        <Box>
          <Typography sx={{ fontSize: 11, letterSpacing: "0.1em", color: colors.textFaint, fontWeight: 700, mb: 0.5 }}>
            ALERT #{alert.id}
          </Typography>
          <Typography sx={{ fontSize: 17, fontWeight: 700, lineHeight: 1.3 }}>{alert.title}</Typography>
        </Box>
        <IconButton size="small" onClick={onClose} sx={{ color: colors.textDim, bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}` }}>
          <CloseIcon fontSize="small" />
        </IconButton>
      </Stack>

      <Stack direction="row" gap={1} sx={{ mb: 2.5 }}>
        <Chip size="small" label={alert.severity} color={severityColor(alert.severity)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
        <Chip size="small" label={alert.status} color={statusColor(alert.status)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
        {alert.synthetic && <Chip size="small" color="info" label="Synthetic test" />}
      </Stack>

      <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1.8, mb: 2.8 }}>
        <Field label="Classification" value={alert.classification} />
        <Field label="Attacker" value={<EntityLink value={alert.attacker} />} />
        <Field label="Target" value={<EntityLink value={alert.target} />} />
        <Field label="Source" value={alert.source} />
        <Field label="Time" value={new Date(alert.time).toLocaleString()} />
      </Box>

      <Typography sx={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.07em", color: colors.textFaint, fontWeight: 700, mb: 1.2 }}>
        {readOnly ? "Detection evidence" : "Timeline"}
      </Typography>
      <Stack gap={1.4} sx={{ borderLeft: `2px solid ${colors.panelBorder}`, pl: 1.8, mb: 2.8 }}>
        {(readOnly
          ? [alert.evidence || "No event evidence was recorded.", `Detection raised by rule ${alert.classification?.split(" · ")[0]?.replace("Rule #", "#") || "—"}`]
          : ["Alert ingested from Splunk", "Auto-enriched via SOAR playbook", `Current status: ${alert.status}`]
        ).map((t, i) => (
          <Typography key={i} sx={{ fontSize: 12.5, color: colors.textDim, position: "relative" }}>
            <Box component="span" sx={{ position: "absolute", left: -23, top: 5, width: 8, height: 8, borderRadius: "50%", bgcolor: colors.accent }} />
            {t}
          </Typography>
        ))}
      </Stack>

      {!readOnly && <Divider sx={{ borderColor: colors.panelBorder, mb: 2 }} />}

      {!readOnly && <Stack gap={1}>
        <Button variant="contained" onClick={() => onStatusChange(alert.id, "investigating")}>Acknowledge</Button>
        <Button variant="outlined" sx={{ borderColor: colors.panelBorder, color: colors.textDim }} onClick={() => onStatusChange(alert.id, "closed")}>Close Alert</Button>
        <Button variant="outlined" color="error" onClick={() => { onClose(); }}>Escalate to Case</Button>
      </Stack>}
    </Drawer>
  );
}

function Field({ label, value }) {
  return (
    <Box>
      <Typography sx={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: "0.07em", color: colors.textFaint, fontWeight: 700, mb: 0.4 }}>
        {label}
      </Typography>
      <Typography sx={{ fontSize: 13 }}>{value}</Typography>
    </Box>
  );
}
