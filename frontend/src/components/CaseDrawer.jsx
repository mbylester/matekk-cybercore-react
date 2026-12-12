import { useEffect, useState } from "react";
import {
  Box,
  Button,
  Chip,
  Divider,
  Drawer,
  IconButton,
  Stack,
  TextField,
  Typography
} from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import { colors } from "../theme.js";
import { severityColor, statusColor } from "../lib/badges.js";
import { api } from "../api/client.js";

const externalToolUrl = (envName, fallback) => {
  const value = import.meta.env[envName];
  return typeof value === "string" && value.trim() ? value.trim().replace(/\/$/, "") : fallback;
};

export default function CaseDrawer({ caseId, open, onClose, onChanged }) {
  const [item, setItem] = useState(null);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open || !caseId) {
      setItem(null);
      return;
    }

    api.case(caseId)
      .then(setItem)
      .catch(() => setItem(null));
  }, [caseId, open]);

  const refresh = async () => {
    if (!caseId) return;
    const fresh = await api.case(caseId);
    setItem(fresh);
    onChanged?.();
  };

  const handleClose = () => {
    setNote("");
    onClose?.();
  };

  const handleStatus = async (status) => {
    if (!caseId) return;
    setBusy(true);
    try {
      const next = await api.updateCase(caseId, { status });
      setItem(next);
      onChanged?.();
    } finally {
      setBusy(false);
    }
  };

  const handleAddNote = async () => {
    if (!caseId || !note.trim()) return;
    setBusy(true);
    try {
      const next = await api.addCaseNote(caseId, { author: "Analyst", body: note.trim() });
      setItem(next);
      setNote("");
      onChanged?.();
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer
      anchor="right"
      open={open}
      onClose={handleClose}
      PaperProps={{
        sx: {
          width: { xs: "100vw", sm: 430 },
          bgcolor: colors.bgSoft,
          borderLeft: `1px solid ${colors.panelBorder}`,
          p: "22px 22px 28px"
        }
      }}
    >
      {item ? (
        <Box>
          <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 2 }}>
            <Box>
              <Typography sx={{ fontSize: 10.5, letterSpacing: "0.1em", color: colors.textFaint, fontWeight: 700 }}>
                CASE {item.id}
              </Typography>
            </Box>
            <IconButton onClick={handleClose} size="small" sx={{ color: colors.textDim }}>
              <CloseIcon fontSize="small" />
            </IconButton>
          </Stack>

          <Typography sx={{ fontSize: 19, fontWeight: 800, mb: 1.5 }}>{item.title}</Typography>

          <Stack direction="row" gap={1} sx={{ mb: 2.5, flexWrap: "wrap" }}>
            <Chip size="small" label={item.severity} color={severityColor(item.severity)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
            <Chip size="small" label={item.status} color={statusColor(item.status)} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
          </Stack>

          <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1.8, mb: 2 }}>
            <Box>
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint, fontWeight: 700, mb: 0.5 }}>OWNER</Typography>
              <Typography sx={{ fontSize: 13 }}>{item.owner}</Typography>
            </Box>
            <Box>
              <Typography sx={{ fontSize: 10.5, color: colors.textFaint, fontWeight: 700, mb: 0.5 }}>OPENED</Typography>
              <Typography sx={{ fontSize: 13 }}>{item.opened}</Typography>
            </Box>
          </Box>

          <Box sx={{ mb: 2.5 }}>
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint, fontWeight: 700, mb: 0.7 }}>SUMMARY</Typography>
            <Typography sx={{ fontSize: 13, color: colors.textDim, lineHeight: 1.6 }}>
              {item.summary || item.title}
            </Typography>
          </Box>

          <Stack direction="row" spacing={1} sx={{ mb: 1.5 }}>
            <Button variant="contained" size="small" onClick={() => handleStatus(item.status === "open" ? "closed" : "open")} disabled={busy}>
              {item.status === "open" ? "Close Case" : "Reopen Case"}
            </Button>
            <Button variant="outlined" size="small" sx={{ borderColor: colors.panelBorder, color: colors.textDim }} onClick={refresh}>
              Refresh
            </Button>
          </Stack>
          <Stack direction="row" spacing={1} sx={{ mb: 3 }} flexWrap="wrap">
            <Button
              variant="outlined"
              size="small"
              sx={{ borderColor: colors.panelBorder, color: colors.textDim }}
              href={`${externalToolUrl("VITE_GRAYLOG_URL", "http://localhost:9000")}/search?q=${encodeURIComponent(item.hostname ? `hostname:"${item.hostname}"` : "*")}&rangetype=relative&relative=86400`}
              target="_blank"
              rel="noreferrer"
            >
              Pivot to Graylog
            </Button>
            <Button
              variant="outlined"
              size="small"
              sx={{ borderColor: colors.panelBorder, color: colors.textDim }}
              href={`${externalToolUrl("VITE_VELOCIRAPTOR_URL", "https://localhost:8889")}/app/index.html#/${item.hostname ? `search/${encodeURIComponent(item.hostname)}` : "dashboard"}`}
              target="_blank"
              rel="noreferrer"
            >
              Open Velociraptor
            </Button>
          </Stack>

          <Divider sx={{ borderColor: colors.panelBorder, mb: 2 }} />

          <Typography sx={{ fontSize: 10.5, color: colors.textFaint, fontWeight: 700, mb: 1 }}>ADD NOTE</Typography>
          <TextField
            fullWidth
            multiline
            minRows={3}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="Add operational notes, findings, or next steps..."
            sx={{ mb: 1.5 }}
          />
          <Button variant="contained" fullWidth onClick={handleAddNote} disabled={busy || !note.trim()}>
            Add Note
          </Button>

          <Box sx={{ mt: 3 }}>
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint, fontWeight: 700, mb: 1 }}>RECENT NOTES</Typography>
            <Stack spacing={1.5}>
              {(item.notes || []).length > 0 ? (
                item.notes.map((n) => (
                  <Box key={n.id} sx={{ p: 1.2, borderRadius: 2, border: `1px solid ${colors.panelBorder}`, bgcolor: "rgba(255,255,255,0.02)" }}>
                    <Typography sx={{ fontSize: 11, color: colors.textFaint, fontWeight: 700, mb: 0.5 }}>
                      {n.author} · {new Date(n.created).toLocaleString()}
                    </Typography>
                    <Typography sx={{ fontSize: 13, color: colors.textDim, lineHeight: 1.6 }}>{n.body}</Typography>
                  </Box>
                ))
              ) : (
                <Typography sx={{ fontSize: 13, color: colors.textDim }}>No notes yet.</Typography>
              )}
            </Stack>
          </Box>
        </Box>
      ) : (
        <Box sx={{ display: "grid", placeItems: "center", height: "100%", color: colors.textDim }}>
          Loading case...
        </Box>
      )}
    </Drawer>
  );
}
