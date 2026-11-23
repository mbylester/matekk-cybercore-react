import { useEffect, useRef, useState } from "react";
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  IconButton,
  Stack,
  TextField,
  Tooltip,
  Typography
} from "@mui/material";
import DeleteIcon from "@mui/icons-material/DeleteOutlineRounded";
import DownloadIcon from "@mui/icons-material/DownloadRounded";
import GavelIcon from "@mui/icons-material/GavelRounded";
import UploadIcon from "@mui/icons-material/UploadFileRounded";
import { getIdentity } from "../auth/keycloak.js";
import { api } from "../api/client.js";
import { colors } from "../theme.js";

const ACCEPTED_TYPES = ".pdf,.png,.jpg,.jpeg,.txt,.log,.csv,.json,.zip";

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export default function CaseEvidenceFiles({ caseId }) {
  const [files, setFiles] = useState([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [principalSub, setPrincipalSub] = useState("");
  const inputRef = useRef(null);
  const isAdmin = getIdentity().roles.includes("admin");

  async function refresh() {
    setLoading(true);
    setError("");
    try {
      setFiles(await api.caseEvidenceFiles(caseId));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load evidence files.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError("");
    api.caseEvidenceFiles(caseId)
      .then(result => { if (active) setFiles(result); })
      .catch(reason => {
        if (active) setError(reason instanceof Error ? reason.message : "Could not load evidence files.");
      })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [caseId]);

  async function upload(event) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file || busy) return;
    setBusy(true);
    setError("");
    try {
      await api.uploadCaseEvidenceFile(caseId, file);
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not upload this file.");
    } finally {
      setBusy(false);
    }
  }

  async function download(file) {
    setBusy(true);
    setError("");
    try {
      const blob = await api.downloadCaseEvidenceFile(caseId, file.id);
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = file.filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not download this file.");
    } finally {
      setBusy(false);
    }
  }

  async function remove(file) {
    if (!window.confirm(`Delete "${file.filename}"? The file will be retained during the deletion grace period.`)) return;
    setBusy(true);
    setError("");
    try {
      await api.deleteCaseEvidenceFile(caseId, file.id);
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not delete this file.");
    } finally {
      setBusy(false);
    }
  }

  async function toggleLegalHold(file) {
    setBusy(true);
    setError("");
    try {
      await api.updateCaseEvidenceFile(caseId, file.id, { legal_hold: !file.legal_hold });
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update legal hold.");
    } finally {
      setBusy(false);
    }
  }

  async function grantAccess(event) {
    event.preventDefault();
    const principal = principalSub.trim();
    if (!principal || busy) return;
    setBusy(true);
    setError("");
    try {
      await api.grantCaseEvidenceAccess(caseId, principal);
      setPrincipalSub("");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not grant case access.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Box sx={{ mb: 2.5 }}>
      <Stack direction="row" alignItems="center" justifyContent="space-between" gap={1} sx={{ mb: 0.8 }}>
        <Typography sx={{ fontSize: 11, letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700 }}>
          UPLOADED EVIDENCE
        </Typography>
        <Button
          component="label"
          size="small"
          startIcon={busy ? <CircularProgress size={14} /> : <UploadIcon />}
          disabled={busy}
          sx={{ color: colors.accent }}
        >
          Upload file
          <input
            ref={inputRef}
            hidden
            type="file"
            accept={ACCEPTED_TYPES}
            onChange={upload}
            aria-label="Upload evidence file"
          />
        </Button>
      </Stack>
      <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mb: 1 }}>
        Private case files · allowed types: {ACCEPTED_TYPES.replaceAll(".", "").toUpperCase()}
      </Typography>
      {error && <Alert severity="error" sx={{ mb: 1, py: 0 }}>{error}</Alert>}
      {loading ? (
        <CircularProgress size={18} />
      ) : files.length ? (
        <Stack gap={0.8}>
          {files.map(file => (
            <Box
              key={file.id}
              sx={{
                display: "grid",
                gridTemplateColumns: "minmax(0, 1fr) auto",
                gap: 0.8,
                alignItems: "center",
                p: 1,
                borderRadius: "6px",
                bgcolor: colors.panel,
                border: `1px solid ${colors.panelBorder}`
              }}
            >
              <Box sx={{ minWidth: 0 }}>
                <Typography title={file.filename} sx={{ fontSize: 12, fontWeight: 600, overflowWrap: "anywhere" }}>
                  {file.filename}
                </Typography>
                <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.3 }}>
                  {formatBytes(file.size_bytes)} · {file.content_type} · expires {new Date(file.retention_expires_at).toLocaleDateString()}
                </Typography>
                <Typography sx={{ fontSize: 10, color: colors.textFaint, overflowWrap: "anywhere" }}>
                  SHA-256 {file.sha256}
                </Typography>
                {file.legal_hold && <Typography sx={{ fontSize: 10, color: colors.warn, fontWeight: 700 }}>LEGAL HOLD</Typography>}
              </Box>
              <Stack direction="row" alignItems="center">
                <Tooltip title="Download verified file">
                  <span><IconButton aria-label={`Download ${file.filename}`} size="small" disabled={busy} onClick={() => download(file)}><DownloadIcon fontSize="small" /></IconButton></span>
                </Tooltip>
                {isAdmin && (
                  <Tooltip title={file.legal_hold ? "Remove legal hold" : "Apply legal hold"}>
                    <span><IconButton aria-label={`${file.legal_hold ? "Remove" : "Apply"} legal hold for ${file.filename}`} size="small" disabled={busy} onClick={() => toggleLegalHold(file)} color={file.legal_hold ? "warning" : "default"}><GavelIcon fontSize="small" /></IconButton></span>
                  </Tooltip>
                )}
                <Tooltip title={file.legal_hold ? "Legal hold prevents deletion" : "Soft delete"}>
                  <span><IconButton aria-label={`Delete ${file.filename}`} size="small" disabled={busy || file.legal_hold} onClick={() => remove(file)} color="error"><DeleteIcon fontSize="small" /></IconButton></span>
                </Tooltip>
              </Stack>
            </Box>
          ))}
        </Stack>
      ) : (
        <Typography sx={{ fontSize: 12, color: colors.textFaint }}>No uploaded files for this case.</Typography>
      )}
      {isAdmin && (
        <Box component="form" onSubmit={grantAccess} sx={{ mt: 1.5 }}>
          <Typography sx={{ fontSize: 10.5, color: colors.textFaint, mb: 0.6 }}>
            Grant this case to an analyst by their exact OIDC subject.
          </Typography>
          <Stack direction="row" gap={0.8}>
            <TextField
              size="small"
              fullWidth
              label="Analyst OIDC subject"
              value={principalSub}
              onChange={event => setPrincipalSub(event.target.value)}
              inputProps={{ maxLength: 255 }}
            />
            <Button type="submit" variant="outlined" disabled={!principalSub.trim() || busy}>Grant</Button>
          </Stack>
        </Box>
      )}
    </Box>
  );
}
