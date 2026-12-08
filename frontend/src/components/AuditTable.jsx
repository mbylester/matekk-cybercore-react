import { Box, Collapse, IconButton, Table, TableBody, TableCell, TableHead, TableRow, Typography } from "@mui/material";
import ExpandMoreIcon from "@mui/icons-material/ExpandMoreRounded";
import { useState } from "react";
import ResourceState from "./ResourceState.jsx";

export default function AuditTable({
  entries = [],
  loading = false,
  error = null,
  errorCode = null,
  source = "recorded",
  onRetry
}) {
  const [expanded, setExpanded] = useState({});
  return (
    <ResourceState
      loading={loading}
      error={error}
      errorCode={errorCode}
      source={source}
      onRetry={onRetry}
      empty={!entries.length}
      emptyMessage="No audit events recorded"
    >
      <Box sx={{ overflowX: "auto" }}>
        <Table size="small" aria-label="Audit log">
          <TableHead>
            <TableRow>
              <TableCell>Time</TableCell>
              <TableCell>Actor</TableCell>
              <TableCell>Action</TableCell>
              <TableCell>Entity</TableCell>
              <TableCell>Outcome</TableCell>
              <TableCell>Details</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {entries.map((entry, index) => (
              <TableRow key={entry.id ?? index} hover>
                <TableCell sx={{ whiteSpace: "nowrap" }}>{entry.createdAt ? new Date(entry.createdAt).toLocaleString() : "—"}</TableCell>
                <TableCell>{entry.actorUsername || entry.user || "—"}</TableCell>
                <TableCell>{entry.action || "—"}</TableCell>
                <TableCell>{[entry.entityType, entry.entityId].filter(Boolean).join(" / ") || "—"}</TableCell>
                <TableCell>{entry.outcome || "—"}</TableCell>
                <TableCell>
                  <IconButton size="small" aria-label="Expand audit details" onClick={() => setExpanded(state => ({ ...state, [entry.id ?? index]: !state[entry.id ?? index] }))}>
                    <ExpandMoreIcon sx={{ transform: expanded[entry.id ?? index] ? "rotate(180deg)" : "none" }} />
                  </IconButton>
                  <Collapse in={!!expanded[entry.id ?? index]}>
                    <Typography component="pre" variant="caption" sx={{ whiteSpace: "pre-wrap", maxWidth: 420 }}>
                      {typeof entry.details === "string" ? entry.details : JSON.stringify(entry.details || {}, null, 2)}
                    </Typography>
                  </Collapse>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Box>
    </ResourceState>
  );
}
