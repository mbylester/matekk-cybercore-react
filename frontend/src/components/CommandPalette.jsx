import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Dialog, InputBase, List, ListItemButton, ListItemText, Box } from "@mui/material";
import { colors } from "../theme.js";

const COMMANDS = [
  { label: "Dashboard", to: "/" },
  { label: "Threat Map", to: "/threat-map" },
  { label: "Alerts", to: "/alerts" },
  { label: "Event Management", to: "/event-management" },
  { label: "Detection Center", to: "/attacker-detection" },
  { label: "Cases", to: "/cases" },
  { label: "Task Queue", to: "/tasks" },
  { label: "Search (SIEM)", to: "/search" },
  { label: "MITRE ATT&CK", to: "/mitre" },
  { label: "Reconnaissance Detection", to: "/reconnaissance" },
  { label: "Threat Intel (IOCs)", to: "/threat-intel" },
  { label: "Assets (EDR)", to: "/assets" },
  { label: "SOAR Playbooks", to: "/playbooks" },
  { label: "Workflow Builder", to: "/workflow-builder" },
  { label: "SOAR Operations", to: "/soar" },
  { label: "NIST CSF 2.0", to: "/nist-csf" },
  { label: "LAN Setup Tutorial", to: "/lan-setup" },
  { label: "Settings", to: "/settings" }
];

export default function CommandPalette({ open, onClose }) {
  const [query, setQuery] = useState("");
  const navigate = useNavigate();
  const matches = COMMANDS.filter(c => c.label.toLowerCase().includes(query.toLowerCase()));

  useEffect(() => { if (open) setQuery(""); }, [open]);

  function go(to) {
    navigate(to);
    onClose();
  }

  return (
    <Dialog
      open={open} onClose={onClose} fullWidth maxWidth="sm"
      PaperProps={{ sx: { bgcolor: colors.panel, border: `1px solid ${colors.panelBorder}`, borderRadius: "14px", mt: "-20vh" } }}
    >
      <InputBase
        autoFocus
        placeholder="Jump to... (Esc to close)"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        onKeyDown={(e) => { if (e.key === "Enter" && matches[0]) go(matches[0].to); }}
        sx={{ px: 2.3, py: 2, borderBottom: `1px solid ${colors.panelBorder}`, fontSize: 15, color: colors.text }}
      />
      <List sx={{ p: 1, maxHeight: 280, overflowY: "auto" }}>
        {matches.length === 0 && (
          <Box sx={{ px: 1.5, py: 1.5, color: colors.textFaint, fontSize: 13 }}>No matches</Box>
        )}
        {matches.map((c, i) => (
          <ListItemButton
            key={c.to} selected={i === 0} onClick={() => go(c.to)}
            sx={{ borderRadius: "9px", "&.Mui-selected": { bgcolor: "rgba(var(--accent-rgb),0.14)" } }}
          >
            <ListItemText primaryTypographyProps={{ fontSize: 13.5, color: colors.text }} primary={c.label} />
          </ListItemButton>
        ))}
      </List>
    </Dialog>
  );
}
