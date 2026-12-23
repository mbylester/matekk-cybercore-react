import { useEffect, useId, useState } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { Box, Stack, Typography, Divider } from "@mui/material";
import ExpandMoreIcon from "@mui/icons-material/ExpandMoreRounded";
import DashboardIcon from "@mui/icons-material/SpaceDashboardOutlined";
import MapIcon from "@mui/icons-material/HubOutlined";
import AlertIcon from "@mui/icons-material/WarningAmberOutlined";
import EventIcon from "@mui/icons-material/EventNoteOutlined";
import DetectionIcon from "@mui/icons-material/RadarOutlined";
import RuleIcon from "@mui/icons-material/RuleOutlined";
import CaseIcon from "@mui/icons-material/FolderOpenOutlined";
import TaskIcon from "@mui/icons-material/AssignmentOutlined";
import SearchIcon from "@mui/icons-material/SearchOutlined";
import LogsIcon from "@mui/icons-material/SubjectOutlined";
import CsfIcon from "@mui/icons-material/ShieldOutlined";
import MitreIcon from "@mui/icons-material/GridViewOutlined";
import ReconIcon from "@mui/icons-material/RadarOutlined";
import IntelIcon from "@mui/icons-material/BugReportOutlined";
import AssetIcon from "@mui/icons-material/DevicesOutlined";
import NetworkIcon from "@mui/icons-material/RouterOutlined";
import ExtIcon from "@mui/icons-material/ExtensionOutlined";
import PlaybookIcon from "@mui/icons-material/AccountTreeOutlined";
import SettingsIcon from "@mui/icons-material/SettingsOutlined";
import OperationsIcon from "@mui/icons-material/MonitorHeartOutlined";
import CollectorIcon from "@mui/icons-material/SensorsOutlined";
import ValidationIcon from "@mui/icons-material/FactCheckOutlined";
import IntegrationsIcon from "@mui/icons-material/HubOutlined";
import ReportIcon from "@mui/icons-material/SummarizeOutlined";
import AuditIcon from "@mui/icons-material/HistoryEduOutlined";
import AdminIcon from "@mui/icons-material/AdminPanelSettingsOutlined";
import TutorialIcon from "@mui/icons-material/SchoolOutlined";
import { colors } from "../theme.js";
import { useAuth } from "../context/AuthContext.jsx";

const NAV = [
  { group: "Overview", items: [
    { to: "/", label: "Dashboard", icon: DashboardIcon },
    { to: "/threat-map", label: "Threat Map", icon: MapIcon }
  ]},
  { group: "Investigation", items: [
    { to: "/alerts", label: "Alerts", icon: AlertIcon },
    { to: "/cases", label: "Cases", icon: CaseIcon },
    { to: "/tasks", label: "Task Queue", icon: TaskIcon },
    { to: "/event-management", label: "Event Management", icon: EventIcon },
    { to: "/logs", label: "Logs", icon: LogsIcon },
    { to: "/search", label: "Search (SIEM)", icon: SearchIcon },
    { to: "/host-graphs", label: "Host Graphs", icon: NetworkIcon }
  ]},
  { group: "Detection", items: [
    { to: "/attacker-detection", label: "Detection Center", icon: DetectionIcon },
    { to: "/detection-rules", label: "Detection Rules", icon: RuleIcon },
    { to: "/validation", label: "Detection Validation", icon: ValidationIcon },
    { to: "/mitre", label: "MITRE ATT&CK", icon: MitreIcon },
    { to: "/reconnaissance", label: "Reconnaissance", icon: ReconIcon }
  ]},
  { group: "Intelligence and assets", startsClosed: true, items: [
    { to: "/threat-intel", label: "Threat Intel", icon: IntelIcon },
    { to: "/assets", label: "Assets (EDR)", icon: AssetIcon },
    { to: "/assets#network-inventory", label: "Network Inventory", icon: NetworkIcon }
  ]},
  { group: "Automation", startsClosed: true, items: [
    { to: "/playbooks", label: "SOAR Playbooks", icon: PlaybookIcon },
    { to: "/soar", label: "SOAR Operations", icon: ExtIcon },
    { to: "/workflow-builder", label: "Workflow Builder", icon: ExtIcon }
  ]},
  { group: "Reporting", startsClosed: true, items: [
    { to: "/reports", label: "Reports", icon: ReportIcon },
    { to: "/audit-log", label: "Audit Log", icon: AuditIcon },
    { to: "/nist-csf", label: "NIST CSF 2.0", icon: CsfIcon }
  ]},
  { group: "System", startsClosed: true, items: [
    { to: "/operations", label: "Operations", icon: OperationsIcon },
    { to: "/collector", label: "Collector Management", icon: CollectorIcon },
    { to: "/integrations", label: "Integrations", icon: IntegrationsIcon },
    { to: "/lan-setup", label: "LAN Setup Tutorial", icon: TutorialIcon },
    { to: "/admin/users", label: "Administration", icon: AdminIcon, adminOnly: true },
    { to: "/settings", label: "Settings", icon: SettingsIcon }
  ]}
];

// Every page draws its own sidebar, so what the person opened or closed is kept here.
const STORAGE_KEY = "mk-nav-groups";

function readOpenGroups() {
  try { return JSON.parse(localStorage.getItem(STORAGE_KEY)) || {}; } catch { return {}; }
}

const holdsPage = (section, pathname) => section.items.some(({ to }) => (
  to === "/" ? pathname === "/" : pathname === to || pathname.startsWith(`${to}/`)
));

export default function Sidebar() {
  const identity = useAuth();
  const isAdmin = identity.roles?.some(role => String(role).toLowerCase() === "admin") || false;
  const { pathname } = useLocation();
  const idPrefix = useId();
  const [openGroups, setOpenGroups] = useState(readOpenGroups);

  // Moving to a page opens its group; the person can still close it.
  useEffect(() => {
    const current = NAV.find(section => holdsPage(section, pathname));
    if (current) setOpenGroups(previous => ({ ...previous, [current.group]: true }));
  }, [pathname]);

  function toggleGroup(group, open) {
    setOpenGroups(previous => {
      const next = { ...previous, [group]: open };
      try { localStorage.setItem(STORAGE_KEY, JSON.stringify(next)); } catch { /* storage is off */ }
      return next;
    });
  }

  return (
    <Box
      component="aside"
      sx={{
        width: 240, flex: "none", bgcolor: colors.bgSoft,
        borderRight: `1px solid ${colors.panelBorder}`,
        display: "flex", flexDirection: "column", p: "22px 16px", height: "100vh",
        position: "sticky", top: 0, overflowY: "auto"
      }}
    >
      <Stack direction="row" alignItems="center" gap={1.3} sx={{ mb: 3.5, px: 0.5 }}>
        <Box
          component="img"
          src="/logo.svg"
          alt="MATEKK CYBERCORE"
          sx={{ width: 38, height: 38, filter: "drop-shadow(0 0 10px rgba(var(--accent-rgb),0.45))" }}
        />
        <Box>
          <Typography
            sx={{
              fontWeight: 800, fontSize: 15.5, lineHeight: 1.2,
              background: "linear-gradient(90deg, var(--text), var(--accent))",
              WebkitBackgroundClip: "text", WebkitTextFillColor: "transparent"
            }}
          >
            MATEKK
          </Typography>
          <Typography sx={{ fontSize: 9.5, fontWeight: 700, letterSpacing: "0.16em", color: colors.accent2 }}>
            CYBERCORE
          </Typography>
        </Box>
      </Stack>

      <Box component="nav" aria-label="Main">
        {NAV.map(section => {
          const open = openGroups[section.group] ?? !section.startsClosed;
          const listId = `${idPrefix}-${section.group.replaceAll(" ", "-")}`;
          return (
            <Box key={section.group} sx={{ mb: 1 }}>
              <Box
                component="button"
                type="button"
                aria-expanded={open}
                aria-controls={listId}
                onClick={() => toggleGroup(section.group, !open)}
                sx={{
                  display: "flex", alignItems: "center", justifyContent: "space-between", width: "100%", minHeight: 34,
                  px: 1.2, border: 0, borderRadius: "8px", bgcolor: "transparent", cursor: "pointer",
                  font: "inherit", fontSize: 12.5, fontWeight: 700, color: colors.textFaint, textAlign: "left",
                  "&:hover": { bgcolor: colors.panel, color: colors.text },
                  "&:focus-visible": { outline: `2px solid ${colors.accent}`, outlineOffset: -2 }
                }}
              >
                {section.group}
                <ExpandMoreIcon sx={{ fontSize: 18, transform: open ? "rotate(180deg)" : "none" }} />
              </Box>
              <Stack id={listId} gap={0.3} sx={{ display: open ? "flex" : "none", mt: 0.3 }}>
                {section.items
                  .filter(item => !item.adminOnly || isAdmin)
                  .map(({ to, label, icon: Icon }) => (
                    <Box
                      key={to}
                      component={NavLink}
                      to={to}
                      end={to === "/"}
                      sx={{
                        display: "flex", alignItems: "center", gap: 1.2,
                        px: 1.2, py: 1, borderRadius: "9px",
                        fontSize: 13.5, fontWeight: 500, color: colors.textDim, textDecoration: "none",
                        "&:hover": { bgcolor: colors.panel, color: colors.text },
                        "&.active": {
                          background: `linear-gradient(90deg, rgba(var(--accent-rgb),0.14), transparent)`,
                          color: colors.accent, fontWeight: 700,
                          boxShadow: `inset 2px 0 0 ${colors.accent}`
                        }
                      }}
                    >
                      <Icon sx={{ fontSize: 18 }} />
                      {label}
                    </Box>
                  ))}
              </Stack>
            </Box>
          );
        })}
      </Box>

      <Box sx={{ mt: "auto" }}>
        <Divider sx={{ borderColor: colors.panelBorder, mb: 1.2 }} />
        <Typography sx={{ fontSize: 11, color: colors.textFaint, lineHeight: 1.6 }}>
          MATEKK CyberCore<br />
          Version 0.6.0
        </Typography>
      </Box>
    </Box>
  );
}
