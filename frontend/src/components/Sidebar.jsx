import { NavLink } from "react-router-dom";
import { Box, Stack, Typography, Divider } from "@mui/material";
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
    { to: "/event-management", label: "Event Management", icon: EventIcon },
    { to: "/logs", label: "Logs", icon: LogsIcon },
    { to: "/attacker-detection", label: "Detection Center", icon: DetectionIcon },
    { to: "/detection-rules", label: "Detection Rules", icon: RuleIcon },
    { to: "/validation", label: "Detection Validation", icon: ValidationIcon },
    { to: "/cases", label: "Cases", icon: CaseIcon },
    { to: "/tasks", label: "Task Queue", icon: TaskIcon },
    { to: "/search", label: "Search (SIEM)", icon: SearchIcon },
    { to: "/host-graphs", label: "Host Graphs", icon: NetworkIcon }
  ]},
  { group: "Intelligence", items: [
    { to: "/mitre", label: "MITRE ATT&CK", icon: MitreIcon },
    { to: "/reconnaissance", label: "Reconnaissance", icon: ReconIcon },
    { to: "/threat-intel", label: "Threat Intel", icon: IntelIcon },
    { to: "/assets", label: "Assets (EDR)", icon: AssetIcon },
    { to: "/assets#network-inventory", label: "Network Inventory", icon: NetworkIcon }
  ]},
  { group: "Automation", items: [
    { to: "/playbooks", label: "SOAR Playbooks", icon: PlaybookIcon },
    { to: "/soar", label: "SOAR Operations", icon: ExtIcon },
    { to: "/workflow-builder", label: "Workflow Builder", icon: ExtIcon }
  ]},
  { group: "Framework", items: [
    { to: "/nist-csf", label: "NIST CSF 2.0", icon: CsfIcon }
  ]},
  { group: "Console", items: [
    { to: "/operations", label: "Operations", icon: OperationsIcon },
    { to: "/reports", label: "Reports", icon: ReportIcon },
    { to: "/audit-log", label: "Audit Log", icon: AuditIcon },
    { to: "/collector", label: "Collector Management", icon: CollectorIcon },
    { to: "/integrations", label: "Integrations", icon: IntegrationsIcon },
    { to: "/lan-setup", label: "LAN Setup Tutorial", icon: TutorialIcon },
    { to: "/admin/users", label: "Administration", icon: AdminIcon, adminOnly: true },
    { to: "/settings", label: "Settings", icon: SettingsIcon }
  ]}
];

export default function Sidebar() {
  const identity = useAuth();
  const isAdmin = identity.roles?.some(role => String(role).toLowerCase() === "admin") || false;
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

      {NAV.map((section) => (
        <Box key={section.group} sx={{ mb: 2.2 }}>
          <Typography sx={{ fontSize: 10, letterSpacing: "0.12em", textTransform: "uppercase", color: colors.textFaint, fontWeight: 700, px: 1.2, mb: 1 }}>
            {section.group}
          </Typography>
          <Stack gap={0.3}>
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
      ))}

      <Box sx={{ mt: "auto" }}>
        <Divider sx={{ borderColor: colors.panelBorder, mb: 1.2 }} />
        <Typography sx={{ fontSize: 11, color: colors.textFaint, lineHeight: 1.6 }}>
          Internship build — Cybersecurity Program<br />
          v0.6.0 · React + MUI · live API
        </Typography>
      </Box>
    </Box>
  );
}
