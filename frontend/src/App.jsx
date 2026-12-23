import { lazy, Suspense, useEffect, useState } from "react";
import { Routes, Route, Navigate } from "react-router-dom";
import { LiveProvider } from "./context/LiveContext.jsx";
import CommandPalette from "./components/CommandPalette.jsx";
import { ConsoleSettingsProvider } from "./context/ConsoleSettings.jsx";

const Dashboard = lazy(() => import("./pages/Dashboard.jsx"));
const Alerts = lazy(() => import("./pages/Alerts.jsx"));
const EventManagement = lazy(() => import("./pages/EventManagement.jsx"));
const Logs = lazy(() => import("./pages/Logs.jsx"));
const Cases = lazy(() => import("./pages/Cases.jsx"));
const TaskQueue = lazy(() => import("./pages/TaskQueue.jsx"));
const Search = lazy(() => import("./pages/Search.jsx"));
const ThreatMap = lazy(() => import("./pages/ThreatMap.jsx"));
const MitreHeatmap = lazy(() => import("./pages/MitreHeatmap.jsx"));
const ThreatIntel = lazy(() => import("./pages/ThreatIntel.jsx"));
const Assets = lazy(() => import("./pages/Assets.jsx"));
const Playbooks = lazy(() => import("./pages/Playbooks.jsx"));
const Soar = lazy(() => import("./pages/Soar.jsx"));
const WorkflowBuilder = lazy(() => import("./pages/WorkflowBuilder.jsx"));
const NistCsf = lazy(() => import("./pages/NistCsf.jsx"));
const Settings = lazy(() => import("./pages/Settings.jsx"));
const DetectionCenter = lazy(() => import("./pages/DetectionCenter.jsx"));
const DetectionRules = lazy(() => import("./pages/DetectionRules.jsx"));
const Operations = lazy(() => import("./pages/Operations.jsx"));
const ValidationCenter = lazy(() => import("./pages/ValidationCenter.jsx"));
const Reconnaissance = lazy(() => import("./pages/Reconnaissance.jsx"));
const Integrations = lazy(() => import("./pages/Integrations.jsx"));
const CollectorManagement = lazy(() => import("./pages/CollectorManagement.jsx"));
const HostGraphs = lazy(() => import("./pages/HostGraphs.jsx"));
const Reports = lazy(() => import("./pages/Reports.jsx"));
const AuditLog = lazy(() => import("./pages/AuditLog.jsx"));
const AdminUsers = lazy(() => import("./pages/AdminUsers.jsx"));
const NotFound = lazy(() => import("./pages/NotFound.jsx"));
const LanSetupTutorial = lazy(() => import("./pages/LanSetupTutorial.jsx"));

export default function App() {
  const [paletteOpen, setPaletteOpen] = useState(false);

  useEffect(() => {
    function onKey(e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen(true);
      }
    }
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  return (
    <LiveProvider>
      <ConsoleSettingsProvider>
      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
      <Suspense fallback={<div role="status" style={{ padding: 24, color: "#8FA8C4" }}>Loading SOC console…</div>}>
      <Routes>
        <Route path="/" element={<Dashboard onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/threat-map" element={<ThreatMap onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/alerts" element={<Alerts onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/event-management" element={<EventManagement onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/logs" element={<Logs onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/attacker-detection" element={<DetectionCenter onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/detection-rules" element={<DetectionRules onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/detection-agents" element={<Navigate to="/attacker-detection?view=agents" replace />} />
        <Route path="/cases" element={<Cases onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/tasks" element={<TaskQueue onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/search" element={<Search onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/host-graphs" element={<HostGraphs onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/host-graphs/:hostname" element={<HostGraphs onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/reports" element={<Reports onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/audit-log" element={<AuditLog onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/nist-csf" element={<NistCsf onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/mitre" element={<MitreHeatmap onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/reconnaissance" element={<Reconnaissance onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/threat-intel" element={<ThreatIntel onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/assets" element={<Assets onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/playbooks" element={<Playbooks onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/integrations" element={<Integrations onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/soar" element={<Soar onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/workflow-builder" element={<WorkflowBuilder onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/settings" element={<Settings onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/lan-setup" element={<LanSetupTutorial onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/admin/users" element={<AdminUsers onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/operations" element={<Operations onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/collector" element={<CollectorManagement onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/validation" element={<ValidationCenter onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="*" element={<NotFound onOpenPalette={() => setPaletteOpen(true)} />} />
      </Routes>
      </Suspense>
      </ConsoleSettingsProvider>
    </LiveProvider>
  );
}
