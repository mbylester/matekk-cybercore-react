import { useEffect, useState } from "react";
import { Routes, Route } from "react-router-dom";
import { LiveProvider } from "./context/LiveContext.jsx";
import CommandPalette from "./components/CommandPalette.jsx";
import Dashboard from "./pages/Dashboard.jsx";
import Alerts from "./pages/Alerts.jsx";
import Cases from "./pages/Cases.jsx";
import Search from "./pages/Search.jsx";
import ThreatMap from "./pages/ThreatMap.jsx";
import Mitre from "./pages/Mitre.jsx";
import ThreatIntel from "./pages/ThreatIntel.jsx";
import Assets from "./pages/Assets.jsx";
import Playbooks from "./pages/Playbooks.jsx";
import Integrations from "./pages/Integrations.jsx";
import NistCsf from "./pages/NistCsf.jsx";
import Settings from "./pages/Settings.jsx";
import AttackerDetection from "./pages/AttackerDetection.jsx";
import { ConsoleSettingsProvider } from "./context/ConsoleSettings.jsx";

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
      <Routes>
        <Route path="/" element={<Dashboard onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/threat-map" element={<ThreatMap onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/alerts" element={<Alerts onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/attacker-detection" element={<AttackerDetection onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/cases" element={<Cases onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/search" element={<Search onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/nist-csf" element={<NistCsf onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/mitre" element={<Mitre onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/threat-intel" element={<ThreatIntel onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/assets" element={<Assets onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/playbooks" element={<Playbooks onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/integrations" element={<Integrations onOpenPalette={() => setPaletteOpen(true)} />} />
        <Route path="/settings" element={<Settings onOpenPalette={() => setPaletteOpen(true)} />} />
      </Routes>
      </ConsoleSettingsProvider>
    </LiveProvider>
  );
}
