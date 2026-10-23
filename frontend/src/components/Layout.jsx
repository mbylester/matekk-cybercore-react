import { Box } from "@mui/material";
import Sidebar from "./Sidebar.jsx";
import Topbar from "./Topbar.jsx";
import { colors } from "../theme.js";

export default function Layout({ title, subtitle, connected, collectorStatus, onOpenPalette, topRight, children }) {
  return (
    <Box sx={{ display: "flex", minHeight: "100vh" }}>
      <Sidebar />
      <Box sx={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column" }}>
        <Topbar title={title} subtitle={subtitle} connected={connected} collectorStatus={collectorStatus} onOpenPalette={onOpenPalette} right={topRight} />
        <Box sx={{ p: "26px 28px 60px", flex: 1 }}>{children}</Box>
      </Box>
    </Box>
  );
}
