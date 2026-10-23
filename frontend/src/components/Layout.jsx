import { useState } from "react";
import { Box, Drawer } from "@mui/material";
import Sidebar from "./Sidebar.jsx";
import Topbar from "./Topbar.jsx";
import { colors } from "../theme.js";

export default function Layout({ title, subtitle, connected, onOpenPalette, topRight, children }) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  return (
    <Box sx={{ display: "flex", minHeight: "100vh" }}>
      <Box sx={{ display: { xs: "none", md: "flex" } }}><Sidebar /></Box>
      <Drawer
        open={mobileNavOpen}
        onClose={() => setMobileNavOpen(false)}
        sx={{ display: { xs: "block", md: "none" }, "& .MuiDrawer-paper": { width: 260, border: 0 } }}
      >
        <Box onClick={() => setMobileNavOpen(false)}><Sidebar /></Box>
      </Drawer>
      <Box sx={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column" }}>
        <Topbar title={title} subtitle={subtitle} connected={connected} onOpenPalette={onOpenPalette} onMenuOpen={() => setMobileNavOpen(true)} right={topRight} />
        <Box sx={{ p: { xs: "18px 14px 36px", sm: "24px 22px 48px", lg: "28px 32px 60px" }, flex: 1 }}>{children}</Box>
      </Box>
    </Box>
  );
}
