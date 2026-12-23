import { useState } from "react";
import { Alert, Box, Drawer } from "@mui/material";
import Sidebar from "./Sidebar.jsx";
import Topbar from "./Topbar.jsx";
import { colors } from "../theme.js";
import { readOnlyNotice } from "../auth/roles.js";
import { useAuth } from "../context/AuthContext.jsx";

export default function Layout({ title, subtitle, connected, onOpenPalette, topRight, children }) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const readOnly = readOnlyNotice(useAuth().roles);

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
        <Box sx={{ p: { xs: "18px 14px 36px", sm: "24px 22px 48px", lg: "28px 32px 60px" }, flex: 1 }}>
          {readOnly && <Alert severity="info" sx={{ mb: 2 }}>{readOnly}</Alert>}
          {children}
        </Box>
      </Box>
    </Box>
  );
}
