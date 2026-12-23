import { useRef, useState } from "react";
import { Alert, Box, Drawer } from "@mui/material";
import Sidebar from "./Sidebar.jsx";
import Topbar from "./Topbar.jsx";
import { colors } from "../theme.js";
import { readOnlyNotice } from "../auth/roles.js";
import { useAuth } from "../context/AuthContext.jsx";

export default function Layout({ title, subtitle, connected, onOpenPalette, topRight, children }) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const mainRef = useRef(null);
  const readOnly = readOnlyNotice(useAuth().roles);

  return (
    <Box sx={{ display: "flex", minHeight: "100vh" }}>
      <Box
        component="a"
        href="#main-content"
        onClick={event => { event.preventDefault(); mainRef.current?.focus(); }}
        sx={{
          position: "fixed", top: 8, left: 8, zIndex: 1500, px: 2, py: 1.2, borderRadius: "8px",
          bgcolor: colors.accent, color: colors.onAccent, fontSize: 14, fontWeight: 700, textDecoration: "none",
          "&:not(:focus)": { width: 1, height: 1, p: 0, overflow: "hidden", clipPath: "inset(50%)" },
          "&:focus-visible": { outline: `2px solid ${colors.text}`, outlineOffset: 2 }
        }}
      >
        Skip to main content
      </Box>
      <Box sx={{ display: { xs: "none", md: "flex" } }}><Sidebar /></Box>
      <Drawer
        open={mobileNavOpen}
        onClose={() => setMobileNavOpen(false)}
        sx={{ display: { xs: "block", md: "none" }, "& .MuiDrawer-paper": { width: 260, border: 0 } }}
      >
        <Box onClick={event => { if (event.target.closest("a")) setMobileNavOpen(false); }}><Sidebar /></Box>
      </Drawer>
      <Box sx={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column" }}>
        <Topbar title={title} subtitle={subtitle} connected={connected} onOpenPalette={onOpenPalette} onMenuOpen={() => setMobileNavOpen(true)} right={topRight} />
        <Box component="main" id="main-content" ref={mainRef} tabIndex={-1} sx={{ outline: "none", p: { xs: "18px 14px 36px", sm: "24px 22px 48px", lg: "28px 32px 60px" }, flex: 1 }}>
          {readOnly && <Alert severity="info" sx={{ mb: 2 }}>{readOnly}</Alert>}
          {children}
        </Box>
      </Box>
    </Box>
  );
}
