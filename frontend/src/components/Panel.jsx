import { Paper, Box, Typography } from "@mui/material";
import { colors } from "../theme.js";
import DataSourceBadge from "./DataSourceBadge.jsx";

export default function Panel({ title, meta, action, children, sx, source = "demo" }) {
  return (
    <Paper sx={{ p: { xs: 1.75, sm: "20px 22px" }, borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))`, ...sx }}>
      {title && (
        <Box sx={{ display: "flex", flexDirection: { xs: "column", sm: "row" }, alignItems: { xs: "stretch", sm: "center" }, justifyContent: "space-between", mb: 2, gap: 1 }}>
          <Typography sx={{ minWidth: 0, fontSize: 15, lineHeight: 1.35, fontWeight: 700 }}>{title}</Typography>
          <Box sx={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: { xs: "flex-start", sm: "flex-end" }, gap: 0.8 }}>
            {action}
            {meta && <Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>{meta}</Typography>}
            <DataSourceBadge type={source} />
          </Box>
        </Box>
      )}
      {children}
    </Paper>
  );
}
