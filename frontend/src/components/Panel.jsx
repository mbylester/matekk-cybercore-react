import { Paper, Box, Typography } from "@mui/material";
import { colors } from "../theme.js";
import DataSourceBadge from "./DataSourceBadge.jsx";

export default function Panel({ title, meta, action, children, sx, source = "demo" }) {
  return (
    <Paper sx={{ p: "20px 22px", borderRadius: "16px", background: `linear-gradient(160deg, ${colors.panel}, var(--panel2))`, ...sx }}>
      {title && (
        <Box sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", mb: 2, gap: 2 }}>
          <Typography sx={{ fontSize: 15, fontWeight: 700 }}>{title}</Typography>
          <Box sx={{ display: "flex", alignItems: "center", gap: 1 }}>
            {action}
            <Typography sx={{ fontSize: 11.5, color: colors.textFaint }}>{meta}</Typography>
            <DataSourceBadge type={source} />
          </Box>
        </Box>
      )}
      {children}
    </Paper>
  );
}
