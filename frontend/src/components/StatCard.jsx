import { Paper, Box, Typography } from "@mui/material";
import { colors, tint } from "../theme.js";

export default function StatCard({ label, value, hint, icon, tone = colors.accent, glow }) {
  return (
    <Paper
      sx={{
        position: "relative", overflow: "hidden", p: "18px 20px", borderRadius: "16px",
        background: `linear-gradient(155deg, ${colors.panel}, var(--panel2))`,
        "&::after": {
          content: '""', position: "absolute", top: -30, right: -30, width: 90, height: 90, borderRadius: "50%",
          background: `radial-gradient(circle, ${glow || "rgba(var(--accent-rgb),0.25)"}, transparent 70%)`
        }
      }}
    >
      <Box sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", mb: 1.6 }}>
        <Typography sx={{ fontSize: 11, textTransform: "uppercase", letterSpacing: "0.08em", color: colors.textFaint, fontWeight: 700 }}>
          {label}
        </Typography>
        <Box sx={{ width: 30, height: 30, borderRadius: "9px", display: "flex", alignItems: "center", justifyContent: "center", bgcolor: tint(tone, 14), color: tone }}>
          {icon}
        </Box>
      </Box>
      <Typography sx={{ fontSize: 30, fontWeight: 800, letterSpacing: "-0.02em", color: tone, position: "relative" }}>
        {value}
      </Typography>
      {hint && <Typography sx={{ fontSize: 12, color: colors.textFaint, mt: 0.7, position: "relative" }}>{hint}</Typography>}
    </Paper>
  );
}
