import { Paper, Box, Typography } from "@mui/material";
import { useNavigate } from "react-router-dom";
import Sparkline from "./Sparkline.jsx";
import { colors, tint } from "../theme.js";
import { Skeleton, Stack } from "@mui/material";
import DataSourceBadge from "./DataSourceBadge.jsx";

export default function StatCard({ label, value, hint, icon, tone = colors.accent, glow, to, onClick, trend, source = "demo", loading = false }) {
  const navigate = useNavigate();
  const click = onClick || (to ? () => navigate(to) : undefined);
  return (
    <Paper
      onClick={click}
      sx={{ cursor: click ? "pointer" : "default", transition: "transform .15s, border-color .2s", "&:hover": { transform: click ? "translateY(-3px)" : "none", borderColor: "rgba(var(--accent-rgb),0.5)" },
        position: "relative", overflow: "hidden", p: "18px 20px", borderRadius: "16px",
        background: `linear-gradient(155deg, ${colors.panel}, var(--panel2))`,
        "&::after": {
          content: '""', position: "absolute", top: -30, right: -30, width: 90, height: 90, borderRadius: "50%",
          background: `radial-gradient(circle, ${glow || "rgba(var(--accent-rgb),0.25)"}, transparent 70%)`
        }
      }}
    >
      <Box sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", mb: 1.6 }}>
        <Typography sx={{ fontSize: 11, letterSpacing: "0.03em", color: colors.textFaint, fontWeight: 700 }}>
          {label}
        </Typography>
        <Stack direction="row" gap={0.8} alignItems="center">
          <DataSourceBadge type={loading ? "loading" : source} />
          <Box sx={{ width: 30, height: 30, borderRadius: "9px", display: { xs: "none", sm: "flex" }, alignItems: "center", justifyContent: "center", bgcolor: tint(tone, 14), color: tone }}>
            {icon}
          </Box>
        </Stack>
      </Box>
      <Typography sx={{ fontSize: 30, fontWeight: 800, letterSpacing: "-0.02em", color: tone, position: "relative" }}>
        {loading ? <Skeleton width={76} sx={{ bgcolor: "rgba(120,150,180,.18)" }} /> : value}
      </Typography>
      {trend && (
        <Box sx={{ display: "flex", alignItems: "flex-end", justifyContent: "space-between", position: "relative", mt: 0.6 }}>
          <Box sx={{ fontSize: 11.5, fontWeight: 800, color: (trend.delta <= 0) === (trend.good === "down") ? colors.ok : colors.crit }}>
            {trend.delta > 0 ? "▲" : "▼"} {Math.abs(trend.delta)}% <Box component="span" sx={{ color: colors.textFaint, fontWeight: 500 }}>vs last week</Box>
          </Box>
          <Sparkline data={trend.spark} color={tone} />
        </Box>
      )}
      {hint && <Typography sx={{ fontSize: 12, color: colors.textFaint, mt: 0.7, position: "relative" }}>{loading ? <Skeleton width="60%" sx={{ bgcolor: "rgba(120,150,180,.18)" }} /> : hint}</Typography>}
    </Paper>
  );
}
