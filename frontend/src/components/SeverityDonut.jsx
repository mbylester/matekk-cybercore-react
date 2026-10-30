import { memo } from "react";
import { PieChart, Pie, Cell, ResponsiveContainer } from "recharts";
import { Box, Stack, Typography } from "@mui/material";
import { useNavigate } from "react-router-dom";
import { colors } from "../theme.js";
import { countBySeverity } from "../utils/selectors.js";

export default function SeverityDonut({ alerts, counts: suppliedCounts }) {
  const navigate = useNavigate();
  const go = name => navigate(`/alerts?severity=${name.toLowerCase()}`);
  const counts = suppliedCounts || countBySeverity(alerts);
  const crit = counts.critical + counts.high;
  const med = counts.medium;
  const low = counts.low;
  const total = alerts.length;

  const data = [
    { name: "Critical", value: crit, color: colors.crit },
    { name: "Medium", value: med, color: colors.warn },
    { name: "Low", value: low, color: colors.ok }
  ];

  return (
    <Stack direction="row" alignItems="center" gap={2.8}>
      <Box sx={{ position: "relative", width: 150, height: 150 }}>
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie data={data} dataKey="value" innerRadius={48} outerRadius={70} paddingAngle={2} stroke="none" onClick={d => go(d.name)} style={{ cursor: "pointer" }}>
              {data.map((d, i) => <Cell key={i} fill={d.color} />)}
            </Pie>
          </PieChart>
        </ResponsiveContainer>
        <Box sx={{
          position: "absolute", inset: 0, display: "flex", flexDirection: "column",
          alignItems: "center", justifyContent: "center", pointerEvents: "none"
        }}>
          <Typography sx={{ fontSize: 19, fontWeight: 800 }}>{total}</Typography>
          <Typography sx={{ fontSize: 10, color: colors.textFaint, letterSpacing: "0.04em" }}>Total</Typography>
        </Box>
      </Box>
      <Stack gap={1.1}>
        {data.map(d => (
          <Stack key={d.name} direction="row" alignItems="center" gap={1.1} onClick={() => go(d.name)} sx={{ cursor: "pointer", "&:hover": { opacity: 0.75 } }}>
            <Box sx={{ width: 9, height: 9, borderRadius: "50%", bgcolor: d.color }} />
            <Typography sx={{ fontSize: 12.5, color: colors.textDim }}>{d.name === "Critical" ? "High / Critical" : d.name} — {d.value}</Typography>
          </Stack>
        ))}
      </Stack>
    </Stack>
  );
}

export default memo(SeverityDonut);
