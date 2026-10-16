import { RadialBarChart, RadialBar, PolarAngleAxis, ResponsiveContainer } from "recharts";
import { Box, Typography } from "@mui/material";
import { colors } from "../theme.js";

export default function ThreatGauge({ value = 0 }) {
  const color = value >= 70 ? colors.crit : value >= 40 ? colors.warn : colors.ok;
  const label = value >= 70 ? "Critical" : value >= 40 ? "Elevated" : "Nominal";
  const data = [{ name: "threat", value, fill: color }];

  return (
    <Box sx={{ position: "relative", width: "100%", height: 160, display: "flex", flexDirection: "column", alignItems: "center" }}>
      <ResponsiveContainer width="100%" height="100%">
        <RadialBarChart
          cx="50%" cy="68%" innerRadius="70%" outerRadius="100%"
          startAngle={180} endAngle={0} data={data}
        >
          <PolarAngleAxis type="number" domain={[0, 100]} angleAxisId={0} tick={false} />
          <RadialBar background={{ fill: colors.panelBorder }} dataKey="value" cornerRadius={10} />
        </RadialBarChart>
      </ResponsiveContainer>
      <Box sx={{ position: "absolute", top: "46%", textAlign: "center" }}>
        <Typography sx={{ fontSize: 26, fontWeight: 800, color }}>{value}</Typography>
        <Typography sx={{ fontSize: 11, color: colors.textFaint, textTransform: "uppercase", letterSpacing: "0.08em" }}>{label}</Typography>
      </Box>
    </Box>
  );
}
