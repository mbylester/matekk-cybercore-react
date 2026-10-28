import { memo } from "react";
import { BarChart, Bar, XAxis, ResponsiveContainer, Tooltip, Cell } from "recharts";
import { colors } from "../theme.js";

function VolumeChart({ data }) {
  return (
    <ResponsiveContainer width="100%" height={140}>
      <BarChart data={data} margin={{ top: 10, right: 4, left: 4, bottom: 0 }}>
        <XAxis dataKey="day" tick={{ fill: colors.textFaint, fontSize: 11 }} axisLine={false} tickLine={false} />
        <Tooltip
          cursor={{ fill: "rgba(var(--accent-rgb),0.08)" }}
          contentStyle={{ background: colors.panel, border: `1px solid ${colors.panelBorder}`, borderRadius: 10, fontSize: 12 }}
          labelStyle={{ color: colors.textDim }}
        />
        <Bar dataKey="count" radius={[7, 7, 3, 3]} maxBarSize={28}>
          {data.map((_, i) => <Cell key={i} fill={colors.accent} />)}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}

export default memo(VolumeChart);
