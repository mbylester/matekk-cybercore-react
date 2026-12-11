import { Box, ToggleButton, ToggleButtonGroup } from "@mui/material";
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { colors } from "../theme.js";
import ResourceState from "./ResourceState.jsx";

export const TIME_RANGES = ["1h", "6h", "24h", "7d", "30d"];

export default function TimeRangeChart({
  data = [],
  range = "24h",
  onRangeChange,
  loading = false,
  error = null,
  errorCode = null,
  source = "recorded",
  onRetry,
  height = 260,
  valueKey = "count",
  timeKey = "time",
  series
}) {
  const chartSeries = series?.length
    ? series
    : [{ key: valueKey, label: valueKey, color: colors.accent }];
  return (
    <Box>
      <Box sx={{ display: "flex", justifyContent: "flex-end", mb: 1 }}>
        <ToggleButtonGroup
          exclusive
          size="small"
          value={range}
          onChange={(_, value) => value && onRangeChange?.(value)}
          aria-label="Chart time range"
        >
          {TIME_RANGES.map(value => (
            <ToggleButton key={value} value={value} aria-label={`Last ${value}`} sx={{ px: 1, py: 0.4, fontSize: 11 }}>
              {value}
            </ToggleButton>
          ))}
        </ToggleButtonGroup>
      </Box>
      <ResourceState
        loading={loading}
        error={error}
        errorCode={errorCode}
        source={source}
        onRetry={onRetry}
        empty={!data.length}
        emptyMessage="No events in this time range"
      >
        <ResponsiveContainer width="100%" height={height}>
          <LineChart data={data} margin={{ top: 8, right: 12, bottom: 4, left: -16 }}>
            <CartesianGrid stroke={colors.panelBorder} strokeDasharray="3 5" vertical={false} />
            <XAxis dataKey={timeKey} tick={{ fill: colors.textFaint, fontSize: 10 }} tickLine={false} axisLine={false} />
            <YAxis tick={{ fill: colors.textFaint, fontSize: 10 }} tickLine={false} axisLine={false} allowDecimals={false} />
            <Tooltip
              contentStyle={{ background: colors.panel, border: `1px solid ${colors.panelBorder}`, borderRadius: 8, fontSize: 12 }}
              labelStyle={{ color: colors.textDim }}
            />
            {chartSeries.length > 1 && <Legend />}
            {chartSeries.map(item => (
              <Line
                key={item.key}
                type="monotone"
                dataKey={item.key}
                name={item.label || item.key}
                stroke={item.color || colors.accent}
                strokeWidth={2}
                dot={false}
                activeDot={{ r: 4 }}
              />
            ))}
          </LineChart>
        </ResponsiveContainer>
      </ResourceState>
    </Box>
  );
}
