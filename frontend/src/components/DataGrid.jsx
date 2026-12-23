import { Box, Chip } from "@mui/material";
import { colors, tint } from "../theme.js";
import { stackedRows } from "../lib/stackedRows.js";

// Lightweight grid table. cols: [{ key, label, w = "1fr", render?(row) }]
export default function DataGrid({ cols, rows, onRow, minW = 800 }) {
  const tpl = cols.map(c => c.w || "1fr").join(" ");
  return (
    <Box sx={{ overflowX: "auto" }}>
      <Box sx={{ minWidth: { md: minW }, ...stackedRows }}>
        <Box className="stack-head" sx={{ display: "grid", gridTemplateColumns: tpl, borderBottom: `1px solid ${colors.panelBorder}` }}>
          {cols.map(c => (
            <Box key={c.key} sx={{ p: "8px 10px", fontSize: 11, fontWeight: 700, letterSpacing: "0.03em", color: colors.textFaint }}>{c.label}</Box>
          ))}
        </Box>
        {rows.map((r, i) => (
          <Box key={r.id ?? i} className="stack-row" onClick={onRow ? () => onRow(r) : undefined}
            sx={{ display: "grid", gridTemplateColumns: tpl, alignItems: "center", minHeight: 52, borderBottom: `1px solid ${colors.panelBorder}`,
              cursor: onRow ? "pointer" : "default", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.06)" } }}>
            {cols.map(c => (
              <Box key={c.key} data-label={c.label || undefined} sx={{ p: "6px 10px", fontSize: 13, minWidth: 0, overflow: "hidden", textOverflow: "ellipsis" }}>
                {c.render ? c.render(r) : r[c.key]}
              </Box>
            ))}
          </Box>
        ))}
        {rows.length === 0 && <Box sx={{ p: 3, textAlign: "center", color: colors.textFaint, fontSize: 13 }}>No results</Box>}
      </Box>
    </Box>
  );
}

export const Pill = ({ label, color = colors.accent }) => (
  <Chip size="small" label={label} sx={{ color, bgcolor: tint(color, 14), border: `1px solid ${tint(color, 35)}`, fontWeight: 700, fontSize: 11, textTransform: "capitalize" }} />
);

export const Bar = ({ value, color = colors.accent, max = 100 }) => (
  <Box sx={{ display: "flex", alignItems: "center", gap: 1 }}>
    <Box sx={{ flex: 1, height: 6, borderRadius: 3, bgcolor: tint(colors.textFaint, 25), overflow: "hidden" }}>
      <Box sx={{ width: `${Math.min(100, (value / max) * 100)}%`, height: "100%", bgcolor: color, borderRadius: 3, boxShadow: `0 0 8px ${color}` }} />
    </Box>
    <Box sx={{ width: 28, fontSize: 12, fontWeight: 700, color, fontFamily: "ui-monospace, Consolas, monospace" }}>{value}</Box>
  </Box>
);

export const riskColor = v => (v >= 75 ? colors.crit : v >= 45 ? colors.warn : colors.ok);
