import { Chip, Tooltip } from "@mui/material";

export default function DataSourceBadge({ type = "demo", compact = false }) {
  const live = type === "live";
  return (
    <Tooltip title={live ? "Connected live collector data" : "Simulated sample data; no connected live source"}>
      <Chip
        size="small"
        label={live ? "Live" : "Demo"}
        sx={{
          height: 19,
          fontSize: 9,
          fontWeight: 800,
          letterSpacing: "0.04em",
          color: live ? "var(--ok)" : "var(--warn)",
          bgcolor: live ? "rgba(52,211,153,0.1)" : "rgba(251,191,36,0.1)",
          border: `1px solid ${live ? "rgba(52,211,153,0.35)" : "rgba(251,191,36,0.35)"}`,
          "& .MuiChip-label": { px: 0.8 }
        }}
      />
    </Tooltip>
  );
}
