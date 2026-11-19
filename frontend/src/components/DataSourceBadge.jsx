import { Chip, Tooltip } from "@mui/material";

export default function DataSourceBadge({ type = "demo", compact = false }) {
  const live = type === "live";
  const configured = type === "configured";
  const label = live ? "Live" : configured ? "Configured" : "Demo";
  const description = live
    ? "Connected live collector data"
    : configured
      ? "Coverage reflects configured rule/test/telemetry checks and any explicitly labeled admin alert overrides; it does not represent observed events or independent attack validation"
      : "Simulated sample data; no connected live source";
  return (
    <Tooltip title={description}>
      <Chip
        size="small"
        label={compact && configured ? "Config" : label}
        sx={{
          height: 19,
          fontSize: 9,
          fontWeight: 800,
          letterSpacing: "0.04em",
          color: live ? "var(--ok)" : configured ? "var(--accent)" : "var(--warn)",
          bgcolor: live ? "rgba(52,211,153,0.1)" : configured ? "rgba(var(--accent-rgb),0.1)" : "rgba(251,191,36,0.1)",
          border: `1px solid ${live ? "rgba(52,211,153,0.35)" : configured ? "rgba(var(--accent-rgb),0.35)" : "rgba(251,191,36,0.35)"}`,
          "& .MuiChip-label": { px: 0.8 }
        }}
      />
    </Tooltip>
  );
}
