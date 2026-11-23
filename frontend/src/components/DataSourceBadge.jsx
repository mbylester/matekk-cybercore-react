import { Chip, Tooltip } from "@mui/material";

export default function DataSourceBadge({ type = "demo", compact = false }) {
  const live = type === "live";
  const configured = type === "configured";
  const recorded = type === "recorded";
  const label = live ? "Live" : configured ? "Configured" : recorded ? "Recorded" : "Demo";
  const description = live
    ? "Connected live collector data"
    : configured
      ? "Coverage reflects loaded rules, named tests, and configured collector profile; it does not represent observed events"
      : recorded
        ? "Detection records returned by the application API. Records may be historical or seeded; this does not confirm a live upstream collector."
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
          color: live ? "var(--ok)" : configured || recorded ? "var(--accent)" : "var(--warn)",
          bgcolor: live ? "rgba(52,211,153,0.1)" : configured || recorded ? "rgba(var(--accent-rgb),0.1)" : "rgba(251,191,36,0.1)",
          border: `1px solid ${live ? "rgba(52,211,153,0.35)" : configured || recorded ? "rgba(var(--accent-rgb),0.35)" : "rgba(251,191,36,0.35)"}`,
          "& .MuiChip-label": { px: 0.8 }
        }}
      />
    </Tooltip>
  );
}
