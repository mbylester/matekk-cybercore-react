import { Chip, Tooltip } from "@mui/material";

export default function DataSourceBadge({ type = "demo", compact = false }) {
  const live = type === "live";
  const configured = type === "configured";
  const recorded = type === "recorded";
  const stale = type === "stale";
  const unavailable = type === "unavailable";
  const failed = type === "error";
  const loading = type === "loading";
  const label = loading ? "Loading" : live ? "API" : configured ? "Configured" : recorded ? "Recorded" : stale ? "Stale" : failed ? "Error" : unavailable ? "Unavailable" : "Demo";
  const description = loading
    ? "Waiting for the first response."
    : live
    ? "Current data returned by the CyberCore API; this does not verify upstream collector freshness."
    : configured
      ? "Configuration is present; this does not confirm a successful connection or observed events."
      : recorded
        ? "Detection records returned by the application API. Records may be historical or seeded; this does not confirm a live upstream collector."
        : stale
          ? "Showing the last loaded data because the latest refresh failed."
          : failed
            ? "The request failed; no demo fallback was used."
            : unavailable
            ? "No current data is available from the requested source."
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
          color: loading ? "var(--text-faint)" : live ? "var(--ok)" : configured || recorded ? "var(--accent)" : failed ? "var(--crit)" : "var(--warn)",
          bgcolor: loading ? "transparent" : live ? "rgba(52,211,153,0.1)" : configured || recorded ? "rgba(var(--accent-rgb),0.1)" : failed ? "rgba(251,91,125,0.1)" : "rgba(251,191,36,0.1)",
          border: `1px solid ${loading ? "var(--border)" : live ? "rgba(52,211,153,0.35)" : configured || recorded ? "rgba(var(--accent-rgb),0.35)" : failed ? "rgba(251,91,125,0.35)" : "rgba(251,191,36,0.35)"}`,
          "& .MuiChip-label": { px: 0.8 }
        }}
      />
    </Tooltip>
  );
}
