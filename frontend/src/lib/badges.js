// Maps data values to MUI Chip "color" tokens — keeps every table/drawer consistent.
export function severityColor(sev) {
  return { low: "default", medium: "warning", high: "error", critical: "error" }[sev] || "default";
}
export function statusColor(status) {
  return { new: "info", investigating: "warning", closed: "success", recovered: "success", open: "info" }[status] || "default";
}
export function lifecycleColor(status) {
  return { stable: "success", testing: "info", deprecated: "warning" }[status] || "default";
}
