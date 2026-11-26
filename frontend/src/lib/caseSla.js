const TARGET_HOURS = { critical: 1, high: 4, medium: 24, low: 72 };

export function formatCaseDuration(milliseconds) {
  if (!Number.isFinite(milliseconds) || milliseconds < 0) return "—";
  const minutes = Math.floor(milliseconds / 60000);
  if (minutes < 1) return "<1m";
  const days = Math.floor(minutes / 1440);
  const hours = Math.floor((minutes % 1440) / 60);
  const remainder = minutes % 60;
  if (days) return `${days}d ${hours}h`;
  if (hours) return `${hours}h ${remainder}m`;
  return `${remainder}m`;
}

export function getCaseSla(item, now = Date.now()) {
  const openedAt = Date.parse(item?.openedAt || item?.opened || "");
  if (!Number.isFinite(openedAt)) {
    return { state: "unknown", label: "Clock unavailable", elapsed: "", overdue: false, dueSoon: false, target: "" };
  }
  const elapsedMs = Math.max(0, now - openedAt);
  const targetMs = (TARGET_HOURS[String(item?.severity || "low").toLowerCase()] || TARGET_HOURS.low) * 3600000;
  const elapsed = formatCaseDuration(elapsedMs);
  const target = `${TARGET_HOURS[String(item?.severity || "low").toLowerCase()] || TARGET_HOURS.low}h target`;

  if (["closed", "recovered"].includes(item?.status)) {
    return { state: "resolved", label: "Resolved", elapsed: `Open ${elapsed}`, overdue: false, dueSoon: false, target };
  }
  if (item?.status === "investigating") {
    return { state: "in_progress", label: "Response recorded", elapsed: `Open ${elapsed}`, overdue: false, dueSoon: false, target };
  }
  const remainingMs = targetMs - elapsedMs;
  if (remainingMs < 0) {
    return { state: "overdue", label: `Overdue by ${formatCaseDuration(Math.abs(remainingMs))}`, elapsed: `Open ${elapsed}`, overdue: true, dueSoon: false, target };
  }
  return { state: "within_target", label: `Due in ${formatCaseDuration(remainingMs)}`, elapsed: `Open ${elapsed}`, overdue: false, dueSoon: remainingMs <= 3600000, target };
}
