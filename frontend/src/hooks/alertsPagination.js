export function mergeAlertPage(previous, refreshed) {
  const refreshedIds = new Set(refreshed.map(alert => alert.id));
  return [
    ...refreshed,
    ...previous.filter(alert => !refreshedIds.has(alert.id))
  ];
}

/** Applies a live alert update to its row. Alerts that are not loaded are ignored. */
export function applyAlertUpdate(alerts, update) {
  const id = String(update?.id ?? "");
  const index = alerts.findIndex(alert => alert.id === id);
  if (index < 0) return alerts;
  const next = [...alerts];
  next[index] = {
    ...alerts[index],
    title: update.title,
    severity: update.severity,
    status: update.status,
    caseId: update.caseId || null,
    occurrenceCount: Math.max(1, Number(update.occurrence_count) || 1),
    lastSeen: update.last_seen,
    time: new Date(update.last_seen).toISOString()
  };
  return next;
}
