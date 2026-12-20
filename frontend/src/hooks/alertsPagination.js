export function mergeAlertPage(previous, refreshed) {
  const refreshedIds = new Set(refreshed.map(alert => alert.id));
  return [
    ...refreshed,
    ...previous.filter(alert => !refreshedIds.has(alert.id))
  ];
}
