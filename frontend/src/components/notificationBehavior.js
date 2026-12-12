export function shouldPollNotifications(visibilityState) {
  return visibilityState === "visible";
}

export function notificationRefreshDelta(previousIds, notifications, initialized) {
  const items = Array.isArray(notifications) ? notifications : [];
  const nextIds = new Set(items.map(item => String(item.id)));
  const added = initialized
    ? items.filter(item => !previousIds.has(String(item.id)) && !item.read_at)
    : [];
  return { added, nextIds };
}
