const SEVERITIES = ["critical", "high", "medium", "low"];

export function groupDuplicateAlerts(alerts) {
  const groups = new Map();
  for (const alert of alerts) {
    const key = `${String(alert.title).toLowerCase()}|${String(alert.attacker).toLowerCase()}|${String(alert.source).toLowerCase()}`;
    const group = groups.get(key);
    if (group) group.events.push(alert);
    else groups.set(key, { id: String(alert.id), alert, events: [alert] });
  }
  return [...groups.values()].map(group => ({
    ...group,
    events: group.events.sort((a, b) => new Date(b.time) - new Date(a.time)),
    alert: group.events[0]
  }));
}

export function countBySeverity(alerts) {
  return alerts.reduce((counts, alert) => {
    const severity = String(alert.severity || "low").toLowerCase();
    counts[severity] = (counts[severity] || 0) + 1;
    return counts;
  }, Object.fromEntries(SEVERITIES.map(severity => [severity, 0])));
}

export function alertsPerDay(alerts, now = new Date()) {
  const dateKey = date => `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")}`;
  const days = Array.from({ length: 7 }, (_, index) => {
    const date = new Date(now);
    date.setHours(0, 0, 0, 0);
    date.setDate(date.getDate() - (6 - index));
    return { date, key: dateKey(date) };
  });
  const counts = new Map(days.map(day => [day.key, 0]));

  for (const alert of alerts) {
    const time = new Date(alert.time);
    if (Number.isNaN(time.getTime())) continue;
    const key = dateKey(time);
    if (counts.has(key)) counts.set(key, counts.get(key) + 1);
  }

  return days.map(({ date, key }) => ({
    day: date.toLocaleDateString(undefined, { weekday: "short" }),
    date: key,
    count: counts.get(key)
  }));
}

export function unacknowledgedCritical(alerts) {
  return alerts.filter(alert =>
    ["critical", "high"].includes(String(alert.severity).toLowerCase())
    && ["new", "unacknowledged"].includes(String(alert.status).toLowerCase())
  );
}

export function openAlerts(alerts) {
  return alerts.filter(alert => !["closed", "resolved"].includes(String(alert.status).toLowerCase()));
}
