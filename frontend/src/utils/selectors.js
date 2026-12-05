const SEVERITIES = ["critical", "high", "medium", "low"];

function alertUser(alert) {
  if (alert.user_name) return String(alert.user_name).toLowerCase();
  const match = String(alert.evidence || "").match(
    /(?:User|TargetUserName|SubjectUserName)=([^;\r\n]+)/
  );
  return match ? match[1].trim().toLowerCase() : "";
}

function alertSourceIp(alert) {
  const value = alert.sourceIp ?? alert.source_ip ?? alert.attacker ?? "";
  return /^(?:unknown(?:\s+source)?|—)$/i.test(String(value).trim())
    ? ""
    : String(value).trim().toLowerCase();
}

export function groupDuplicateAlerts(alerts, windowSeconds = 300) {
  const groupsByKey = new Map();
  const groups = [];
  const orderedAlerts = [...alerts].sort(
    (left, right) => new Date(left.time) - new Date(right.time)
  );

  for (const alert of orderedAlerts) {
    const ruleId = alert.rule_id
      ?? String(alert.classification || "").match(/Rule #(\d+)/)?.[1]
      ?? alert.title;
    const host = alert.hostname || alert.target || "";
    const key = [
      String(ruleId).toLowerCase(),
      String(host).toLowerCase(),
      alertUser(alert),
      alertSourceIp(alert),
      Boolean(alert.synthetic)
    ].join("|");
    const timestamp = new Date(alert.time).getTime();
    const candidates = groupsByKey.get(key) || [];
    let group = candidates[candidates.length - 1];
    if (
      !group
      || !Number.isFinite(timestamp)
      || !Number.isFinite(group.firstTimestamp)
      || timestamp - group.firstTimestamp > windowSeconds * 1000
    ) {
      group = {
        id: String(alert.id),
        alert,
        events: [],
        firstTimestamp: timestamp
      };
      candidates.push(group);
      groupsByKey.set(key, candidates);
      groups.push(group);
    }
    group.events.push(alert);
  }

  return groups
    .map(group => ({
      id: group.id,
      events: [...group.events].sort(
        (left, right) => new Date(right.time) - new Date(left.time)
      ),
      alert: group.events[group.events.length - 1]
    }))
    .sort((left, right) => new Date(right.alert.time) - new Date(left.alert.time));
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
