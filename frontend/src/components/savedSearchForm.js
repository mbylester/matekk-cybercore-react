export function savedSearchWritePayload({
  name,
  query,
  description,
  scheduleEnabled,
  intervalMinutes,
  threshold,
  alertOnAnyMatch
}) {
  return {
    name: name.trim(),
    query: query.trim(),
    description: description.trim() || null,
    schedule: {
      enabled: Boolean(scheduleEnabled),
      interval_minutes: Number(intervalMinutes),
      threshold: alertOnAnyMatch ? 1 : Number(threshold)
    }
  };
}
