export function readAuditLogState(searchParams) {
  return {
    start: searchParams.get("start") || "",
    end: searchParams.get("end") || "",
    actor: searchParams.get("actor") || "",
    action: searchParams.get("action") || "",
    outcome: searchParams.get("outcome") || "",
    target: searchParams.get("target") || "",
  };
}

export function writeAuditLogState(currentParams, key, value) {
  const next = new URLSearchParams(currentParams);
  if (value) next.set(key, value);
  else next.delete(key);
  next.set("offset", "0");
  return next;
}
