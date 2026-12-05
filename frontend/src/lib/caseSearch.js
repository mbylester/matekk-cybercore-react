export function matchesCaseSearch(item, query) {
  const normalizedQuery = String(query ?? "").trim().toLowerCase();
  if (!normalizedQuery) return true;

  const alerts = Array.isArray(item?.alerts) ? item.alerts : [];
  const evidence = Array.isArray(item?.evidence) ? item.evidence : [];
  const searchable = [
    item?.id,
    item?.title,
    item?.summary,
    item?.owner,
    ...alerts.flatMap(alert => [
      alert.id,
      alert.title,
      alert.description,
      alert.hostname,
      alert.host,
      alert.source_ip,
      alert.sourceIp,
      alert.target_ip,
      alert.targetIp,
      alert.rule_id,
      alert.ruleId,
      alert.mitre_technique,
      alert.mitreTechnique
    ]),
    ...evidence.flatMap(reference => [
      reference.title,
      reference.uri,
      reference.description
    ])
  ]
    .filter(value => value !== null && value !== undefined)
    .join(" ")
    .toLowerCase();

  return searchable.includes(normalizedQuery);
}
