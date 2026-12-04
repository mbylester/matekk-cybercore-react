function ruleIdsForTechnique(technique) {
  const ids = [
    ...(technique.rule_ids || []),
    ...(technique.rules || []).map(rule => rule.id)
  ];
  return new Set(ids.map(String));
}

export const CASE_FEEDBACK_DISPOSITIONS = [
  ["create_rule", "Create detection rule"],
  ["update_rule", "Update detection rule"],
  ["add_coverage", "Add ATT&CK coverage"],
  ["add_regression_tests", "Add regression tests"],
  ["improve_telemetry", "Improve telemetry"],
  ["no_action", "Accepted / no action"],
  ["duplicate", "Duplicate"]
];

export function dispositionCreatesAction(disposition) {
  return !["no_action", "duplicate"].includes(disposition);
}

export function getEligibleCaseActionRuns(runs, requiredTechniqueIds = []) {
  const required = new Set(requiredTechniqueIds);
  return runs.filter(run => {
    const verified = new Set(run.verified_techniques || []);
    return Boolean(run.verified_at && run.verified_by_username)
      && verified.size > 0
      && [...required].every(id => verified.has(id));
  });
}

export function toLocalDateTime(value) {
  if (!value) return "";
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return "";
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
}

export function toUtcIso(value) {
  if (!value) return null;
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toISOString() : null;
}

export function getCaseClosureCoverage(item, coverageTechniques = []) {
  const techniquesById = new Map(coverageTechniques.map(item => [item.id, item]));
  const techniques = new Map();
  const unresolvedTechniqueIds = [];
  const ruleIds = new Set((item.rule_ids || []).map(String));

  (item.technique_ids || []).forEach(id => {
    const technique = techniquesById.get(id);
    if (technique) techniques.set(id, technique);
    else unresolvedTechniqueIds.push(id);
  });
  coverageTechniques.forEach(technique => {
    if ([...ruleIds].some(ruleId => ruleIdsForTechnique(technique).has(ruleId))) {
      techniques.set(technique.id, technique);
    }
  });

  const gaps = [];
  techniques.forEach(technique => {
    if (!technique.has_rule) gaps.push(`${technique.id}: no detection rule`);
    if (!technique.has_tests) gaps.push(`${technique.id}: no regression tests`);
    if (!technique.has_telemetry) gaps.push(`${technique.id}: no telemetry`);
    if (!technique.attack_validated) gaps.push(`${technique.id}: not independently validated`);
  });

  return {
    techniqueIds: [...new Set([...techniques.keys(), ...unresolvedTechniqueIds])].sort(),
    techniqueNames: [...techniques.values()].map(item => item.name),
    gaps,
    unresolvedTechniqueIds,
    unmappedAlertIds: item.unmapped_alert_ids || []
  };
}

export function groupCaseClosureFeedback(items, coverageTechniques = []) {
  const groups = new Map();
  items.forEach(item => {
    const coverage = getCaseClosureCoverage(item, coverageTechniques);
    const ruleIds = [...new Set((item.rule_ids || []).map(String))].sort();
    const signature = coverage.techniqueIds.length
      ? `techniques:${coverage.techniqueIds.join(",")}`
      : ruleIds.length
        ? `rules:${ruleIds.join(",")}`
        : "unmapped";
    const key = `${item.outcome}:${signature}`;
    if (!groups.has(key)) {
      groups.set(key, {
        key,
        outcome: item.outcome,
        techniqueIds: coverage.techniqueIds,
        techniqueNames: coverage.techniqueNames,
        items: []
      });
    }
    groups.get(key).items.push({ ...item, coverage });
  });
  return [...groups.values()];
}
