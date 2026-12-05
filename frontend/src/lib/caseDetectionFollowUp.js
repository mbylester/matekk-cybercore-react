function ruleIdsForTechnique(technique) {
  const ids = [
    ...(technique.rule_ids || []),
    ...(technique.rules || []).map(rule => rule.id)
  ];
  return new Set(ids.map(String));
}

export function getCaseDetectionFollowUp(alerts, techniques) {
  const operationalAlerts = alerts.filter(alert => !alert.synthetic);
  const techniquesById = new Map(techniques.map(technique => [technique.id, technique]));
  const gaps = new Map();

  function addGap(key, details, alert, issues) {
    let gap = gaps.get(key);
    if (!gap) {
      gap = {
        techniqueId: details?.id || null,
        techniqueName: details?.name || null,
        alertIds: new Set(),
        ruleIds: new Set(),
        issues: new Set()
      };
      gaps.set(key, gap);
    }
    if (alert.id != null) gap.alertIds.add(String(alert.id));
    if (alert.rule_id != null) gap.ruleIds.add(String(alert.rule_id));
    issues.forEach(issue => gap.issues.add(issue));
  }

  operationalAlerts.forEach(alert => {
    const related = new Map();
    const directTechnique = techniquesById.get(alert.mitre_technique);
    if (directTechnique) related.set(directTechnique.id, directTechnique);

    if (alert.rule_id != null) {
      techniques.forEach(technique => {
        if (ruleIdsForTechnique(technique).has(String(alert.rule_id))) {
          related.set(technique.id, technique);
        }
      });
    }

    if (!related.size) {
      const issue = alert.rule_id == null
        ? "Alert has no recorded detection rule."
        : alert.mitre_technique
          ? `ATT&CK technique ${alert.mitre_technique} is not in the coverage catalog.`
          : "No ATT&CK technique is mapped to this alert's detection rule.";
      addGap(`alert:${alert.id}`, null, alert, [issue]);
      return;
    }

    related.forEach(technique => {
      const mappedRuleIds = ruleIdsForTechnique(technique);
      const issues = [];
      if (!technique.has_rule) issues.push("No detection rule is mapped.");
      if (alert.rule_id != null && !mappedRuleIds.has(String(alert.rule_id))) {
        issues.push("The alert's rule is not mapped to this ATT&CK technique.");
      }
      if (!technique.has_tests) issues.push("No regression test reference is recorded.");
      if (!technique.has_telemetry) issues.push("No compatible configured telemetry is recorded.");
      if (!technique.attack_validated) issues.push("No independent ATT&CK evaluation has validated this technique.");
      if (issues.length) addGap(`technique:${technique.id}`, technique, alert, issues);
    });
  });

  return {
    operationalAlertCount: operationalAlerts.length,
    gaps: [...gaps.values()].map(gap => ({
      ...gap,
      alertIds: [...gap.alertIds],
      ruleIds: [...gap.ruleIds],
      issues: [...gap.issues]
    }))
  };
}

export function getEligibleDetectionEvaluationRuns(runs, requiredTechniqueIds = []) {
  const required = new Set(requiredTechniqueIds);
  return runs.filter(run => {
    const verified = new Set(run.verified_techniques || []);
    return Boolean(run.verified_at)
      && verified.size > 0
      && [...required].every(techniqueId => verified.has(techniqueId));
  });
}
