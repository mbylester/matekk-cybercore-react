export function getDetectionNextStep(technique, result) {
  if (!technique?.has_rule) {
    return "No detection rule is mapped. Define a scoped rule and add positive and benign test fixtures before assessing coverage.";
  }

  if (result?.technique_id === technique.id) {
    const hasSequenceRule = result.rules?.some(rule => rule.status === "not_testable");
    const hasMissingFixtures = result.rules?.some(rule => rule.status === "no_fixtures");
    if (hasSequenceRule && hasMissingFixtures) {
      return "Add positive/benign fixtures for Sigma rules marked no fixtures; correlation rules require separate multi-event sequence tests.";
    }
    if (hasSequenceRule) {
      return "Correlation rules need a multi-event sequence check; this run only tests single-event Sigma fixtures.";
    }
    if (result.rules?.some(rule => rule.status === "unavailable")) {
      return "One or more mapped rules did not load for this check. Resolve the rule-loading issue, then rerun the check.";
    }
    if (result.summary?.failed_rules > 0) {
      return "Review the failed rule and its fixtures; a positive sample missed or a benign sample matched.";
    }
    if (result.summary?.untestable_rules > 0) {
      return "Add a safe positive and benign fixture pair for each untestable rule, then rerun the check.";
    }
  }

  if (!technique.has_tests) {
    return "Add a named regression test and positive/benign fixtures for the mapped rule, then run the controlled check.";
  }
  if (!technique.has_telemetry) {
    return "Configure a collector source compatible with the rule's required event IDs and fields, then verify event delivery.";
  }
  if (!technique.attack_validated) {
    return "Run an approved test in an isolated lab and verify the resulting alert in the SIEM. The synthetic check does not test collection or alert persistence.";
  }
  return "Repeat end-to-end validation after relevant rule or telemetry changes and keep the evidence current.";
}
