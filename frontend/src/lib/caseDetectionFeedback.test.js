import test from "node:test";
import assert from "node:assert/strict";
import {
  dispositionCreatesAction,
  getCaseClosureCoverage,
  getEligibleCaseActionRuns,
  groupCaseClosureFeedback
} from "./caseDetectionFeedback.js";

const coverage = [
  {
    id: "T1059.001",
    name: "PowerShell",
    rule_ids: [1001],
    has_rule: true,
    has_tests: true,
    has_telemetry: false,
    attack_validated: false
  }
];

test("closure feedback resolves techniques from direct IDs and linked rules", () => {
  const details = getCaseClosureCoverage({
    technique_ids: [],
    rule_ids: [1001],
    unmapped_alert_ids: [17]
  }, coverage);

  assert.deepEqual(details.techniqueIds, ["T1059.001"]);
  assert.deepEqual(details.gaps, [
    "T1059.001: no telemetry",
    "T1059.001: not independently validated"
  ]);
  assert.deepEqual(details.unmappedAlertIds, [17]);
});

test("closure feedback groups similar outcomes by mapped technique", () => {
  const groups = groupCaseClosureFeedback([
    { id: 1, outcome: "confirmed_incident", technique_ids: ["T1059.001"], rule_ids: [] },
    { id: 2, outcome: "confirmed_incident", technique_ids: [], rule_ids: [1001] },
    { id: 3, outcome: "false_positive", technique_ids: [], rule_ids: [1001] }
  ], coverage);

  assert.equal(groups.length, 2);
  assert.equal(groups[0].items.length, 2);
  assert.deepEqual(groups[0].techniqueIds, ["T1059.001"]);
  assert.equal(groups[1].items[0].id, 3);
});

test("no-action and duplicate dispositions do not create tracked actions", () => {
  assert.equal(dispositionCreatesAction("no_action"), false);
  assert.equal(dispositionCreatesAction("duplicate"), false);
  assert.equal(dispositionCreatesAction("add_coverage"), true);
});

test("action completion only offers verified runs covering required techniques", () => {
  const runs = [
    { id: 1, verified_at: "2026-12-01T10:00:00Z", verified_by_username: "admin", verified_techniques: ["T1059.001"] },
    { id: 2, verified_at: "2026-12-01T10:00:00Z", verified_by_username: "admin", verified_techniques: ["T1110"] },
    { id: 3, verified_at: null, verified_by_username: null, verified_techniques: [] }
  ];

  assert.deepEqual(
    getEligibleCaseActionRuns(runs, ["T1059.001"]).map(run => run.id),
    [1]
  );
  assert.deepEqual(
    getEligibleCaseActionRuns(runs).map(run => run.id),
    [1, 2]
  );
});
