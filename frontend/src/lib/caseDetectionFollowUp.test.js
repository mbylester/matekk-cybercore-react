import test from "node:test";
import assert from "node:assert/strict";
import {
  getCaseDetectionFollowUp,
  getEligibleDetectionEvaluationRuns
} from "./caseDetectionFollowUp.js";

test("reports missing mappings and validation criteria for confirmed-incident alerts", () => {
  const result = getCaseDetectionFollowUp([
    { id: "101", rule_id: 42, mitre_technique: "T1059.001" },
    { id: "102", rule_id: null, mitre_technique: null },
    { id: "103", rule_id: 999, synthetic: true }
  ], [
    {
      id: "T1059.001",
      name: "PowerShell",
      rule_ids: [42],
      has_rule: true,
      has_tests: false,
      has_telemetry: true,
      attack_validated: false
    }
  ]);

  assert.equal(result.operationalAlertCount, 2);
  assert.equal(result.gaps.length, 2);
  assert.deepEqual(result.gaps[0].issues, [
    "No regression test reference is recorded.",
    "No independent ATT&CK evaluation has validated this technique."
  ]);
  assert.deepEqual(result.gaps[1].issues, ["Alert has no recorded detection rule."]);
});

test("does not create follow-up gaps for fully validated detections", () => {
  const result = getCaseDetectionFollowUp(
    [{ id: "101", rule_id: 42, mitre_technique: "T1059.001" }],
    [{
      id: "T1059.001",
      name: "PowerShell",
      rule_ids: [42],
      has_rule: true,
      has_tests: true,
      has_telemetry: true,
      attack_validated: true
    }]
  );

  assert.equal(result.operationalAlertCount, 1);
  assert.deepEqual(result.gaps, []);
});

test("only offers verified runs that cover every required technique", () => {
  const runs = [
    { id: 1, verified_at: null, verified_techniques: ["T1059.001"] },
    { id: 2, verified_at: "2026-12-03T10:00:00Z", verified_techniques: ["T1059"] },
    { id: 3, verified_at: "2026-12-03T10:00:00Z", verified_techniques: ["T1059", "T1059.001"] }
  ];

  assert.deepEqual(
    getEligibleDetectionEvaluationRuns(runs, ["T1059", "T1059.001"]).map(run => run.id),
    [3]
  );
});
