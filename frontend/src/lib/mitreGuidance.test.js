import test from "node:test";
import assert from "node:assert/strict";
import { getDetectionNextStep } from "./mitreGuidance.js";

test("recommends mapping a rule before claiming detection coverage", () => {
  assert.match(
    getDetectionNextStep({ id: "T1074.002", has_rule: false }),
    /No detection rule is mapped/
  );
});

test("recommends fixture work when mapped rules are untestable", () => {
  assert.match(
    getDetectionNextStep(
      { id: "T1074.002", has_rule: true, has_tests: true, has_telemetry: true },
      {
        technique_id: "T1074.002",
        summary: { failed_rules: 0, untestable_rules: 1 }
      }
    ),
    /positive and benign fixture pair/
  );
});

test("requires end-to-end alert verification after synthetic checks pass", () => {
  assert.match(
    getDetectionNextStep({
      id: "T1074.002",
      has_rule: true,
      has_tests: true,
      has_telemetry: true,
      attack_validated: false
    }),
    /verify the resulting alert/
  );
});
