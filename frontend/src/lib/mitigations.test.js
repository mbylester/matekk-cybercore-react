import test from "node:test";
import assert from "node:assert/strict";
import { getMitigationSteps, getMitreMitigationSteps, MITIGATION_PHASES } from "./mitigations.js";

test("provides an ordered five-phase plan for recognized attack types", () => {
  const steps = getMitigationSteps(["Brute Force"]);
  const phases = [...new Set(steps.map(step => step.phase))];

  assert.deepEqual(phases, MITIGATION_PHASES.map(phase => phase.id));
  assert.ok(steps.some(step => step.id === "secure-accounts" && step.phase === "containment"));
  assert.ok(steps.some(step => step.id === "revoke-sessions" && step.phase === "eradication"));
});

test("provides cautious general-response steps for unclassified attacks", () => {
  const steps = getMitigationSteps(["Unclassified Suspicious Activity"]);

  assert.ok(steps.some(step => step.id === "contain-after-validation"));
  assert.ok(steps.every(step => step.phase));
});

test("includes multiple attack-specific workstreams when an attacker has several attack types", () => {
  const steps = getMitigationSteps(["Brute Force", "Web Application Attack"]);
  const ids = new Set(steps.map(step => step.id));

  assert.ok(ids.has("secure-accounts"));
  assert.ok(ids.has("inspect-web-logs"));
  assert.ok(ids.has("validate-web-service"));
});

test("creates a five-phase checklist for every MITRE technique", () => {
  const steps = getMitreMitigationSteps({
    id: "T1059",
    name: "Command and Scripting Interpreter",
    tactics: ["execution"],
    rule_ids: [501]
  });
  const phases = [...new Set(steps.map(step => step.phase))];

  assert.deepEqual(phases, MITIGATION_PHASES.map(phase => phase.id));
  assert.ok(steps.some(step => step.id === "preserve-evidence"));
  assert.ok(steps.some(step => step.id === "document-lessons"));
});

test("adds data-staging-specific response guidance for remote data staging", () => {
  const steps = getMitreMitigationSteps({
    id: "T1074.002",
    name: "Remote Data Staging",
    tactics: ["collection"]
  });
  const ids = new Set(steps.map(step => step.id));

  assert.ok(ids.has("identify-staging-locations"));
  assert.ok(ids.has("restrict-staging-access"));
  assert.ok(ids.has("verify-data-integrity"));
  assert.deepEqual(
    [...new Set(steps.map(step => step.phase))],
    MITIGATION_PHASES.map(phase => phase.id)
  );
});
