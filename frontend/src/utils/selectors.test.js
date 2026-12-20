import test from "node:test";
import assert from "node:assert/strict";

import { groupDuplicateAlerts } from "./selectors.js";

function alert(id, time, values = {}) {
  return {
    id: String(id),
    title: "Repeated logon failures",
    classification: "Rule #1201 · lab-host",
    rule_id: 1201,
    hostname: "lab-host",
    attacker: "192.0.2.10",
    source: "Detection Agent",
    evidence: "TargetUserName=lab-user; LogonType=3",
    time: new Date(time).toISOString(),
    ...values
  };
}

test("groups same host, user, rule, and synthetic type within five minutes", () => {
  const grouped = groupDuplicateAlerts([
    alert(1, 1_800_000_000_000),
    alert(2, 1_800_000_120_000),
    alert(3, 1_800_000_301_000)
  ]);

  assert.deepEqual(grouped.map(group => group.events.length), [1, 2]);
  assert.equal(grouped[0].alert.id, "3");
  assert.equal(grouped[1].alert.id, "2");
});

test("sums persisted firing counts and spans aggregate first/last-seen times", () => {
  const grouped = groupDuplicateAlerts([
    alert(1, 1_800_000_000_000, {
      occurrenceCount: 3,
      firstSeen: new Date(1_800_000_000_000 - 120_000).toISOString(),
      lastSeen: new Date(1_800_000_000_000).toISOString()
    }),
    alert(2, 1_800_000_030_000, {
      occurrenceCount: 5,
      firstSeen: new Date(1_800_000_000_000 - 60_000).toISOString(),
      lastSeen: new Date(1_800_000_030_000).toISOString()
    })
  ]);

  assert.equal(grouped.length, 1);
  assert.equal(grouped[0].occurrenceCount, 8);
  assert.equal(grouped[0].firstSeen, new Date(1_800_000_000_000 - 120_000).toISOString());
  assert.equal(grouped[0].lastSeen, new Date(1_800_000_030_000).toISOString());
});

test("does not combine alerts across host, user, rule, or synthetic boundary", () => {
  const grouped = groupDuplicateAlerts([
    alert(1, 1_800_000_000_000),
    alert(2, 1_800_000_001_000, { hostname: "other-host" }),
    alert(3, 1_800_000_002_000, { evidence: "TargetUserName=other-user" }),
    alert(4, 1_800_000_003_000, { rule_id: 4301 }),
    alert(5, 1_800_000_004_000, { synthetic: true })
  ]);

  assert.equal(grouped.length, 5);
  assert.ok(grouped.every(group => group.events.length === 1));
});

test("does not group alerts from different source IPs", () => {
  const grouped = groupDuplicateAlerts([
    alert(1, 1_800_000_000_000, { sourceIp: "192.0.2.10" }),
    alert(2, 1_800_000_001_000, { sourceIp: "192.0.2.11" })
  ]);

  assert.equal(grouped.length, 2);
});

test("groups parent and sub-technique detections across rules in the same ATT&CK family", () => {
  const grouped = groupDuplicateAlerts([
    alert(16257, 1_800_000_000_000, {
      rule_id: 5201,
      mitreTechnique: "T1595.002",
      attackTool: "SpiderFoot"
    }),
    alert(16258, 1_800_000_001_000, {
      rule_id: 5801,
      mitreTechnique: "T1595",
      attackTool: "Hydra"
    })
  ]);

  assert.equal(grouped.length, 1);
  assert.deepEqual(grouped[0].groupedAlertIds, ["16258", "16257"]);
  assert.deepEqual(grouped[0].groupedTools, ["Hydra", "SpiderFoot"]);
  assert.equal(grouped[0].techniqueFamily, "T1595");
  assert.equal(grouped[0].groupedByTechnique, true);
  assert.deepEqual(
    grouped[0].groupedDetections.map(({ ruleId, mitreTechnique }) => [ruleId, mitreTechnique]),
    [[5801, "T1595"], [5201, "T1595.002"]]
  );
});

test("keeps ATT&CK-family groups separate across technique, case, and time boundaries", () => {
  const grouped = groupDuplicateAlerts([
    alert(1, 1_800_000_000_000, { mitreTechnique: "T1595.002" }),
    alert(2, 1_800_000_001_000, { mitreTechnique: "T1596" }),
    alert(3, 1_800_000_002_000, { mitreTechnique: "T1595", caseId: "CASE-1" }),
    alert(4, 1_800_000_301_000, { mitreTechnique: "T1595" })
  ]);

  assert.equal(grouped.length, 4);
  assert.ok(grouped.every(group => group.events.length === 1));
});

test("falls back to rule grouping for invalid ATT&CK technique identifiers", () => {
  const grouped = groupDuplicateAlerts([
    alert(1, 1_800_000_000_000, { rule_id: 1201, mitreTechnique: "T1595.bad" }),
    alert(2, 1_800_000_001_000, { rule_id: 4301, mitreTechnique: "T1595.bad" })
  ]);

  assert.equal(grouped.length, 2);
});
