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
