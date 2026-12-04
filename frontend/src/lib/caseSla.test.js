import test from "node:test";
import assert from "node:assert/strict";
import { getCaseSla } from "./caseSla.js";

test("uses the configured severity target and due-soon window", () => {
  const now = Date.parse("2026-12-03T11:00:00Z");
  const policy = {
    caseTargetHours: { critical: 1, high: 2, medium: 12, low: 48 },
    caseDueSoonHours: 0.5
  };
  const caseItem = {
    severity: "high",
    status: "open",
    openedAt: new Date(now - 90 * 60 * 1000).toISOString()
  };

  const result = getCaseSla(caseItem, now, policy);

  assert.equal(result.target, "2h target");
  assert.equal(result.dueSoon, true);
  assert.equal(result.overdue, false);
});

test("case overdue state follows configured severity target", () => {
  const now = Date.parse("2026-12-03T11:00:00Z");
  const result = getCaseSla({
    severity: "medium",
    status: "open",
    openedAt: new Date(now - 13 * 60 * 60 * 1000).toISOString()
  }, now, {
    caseTargetHours: { critical: 1, high: 2, medium: 12, low: 48 },
    caseDueSoonHours: 1
  });

  assert.equal(result.overdue, true);
  assert.equal(result.state, "overdue");
});
