import test from "node:test";
import assert from "node:assert/strict";
import { alertsPerDay, countBySeverity, groupDuplicateAlerts, openAlerts, unacknowledgedCritical } from "../src/utils/selectors.js";

test("countBySeverity counts highs with their own severity", () => {
  assert.deepEqual(countBySeverity([
    { severity: "critical" }, { severity: "high" }, { severity: "medium" }, { severity: "low" }, { severity: "low" }
  ]), { critical: 1, high: 1, medium: 1, low: 2 });
});

test("alertsPerDay returns seven local calendar dates and counts matching alerts", () => {
  const now = new Date(2026, 9, 19, 12);
  const withinWindow = new Date(2026, 9, 15, 8);
  const outsideWindow = new Date(2026, 9, 10, 8);
  const days = alertsPerDay([{ time: withinWindow.toISOString() }, { time: outsideWindow.toISOString() }], now);

  assert.equal(days.length, 7);
  assert.equal(days.find(day => day.date === "2026-10-15").count, 1);
  assert.equal(days.reduce((sum, day) => sum + day.count, 0), 1);
});

test("critical unacknowledged and open alert selectors filter by current status", () => {
  const alerts = [
    { severity: "critical", status: "new" },
    { severity: "high", status: "investigating" },
    { severity: "critical", status: "closed" },
    { severity: "low", status: "new" }
  ];
  assert.equal(unacknowledgedCritical(alerts).length, 1);
  assert.equal(openAlerts(alerts).length, 3);
});

test("duplicate grouping uses title, attacker and source and keeps newest event first", () => {
  const grouped = groupDuplicateAlerts([
    { id: "1", title: "Repeated", attacker: "10.0.0.1", source: "Syslog", time: "2026-10-10T00:00:00Z" },
    { id: "2", title: "Repeated", attacker: "10.0.0.1", source: "Syslog", time: "2026-10-10T00:01:00Z" },
    { id: "3", title: "Repeated", attacker: "10.0.0.2", source: "Syslog", time: "2026-10-10T00:02:00Z" }
  ]);
  assert.equal(grouped.length, 2);
  const repeatedGroup = grouped.find(group => group.events.length === 2);
  assert.ok(repeatedGroup);
  assert.equal(repeatedGroup.alert.id, "2");
  assert.equal(repeatedGroup.events[0].id, "2");
});
