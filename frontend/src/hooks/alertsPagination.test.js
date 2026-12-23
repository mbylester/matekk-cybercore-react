import assert from "node:assert/strict";
import test from "node:test";
import { applyAlertUpdate, mergeAlertPage } from "./alertsPagination.js";

test("refreshing the first alert page preserves older loaded pages", () => {
  const previous = [
    { id: "200", title: "old current page" },
    { id: "199", title: "older page" },
    { id: "198", title: "older page" }
  ];
  const refreshed = [
    { id: "201", title: "new alert" },
    { id: "200", title: "updated alert" }
  ];

  assert.deepEqual(mergeAlertPage(previous, refreshed), [
    { id: "201", title: "new alert" },
    { id: "200", title: "updated alert" },
    { id: "199", title: "older page" },
    { id: "198", title: "older page" }
  ]);
});

test("a live update changes the count of its own row and keeps the row's other details", () => {
  const alerts = [
    { id: "2", title: "ssh", occurrenceCount: 1, agentId: "a", status: "new" },
    { id: "1", title: "other", occurrenceCount: 1 }
  ];
  const update = {
    id: "2", title: "ssh", severity: "high", status: "open", caseId: "C-001",
    occurrence_count: 40, last_seen: "2026-12-23T10:00:00+00:00"
  };

  const next = applyAlertUpdate(alerts, update);

  assert.equal(next[0].occurrenceCount, 40);
  assert.equal(next[0].status, "open");
  assert.equal(next[0].caseId, "C-001");
  assert.equal(next[0].agentId, "a");
  assert.equal(next[0].time, "2026-12-23T10:00:00.000Z");
  assert.equal(next[1], alerts[1]);
  assert.equal(alerts[0].occurrenceCount, 1);
});

test("a live update for an alert that is not loaded changes nothing", () => {
  const alerts = [{ id: "1", occurrenceCount: 1 }];
  assert.equal(applyAlertUpdate(alerts, { id: "9", occurrence_count: 3 }), alerts);
});
