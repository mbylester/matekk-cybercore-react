import test from "node:test";
import assert from "node:assert/strict";
import { savedSearchWritePayload } from "./savedSearchForm.js";

test("saved search form maps optional description and the any-match alert shortcut", () => {
  const payload = savedSearchWritePayload({
    name: "  Login activity ",
    query: " powershell ",
    description: " Review endpoint activity ",
    scheduleEnabled: true,
    intervalMinutes: "15",
    threshold: "20",
    alertOnAnyMatch: true
  });
  assert.deepEqual(payload, {
    name: "Login activity",
    query: "powershell",
    description: "Review endpoint activity",
    schedule: { enabled: true, interval_minutes: 15, threshold: 1 }
  });
  assert.equal(savedSearchWritePayload({
    name: "Manual",
    query: "login",
    description: " ",
    scheduleEnabled: false,
    intervalMinutes: "15",
    threshold: "5",
    alertOnAnyMatch: false
  }).description, null);
});
