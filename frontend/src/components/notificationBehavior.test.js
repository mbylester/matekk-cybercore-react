import test from "node:test";
import assert from "node:assert/strict";
import {
  notificationRefreshDelta,
  shouldPollNotifications
} from "./notificationBehavior.js";

test("notification polling runs only while the document is visible", () => {
  assert.equal(shouldPollNotifications("visible"), true);
  assert.equal(shouldPollNotifications("hidden"), false);
  assert.equal(shouldPollNotifications("prerender"), false);
});

test("notification refresh suppresses initial items and reports only new unread items", () => {
  const first = notificationRefreshDelta(new Set(), [{ id: "n1" }], false);
  assert.deepEqual(first.added, []);

  const next = notificationRefreshDelta(first.nextIds, [
    { id: "n1" },
    { id: "n2" },
    { id: "n3", read_at: "2026-01-01T00:00:00Z" }
  ], true);
  assert.deepEqual(next.added.map(item => item.id), ["n2"]);
});
