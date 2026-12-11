import test from "node:test";
import assert from "node:assert/strict";
import {
  entitySearchState,
  entitySearchUrl,
  distinctUserAccountForms,
  formatTimelineTime,
  groupEventsByDay,
  isDomainScopedUser
} from "./entityTimelineUtils.js";

test("entity search state uses exact structured filters and OR for IP endpoints", () => {
  const ip = entitySearchState("ip", "2001:db8::1", new Date("2026-01-02T00:00:00Z"));
  assert.equal(ip.filterGroups[0].logic, "or");
  assert.deepEqual(ip.filterGroups[0].filters.map(filter => filter.field), ["source_ip", "dest_ip"]);
  const user = entitySearchState("user", "DOMAIN\\analyst");
  assert.equal(user.advancedFilters[0].field, "user");
  assert.equal(user.advancedFilters[0].value, "DOMAIN\\analyst");
  assert.match(entitySearchUrl("host", "web-01"), /^\/search\?state=/);
});

test("timeline groups retain event order and omit invalid timestamps", () => {
  const groups = groupEventsByDay([
    { id: 1, event_time: "2026-02-02T12:00:00Z" },
    { id: 2, event_time: "2026-02-02T08:00:00Z" },
    { id: 3, event_time: "invalid" },
    { id: 4, event_time: "2026-02-01T22:00:00Z" }
  ], { locale: "en-US", timeZone: "UTC" });
  assert.equal(groups.length, 2);
  assert.deepEqual(groups[0].events.map(event => event.id), [1, 2]);
  assert.deepEqual(groups[1].events.map(event => event.id), [4]);
});

test("timeline time formatting includes the selected timezone and a relative hint", () => {
  const value = formatTimelineTime("2026-01-01T11:58:00Z", {
    locale: "en-US",
    timeZone: "UTC",
    now: new Date("2026-01-01T12:00:00Z")
  });
  assert.match(value.absolute, /UTC/);
  assert.match(value.relative, /2 minutes ago/);
});

test("bare user timelines expose distinct domain-qualified account forms", () => {
  assert.equal(isDomainScopedUser("alice"), false);
  assert.equal(isDomainScopedUser("CORP\\alice"), true);
  assert.equal(isDomainScopedUser("alice@corp.example"), true);
  assert.deepEqual(
    distinctUserAccountForms(["CORP\\alice", "LAB\\alice", "alice", "CORP\\alice"]),
    ["CORP\\alice", "LAB\\alice"]
  );
});
