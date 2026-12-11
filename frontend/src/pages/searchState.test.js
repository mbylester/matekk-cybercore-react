import test from "node:test";
import assert from "node:assert/strict";
import {
  createDefaultFilters,
  parseSearchState,
  serializeSearchState,
  toSearchRequest
} from "./searchState.js";

test("structured search serialization preserves operators, groups, and URL state", () => {
  const filters = {
    ...createDefaultFilters(new Date("2026-03-10T12:00:00Z")),
    query: "powershell",
    hostname: "WIN-",
    event_id: "1"
  };
  const advanced = [{
    id: "field-1",
    field: "source_ip",
    operator: "in",
    value: "192.0.2.1, 192.0.2.2"
  }];
  const groups = [{
    id: "group-1",
    logic: "or",
    filters: [{
      id: "field-2",
      field: "alert_level",
      operator: "greater_or_equal",
      value: "8"
    }]
  }];

  const request = toSearchRequest(filters, 50, advanced, "and", groups);
  assert.equal(request.text, "powershell");
  assert.equal(request.offset, 50);
  assert.deepEqual(request.filters, [
    { field: "hostname", operator: "contains", value: "WIN-" },
    { field: "event_id", operator: "equals", value: 1 },
    { field: "source_ip", operator: "in", value: ["192.0.2.1", "192.0.2.2"] }
  ]);
  assert.equal(request.groups[0].logic, "or");
  assert.equal(request.groups[0].filters[0].value, 8);
  const scheduledRequest = toSearchRequest(filters, 0, [], "and", [], 50, "7d");
  assert.equal(scheduledRequest.time_range, "7d");
  assert.equal("start_time" in scheduledRequest, false);

  const serialized = serializeSearchState({
    filters,
    advancedFilters: advanced,
    filterLogic: "or",
    filterGroups: groups,
    timeRange: "7d"
  });
  const params = new URLSearchParams({ state: serialized });
  const restored = parseSearchState(params.get("state"));
  assert.equal(restored.filters.query, "powershell");
  assert.equal(restored.filterLogic, "or");
  assert.equal(restored.timeRange, "7d");
  assert.equal(restored.advancedFilters[0].value, "192.0.2.1, 192.0.2.2");
  assert.equal(restored.filterGroups[0].filters[0].field, "alert_level");
});

test("invalid shared search state is rejected rather than silently interpreted", () => {
  assert.throws(() => parseSearchState("not-json"));
  assert.throws(() => parseSearchState("[]"), /object/);
});
