import test from "node:test";
import assert from "node:assert/strict";
import { readAuditLogState, writeAuditLogState } from "./auditLogState.js";

test("audit log state round-trips URL filters", () => {
  const params = new URLSearchParams("start=2026-12-01T00%3A00&actor=alice&action=audit.viewed&target=report&outcome=success");
  assert.deepEqual(readAuditLogState(params), {
    start: "2026-12-01T00:00",
    end: "",
    actor: "alice",
    action: "audit.viewed",
    outcome: "success",
    target: "report",
  });
});

test("audit log state updates and resets pagination", () => {
  const next = writeAuditLogState(new URLSearchParams("offset=100&actor=alice"), "actor", "");
  assert.equal(next.get("actor"), null);
  assert.equal(next.get("offset"), "0");
});
