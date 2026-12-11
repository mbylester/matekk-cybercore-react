import test from "node:test";
import assert from "node:assert/strict";
import { ApiError } from "../api/errors.js";
import { failedResult, writeResult } from "./socApiResult.js";

test("write results distinguish applied and rejected server responses", () => {
  const applied = writeResult({ id: 12, applied: true });
  assert.equal(applied.ok, true);
  assert.equal(applied.applied, true);
  assert.equal(applied.error, null);
  assert.equal(applied.status, null);

  const rejected = writeResult({
    applied: false,
    code: "directory_not_configured",
    error: "Directory is not configured."
  });
  assert.equal(rejected.ok, false);
  assert.equal(rejected.applied, false);
  assert.equal(rejected.errorCode, "directory_not_configured");
});

test("failed writes preserve HTTP status and cannot look successful", () => {
  const result = failedResult(new ApiError("Forbidden", {
    status: 403,
    code: "forbidden",
    method: "PATCH",
    path: "/admin/users/analyst"
  }));
  assert.equal(result.ok, false);
  assert.equal(result.applied, false);
  assert.equal(result.status, 403);
  assert.match(result.error, /admin role/);
});
