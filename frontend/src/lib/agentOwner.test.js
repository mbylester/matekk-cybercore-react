import test from "node:test";
import assert from "node:assert/strict";
import { ownerIdFromInput, ownerLabel, ownerOptions } from "./agentOwner.js";

const users = [
  { sub: "u-1", username: "ana", display_name: "Ana Cruz", enabled: true },
  { sub: "u-2", username: "ben", display_name: "", enabled: true },
  { sub: "u-3", username: "old", display_name: "Old User", enabled: false }
];

test("owner choices are enabled users, identified by user ID", () => {
  assert.deepEqual(ownerOptions(users), [
    { id: "u-1", label: "Ana Cruz (ana)" },
    { id: "u-2", label: "ben" }
  ]);
  assert.deepEqual(ownerOptions(undefined), []);
});

test("an owner is shown by name, or by ID when not in the directory", () => {
  assert.equal(ownerLabel("u-1", users), "Ana Cruz (ana)");
  assert.equal(ownerLabel("u-3", users), "Old User (old)");
  assert.equal(ownerLabel("u-9", users), "u-9");
  assert.equal(ownerLabel(null, users), "Unassigned");
});

test("a picked name saves that user's ID, and other text is taken as an ID", () => {
  const options = ownerOptions(users);
  assert.equal(ownerIdFromInput("Ana Cruz (ana)", options), "u-1");
  assert.equal(ownerIdFromInput("  u-9 ", options), "u-9");
  assert.equal(ownerIdFromInput("   ", options), "");
});
