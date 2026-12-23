import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { canAdminister, canSignIn, canWrite, readOnlyNotice } from "./roles.js";

test("every CyberCore role can sign in and other accounts cannot", () => {
  for (const role of ["viewer", "agent-owner", "analyst", "approver", "admin"]) {
    assert.equal(canSignIn([role, "offline_access"]), true, role);
  }
  assert.equal(canSignIn(["offline_access"]), false);
  assert.equal(canSignIn([]), false);
  assert.equal(canSignIn(undefined), false);
});

test("only analyst and admin can write", () => {
  assert.equal(canWrite(["analyst"]), true);
  assert.equal(canWrite(["admin"]), true);
  for (const role of ["viewer", "agent-owner", "approver"]) assert.equal(canWrite([role]), false, role);
});

test("accounts that cannot write are told so", () => {
  assert.match(readOnlyNotice(["viewer"]), /^Read-only access/);
  assert.match(readOnlyNotice(["approver"]), /decide approvals/);
  assert.equal(readOnlyNotice(["viewer", "analyst"]), "");
});

test("the sign-in gate uses the shared role check", () => {
  const source = readFileSync(new URL("../context/AuthContext.jsx", import.meta.url), "utf8");
  assert.match(source, /if \(!canSignIn\(signedInUser\.roles\)\)/);
});

test("only admins can manage agents", () => {
  assert.equal(canAdminister(["admin"]), true);
  for (const role of ["viewer", "agent-owner", "analyst", "approver"]) assert.equal(canAdminister([role]), false, role);
  assert.equal(canAdminister(undefined), false);
});
