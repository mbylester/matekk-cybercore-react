import test from "node:test";
import assert from "node:assert/strict";
import {
  ADMIN_USERS_PAGE_SIZE,
  parseAdminUsersState,
  serializeAdminUsersState
} from "./adminUsersState.js";

test("admin user URL state restores filters, pagination, and selected tab", () => {
  assert.deepEqual(
    parseAdminUsersState("?search=alice&role=admin&enabled=disabled&page=3&tab=sessions"),
    {
      search: "alice",
      role: "admin",
      enabled: "disabled",
      page: 3,
      tab: "sessions"
    }
  );
  assert.equal(ADMIN_USERS_PAGE_SIZE, 25);
});

test("admin user URL state omits defaults and rejects invalid values", () => {
  assert.equal(serializeAdminUsersState({
    search: "  alice ",
    role: "all",
    enabled: "all",
    page: 0,
    tab: "users"
  }), "?search=alice");
  assert.deepEqual(parseAdminUsersState("?role=superuser&enabled=maybe&page=-1&tab=unknown"), {
    search: "",
    role: "all",
    enabled: "all",
    page: 0,
    tab: "users"
  });
});
