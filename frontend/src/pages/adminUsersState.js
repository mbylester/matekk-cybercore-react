export const ADMIN_USERS_PAGE_SIZE = 25;

const VALID_ROLES = new Set(["all", "analyst", "admin"]);
const VALID_ENABLED_FILTERS = new Set(["all", "enabled", "disabled"]);
const VALID_TABS = new Set(["users", "api-keys", "sessions"]);

export function parseAdminUsersState(search = "") {
  const params = new URLSearchParams(search);
  const page = Number.parseInt(params.get("page") || "0", 10);
  const role = params.get("role") || "all";
  const enabled = params.get("enabled") || "all";
  const tab = params.get("tab") || "users";

  return {
    search: params.get("search") || "",
    role: VALID_ROLES.has(role) ? role : "all",
    enabled: VALID_ENABLED_FILTERS.has(enabled) ? enabled : "all",
    page: Number.isSafeInteger(page) && page >= 0 ? page : 0,
    tab: VALID_TABS.has(tab) ? tab : "users"
  };
}

export function serializeAdminUsersState(state) {
  const params = new URLSearchParams();
  if (state.search?.trim()) params.set("search", state.search.trim());
  if (state.role && state.role !== "all") params.set("role", state.role);
  if (state.enabled && state.enabled !== "all") params.set("enabled", state.enabled);
  if (Number.isSafeInteger(state.page) && state.page > 0) {
    params.set("page", String(state.page));
  }
  if (state.tab && state.tab !== "users") params.set("tab", state.tab);
  const value = params.toString();
  return value ? `?${value}` : "";
}
