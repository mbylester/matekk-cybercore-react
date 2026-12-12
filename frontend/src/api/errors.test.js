import test from "node:test";
import assert from "node:assert/strict";
import {
  ApiError,
  apiErrorFromResponse,
  apiErrorMessage,
  demoFallbackEnabled,
  shouldUseDemoFallback
} from "./errors.js";

test("demo fallback is limited to enabled transient failures and server errors", () => {
  assert.equal(shouldUseDemoFallback(new TypeError("fetch failed"), true), true);
  assert.equal(shouldUseDemoFallback(new ApiError("timeout", { code: "request_timeout" }), true), true);
  assert.equal(shouldUseDemoFallback(new ApiError("server error", { status: 503 }), true), true);
  assert.equal(shouldUseDemoFallback(new ApiError("forbidden", { status: 403 }), true), false);
  assert.equal(shouldUseDemoFallback(new ApiError("missing", { status: 404 }), true), false);
  assert.equal(shouldUseDemoFallback(new ApiError("server error", { status: 503 }), false), false);
  assert.equal(shouldUseDemoFallback(new ApiError("directory", {
    status: 503,
    code: "directory_not_configured"
  }), true), false);
  assert.equal(shouldUseDemoFallback(new ApiError("key store missing", {
    status: 503,
    code: "api_key_management_unavailable"
  }), true), false);
  assert.equal(shouldUseDemoFallback(new ApiError("sessions unsupported", {
    status: 503,
    code: "session_management_unavailable"
  }), true), false);
  assert.equal(shouldUseDemoFallback(new ApiError("collector config missing", {
    status: 503,
    code: "collector_not_configured"
  }), true), false);
  assert.equal(shouldUseDemoFallback(new ApiError("collector offline", {
    status: 503,
    code: "collector_unreachable"
  }), true), true);
});

test("demo fallback defaults on in development and off in production", () => {
  assert.equal(demoFallbackEnabled({ DEV: true }), true);
  assert.equal(demoFallbackEnabled({ DEV: false }), false);
  assert.equal(demoFallbackEnabled({ DEV: false, VITE_ENABLE_DEMO_FALLBACK: "true" }), true);
  assert.equal(demoFallbackEnabled({ DEV: true, VITE_ENABLE_DEMO_FALLBACK: "false" }), false);
});

test("authorization and directory errors have explicit UI messages", () => {
  assert.match(apiErrorMessage(new ApiError("expired", { status: 401 })), /Session expired/);
  assert.match(apiErrorMessage(new ApiError("forbidden", {
    status: 403,
    method: "PUT",
    path: "/detection/rules/42/state"
  })), /admin role/);
  assert.match(apiErrorMessage(new ApiError("forbidden", {
    status: 403,
    method: "GET",
    path: "/detection/rules/42/history"
  })), /admin role/);
  assert.match(apiErrorMessage(new ApiError("missing", { status: 404 })), /not found/);
  assert.match(apiErrorMessage(new ApiError("configure Keycloak", {
    status: 503,
    code: "directory_not_configured"
  })), /User directory not configured/);
  assert.match(apiErrorMessage(new ApiError("missing config", {
    status: 503,
    code: "collector_not_configured",
    payload: { detail: { detail: "Writable managed include is missing." } }
  })), /Collector not configured/);
  assert.match(apiErrorMessage(new ApiError("forbidden", {
    status: 403,
    method: "PUT",
    path: "/collector/inputs/events.test/toggle"
  })), /admin role/);
});

test("API responses retain status and structured error codes", async () => {
  const error = await apiErrorFromResponse(
    new Response(JSON.stringify({
      code: "directory_not_configured",
      detail: "Configure the Keycloak service account."
    }), { status: 503 }),
    "GET",
    "/admin/users"
  );

  assert.equal(error.status, 503);
  assert.equal(error.code, "directory_not_configured");
  assert.equal(shouldUseDemoFallback(error, true), false);
  assert.match(apiErrorMessage(error), /Configure the Keycloak service account/);
});

test("nested API error envelopes retain structured codes without demo fallback", async () => {
  const error = await apiErrorFromResponse(
    new Response(JSON.stringify({
      error: {
        code: "session_management_unavailable",
        detail: "The directory does not provide session listing."
      }
    }), { status: 503 }),
    "GET",
    "/admin/sessions"
  );

  assert.equal(error.code, "session_management_unavailable");
  assert.equal(shouldUseDemoFallback(error, true), false);
  assert.match(apiErrorMessage(error), /Session management is unavailable/);
});
