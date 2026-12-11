export class ApiError extends Error {
  constructor(message, {
    status = null,
    code = null,
    payload = null,
    method = null,
    path = null,
    cause = null
  } = {}) {
    super(message, { cause });
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.payload = payload;
    this.method = method;
    this.path = path;
  }
}

export function shouldUseDemoFallback(error, enabled) {
  if (!enabled || [
    "directory_not_configured",
    "directory_write_not_configured",
    "collector_not_configured",
    "collector_config_invalid",
    "api_key_management_unavailable",
    "session_management_unavailable"
  ].includes(error?.code)) return false;
  if (Number.isInteger(error?.status)) return error.status >= 500;
  return error instanceof TypeError || error?.code === "request_timeout";
}

function isAdminEndpoint(method, path) {
  return (path.startsWith("/admin/") && ["GET", "POST", "PATCH", "PUT", "DELETE"].includes(method))
    || (path.startsWith("/detection/suppressions")
      && ["POST", "DELETE"].includes(method))
    || (path.startsWith("/detection/rules/")
      && path.endsWith("/state")
      && method === "PUT")
    || (method === "GET" && /^\/detection\/rules\/[^/]+\/history$/.test(path))
    || (path.startsWith("/collector/inputs")
      && ["POST", "PUT"].includes(method))
    || (path === "/collector/restart" && method === "POST");
}

export function apiErrorMessage(error) {
  if (error?.code === "directory_not_configured") {
    const detail = error.payload?.detail || error.payload?.error;
    return `User directory not configured. ${typeof detail === "string" ? detail : detail?.detail || ""}`.trim();
  }
  if (error?.code === "directory_unreachable") {
    return "The user directory is unavailable. Check Keycloak connectivity and retry.";
  }
  if (error?.code === "api_key_management_unavailable") {
    return "API key management is unavailable because this deployment has no per-user key store.";
  }
  if (error?.code === "session_management_unavailable") {
    return "Session management is unavailable from the configured identity directory.";
  }
  if (error?.code === "collector_not_configured") {
    return `Collector not configured. ${error.payload?.detail?.detail || error.payload?.detail || ""}`.trim();
  }
  if (error?.code === "collector_unreachable") {
    return "Fluent Bit is unreachable. Check the collector service and metrics endpoint.";
  }
  if (error?.code === "collector_config_invalid") {
    return `Collector configuration is invalid. ${error.payload?.detail?.detail || error.payload?.detail || ""}`.trim();
  }
  if (error?.status === 401) return "Session expired. Sign in again.";
  if (error?.status === 403) {
    if (isAdminEndpoint(error.method || "", error.path || "")) {
      return "This action requires an admin role.";
    }
    return typeof error.payload?.detail === "string"
      ? error.payload.detail
      : "You do not have permission to perform this action.";
  }
  if (error?.status === 404) return "Endpoint or requested record not found.";
  return error instanceof Error ? error.message : String(error);
}

export function demoFallbackEnabled(env = {}) {
  const flag = env.VITE_ENABLE_DEMO_FALLBACK;
  if (flag !== undefined && flag !== "") {
    return ["true", "1", "yes", "on"].includes(String(flag).trim().toLowerCase());
  }
  return env.DEV === true;
}

export async function apiErrorFromResponse(response, method, path) {
  const text = await response.text();
  let payload = null;
  try {
    payload = text ? JSON.parse(text) : null;
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
  }

  const detail = payload?.detail || payload?.error;
  const errorBody = detail && typeof detail === "object"
    ? detail
    : payload;
  const code = errorBody?.code || payload?.code || null;
  const message = code === "directory_not_configured"
    ? errorBody.detail
    : response.status === 401
      ? "Session expired. Sign in again."
      : response.status === 403
        ? isAdminEndpoint(method, path)
          ? "This action requires an admin role."
          : typeof detail === "string"
            ? detail
            : "You do not have permission to perform this action."
        : response.status === 404
          ? `Endpoint or requested record not found: ${path}`
          : typeof detail === "string"
            ? detail
            : Array.isArray(detail)
              ? detail.map(item => item.msg).filter(Boolean).join("; ")
              : errorBody?.detail || `HTTP ${response.status}`;

  return new ApiError(`${method} ${path} failed: ${message}`, {
    status: response.status,
    code,
    payload,
    method,
    path
  });
}
