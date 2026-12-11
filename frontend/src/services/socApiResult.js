import { apiErrorMessage } from "../api/errors.js";

export function isDemoResult(result) {
  return result?.mode === "demo" || result?.mode === "stub";
}

export function failedResult(error) {
  return {
    ok: false,
    applied: false,
    data: null,
    source: "error",
    error: apiErrorMessage(error),
    status: error?.status ?? null,
    errorCode: error?.code ?? null
  };
}

export function writeResult(data) {
  if (data?.applied === false) {
    return {
      ok: false,
      applied: false,
      data,
      source: "error",
      error: data.error || "The server did not apply this change.",
      status: null,
      errorCode: data.code || null
    };
  }
  return {
    ok: true,
    applied: true,
    data,
    source: isDemoResult(data) ? "demo" : "live",
    error: null,
    status: null,
    errorCode: null
  };
}
