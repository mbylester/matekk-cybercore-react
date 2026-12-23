import { useEffect, useRef, useState } from "react";
import { getAccessToken } from "../auth/keycloak.js";
import { ApiError, apiErrorFromResponse } from "./errors.js";
import { deduplicateHostRows } from "../components/hostGraphsUtils.js";
import { failedResult, isDemoResult, writeResult } from "../services/socApiResult.js";

const BASE = "/api/v1";
const REQUEST_TIMEOUT_MS = 15000;

async function authorizedFetch(path, options = {}) {
  const token = await getAccessToken();
  const headers = new Headers(options.headers || {});
  headers.set("Authorization", `Bearer ${token}`);
  const { signal, timeoutMs = REQUEST_TIMEOUT_MS, ...fetchOptions } = options;
  const controller = new AbortController();
  let timedOut = false;
  const timeout = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const abortRequest = () => controller.abort();
  signal?.addEventListener("abort", abortRequest, { once: true });
  if (signal?.aborted) abortRequest();
  try {
    return await fetch(`${BASE}${path}`, {
      ...fetchOptions,
      headers,
      signal: controller.signal
    });
  } catch (error) {
    if (timedOut) {
      throw new ApiError("Request timed out.", { code: "request_timeout", cause: error });
    }
    if (signal?.aborted) {
      throw new ApiError("Request was cancelled.", { code: "request_cancelled", cause: error });
    }
    throw error;
  } finally {
    window.clearTimeout(timeout);
    signal?.removeEventListener("abort", abortRequest);
  }
}

async function get(path, options = {}) {
  const res = await authorizedFetch(path, options);
  if (!res.ok) throw await apiErrorFromResponse(res, "GET", path);
  return res.json();
}

async function del(path) {
  const res = await authorizedFetch(path, { method: "DELETE" });
  if (!res.ok) throw await apiErrorFromResponse(res, "DELETE", path);
  return res.json();
}

async function patch(path, body) {
  const res = await authorizedFetch(path, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  if (!res.ok) throw await apiErrorFromResponse(res, "PATCH", path);
  return res.json();
}

async function put(path, body) {
  const res = await authorizedFetch(path, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  if (!res.ok) throw await apiErrorFromResponse(res, "PUT", path);
  return res.json();
}

async function post(path, body) {
  const res = await authorizedFetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  if (!res.ok) throw await apiErrorFromResponse(res, "POST", path);
  return res.json();
}

async function postWithHeaders(path, body, extraHeaders = {}) {
  const res = await authorizedFetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...extraHeaders },
    body: body ? JSON.stringify(body) : undefined
  });
  if (!res.ok) throw await apiErrorFromResponse(res, "POST", path);
  return res.json();
}

async function uploadFile(path, file) {
  const form = new FormData();
  form.append("file", file);
  const res = await authorizedFetch(path, { method: "POST", body: form });
  if (!res.ok) throw await apiErrorFromResponse(res, "POST", path);
  return res.json();
}

async function downloadFile(path) {
  const res = await authorizedFetch(path);
  if (!res.ok) throw await apiErrorFromResponse(res, "GET", path);
  return res.blob();
}

async function downloadPostFile(path, body) {
  const res = await authorizedFetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  if (!res.ok) throw await apiErrorFromResponse(res, "POST", path);
  return res.blob();
}

function queryString(params = {}) {
  return new URLSearchParams(
    Object.entries(params).filter(([, value]) => value !== undefined && value !== null && value !== "")
  ).toString();
}

function mitreQuery(params = {}) {
  const query = new URLSearchParams();
  for (const source of params.sources || []) query.append("source", source);
  if (params.environment) query.set("environment", params.environment);
  if (params.includeSubtechniques !== undefined) {
    query.set("include_subtechniques", String(params.includeSubtechniques));
  }
  if (params.state && params.state !== "all") query.set("state", params.state);
  if (params.query?.trim()) query.set("q", params.query.trim());
  const encoded = query.toString();
  return encoded ? `?${encoded}` : "";
}

export const api = {
  overview: (agentId = "") => get(`/overview${agentId ? `?agent_id=${encodeURIComponent(agentId)}` : ""}`),
  geo: () => get("/geo"),
  integrations: () => get("/integrations"),
  integrationStatus: () => get("/integrations/status"),
  soarWorkflows: () => get("/soar/workflows"),
  createSoarWorkflow: (body) => post("/soar/workflows", body),
  updateSoarWorkflow: (id, body) => put(`/soar/workflows/${id}`, body),
  deleteSoarWorkflow: (id) => del(`/soar/workflows/${id}`),
  soarExecutions: () => get("/soar/executions"),
  soarExecution: (id) => get(`/soar/executions/${id}`),
  executeSoarWorkflow: (id, context) => post(`/soar/workflows/${id}/execute`, context || {}),
  soarConnectors: () => get("/soar/connectors"),
  saveSoarConnector: (name, body) => put(`/soar/connectors/${encodeURIComponent(name)}`, body),
  testSoarConnector: (name) => post(`/soar/connectors/${encodeURIComponent(name)}/test`, {}),
  soarApprovals: () => get("/soar/approvals"),
  decideSoarApproval: (requestId, approve, comment) => post(`/soar/approvals/${encodeURIComponent(requestId)}/decision`, { approve, comment }),
  soarResponseActions: (target, limit = 50) => get(`/soar/response-actions?limit=${limit}${target ? `&target=${encodeURIComponent(target)}` : ""}`),
  soarSafetyControls: () => get("/soar/safety/controls"),
  updateSoarSafetyControls: (body) => patch("/soar/safety/controls", body),
  soarProtectedAssets: () => get("/soar/safety/protected-assets"),
  addSoarProtectedAsset: (body) => post("/soar/safety/protected-assets", body),
  deleteSoarProtectedAsset: (id) => del(`/soar/safety/protected-assets/${id}`),
  testIntegration: (id) => post(`/integrations/${id}/test`),
  toggleIntegration: (id) => post(`/integrations/${id}/toggle`),
  entity: (v) => get(`/entity/${encodeURIComponent(v)}`),
  createCase: (body) => post("/cases", body),
  createCaseFromAlerts: (body) => post("/cases/from-alerts", body),
  caseAssignees: () => get("/cases/assignees", { cache: "no-store" }),
  assignCase: (id, body) => patch(`/cases/${encodeURIComponent(id)}/assignment`, body),
  caseSlaPolicy: () => get("/case-sla/policy", { cache: "no-store" }),
  updateCaseSlaPolicy: body => put("/case-sla/policy", body),
  caseSlaNotifications: (limit = 50) =>
    get(`/case-sla/notifications?limit=${limit}`, { cache: "no-store" }),
  caseTaskQueue: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([, value]) => value !== undefined && value !== null && value !== "")
    ).toString();
    return get(`/case-tasks${query ? `?${query}` : ""}`, { cache: "no-store" });
  },
  caseTasks: (id) => get(`/cases/${encodeURIComponent(id)}/tasks`, { cache: "no-store" }),
  createCaseTask: (id, body) => post(`/cases/${encodeURIComponent(id)}/tasks`, body),
  updateCaseTask: (id, taskId, body) => patch(`/cases/${encodeURIComponent(id)}/tasks/${taskId}`, body),
  updateCase: (id, body) => patch(`/cases/${id}`, body),
  addCaseEvidence: (id, body) => post(`/cases/${id}/evidence`, body),
  caseEvidenceFiles: async (id) => (await get(`/cases/${encodeURIComponent(id)}/evidence-files`)).files,
  uploadCaseEvidenceFile: (id, file) => uploadFile(`/cases/${encodeURIComponent(id)}/evidence-files`, file),
  downloadCaseEvidenceFile: (caseId, fileId) => downloadFile(`/cases/${encodeURIComponent(caseId)}/evidence-files/${fileId}/download`),
  deleteCaseEvidenceFile: (caseId, fileId) => del(`/cases/${encodeURIComponent(caseId)}/evidence-files/${fileId}`),
  updateCaseEvidenceFile: (caseId, fileId, body) => patch(`/cases/${encodeURIComponent(caseId)}/evidence-files/${fileId}`, body),
  grantCaseEvidenceAccess: async (caseId, principalSub) => {
    const res = await authorizedFetch(`/cases/${encodeURIComponent(caseId)}/evidence-access`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ principal_sub: principalSub })
    });
    if (!res.ok) throw await apiErrorFromResponse(res, "POST", `/cases/${encodeURIComponent(caseId)}/evidence-access`);
  },
  getCaseHistory: (id) => get(`/cases/${id}/history`),
  getAlertHistory: (id) => get(`/alerts/${id}/history`),
  getAuditLog: (limit = 100) => get(`/audit?limit=${limit}`),
  auditLog: (limit = 100, params = {}) => {
    const query = typeof limit === "number"
      ? { limit, ...params }
      : (limit || {});
    const suffix = queryString(query);
    return get(`/audit${suffix ? `?${suffix}` : ""}`, { cache: "no-store" });
  },
  collectorStatus: () => get("/collector/status", { cache: "no-store" }),
  collectorInputs: () => get("/collector/inputs", { cache: "no-store" }),
  toggleCollectorInput: (id, enabled) =>
    put(`/collector/inputs/${encodeURIComponent(id)}/toggle`, { enabled }),
  addCollectorInput: body => post("/collector/inputs", body),
  restartCollector: () => post("/collector/restart", {}),
  collectorMetrics: () => get("/collector/metrics", { cache: "no-store" }),
  detectionRules: (environment) =>
    get(`/detection/rules/state${environment ? `?environment=${encodeURIComponent(environment)}` : ""}`, { cache: "no-store" }),
  updateDetectionRule: (ruleId, body) =>
    put(`/detection/rules/${encodeURIComponent(ruleId)}/state`, body),
  ruleHistory: (ruleId, environment = "dev", limit = 100) =>
    get(`/detection/rules/${encodeURIComponent(ruleId)}/history?environment=${encodeURIComponent(environment)}&limit=${limit}`, { cache: "no-store" }),
  detectionRuleAlerts: (params = {}) => {
    const suffix = queryString({ limit: 100, include_synthetic: false, ...params });
    return get(`/detection/alerts?${suffix}`, { cache: "no-store" });
  },
  listSuppressions: () => get("/detection/suppressions", { cache: "no-store" }),
  createSuppression: body => post("/detection/suppressions", body),
  revokeSuppression: id => del(`/detection/suppressions/${encodeURIComponent(id)}`),
  hostsList: (params = {}) => {
    const query = queryString(params);
    return get(`/hosts${query ? `?${query}` : ""}`, { cache: "no-store" });
  },
  hostGraphs: (hostname, range = "24h", topN = 10) =>
    get(`/hosts/${encodeURIComponent(hostname)}/graphs?range=${encodeURIComponent(range)}&top_n=${encodeURIComponent(topN)}`, { cache: "no-store", timeoutMs: 60000 }),
  entityEvents: (type, value, params = {}) => {
    const query = new URLSearchParams();
    Object.entries(params).forEach(([key, item]) => {
      if (item === undefined || item === null || item === "") return;
      (Array.isArray(item) ? item : [item]).forEach(value => query.append(key, String(value)));
    });
    const suffix = query.toString();
    return get(
      `/entities/${encodeURIComponent(type)}/${encodeURIComponent(value)}/events${suffix ? `?${suffix}` : ""}`,
      { cache: "no-store" }
    );
  },
  entityEventRaw: (type, value, eventId) =>
    get(`/entities/${encodeURIComponent(type)}/${encodeURIComponent(value)}/events/${encodeURIComponent(eventId)}/raw`, { cache: "no-store" }),
  reports: () => get("/reports", { cache: "no-store" }),
  deleteReport: id => del(`/reports/${encodeURIComponent(id)}`),
  downloadReport: id => downloadFile(`/reports/${encodeURIComponent(id)}/download`),
  reportSchedules: () => get("/reports/schedules", { cache: "no-store" }),
  createReportSchedule: body => post("/reports/schedules", body),
  updateReportSchedule: (id, body) => patch(`/reports/schedules/${encodeURIComponent(id)}`, body),
  deleteReportSchedule: id => del(`/reports/schedules/${encodeURIComponent(id)}`),
  exportPDF: (reportType, options = {}) => downloadPostFile(
    "/reports/export",
    typeof reportType === "object"
      ? { ...reportType, report_type: reportType.report_type || "custom" }
      : { ...options, report_type: reportType }
  ),
  saveSearch: (name, filters) => post(
    "/searches/saved",
    typeof name === "object" ? name : { name, query: filters }
  ),
  listSavedSearches: () => get("/searches/saved", { cache: "no-store" }),
  updateSavedSearch: (id, body) =>
    patch(`/searches/saved/${encodeURIComponent(id)}`, body),
  deleteSavedSearch: id => del(`/searches/saved/${encodeURIComponent(id)}`),
  runSavedSearch: id => post(`/searches/saved/${encodeURIComponent(id)}/run`, {}),
  savedSearchNotifications: (limit = 50) =>
    get(`/searches/notifications?limit=${limit}`, { cache: "no-store" }),
  markSavedSearchNotificationRead: id =>
    post(`/searches/notifications/${encodeURIComponent(id)}/read`, {}),
  markAllSavedSearchNotificationsRead: () =>
    post("/searches/notifications/read-all", {}),
  searchFields: () => get("/search/fields", { cache: "no-store" }),
  searchFieldValues: (field, prefix = "", limit = 20) => {
    const params = new URLSearchParams({ field, prefix, limit: String(limit) });
    return get(`/search/field-values?${params}`, { cache: "no-store" });
  },
  users: (params = {}) => {
    const query = queryString(params);
    return get(`/admin/users${query ? `?${query}` : ""}`, { cache: "no-store" });
  },
  updateUser: (id, body) => patch(`/admin/users/${encodeURIComponent(id)}`, body),
  adminApiKeys: () => get("/admin/api-keys", { cache: "no-store" }),
  revokeAdminApiKey: id => del(`/admin/api-keys/${encodeURIComponent(id)}`),
  adminSessions: (params = {}) => {
    const query = queryString(params);
    return get(`/admin/sessions${query ? `?${query}` : ""}`, { cache: "no-store" });
  },
  revokeAdminSession: id => del(`/admin/sessions/${encodeURIComponent(id)}`),
  revokeUserSessions: userId =>
    del(`/admin/users/${encodeURIComponent(userId)}/sessions`),
  mitre: () => get("/mitre"),
  detectionCoverage: () => get("/detection/coverage", { cache: "no-store" }),
  mitreMatrix: (params = {}) =>
    get(`/detection/mitre/matrix${mitreQuery(params)}`, { cache: "no-store" }),
  mitreTechnique: (techniqueId, params = {}) =>
    get(`/detection/mitre/techniques/${encodeURIComponent(techniqueId)}${mitreQuery(params)}`, { cache: "no-store" }),
  mitreNavigator: (params = {}) =>
    get(`/detection/mitre/navigator${mitreQuery(params)}`, { cache: "no-store" }),
  runTechniqueDetectabilityTest: techniqueId =>
    post(`/detection/coverage/${encodeURIComponent(techniqueId)}/test`, {}),
  testRule: techniqueId =>
    post(`/detection/coverage/${encodeURIComponent(techniqueId)}/test`, {}),
  runDetectionPipelineValidation: () => post("/detection/pipeline-validation", {}),
  detectionEvaluations: (limit = 50) =>
    get(`/detection/evaluations?limit=${limit}`, { cache: "no-store" }),
  detectionEvaluation: runId =>
    get(`/detection/evaluations/${encodeURIComponent(runId)}`, { cache: "no-store" }),
  submitDetectionEvaluation: body => post("/detection/evaluations", body),
  verifyDetectionEvaluation: (runId, body) =>
    post(`/detection/evaluations/${encodeURIComponent(runId)}/verify`, body),
  detectionOperations: () => get("/detection/operations", { cache: "no-store" }),
  myCaseDetectionActions: () => get("/detection/case-actions", { cache: "no-store" }),
  caseDetectionActionEffectiveness: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([, value]) => value !== undefined && value !== null && value !== "")
    ).toString();
    return get(
      `/detection/case-action-effectiveness${query ? `?${query}` : ""}`,
      { cache: "no-store" }
    );
  },
  regressionFilterPresets: () =>
    get("/detection/case-action-effectiveness/presets", { cache: "no-store" }),
  createRegressionFilterPreset: body =>
    post("/detection/case-action-effectiveness/presets", body),
  updateRegressionFilterPreset: (id, body) =>
    put(`/detection/case-action-effectiveness/presets/${encodeURIComponent(id)}`, body),
  deleteRegressionFilterPreset: id =>
    del(`/detection/case-action-effectiveness/presets/${encodeURIComponent(id)}`),
  exportCaseDetectionActionEffectiveness: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([, value]) => value !== undefined && value !== null && value !== "")
    ).toString();
    return downloadFile(
      `/detection/case-action-effectiveness/export${query ? `?${query}` : ""}`
    );
  },
  detectionSourceHealth: () => get("/detection/source-health", { cache: "no-store" }),
  detectionCorrelationCoverage: () => get("/detection/correlation-coverage", { cache: "no-store" }),
  reconTelemetry: (afterId = null, limit = 500) => get(`/recon/telemetry?limit=${limit}${afterId === null ? "" : `&after_id=${afterId}`}`),
  detectionFeedback: alertId => get(`/detection/alerts/${alertId}/feedback`),
  submitDetectionFeedback: (alertId, body) => post(`/detection/alerts/${alertId}/feedback`, body),
  reportToolAttribution: (alertId, body) =>
    post(`/detection/alerts/${alertId}/tool-attribution`, body),
  reviewDetectionFeedback: (id, body) => put(`/detection/feedback/${id}/review`, body),
  reviewCaseDetectionFeedback: (id, body) =>
    put(`/detection/case-feedback/${encodeURIComponent(id)}/review`, body),
  updateCaseDetectionAction: (id, body) =>
    put(`/detection/case-feedback/${encodeURIComponent(id)}/action`, body),
  overrideCaseDetectionAction: (id, body) =>
    put(`/detection/case-feedback/${encodeURIComponent(id)}/action/override`, body),
  iocs: () => get("/iocs"),
  threatIntelFeeds: () => get("/threat-intel/feeds"),
  threatIntelIndicators: (indicatorType = null, limit = 100) =>
    get(`/threat-intel/indicators${indicatorType ? `?indicator_type=${encodeURIComponent(indicatorType)}&limit=${limit}` : `?limit=${limit}`}`),
  addThreatIntelIndicator: body => post("/threat-intel/indicators", body),
  syncThreatIntelFeed: feedId => post(`/threat-intel/feeds/${encodeURIComponent(feedId)}/sync`, {}),
  assets: () => get("/assets"),
  networkInventory: () => get("/network-inventory", { cache: "no-store" }),
  playbooks: () => get("/playbooks"),
  togglePlaybook: (id) => post(`/playbooks/${id}/toggle`),
  analysts: () => get("/analysts"),
  runPlaybook: (id) => post(`/playbooks/${id}/run`),
  lookupAbuseIPDB: indicator => post("/threat-intel/abuseipdb", { indicator }),
  lookupVirusTotal: indicator => post("/threat-intel/virustotal", { indicator }),
  executeResponseAction: body => postWithHeaders("/response-actions", body, {
    "Idempotency-Key": globalThis.crypto?.randomUUID?.() || `response-${Date.now()}-${Math.random().toString(16).slice(2)}`
  }),
  stats: () => get("/stats"),
  alerts: (params = {}) => {
    const suffix = queryString({ limit: 100, ...params });
    return get(`/alerts${suffix ? `?${suffix}` : ""}`);
  },
  alertDetails: id => get(`/alerts/${encodeURIComponent(id)}`, { cache: "no-store" }),
  runAttackerDetection: (includeSynthetic = false) => post(
    `/detection-agent/run?include_synthetic=${includeSynthetic}`
  ),
  attackerHistory: (includeSynthetic = false) => get(
    `/detection-agent/history?include_synthetic=${includeSynthetic}`
  ),
  updateAttackerMitigation: (sourceIp, stepId, status) => patch(
    `/detection-agent/mitigations/${encodeURIComponent(sourceIp)}`,
    { stepId, status }
  ),
  requestAttackerApproval: (sourceIp, body) => post(`/detection-agent/approvals/${encodeURIComponent(sourceIp)}`, body),
  reviewAttackerApproval: (sourceIp, approvalId, body) => patch(
    `/detection-agent/approvals/${encodeURIComponent(sourceIp)}/${encodeURIComponent(approvalId)}`,
    body
  ),
  cases: () => get("/cases"),
  case: (id) => get(`/cases/${id}`),
  updateCase: (id, data) => patch(`/cases/${id}`, data),
  updateCaseMitigationChecklist: (id, body) => put(`/cases/${encodeURIComponent(id)}/mitigation-checklist`, body),
  markCaseRecovered: (id, body) => post(`/cases/${encodeURIComponent(id)}/recover`, body),
  addCaseNote: (id, data) => post(`/cases/${id}/notes`, data),
  createCaseTask: (id, data) => post(`/cases/${id}/tasks`, data),
  updateCaseTask: (id, taskId, data) => patch(`/cases/${id}/tasks/${taskId}`, data),
  deleteCaseTask: (id, taskId) => del(`/cases/${id}/tasks/${taskId}`),
  uploadCaseAttachment: (id, file) => upload(`/cases/${id}/attachments`, file),
  deleteCaseAttachment: (id, attachmentId) => del(`/cases/${id}/attachments/${attachmentId}`),
  caseAttachmentUrl: (id, attachmentId) => `${BASE}/cases/${id}/attachments/${attachmentId}`,
  linkAlertToCase: (id, alertId) => post(`/cases/${id}/alerts/${encodeURIComponent(alertId)}`),
  unlinkAlertFromCase: (id, alertId) => del(`/cases/${id}/alerts/${encodeURIComponent(alertId)}`),
  volume: () => get("/volume"),
  csf: () => get("/csf"),
  network: () => get("/network"),
  search: (filters) => {
    const body = typeof filters === "string" ? { query: filters } : filters;
    return authorizedFetch("/search", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).then(async response => {
      if (!response.ok) throw await apiErrorFromResponse(response, "POST", "/search");
      return response.json();
    });
  },
  setAlertStatus: (id, status) => patch(`/alerts/${id}`, { status }),
  linkAlertToCase: (id, caseId) => patch(`/alerts/${id}/case`, { case_id: caseId })
};

export const detectionAgentApi = {
  health: () => get("/health"),
  readiness: async () => {
    const response = await fetch("/api/ready");
    const payload = await response.json();
    return { ...payload, httpStatus: response.status };
  },
  agents: () => get("/detection/agents"),
  agentOverview: agentId => get(`/agents/${encodeURIComponent(agentId)}/overview`),
  enroll: body => post("/agents/enroll", body),
  enrollBulk: body => post("/agents/enroll/bulk", body),
  pkiBundle: async agent => {
    const response = await authorizedFetch(`/agents/${encodeURIComponent(agent.agent_id)}/pki-bundle`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enrollment_key: agent.enrollment_key })
    });
    if (!response.ok) throw await apiErrorFromResponse(response, "POST", `/agents/${encodeURIComponent(agent.agent_id)}/pki-bundle`);
    return response.blob();
  },
  changeOwner: (agentId, ownerUserId) =>
    put(`/agents/${encodeURIComponent(agentId)}/owner`, { owner_user_id: ownerUserId }),
  disable: agentId => post(`/agents/${encodeURIComponent(agentId)}/disable`, {}),
  alerts: (filters = {}) => {
    const query = new URLSearchParams();
    const alertFilters = typeof filters === "boolean"
      ? { include_synthetic: filters }
      : filters;
    Object.entries({ limit: 1000, ...alertFilters }).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== "") {
        query.set(key, String(value));
      }
    });
    const suffix = query.toString();
    return get(`/detection/alerts${suffix ? `?${suffix}` : ""}`);
  },
  alert: alertId => get(`/detection/alerts/${encodeURIComponent(alertId)}`),
  processCorrelation: alertId => get(`/detection/alerts/${encodeURIComponent(alertId)}/process-correlation`)
};

let liveFeed = [];

function apiResult(data) {
  return {
    data,
    source: isDemoResult(data) ? "demo" : data?.mode === "live" ? "live" : "recorded",
    error: null,
    status: null,
    errorCode: null,
    warning: null
  };
}

async function read(getter, transform = value => value) {
  try {
    const result = await getter();
    return { ...apiResult(result), data: transform(result) };
  } catch (error) {
    return failedResult(error);
  }
}

async function write(action) {
  try {
    return writeResult(await action());
  } catch (error) {
    return failedResult(error);
  }
}

export const socApi = {
  getAlerts: () => read(api.alerts, value => (Array.isArray(value) ? value : value?.items || [])),
  getCollectorStatus: () => read(
    api.collectorStatus,
    data => ({
      ...data,
      state: data.state || data.status || "offline",
      lastUpdate: data.lastUpdate || data.lastChecked || data.updatedAt || null
    })
  ),
  getCollectorInputs: () => read(api.collectorInputs),
  toggleCollectorInput: (id, enabled) => write(() => api.toggleCollectorInput(id, enabled)),
  addCollectorInput: body => write(() => api.addCollectorInput(body)),
  restartCollector: () => write(() => api.restartCollector()),
  getCollectorMetrics: () => read(api.collectorMetrics),
  getAuditLog: (limit = 100, params = {}) => read(() => api.auditLog(limit, params)),
  getReports: () => read(() => api.reports()),
  deleteReport: id => write(() => api.deleteReport(id)),
  downloadReport: id => read(() => api.downloadReport(id)),
  getReportSchedules: () => read(() => api.reportSchedules()),
  createReportSchedule: body => write(() => api.createReportSchedule(body)),
  updateReportSchedule: (id, body) => write(() => api.updateReportSchedule(id, body)),
  deleteReportSchedule: id => write(() => api.deleteReportSchedule(id)),
  getDetectionRules: (environment = "dev") => read(() => api.detectionRules(environment)),
  updateDetectionRule: (ruleId, body) => write(() => api.updateDetectionRule(ruleId, body)),
  getRuleHistory: (ruleId, environment = "dev") => read(() => api.ruleHistory(ruleId, environment)),
  getDetectionRuleActivity: () => read(
    api.detectionRuleAlerts,
    value => (Array.isArray(value) ? value : value?.items || [])
  ),
  getDetectionCoverage: () => read(api.detectionCoverage),
  getMitreMatrix: (params = {}) => read(() => api.mitreMatrix(params)),
  getMitreTechnique: (techniqueId, params = {}) => read(() => api.mitreTechnique(techniqueId, params)),
  getMitreNavigator: (params = {}) => read(() => api.mitreNavigator(params)),
  testRule: techniqueId => read(() => api.testRule(techniqueId)),
  getSuppressions: () => read(() => api.listSuppressions()),
  createSuppression: body => write(() => api.createSuppression(body)),
  revokeSuppression: id => write(() => api.revokeSuppression(id)),
  getHosts: (params = {}) => read(
    () => api.hostsList(params),
    data => ({ ...data, items: deduplicateHostRows(data.items || []) })
  ),
  getHostGraphs: (hostname, range = "24h", topN = 10) => read(() => api.hostGraphs(hostname, range, topN)),
  getEntityEvents: (type, value, params = {}) => read(() => api.entityEvents(type, value, params)),
  getEntityEventRaw: (type, value, eventId) => read(() => api.entityEventRaw(type, value, eventId)),
  exportPDF: async (reportType, options = {}) => {
    try {
      return apiResult(await api.exportPDF(reportType, options));
    } catch (error) {
      return failedResult(error);
    }
  },
  saveSearch: (name, filters) => write(() => api.saveSearch(name, filters)),
  getSavedSearches: () => read(
    () => api.listSavedSearches(),
    result => Array.isArray(result) ? result : result.items || []
  ),
  updateSavedSearch: (id, body) => write(() => api.updateSavedSearch(id, body)),
  deleteSavedSearch: id => write(() => api.deleteSavedSearch(id)),
  runSavedSearch: id => write(() => api.runSavedSearch(id)),
  getSavedSearchNotifications: () => read(
    () => api.savedSearchNotifications(),
    result => Array.isArray(result) ? result : result.items || []
  ),
  markSavedSearchNotificationRead: id => write(() => api.markSavedSearchNotificationRead(id)),
  markAllSavedSearchNotificationsRead: () => write(() => api.markAllSavedSearchNotificationsRead()),
  getSearchFields: () => read(() => api.searchFields(), result => result.fields || []),
  getSearchFieldValues: (field, prefix = "", limit = 20) => read(
    () => api.searchFieldValues(field, prefix, limit),
    result => result.values || []
  ),
  getUsers: (params = {}) => read(() => api.users(params)),
  updateUser: (id, body) => write(() => api.updateUser(id, body)),
  getAdminApiKeys: () => read(api.adminApiKeys),
  revokeAdminApiKey: id => write(() => api.revokeAdminApiKey(id)),
  getAdminSessions: (params = {}) => read(() => api.adminSessions(params)),
  revokeAdminSession: id => write(() => api.revokeAdminSession(id)),
  revokeUserSessions: userId => write(() => api.revokeUserSessions(userId)),
  getCases: () => read(api.cases),
  getAudit: () => read(api.audit),
  getFeed: () => Promise.resolve(liveFeed.length
    ? { ...apiResult(liveFeed), source: "live" }
    : { data: [], source: "unavailable", error: "No live feed is connected." }
  ),
  getStats: () => read(api.stats),
  getVolume: () => read(api.volume),
  getAnalysts: () => read(api.analysts),
  getMitre: () => read(api.mitre),
  getAssets: () => read(api.assets),
  getIocs: () => read(api.iocs),
  getPlaybooks: () => read(api.playbooks),
  getPlaybookRuns: () => read(api.playbookRuns),
  getIntegrations: () => read(api.integrations),
  getCsf: () => read(api.csf),
  getGeo: () => read(api.geo),
  getNetwork: () => read(api.network),
  getOverview: () => read(api.overview),
  getSearch: async query => {
    try {
      const data = await api.search(query);
      const result = apiResult(data);
      return { ...result, source: result.source === "recorded" ? "postgresql" : result.source };
    } catch (error) {
      return failedResult(error);
    }
  },
  getEntity: value => read(() => api.entity(value)),
  testIntegration: id => api.testIntegration(id),
  toggleIntegration: id => api.toggleIntegration(id),
  runPlaybook: (id, runId, steps) => api.runPlaybook(id, runId, steps),
  createCase: body => api.createCase(body),
  updateCase: (id, changes) => api.updateCase(id, changes),
  getAnalystNames: async () => {
    const result = await read(api.analysts);
    return { ...result, data: Array.isArray(result.data) ? result.data.map(analyst => analyst.name) : [] };
  },
  setLiveFeed(lines) {
    liveFeed = lines;
  },
  updateAlert: (id, changes) => api.updateAlert(id, changes),
  updateAlertStatus: (id, status) => api.setAlertStatus(id, status),
  assignAlert: (id, assignee) => api.updateAlert(id, { assignee }),
  closeAlert: (id, reason) => api.updateAlert(id, { status: "closed", closeReason: reason }),
  saveAlertNotes: (id, notes) => api.updateAlert(id, { notes }),
  saveResponseChecklist: (id, checklist) => api.updateAlert(id, { checklist })
};

/**
 * Reads the authenticated SSE stream for live feed lines and alert updates.
 */
export function useLiveFeed(onFeedLine, onAlertUpdate, onAlertCreated) {
  // null until the first attempt succeeds or fails, so the UI can say "connecting".
  const [connected, setConnected] = useState(null);
  const sourceRef = useRef(null);

  useEffect(() => {
    const controller = new AbortController();
    sourceRef.current = controller;
    let active = true;

    async function connect() {
      while (active) {
        try {
          const response = await authorizedFetch("/stream", { signal: controller.signal });
          if (!response.ok || !response.body) {
            throw new Error(`Live stream request failed: HTTP ${response.status}`);
          }
          setConnected(true);
          const reader = response.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";

          while (active) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
            let boundary = buffer.indexOf("\n\n");
            while (boundary >= 0) {
              const frame = buffer.slice(0, boundary);
              buffer = buffer.slice(boundary + 2);
              let event = "message";
              const data = [];
              for (const line of frame.split("\n")) {
                if (line.startsWith("event:")) event = line.slice(6).trim();
                if (line.startsWith("data:")) data.push(line.slice(5).trimStart());
              }
              if (data.length) {
                try {
                  const payload = JSON.parse(data.join("\n"));
                  if (event === "feed") onFeedLine?.(payload);
                  if (event === "alert-update") onAlertUpdate?.(payload);
                  if (event === "alert-created") onAlertCreated?.(payload);
                } catch (error) {
                  console.error("Malformed SSE frame payload", error);
                }
              }
              if (event === "hello") setConnected(true);
              if (event === "reconnect") {
                try { await reader.cancel(); } catch {}
                break;
              }
              boundary = buffer.indexOf("\n\n");
            }
          }
        } catch (error) {
          if (!active || error.name === "AbortError") break;
        }
        setConnected(false);
        await new Promise(resolve => setTimeout(resolve, 2000));
      }
    }

    connect();
    return () => {
      active = false;
      controller.abort();
      setConnected(null);
    };
  }, []);

  return { connected };
}
