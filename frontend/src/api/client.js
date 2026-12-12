import { useEffect, useRef, useState } from "react";
import { getAccessToken } from "../auth/keycloak.js";

const BASE = "/api";

async function authorizedFetch(path, options = {}) {
  const token = await getAccessToken();
  const headers = new Headers(options.headers || {});
  headers.set("Authorization", `Bearer ${token}`);
  return fetch(`${BASE}${path}`, { ...options, headers });
}

async function get(path, options = {}) {
  const res = await authorizedFetch(path, options);
  if (!res.ok) throw new Error(`GET ${path} failed: ${res.status}`);
  return res.json();
}

async function del(path) {
  const res = await authorizedFetch(path, { method: "DELETE" });
  if (!res.ok) throw new Error(`DELETE ${path} failed: ${res.status}`);
  return res.json();
}

async function patch(path, body) {
  const res = await authorizedFetch(path, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  if (!res.ok) throw new Error(`PATCH ${path} failed: ${await postErrorMessage(res)}`);
  return res.json();
}

async function put(path, body) {
  const res = await authorizedFetch(path, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  if (!res.ok) throw new Error(`${await postErrorMessage(res)} (HTTP ${res.status})`);
  return res.json();
}

async function postErrorMessage(response) {
  const text = await response.text();
  try {
    const payload = JSON.parse(text);
    const detail = payload.error ?? payload.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      return detail.map(item => item.msg).filter(Boolean).join("; ");
    }
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
  }
  return `HTTP ${response.status}`;
}

async function post(path, body) {
  const res = await authorizedFetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  if (!res.ok) throw new Error(`POST ${path} failed: ${await postErrorMessage(res)}`);
  return res.json();
}

async function postWithHeaders(path, body, extraHeaders = {}) {
  const res = await authorizedFetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...extraHeaders },
    body: body ? JSON.stringify(body) : undefined
  });
  if (!res.ok) throw new Error(`POST ${path} failed: ${await postErrorMessage(res)}`);
  return res.json();
}

async function uploadFile(path, file) {
  const form = new FormData();
  form.append("file", file);
  const res = await authorizedFetch(path, { method: "POST", body: form });
  if (!res.ok) throw new Error(`Upload failed: ${await postErrorMessage(res)}`);
  return res.json();
}

async function downloadFile(path) {
  const res = await authorizedFetch(path);
  if (!res.ok) throw new Error(`Download failed: ${await postErrorMessage(res)}`);
  return res.blob();
}

export const api = {
  overview: () => get("/overview"),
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
    if (!res.ok) throw new Error(`Grant access failed: ${await postErrorMessage(res)}`);
  },
  getCaseHistory: (id) => get(`/cases/${id}/history`),
  getAlertHistory: (id) => get(`/alerts/${id}/history`),
  getAuditLog: (limit = 100) => get(`/audit?limit=${limit}`),
  mitre: () => get("/mitre"),
  detectionCoverage: () => get("/detection/coverage", { cache: "no-store" }),
  runTechniqueDetectabilityTest: techniqueId =>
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
  alerts: () => get("/alerts"),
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
  cases: (options = {}) => get("/cases", options),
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
      const payload = await response.json();
      if (!response.ok) {
        const detail = typeof payload.detail === "string"
          ? payload.detail
          : Array.isArray(payload.detail)
            ? payload.detail.map(item => item.msg).join("; ")
            : `HTTP ${response.status}`;
        throw new Error(`Search failed: ${detail}`);
      }
      return payload;
    });
  },
  setAlertStatus: (id, status) => patch(`/alerts/${id}`, { status }),
  linkAlertToCase: (id, caseId) => patch(`/alerts/${id}/case`, { case_id: caseId })
};

export const detectionAgentApi = {
  health: () => get("/health"),
  readiness: async (options = {}) => {
    const response = await fetch(`${BASE}/ready`, options);
    const payload = await response.json();
    return { ...payload, httpStatus: response.status };
  },
  agents: (options = {}) => get("/detection/agents", options),
  alerts: (filters = {}) => {
    const query = new URLSearchParams();
    const alertFilters = typeof filters === "boolean"
      ? { include_synthetic: filters }
      : filters;
    Object.entries(alertFilters).forEach(([key, value]) => {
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

/**
 * Reads the authenticated SSE stream for live feed lines and alert updates.
 */
export function useLiveFeed(onFeedLine, onAlertUpdate, onAlertCreated) {
  const [connected, setConnected] = useState(false);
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
                const payload = JSON.parse(data.join("\n"));
                if (event === "feed") onFeedLine?.(payload);
                if (event === "alert-update") onAlertUpdate?.(payload);
                if (event === "alert-created") onAlertCreated?.(payload);
              }
              if (event === "hello") setConnected(true);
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
      setConnected(false);
    };
  }, []);

  return { connected };
}
