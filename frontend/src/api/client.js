import { useEffect, useRef, useState } from "react";

const BASE = "/api";

async function get(path) {
  const res = await fetch(`${BASE}${path}`);
  if (!res.ok) throw new Error(`GET ${path} failed: ${res.status}`);
  return res.json();
}

async function patch(path, body) {
  const res = await fetch(`${BASE}${path}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  if (!res.ok) throw new Error(`PATCH ${path} failed: ${res.status}`);
  return res.json();
}

async function post(path, body) {
  const res = await fetch(`${BASE}${path}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  if (!res.ok) throw new Error(`POST ${path} failed: ${res.status}`);
  return res.json();
}

async function del(path) {
  const res = await fetch(`${BASE}${path}`, { method: "DELETE" });
  if (!res.ok) throw new Error(`DELETE ${path} failed: ${res.status}`);
}

async function upload(path, file) {
  const body = new FormData();
  body.append("file", file);
  const res = await fetch(`${BASE}${path}`, { method: "POST", body });
  if (!res.ok) throw new Error(`POST ${path} failed: ${res.status}`);
  return res.json();
}

export const api = {
  overview: () => get("/overview"),
  geo: () => get("/geo"),
  integrations: () => get("/integrations"),
  testIntegration: (id) => post(`/integrations/${id}/test`),
  toggleIntegration: (id) => post(`/integrations/${id}/toggle`),
  entity: (v) => get(`/entity/${encodeURIComponent(v)}`),
  toggleBlock: (v) => post(`/block/${encodeURIComponent(v)}`),
  createCase: (body) => post("/cases", body),
  updateCase: (id, body) => patch(`/cases/${id}`, body),
  mitre: () => get("/mitre"),
  detectionCoverage: () => get("/detection/coverage"),
  iocs: () => get("/iocs"),
  assets: () => get("/assets"),
  playbooks: () => get("/playbooks"),
  togglePlaybook: (id) => post(`/playbooks/${id}/toggle`),
  analysts: () => get("/analysts"),
  isolateAsset: (id) => post(`/assets/${id}/isolate`),
  runPlaybook: (id) => post(`/playbooks/${id}/run`),
  stats: () => get("/stats"),
  alerts: () => get("/alerts"),
  runAttackerDetection: () => post("/detection-agent/run"),
  attackerHistory: () => get("/detection-agent/history"),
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
  search: (query) => fetch(`${BASE}/search`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ query })
  }).then(r => {
    if (!r.ok) throw new Error(`POST /search failed: ${r.status}`);
    return r.json();
  }),
  setAlertStatus: (id, status) => patch(`/alerts/${id}`, { status })
};

export const detectionAgentApi = {
  health: () => get("/health"),
  readiness: async () => {
    const response = await fetch(`${BASE}/ready`);
    const payload = await response.json();
    return { ...payload, httpStatus: response.status };
  },
  agents: () => get("/detection/agents"),
  alerts: (synthetic = false) => get(`/detection/alerts?synthetic=${synthetic}`)
};

/**
 * Subscribes to the API's SSE stream (/api/stream) for live threat-feed
 * lines and alert-status updates. Falls back to "disconnected" if the
 * backend isn't running — the UI should degrade gracefully, not crash.
 */
export function useLiveFeed(onFeedLine, onAlertUpdate) {
  const [connected, setConnected] = useState(false);
  const sourceRef = useRef(null);

  useEffect(() => {
    const es = new EventSource(`${BASE}/stream`);
    sourceRef.current = es;

    es.addEventListener("hello", () => setConnected(true));
    es.addEventListener("feed", (e) => onFeedLine?.(JSON.parse(e.data)));
    es.addEventListener("alert-update", (e) => onAlertUpdate?.(JSON.parse(e.data)));
    es.onerror = () => setConnected(false);

    return () => es.close();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return { connected };
}
