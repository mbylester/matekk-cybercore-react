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
  iocs: () => get("/iocs"),
  assets: () => get("/assets"),
  playbooks: () => get("/playbooks"),
  togglePlaybook: (id) => post(`/playbooks/${id}/toggle`),
  analysts: () => get("/analysts"),
  isolateAsset: (id) => post(`/assets/${id}/isolate`),
  runPlaybook: (id) => post(`/playbooks/${id}/run`),
  stats: () => get("/stats"),
  alerts: () => get("/alerts"),
  cases: () => get("/cases"),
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
  alerts: (filters = {}) => {
    const query = new URLSearchParams();
    Object.entries(filters).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== "") {
        query.set(key, String(value));
      }
    });
    const suffix = query.toString();
    return get(`/detection/alerts${suffix ? `?${suffix}` : ""}`);
  }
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
