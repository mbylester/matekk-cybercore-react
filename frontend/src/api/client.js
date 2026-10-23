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
  createCase: body => post("/cases", body),
  updateCase: (id, body) => patch(`/cases/${encodeURIComponent(id)}`, body),
  audit: () => get("/audit"),
  mitre: () => get("/mitre"),
  iocs: () => get("/iocs"),
  assets: () => get("/assets"),
  playbooks: () => get("/playbooks"),
  playbookRuns: () => get("/playbook-runs"),
  analysts: () => get("/analysts"),
  isolateAsset: (id) => post(`/assets/${id}/isolate`),
  runPlaybook: (id, runId, steps) => post(`/playbooks/${encodeURIComponent(id)}/run`, { runId, steps }),
  stats: () => get("/stats"),
  alerts: () => get("/alerts"),
  collectorStatus: () => get("/monitor"),
  cases: () => get("/cases"),
  volume: () => get("/volume"),
  csf: () => get("/csf"),
  network: () => get("/network"),
  search: query => post("/search", { query }),
  updateAlert: (id, changes) => patch(`/alerts/${encodeURIComponent(id)}`, changes),
  setAlertStatus: (id, status) => patch(`/alerts/${encodeURIComponent(id)}`, { status })
};

/**
 * Subscribes to the backend's SSE stream (/api/stream) for live threat-feed
 * lines and alert-status updates. Falls back to "disconnected" if the
 * backend isn't running — the UI should degrade gracefully, not crash.
 */
export function useLiveFeed(onFeedLine, onAlertUpdate) {
  const [connected, setConnected] = useState(false);
  const sourceRef = useRef(null);
  const callbacksRef = useRef({ onFeedLine, onAlertUpdate });

  useEffect(() => {
    callbacksRef.current = { onFeedLine, onAlertUpdate };
  }, [onFeedLine, onAlertUpdate]);

  useEffect(() => {
    const es = new EventSource(`${BASE}/stream`);
    sourceRef.current = es;

    es.addEventListener("hello", () => setConnected(true));
    es.addEventListener("feed", (e) => callbacksRef.current.onFeedLine?.(JSON.parse(e.data)));
    es.addEventListener("alert-update", (e) => callbacksRef.current.onAlertUpdate?.(JSON.parse(e.data)));
    es.onerror = () => setConnected(false);

    return () => es.close();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return { connected };
}
