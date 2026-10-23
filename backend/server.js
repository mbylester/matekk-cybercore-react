import express from "express";
import cors from "cors";
import {
  stats, alerts, cases, weeklyVolume, csfFunctions,
  networkNodes, networkLinks, feedLines,
  mitre, iocs, assets, playbooks, analysts, geo, geoTarget, integrations
} from "./data/mock.js";

// ---------------------------------------------------------------------------
// MATEKK CYBERCORE API — reference implementation.
//
// Right now every route reads/writes the in-memory arrays in ./data/mock.js.
// That's the seam to swap in the real stack from the spec:
//   - alerts/cases  -> PostgreSQL (pg / Prisma / Drizzle) as source of truth
//   - search/correlation -> OpenSearch or Elasticsearch index, synced from PG
//   - live feed     -> Redis pub/sub channel, fanned out to clients below
//   - file exports  -> S3 / MinIO signed URLs
// The route shapes and the SSE contract are designed to stay the same when
// you make that swap — only the function bodies change.
// ---------------------------------------------------------------------------

const PORT = process.env.PORT || 4000;
const app = express();
app.use(cors());
app.use(express.json());
app.use((req, res, next) => {
  res.set("X-Data-Source", "demo");
  next();
});

// ---- SSE client registry -----------------------------------------------
const clients = new Set();
const auditEvents = [];
const playbookRuns = [];

function broadcast(event, data) {
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of clients) res.write(payload);
}

function recordAudit(action, details = {}) {
  const event = { id: `AUD-${Date.now()}-${auditEvents.length}`, action, details, time: new Date().toISOString(), source: "demo" };
  auditEvents.unshift(event);
  if (auditEvents.length > 250) auditEvents.length = 250;
  broadcast("audit", event);
  return event;
}

app.get("/api/stream", (req, res) => {
  res.set({
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-cache",
    Connection: "keep-alive"
  });
  res.flushHeaders();
  res.write(`event: hello\ndata: ${JSON.stringify({ msg: "connected" })}\n\n`);

  clients.add(res);
  req.on("close", () => clients.delete(res));
});

// Simulated Redis-subscriber tick — in production this callback is what
// fires when a message lands on the `threat-feed` pub/sub channel.
let feedIndex = 0;
setInterval(() => {
  const line = feedLines[feedIndex % feedLines.length];
  feedIndex++;
  broadcast("feed", { ...line, ts: new Date().toISOString() });
}, 2200);

// ---- REST: read models ---------------------------------------------------
app.get("/api/stats", (req, res) => res.json(stats));
app.get("/api/alerts", (req, res) => res.json(alerts));
app.get("/api/cases", (req, res) => res.json(cases));
app.get("/api/volume", (req, res) => res.json(weeklyVolume));
app.get("/api/csf", (req, res) => res.json(csfFunctions));
app.get("/api/network", (req, res) => res.json({ nodes: networkNodes, links: networkLinks }));
app.get("/api/audit", (req, res) => res.json(auditEvents));

// ---- REST: SIEM search stub ----------------------------------------------
// Swap this for a real OpenSearch/Elasticsearch query against your
// Splunk-forwarded or Beats-shipped index.
app.post("/api/search", (req, res) => {
  const { query } = req.body;
  res.json({
    query,
    tookMs: 42,
    results: [
      { src_ip: "172.16.22.7", count: 18 },
      { src_ip: "172.16.22.6", count: 42 },
      { src_ip: "172.16.22.5", count: 25 },
      { src_ip: "172.16.22.13", count: 15 }
    ]
  });
});

// ---- REST: mutate alert status --------------------------------------------
app.patch("/api/alerts/:id", (req, res) => {
  const a = alerts.find(x => x.id === req.params.id);
  if (!a) return res.status(404).json({ error: "not found" });
  const allowed = ["status", "assignee", "closeReason", "notes", "checklist"];
  const changes = Object.fromEntries(Object.entries(req.body || {}).filter(([key]) => allowed.includes(key)));
  if (!Object.keys(changes).length) return res.status(400).json({ error: "no supported alert fields provided" });
  if (changes.status !== undefined && typeof changes.status !== "string") return res.status(400).json({ error: "status must be a string" });
  if (changes.status !== undefined) changes.status = changes.status.toLowerCase();
  if (changes.status && !["new", "investigating", "closed"].includes(changes.status)) {
    return res.status(400).json({ error: "invalid alert status" });
  }
  if (changes.assignee !== undefined && (typeof changes.assignee !== "string" || !changes.assignee.trim())) return res.status(400).json({ error: "assignee must be a non-empty string" });
  if (changes.closeReason !== undefined && typeof changes.closeReason !== "string") return res.status(400).json({ error: "closeReason must be a string" });
  if (changes.status === "closed" && !String(changes.closeReason ?? a.closeReason ?? "").trim()) return res.status(400).json({ error: "closeReason is required to close an alert" });
  if (changes.notes !== undefined && typeof changes.notes !== "string") return res.status(400).json({ error: "notes must be a string" });
  if (changes.checklist !== undefined && (typeof changes.checklist !== "object" || changes.checklist === null || Array.isArray(changes.checklist) || Object.values(changes.checklist).some(value => typeof value !== "boolean"))) {
    return res.status(400).json({ error: "checklist must be an object" });
  }
  const previousStatus = a.status;
  Object.assign(a, changes);
  a.updatedAt = new Date().toISOString();
  a.timeline = [...(a.timeline || []), { time: a.updatedAt, text: Object.keys(changes).map(key => `Alert ${key} updated`).join(", ") }];
  if (Object.keys(changes).length) recordAudit("alert.updated", {
    alertId: a.id,
    fields: Object.keys(changes),
    ...(changes.status && previousStatus !== changes.status ? { previousStatus, status: changes.status } : {})
  });
  broadcast("alert-update", a);
  res.json(a);
});


// ---- v0.4: MITRE / Threat Intel / EDR assets / SOAR playbooks / analysts ----
app.get("/api/mitre", (req, res) => res.json(mitre));
app.get("/api/iocs", (req, res) => res.json(iocs));
app.get("/api/assets", (req, res) => res.json(assets));
app.get("/api/playbooks", (req, res) => res.json(playbooks));
app.get("/api/playbook-runs", (req, res) => res.json(playbookRuns));
app.get("/api/analysts", (req, res) => res.json(analysts));

// EDR: isolate / restore a host
app.post("/api/assets/:id/isolate", (req, res) => {
  const a = assets.find(x => x.id === req.params.id);
  if (!a) return res.status(404).json({ error: "not found" });
  if (a.status === "offline") return res.status(409).json({ error: "cannot isolate an offline asset" });
  a.status = a.status === "isolated" ? "online" : "isolated";
  recordAudit(a.status === "isolated" ? "asset.isolated" : "asset.restored", { assetId: a.id, hostname: a.hostname, ip: a.ip });
  broadcast("feed", { tag: "edr", level: a.status === "isolated" ? "warn" : "",
    text: `Host ${a.hostname} ${a.status === "isolated" ? "ISOLATED from network" : "restored to network"}`, ts: new Date().toISOString() });
  res.json(a);
});

// SOAR: run a playbook (simulated)
app.post("/api/playbooks/:id/run", (req, res) => {
  const p = playbooks.find(x => x.id === req.params.id);
  if (!p) return res.status(404).json({ error: "not found" });
  if (!p.enabled) return res.status(409).json({ error: "playbook disabled" });
  const runId = String(req.body?.runId || "");
  if (!runId) return res.status(400).json({ error: "runId required" });
  const previousRun = playbookRuns.find(run => run.runId === runId && run.playbookId === p.id);
  if (previousRun) return res.json({ playbook: p, run: previousRun });
  const steps = req.body?.steps;
  if (!Array.isArray(steps) || steps.length !== p.steps.length || steps.some((step, index) =>
    step.name !== p.steps[index] || step.status !== "simulated" || !step.startedAt || !step.endedAt
  )) return res.status(400).json({ error: "run steps do not match the simulated playbook steps" });
  const startedAt = steps[0]?.startedAt || new Date().toISOString();
  p.runs += 1; p.lastRun = new Date().toISOString();
  const run = { runId, playbookId: p.id, name: p.name, startedAt, endedAt: p.lastRun, status: "simulated", source: "demo", steps };
  playbookRuns.unshift(run);
  if (playbookRuns.length > 100) playbookRuns.length = 100;
  recordAudit("playbook.run", { playbookId: p.id, name: p.name, result: "simulated" });
  broadcast("feed", { tag: "soar", level: "", text: `Playbook '${p.name}' executed (${p.steps.length} steps)`, ts: p.lastRun });
  res.json({ playbook: p, run });
});

// ---- v0.5: Entity 360, blocklist, case creation ----
const blocklist = new Set();

app.get("/api/entity/:value", (req, res) => {
  const v = req.params.value.toLowerCase();
  const ioc = iocs.find(i => i.value.toLowerCase() === v) || null;
  const asset = assets.find(a => a.hostname.toLowerCase() === v || a.ip === v) || null;
  const keys = [v, asset?.ip, asset?.hostname?.toLowerCase()].filter(Boolean);
  const related = alerts.filter(a => keys.includes(a.attacker?.toLowerCase()) || keys.includes(a.target?.toLowerCase()));
  const risk = Math.min(100, Math.max(ioc?.score ?? 0, asset?.risk ?? 0, related.length * 18));
  res.json({ value: req.params.value, ioc, asset, alerts: related, risk, blocked: blocklist.has(v) });
});

app.post("/api/block/:value", (req, res) => {
  const v = req.params.value.toLowerCase();
  const blocked = !blocklist.has(v);
  blocked ? blocklist.add(v) : blocklist.delete(v);
  recordAudit(blocked ? "indicator.blocked" : "indicator.unblocked", { indicator: req.params.value, result: "simulated" });
  broadcast("feed", { tag: "fw", level: blocked ? "warn" : "", text: `Firewall rule ${blocked ? "ADDED: block" : "REMOVED: unblock"} ${req.params.value}`, ts: new Date().toISOString() });
  res.json({ value: req.params.value, blocked });
});

app.post("/api/cases", (req, res) => {
  const { title, severity = "medium", alertIds = [], evidence = null } = req.body || {};
  if (!title) return res.status(400).json({ error: "title required" });
  if (!["critical", "high", "medium", "low"].includes(String(severity).toLowerCase())) return res.status(400).json({ error: "invalid severity" });
  if (!Array.isArray(alertIds) || alertIds.some(id => !alerts.some(alert => String(alert.id) === String(id)))) {
    return res.status(400).json({ error: "alertIds must reference existing alerts" });
  }
  const normalizedAlertIds = alertIds.map(String);
  if (normalizedAlertIds.length) {
    const existing = cases.find(item => (item.alertIds || []).some(id => normalizedAlertIds.includes(String(id))));
    if (existing) return res.json(existing);
  }
  const now = new Date().toISOString();
  const n = Math.max(...cases.map(c => parseInt(c.id.slice(2), 10))) + 1;
  const c = {
    id: `C-${String(n).padStart(3, "0")}`, title, owner: "Tier 1 Analyst", status: "open",
    severity: String(severity).toLowerCase(), opened: now.slice(0, 10), alertIds: normalizedAlertIds,
    evidence, notes: "", timeline: [{ time: now, text: normalizedAlertIds.length ? `Case created from alert #${normalizedAlertIds[0]}` : "Case created" }]
  };
  cases.unshift(c);
  if (stats) { stats.casesOpen = (stats.casesOpen ?? 0) + 1; stats.casesTotal = (stats.casesTotal ?? 0) + 1; }
  recordAudit("case.created", { caseId: c.id, alertIds: c.alertIds, title: c.title });
  broadcast("feed", { tag: "iris", level: "", text: `Case ${c.id} created: ${title}`, ts: new Date().toISOString() });
  res.status(201).json(c);
});

app.patch("/api/cases/:id", (req, res) => {
  const item = cases.find(entry => entry.id === req.params.id);
  if (!item) return res.status(404).json({ error: "case not found" });
  const allowed = ["owner", "status", "notes"];
  const changes = Object.fromEntries(Object.entries(req.body || {}).filter(([key]) => allowed.includes(key)));
  if (!Object.keys(changes).length) return res.status(400).json({ error: "no supported case fields provided" });
  if (changes.status !== undefined && typeof changes.status !== "string") return res.status(400).json({ error: "status must be a string" });
  if (changes.status !== undefined) changes.status = changes.status.toLowerCase();
  if (changes.status && !["open", "closed"].includes(changes.status)) {
    return res.status(400).json({ error: "status must be open or closed" });
  }
  if (changes.owner !== undefined && (typeof changes.owner !== "string" || !changes.owner.trim())) return res.status(400).json({ error: "owner must be a non-empty string" });
  if (changes.notes !== undefined && typeof changes.notes !== "string") return res.status(400).json({ error: "notes must be a string" });
  const now = new Date().toISOString();
  const previousStatus = item.status;
  Object.assign(item, changes);
  item.timeline = [...(item.timeline || []), {
    time: now,
    text: Object.keys(changes).map(key => `Case ${key} updated`).join(", ")
  }];
  if (changes.status && previousStatus !== changes.status && stats) {
    const delta = changes.status === "closed" ? -1 : 1;
    stats.casesOpen = Math.max(0, (stats.casesOpen ?? 0) + delta);
  }
  recordAudit("case.updated", { caseId: item.id, changes: Object.keys(changes) });
  res.json(item);
});

// ---- v0.6: geo map, dashboard overview, integrations ----
app.get("/api/geo", (req, res) => res.json({ target: geoTarget, origins: geo }));

// deterministic pseudo-random so the heatmap is stable between reloads
const rnd = n => { const x = Math.sin(n * 9301 + 49297) * 233280; return x - Math.floor(x); };

app.get("/api/overview", (req, res) => {
  const countBy = (arr, f) => Object.entries(arr.reduce((m, x) => { const k = f(x); if (k) m[k] = (m[k] || 0) + 1; return m; }, {})).sort((a, b) => b[1] - a[1]);
  const geoByIp = Object.fromEntries(geo.map(g => [g.topIp, g]));
  const topAttackers = countBy(alerts, a => a.attacker).slice(0, 5).map(([ip, n]) => ({
    ip, count: n, country: geoByIp[ip]?.country ?? "Internal / Unknown", type: geoByIp[ip]?.type ?? "Reconnaissance",
    reputation: iocs.find(i => i.value === ip)?.score ?? null, blocked: false
  }));
  const topTargets = countBy(alerts, a => (a.target && a.target !== "N/A" ? a.target : null)).slice(0, 5).map(([ip, n]) => {
    const a = assets.find(x => x.ip === ip);
    return { ip, count: n, hostname: a?.hostname ?? ip, risk: a?.risk ?? 40 };
  });
  const bySource = countBy(alerts, a => a.source).map(([name, value]) => ({ name, value }));
  const tc = t => mitre.filter(m => t.includes(m.tactic)).reduce((s, m) => s + m.techniques.reduce((x, y) => x + y.count, 0), 0);
  const killChain = [
    { stage: "Reconnaissance", count: tc(["Reconnaissance", "Discovery"]) },
    { stage: "Initial Access", count: tc(["Initial Access"]) },
    { stage: "Execution", count: tc(["Execution"]) },
    { stage: "Persistence & PrivEsc", count: tc(["Persistence", "Privilege Esc.", "Defense Evasion"]) },
    { stage: "Credential Access", count: tc(["Credential Access"]) },
    { stage: "Lateral Movement", count: tc(["Lateral Movement"]) },
    { stage: "C2 & Exfiltration", count: tc(["Command & Control", "Exfiltration"]) },
    { stage: "Impact", count: tc(["Impact"]) }
  ];
  const heatmap = Array.from({ length: 7 }, (_, d) => Array.from({ length: 24 }, (_, h) => {
    const base = h >= 8 && h <= 18 ? 4 : 1.2;
    return Math.round(base * (0.4 + rnd(d * 24 + h) * 1.6) + (d === 4 && h >= 2 && h <= 4 ? 9 : 0));
  }));
  const unacked = alerts.filter(a => a.status === "new" && (a.severity === "critical" || a.severity === "high")).length;
  res.json({
    posture: { level: stats.threatLevel >= 80 ? "CRITICAL" : stats.threatLevel >= 50 ? "ELEVATED" : "GUARDED", score: stats.threatLevel, unackedCritical: unacked,
      isolated: assets.filter(a => a.status === "isolated").length, playbookRunsToday: playbooks.reduce((s, p) => s + (p.id === "PB-05" ? 0 : 1), 0) + 9 },
    trends: {
      casesOpen: { delta: -8, good: "down", spark: [9, 11, 10, 13, 14, 12, 12] },
      alertsAssigned: { delta: 14, good: "down", spark: [4, 6, 5, 9, 11, 7, 8] },
      mttd: { delta: -12, good: "down", spark: [19, 18, 17, 17, 16, 15, 14] },
      mttr: { delta: -6, good: "down", spark: [64, 61, 60, 58, 57, 55, 52] }
    },
    mini: {
      blockedToday: 1284 + blocklist.size, assetsAtRisk: assets.filter(a => a.risk >= 75).length, iocMatches: iocs.filter(i => i.verdict === "malicious").length,
      autoResolvedPct: 68, slaBreaches: 2, uniqueAttackers: geo.length * 14
    },
    topAttackers, topTargets, bySource, killChain, heatmap
  });
});

app.get("/api/integrations", (req, res) => res.json(integrations));
app.post("/api/integrations/:id/test", (req, res) => {
  const i = integrations.find(x => x.id === req.params.id);
  if (!i) return res.status(404).json({ error: "not found" });
  if (!i.enabled) return res.status(409).json({ error: "integration disabled" });
  i.latencyMs = Math.round(40 + Math.random() * 180);
  i.status = i.latencyMs > 300 ? "degraded" : "connected";
  i.lastSync = new Date().toISOString();
  res.json(i);
});
app.post("/api/integrations/:id/toggle", (req, res) => {
  const i = integrations.find(x => x.id === req.params.id);
  if (!i) return res.status(404).json({ error: "not found" });
  i.enabled = !i.enabled;
  i.status = i.enabled ? "connected" : "disconnected";
  if (i.enabled) { i.latencyMs = 90; i.lastSync = new Date().toISOString(); }
  res.json(i);
});

const server = app.listen(PORT, () => {
  console.log(`MATEKK CYBERCORE API listening on http://localhost:${server.address().port}`);
});
