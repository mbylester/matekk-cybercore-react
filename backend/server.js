import express from "express";
import cors from "cors";
import {
  stats, alerts, weeklyVolume, csfFunctions,
  networkNodes, networkLinks, feedLines,
  mitre, iocs, assets, playbooks, analysts, geo, geoTarget, integrations
} from "./data/mock.js";
import {
  listCases, getCaseById, createCase, updateCase, addCaseNote,
  createCaseTask, updateCaseTask, deleteCaseTask, linkAlertToCase, unlinkAlertFromCase,
  addAttachment, getCaseAttachment, deleteCaseAttachment, getCaseDashboardStats
} from "./cases.js";
import multer from "multer";
import fs from "node:fs";
import { safeFileName, saveUploadedFile } from "./storage.js";
import { analyzeAlerts } from "./detection.js";
import { attackerHistory } from "./attackerHistory.js";
import { isIP } from "node:net";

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
const evidenceExtensions = new Set([".txt", ".log", ".csv", ".json", ".pdf", ".png", ".jpg", ".jpeg", ".pcap"]);
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024, files: 1 },
  fileFilter: (req, file, callback) => {
    const extension = file.originalname.toLowerCase().match(/\.[^.\\/]+$/)?.[0] || "";
    if (!evidenceExtensions.has(extension)) {
      callback(Object.assign(new Error("Unsupported evidence file type"), { status: 415 }));
      return;
    }
    callback(null, true);
  }
});
const isValidDateOnly = value => /^\d{4}-\d{2}-\d{2}$/.test(value)
  && !Number.isNaN(Date.parse(`${value}T00:00:00Z`))
  && new Date(`${value}T00:00:00Z`).toISOString().slice(0, 10) === value;

// ---- SSE client registry -----------------------------------------------
const clients = new Set();

function broadcast(event, data) {
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of clients) res.write(payload);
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
app.get("/api/detection-agent/history", (req, res) => res.json(attackerHistory.report()));
app.patch("/api/detection-agent/mitigations/:sourceIp", (req, res) => {
  const { sourceIp } = req.params;
  const { stepId, status } = req.body ?? {};
  const stepIds = new Set([
    "preserve-evidence", "confirm-scope", "secure-accounts", "limit-authentication",
    "inspect-web-logs", "patch-web-service", "investigate-endpoint", "review-egress",
    "review-lateral-access", "restrict-remote-services", "verify-scan-authorization",
    "reduce-exposure", "review-related-alerts", "revoke-sessions", "restore-accounts",
    "tune-auth-detections", "remove-web-persistence", "validate-web-service",
    "review-web-controls", "remove-endpoint-persistence", "restore-endpoint",
    "review-c2-detections", "remove-unauthorized-access", "restore-affected-hosts",
    "review-segmentation", "remediate-exposed-service", "validate-exposure",
    "review-asset-inventory", "contain-after-validation", "remove-confirmed-threat",
    "restore-validated-systems", "document-lessons"
  ]);
  if (!isIP(sourceIp)) return res.status(400).json({ error: "valid source IP required" });
  if (!attackerHistory.report().attacks.some(attack => attack.sourceIp === sourceIp)) {
    return res.status(404).json({ error: "attacker not found in detection history" });
  }
  if (!stepIds.has(stepId)) return res.status(400).json({ error: "invalid mitigation step" });
  if (!["not_started", "in_progress", "done"].includes(status)) {
    return res.status(400).json({ error: "invalid mitigation status" });
  }
  res.json(attackerHistory.setMitigation(sourceIp, stepId, status));
});
app.post("/api/detection-agent/approvals/:sourceIp", (req, res) => {
  const { sourceIp } = req.params;
  const body = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {};
  if (!isIP(sourceIp)) return res.status(400).json({ error: "valid source IP required" });
  if (!attackerHistory.report().attacks.some(attack => attack.sourceIp === sourceIp)) {
    return res.status(404).json({ error: "attacker not found in detection history" });
  }
  if (body.action !== "block_ip") return res.status(400).json({ error: "invalid approval action" });
  if (typeof body.reason !== "string" || !body.reason.trim()) {
    return res.status(400).json({ error: "approval reason is required" });
  }
  if (typeof body.requestedBy !== "string" || !body.requestedBy.trim()) {
    return res.status(400).json({ error: "requester name is required" });
  }
  try {
    res.status(201).json(attackerHistory.requestApproval(sourceIp, body));
  } catch (error) {
    if (error.message.includes("pending approval request")) {
      return res.status(409).json({ error: error.message });
    }
    throw error;
  }
});
app.patch("/api/detection-agent/approvals/:sourceIp/:approvalId", (req, res) => {
  const { sourceIp, approvalId } = req.params;
  const body = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {};
  if (!isIP(sourceIp)) return res.status(400).json({ error: "valid source IP required" });
  if (!["approved", "declined"].includes(body.decision)) {
    return res.status(400).json({ error: "decision must be approved or declined" });
  }
  if (typeof body.reviewedBy !== "string" || !body.reviewedBy.trim()) {
    return res.status(400).json({ error: "reviewer name is required" });
  }
  if (body.reviewNote !== undefined && typeof body.reviewNote !== "string") {
    return res.status(400).json({ error: "review note must be a string" });
  }
  try {
    res.json(attackerHistory.reviewApproval(sourceIp, approvalId, body));
  } catch (error) {
    if (error.message === "approval request not found") return res.status(404).json({ error: error.message });
    if (error.message.includes("already been reviewed") || error.message.includes("cannot review their own")) {
      return res.status(409).json({ error: error.message });
    }
    throw error;
  }
});
app.post("/api/detection-agent/run", (req, res) => {
  const result = analyzeAlerts(alerts);
  const history = attackerHistory.record(result.findings, result.runAt);
  broadcast("feed", {
    tag: "siem",
    level: result.severityCounts.critical || result.severityCounts.high ? "warn" : "",
    text: `Attacker Detection Agent scanned ${result.scannedAlerts} alerts and found ${result.detections} findings`,
    ts: result.runAt
  });
  res.json({ ...result, history });
});
app.get("/api/cases", (req, res) => res.json(listCases()));
app.get("/api/cases/:id", (req, res) => {
  const item = getCaseById(req.params.id);
  if (!item) return res.status(404).json({ error: "case not found" });
  res.json(item);
});
app.patch("/api/cases/:id", (req, res) => {
  const current = getCaseById(req.params.id);
  if (!current) return res.status(404).json({ error: "case not found" });
  const fields = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {};
  if (fields.status !== undefined && !["open", "investigating", "closed"].includes(fields.status)) {
    return res.status(400).json({ error: "invalid status" });
  }
  if (fields.severity !== undefined && !["low", "medium", "high", "critical"].includes(fields.severity)) {
    return res.status(400).json({ error: "invalid severity" });
  }
  for (const key of ["title", "owner", "summary"]) {
    if (fields[key] !== undefined && (typeof fields[key] !== "string" || !fields[key].trim())) {
      return res.status(400).json({ error: `invalid ${key}` });
    }
  }
  const item = updateCase(req.params.id, fields);
  if (current.status !== "closed" && item.status === "closed") stats.casesOpen -= 1;
  if (current.status === "closed" && item.status !== "closed") stats.casesOpen += 1;
  broadcast("feed", { tag: "iris", level: "", text: `Case ${req.params.id} updated by analyst`, ts: new Date().toISOString() });
  res.json(item);
});
app.post("/api/cases/:id/notes", (req, res) => {
  if (!getCaseById(req.params.id)) return res.status(404).json({ error: "case not found" });
  const body = typeof req.body?.body === "string" ? req.body.body.trim() : "";
  if (!body) return res.status(400).json({ error: "note body required" });
  const item = addCaseNote(req.params.id, { ...req.body, body });
  broadcast("feed", { tag: "iris", level: "", text: `New note added to case ${req.params.id}`, ts: new Date().toISOString() });
  res.json(item);
});
app.post("/api/cases/:id/tasks", (req, res) => {
  if (!getCaseById(req.params.id)) return res.status(404).json({ error: "case not found" });
  const title = typeof req.body?.title === "string" ? req.body.title.trim() : "";
  const assignee = typeof req.body?.assignee === "string" ? req.body.assignee.trim() : "";
  const dueDate = typeof req.body?.dueDate === "string" ? req.body.dueDate : "";
  if (!title) return res.status(400).json({ error: "task title required" });
  if (dueDate && !isValidDateOnly(dueDate)) {
    return res.status(400).json({ error: "invalid due date" });
  }
  const task = createCaseTask(req.params.id, { title, assignee, dueDate });
  broadcast("feed", { tag: "iris", level: "", text: `Task added to case ${req.params.id}`, ts: new Date().toISOString() });
  res.status(201).json(task);
});
app.patch("/api/cases/:id/tasks/:taskId", (req, res) => {
  const taskId = Number(req.params.taskId);
  if (!Number.isSafeInteger(taskId) || taskId < 1) return res.status(400).json({ error: "invalid task id" });
  if (!getCaseById(req.params.id)) return res.status(404).json({ error: "case not found" });
  const fields = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {};
  if (fields.completed !== undefined && typeof fields.completed !== "boolean") {
    return res.status(400).json({ error: "completed must be a boolean" });
  }
  if (fields.title !== undefined && (typeof fields.title !== "string" || !fields.title.trim())) {
    return res.status(400).json({ error: "invalid task title" });
  }
  if (fields.assignee !== undefined && typeof fields.assignee !== "string") {
    return res.status(400).json({ error: "invalid assignee" });
  }
  if (fields.dueDate !== undefined && (typeof fields.dueDate !== "string" || (fields.dueDate && !isValidDateOnly(fields.dueDate)))) {
    return res.status(400).json({ error: "invalid due date" });
  }
  const task = updateCaseTask(req.params.id, taskId, fields);
  if (!task) return res.status(404).json({ error: "task not found" });
  res.json(task);
});
app.delete("/api/cases/:id/tasks/:taskId", (req, res) => {
  const taskId = Number(req.params.taskId);
  if (!Number.isSafeInteger(taskId) || taskId < 1) return res.status(400).json({ error: "invalid task id" });
  if (!getCaseById(req.params.id)) return res.status(404).json({ error: "case not found" });
  if (!deleteCaseTask(req.params.id, taskId)) return res.status(404).json({ error: "task not found" });
  res.status(204).end();
});
app.post("/api/cases/:id/alerts/:alertId", (req, res) => {
  if (!getCaseById(req.params.id)) return res.status(404).json({ error: "case not found" });
  const alert = alerts.find(item => item.id === req.params.alertId);
  if (!alert) return res.status(404).json({ error: "alert not found" });
  res.json(linkAlertToCase(req.params.id, alert.id));
});
app.delete("/api/cases/:id/alerts/:alertId", (req, res) => {
  if (!getCaseById(req.params.id)) return res.status(404).json({ error: "case not found" });
  if (!unlinkAlertFromCase(req.params.id, req.params.alertId)) {
    return res.status(404).json({ error: "linked alert not found" });
  }
  res.status(204).end();
});
app.post("/api/cases/:id/attachments", (req, res, next) => {
  if (!getCaseById(req.params.id)) return res.status(404).json({ error: "case not found" });
  upload.single("file")(req, res, error => error ? next(error) : next());
}, (req, res) => {
  if (!req.file) return res.status(400).json({ error: "evidence file required" });
  const name = safeFileName(req.file.originalname);
  const saved = saveUploadedFile(name, req.file.buffer);
  try {
    const item = addAttachment(req.params.id, {
      name,
      path: saved.path,
      size: req.file.size,
      mime: req.file.mimetype || "application/octet-stream"
    });
    broadcast("feed", { tag: "iris", level: "", text: `Evidence uploaded to case ${req.params.id}`, ts: new Date().toISOString() });
    res.status(201).json(item);
  } catch (error) {
    fs.unlinkSync(saved.path);
    throw error;
  }
});
app.get("/api/cases/:id/attachments/:attachmentId", (req, res, next) => {
  const attachmentId = Number(req.params.attachmentId);
  if (!Number.isSafeInteger(attachmentId) || attachmentId < 1) {
    return res.status(400).json({ error: "invalid attachment id" });
  }
  const attachment = getCaseAttachment(req.params.id, attachmentId);
  if (!attachment) return res.status(404).json({ error: "attachment not found" });
  if (!fs.existsSync(attachment.path)) return res.status(404).json({ error: "attachment file not found" });
  res.set("X-Content-Type-Options", "nosniff");
  res.download(attachment.path, attachment.name, error => {
    if (error) next(error);
  });
});
app.delete("/api/cases/:id/attachments/:attachmentId", (req, res) => {
  const attachmentId = Number(req.params.attachmentId);
  if (!Number.isSafeInteger(attachmentId) || attachmentId < 1) {
    return res.status(400).json({ error: "invalid attachment id" });
  }
  if (!deleteCaseAttachment(req.params.id, attachmentId)) {
    return res.status(404).json({ error: "attachment not found" });
  }
  res.status(204).end();
});
app.get("/api/volume", (req, res) => res.json(weeklyVolume));
app.get("/api/csf", (req, res) => res.json(csfFunctions));
app.get("/api/network", (req, res) => res.json({ nodes: networkNodes, links: networkLinks }));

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
  a.status = req.body.status || a.status;
  broadcast("alert-update", a);
  res.json(a);
});


// ---- v0.4: MITRE / Threat Intel / EDR assets / SOAR playbooks / analysts ----
app.get("/api/mitre", (req, res) => res.json(mitre));
app.get("/api/iocs", (req, res) => res.json(iocs));
app.get("/api/assets", (req, res) => res.json(assets));
app.get("/api/playbooks", (req, res) => res.json(playbooks));
app.get("/api/analysts", (req, res) => res.json(analysts));

app.post("/api/playbooks/:id/toggle", (req, res) => {
  const p = playbooks.find(x => x.id === req.params.id);
  if (!p) return res.status(404).json({ error: "not found" });
  p.enabled = !p.enabled;
  broadcast("feed", { tag: "soar", level: p.enabled ? "" : "warn",
    text: `Playbook '${p.name}' ${p.enabled ? "enabled" : "disabled"}`, ts: new Date().toISOString() });
  res.json(p);
});

// EDR: isolate / restore a host
app.post("/api/assets/:id/isolate", (req, res) => {
  const a = assets.find(x => x.id === req.params.id);
  if (!a) return res.status(404).json({ error: "not found" });
  a.status = a.status === "isolated" ? "online" : "isolated";
  broadcast("feed", { tag: "edr", level: a.status === "isolated" ? "warn" : "",
    text: `Host ${a.hostname} ${a.status === "isolated" ? "ISOLATED from network" : "restored to network"}`, ts: new Date().toISOString() });
  res.json(a);
});

// SOAR: run a playbook (simulated)
app.post("/api/playbooks/:id/run", (req, res) => {
  const p = playbooks.find(x => x.id === req.params.id);
  if (!p) return res.status(404).json({ error: "not found" });
  p.runs += 1; p.lastRun = new Date().toISOString();
  broadcast("feed", { tag: "soar", level: "", text: `Playbook '${p.name}' executed (${p.steps.length} steps)`, ts: p.lastRun });
  res.json(p);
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
  broadcast("feed", { tag: "fw", level: blocked ? "warn" : "", text: `Firewall rule ${blocked ? "ADDED: block" : "REMOVED: unblock"} ${req.params.value}`, ts: new Date().toISOString() });
  res.json({ value: req.params.value, blocked });
});

app.post("/api/cases", (req, res) => {
  const title = typeof req.body?.title === "string" ? req.body.title.trim() : "";
  const severity = req.body?.severity ?? "medium";
  const owner = typeof req.body?.owner === "string" ? req.body.owner.trim() : "Tier 1 Analyst";
  const summary = typeof req.body?.summary === "string" ? req.body.summary.trim() : title;
  if (!title) return res.status(400).json({ error: "title required" });
  if (!["low", "medium", "high", "critical"].includes(severity)) {
    return res.status(400).json({ error: "invalid severity" });
  }
  if (!owner || !summary) return res.status(400).json({ error: "owner and summary are required" });
  const c = createCase({ title, severity, owner, summary });
  stats.casesOpen += 1;
  stats.casesTotal += 1;
  broadcast("feed", { tag: "iris", level: "", text: `Case ${c.id} created: ${title}`, ts: new Date().toISOString() });
  res.status(201).json(c);
});

// ---- v0.6: geo map, dashboard overview, integrations ----
app.get("/api/geo", (req, res) => res.json({ target: geoTarget, origins: geo }));

// deterministic pseudo-random so the heatmap is stable between reloads
const rnd = n => { const x = Math.sin(n * 9301 + 49297) * 233280; return x - Math.floor(x); };

app.get("/api/overview", (req, res) => {
  const caseManagement = getCaseDashboardStats();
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
    topAttackers, topTargets, bySource, killChain, heatmap, caseManagement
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

app.use((error, req, res, next) => {
  if (error instanceof multer.MulterError) {
    const status = error.code === "LIMIT_FILE_SIZE" ? 413 : 400;
    return res.status(status).json({ error: error.code === "LIMIT_FILE_SIZE" ? "evidence file exceeds 10 MB" : error.message });
  }
  if (error.status === 415) return res.status(415).json({ error: error.message });
  if (res.headersSent) return next(error);
  console.error("Request failed:", error);
  res.status(500).json({ error: "internal server error" });
});

app.listen(PORT, () => {
  console.log(`MATEKK CYBERCORE API listening on http://localhost:${PORT}`);
});
