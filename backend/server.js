import express from "express";
import cors from "cors";
import {
  stats, alerts, weeklyVolume, csfFunctions,
  networkNodes, networkLinks, feedLines,
  mitre, iocs, assets, playbooks, analysts
} from "./data/mock.js";
import { listCases, getCaseById, updateCase, addCaseNote } from "./cases.js";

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
app.get("/api/cases", (req, res) => res.json(listCases()));
app.get("/api/cases/:id", (req, res) => {
  const item = getCaseById(req.params.id);
  if (!item) return res.status(404).json({ error: "case not found" });
  res.json(item);
});
app.patch("/api/cases/:id", (req, res) => {
  const item = updateCase(req.params.id, req.body || {});
  if (!item) return res.status(404).json({ error: "case not found" });
  broadcast("feed", { tag: "iris", level: "", text: `Case ${req.params.id} updated by analyst`, ts: new Date().toISOString() });
  res.json(item);
});
app.post("/api/cases/:id/notes", (req, res) => {
  const item = addCaseNote(req.params.id, req.body || {});
  if (!item) return res.status(404).json({ error: "case not found" });
  broadcast("feed", { tag: "iris", level: "", text: `New note added to case ${req.params.id}`, ts: new Date().toISOString() });
  res.json(item);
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

app.listen(PORT, () => {
  console.log(`MATEKK CYBERCORE API listening on http://localhost:${PORT}`);
});
