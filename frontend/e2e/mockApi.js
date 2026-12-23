// A small stand-in for the CyberCore API. Every host, address and name is made up.
import http from "node:http";

const minutesAgo = minutes => new Date(Date.now() - minutes * 60000).toISOString();

const alertRow = (id, level, fields) => ({
  id,
  agent_id: "agent-demo-1",
  hostname: "demo-ws-01",
  rule_id: 1001,
  level,
  status: "new",
  occurrence_count: 1,
  ts: minutesAgo(id === 503 ? 4 : 600 - id),
  first_seen: minutesAgo(700 - id),
  last_seen: minutesAgo(id === 503 ? 4 : 600 - id),
  confidence: "medium",
  synthetic: false,
  case_id: null,
  target_ip: "192.0.2.10",
  ...fields
});

function initialState() {
  return {
    alerts: [
      alertRow(503, 13, { description: "Repeated failed sign-ins, then a success", attack_type: "Brute force", source_ip: "203.0.113.45", rule_id: 1100, mitre_technique: "T1110", occurrence_count: 12 }),
      alertRow(502, 10, { description: "Encoded PowerShell command", attack_type: "Command execution", hostname: "demo-srv-02", mitre_technique: "T1059.001", rule_id: 4104 }),
      alertRow(501, 6, { description: "Connection to an uncommon port", attack_type: "Network scan", source_ip: "198.51.100.7", rule_id: 5210 })
    ],
    alertHistory: {},
    cases: [
      { id: "CASE-101", title: "Review sign-ins on demo-ws-01", summary: "Made-up case for tests.", owner: "Tier 1 Analyst", severity: "critical", status: "open", opened: "1h ago", openedAt: minutesAgo(60), alerts: [], evidence: [], notes: [], recoveryChecklist: [] },
      { id: "CASE-102", title: "Check PowerShell use on demo-srv-02", summary: "Made-up case for tests.", owner: "Tier 2 Analyst", severity: "medium", status: "investigating", opened: "3h ago", openedAt: minutesAgo(180), alerts: [], evidence: [], notes: [], recoveryChecklist: [] }
    ]
  };
}

const rule = (rule_id, title, severity, status, enabled, platform = "windows") => ({
  rule_id, title, severity, status, enabled, platform,
  source: rule_id === 9301 ? "threat-intel" : rule_id === 1100 ? "correlation" : "sigma",
  default_enabled: enabled, overridden: false, tuning: {}, tuning_fields: ["allowlist"], environment: "dev", metadata: {}
});

const RULES = [
  rule(1001, "Failed SSH sign-in", "medium", "stable", true, "linux"),
  rule(1100, "SSH brute force", "high", "stable", true, "linux"),
  rule(4104, "Encoded PowerShell command", "critical", "testing", true),
  rule(5210, "Port scan from one source", "medium", "experimental", true, null),
  rule(6024, "New service installed", "high", "experimental", false),
  rule(7001, "Old registry run key check", "low", "deprecated", false),
  rule(9301, "Local threat-intelligence indicator match", "varies", "stable", true, null)
];

const OPERATIONS = {
  generated_at: new Date().toISOString(),
  window_days: 30,
  alerts: { total: 3, counts_by_severity: { critical: 1, high: 1, medium: 1, low: 0 } },
  rules: { enabled: 5, zero_hit_window: [], zero_hit_window_days: 30, top_noisy: [] },
  sources: { sources: [] },
  evaluation: {},
  feedback: {},
  runtime: { events_per_second: 4, state: {} },
  coverage: { summary: { claimed_covered: 2, attack_validated: 1 } }
};

let state = initialState();

const routes = [
  ["GET", /^\/api\/ready$/, () => ({ ready: true, database_available: true, queue: { redis_available: true, worker_alive: true } })],
  ["POST", /^\/reset$/, () => { state = initialState(); return {}; }],
  ["GET", /^\/health$/, () => ({ status: "ok", simulation: { enabled: false } })],
  ["GET", /^\/detection\/agents$/, () => [
    { agent_id: "agent-demo-1", hostname: "demo-ws-01", status: "active", last_seen: minutesAgo(1) },
    { agent_id: "agent-demo-2", hostname: "demo-srv-02", status: "disconnected", last_seen: minutesAgo(90) }
  ]],
  ["GET", /^\/detection\/alerts$/, () => state.alerts],
  ["GET", /^\/detection\/alerts\/(\d+)\/feedback$/, () => null],
  ["GET", /^\/detection\/alerts\/(\d+)$/, id => state.alerts.find(alert => alert.id === Number(id))],
  ["GET", /^\/alerts\/(\d+)\/history$/, id => state.alertHistory[id] || []],
  ["PATCH", /^\/alerts\/(\d+)$/, (id, body) => {
    const alert = state.alerts.find(item => item.id === Number(id));
    const history = state.alertHistory[id] ||= [];
    history.unshift({ id: history.length + 1, action: "status_changed", details: { from: alert.status, to: body.status }, actorUsername: "test-analyst", createdAt: new Date().toISOString() });
    alert.status = body.status;
    return alert;
  }],
  ["GET", /^\/cases$/, () => state.cases],
  ["GET", /^\/cases\/assignees$/, () => ({ users: [], teams: ["Tier 1 Analyst", "Tier 2 Analyst"] })],
  ["GET", /^\/cases\/[^/]+\/evidence-files$/, () => ({ files: [] })],
  ["GET", /^\/case-sla\/policy$/, () => ({ caseTargetHours: { critical: 1, high: 4, medium: 24, low: 72 }, caseDueSoonHours: 1, taskDueSoonHours: 24 })],
  ["GET", /^\/case-tasks$/, () => ({ items: [], total: 0, summary: { total: 0, open: 0, mine: 0, team: 0, dueSoon: 0, overdue: 0 } })],
  ["GET", /^\/detection\/case-actions$/, () => ({ items: [], total: 0 })],
  ["GET", /^\/detection\/case-action-effectiveness$/, () => ({ completed_actions: 0, active_actions: 0, overdue_actions: 0, mean_completion_seconds: null, paired_actions: 0, repeat_incident_references: 0, recent_completed_actions: [], interpretation_note: "Made-up data." })],
  ["GET", /^\/detection\/case-action-effectiveness\/presets$/, () => ({ presets: [], teamGroups: [], canManageShared: false })],
  ["GET", /^\/network-inventory$/, () => ({ available: false, devices: [] })],
  ["GET", /^\/overview$/, () => ({
    topAttackers: [{ ip: "203.0.113.45", count: 1 }, { ip: "198.51.100.7", count: 1 }],
    topTargets: [{ hostname: "demo-ws-01", ip: "192.0.2.10", count: 2 }],
    bySource: [{ name: "Detection engine", value: 3 }]
  })],
  ["GET", /^\/detection\/coverage$/, () => ({ summary: { covered: 0 }, techniques: [] })],
  ["GET", /^\/detection\/operations$/, () => OPERATIONS],
  ["GET", /^\/detection\/rules\/state$/, () => RULES],
  ["GET", /^\/collector\/status$/, () => ({ state: "online", mode: "live", lastUpdate: new Date().toISOString() })]
];

function openStream(response) {
  response.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" });
  response.write("event: hello\ndata: {}\n\n");
  const heartbeat = setInterval(() => response.write(": keep-alive\n\n"), 5000);
  response.on("close", () => clearInterval(heartbeat));
}

http.createServer(async (request, response) => {
  const path = new URL(request.url, "http://mock").pathname.replace(/^\/api\/v1/, "");
  if (path === "/stream") return openStream(response);
  let raw = "";
  for await (const chunk of request) raw += chunk;
  const match = routes.find(([method, pattern]) => method === request.method && pattern.test(path));
  // Panels that these tests don't look at get an empty list.
  const payload = match ? match[2](match[1].exec(path)[1], raw ? JSON.parse(raw) : {}) : [];
  response.writeHead(200, { "Content-Type": "application/json" });
  response.end(JSON.stringify(payload));
}).listen(Number(process.argv[2]) || 8765, "127.0.0.1");
