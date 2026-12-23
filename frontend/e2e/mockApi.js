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
      alertRow(501, 6, { description: "Connection to an uncommon port", attack_type: "Network scan", source_ip: "198.51.100.7", rule_id: 5210 }),
      // Long values, to check that nothing is cut off.
      alertRow(128500, 13, { ts: minutesAgo(130), last_seen: minutesAgo(130), status: "investigating", description: "New service installed on a domain controller", attack_type: "Persistence", hostname: "demo-domain-controller-01.lab.example", source_ip: "203.0.113.145", target_ip: "192.0.2.110", mitre_technique: "T1543.003", rule_id: 6024 }),
      alertRow(128499, 9, { ts: minutesAgo(140), last_seen: minutesAgo(140), status: "acknowledged", description: "Port scan from one source", attack_type: "Network scan", hostname: "demo-srv-02", source_ip: "198.51.100.107", target_ip: "192.0.2.120", rule_id: 5210 }),
      alertRow(128498, 3, { ts: minutesAgo(150), last_seen: minutesAgo(150), status: "closed", description: "Failed SSH sign-in", attack_type: "Failed sign-in", hostname: "demo-ws-01", rule_id: 1001 })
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
  sources: {
    sampled_events: 1200, total_events: 1200, sample_truncated: false, note: "Based on the last 24 hours.",
    min_field_completeness: 0.9, min_field_sample_count: 20,
    sources: [{
      source_id: "windows-security", label: "Windows security log", status: "healthy",
      events_sampled_24h: 1200, events_last_hour_sampled: 40, hosts_sampled_24h: 2, last_seen_age_seconds: 30,
      last_seen: new Date().toISOString(), ingestion_delay_recent_p95_ms: 900, ingestion_delay_p50_ms: 300, ingestion_delay_p95_ms: 950,
      clock_skew_events_sampled: 0, required_fields: ["hostname"], field_completeness_sampled: { hostname: 1 }
    }]
  },
  evaluation: {},
  feedback: {},
  runtime: { events_per_second: 4, state: {} },
  coverage: { summary: { claimed_covered: 21, attack_validated: 1 } }
};

const technique = (id, name, coverage_state, mapped_rule_ids) => ({
  id, name, coverage_state, mapped_rule_ids,
  tactic: "execution", tactics: ["execution"], is_subtechnique: id.includes("."), parent_id: id.includes(".") ? id.split(".")[0] : null,
  platforms: ["Windows"], partial_reasons: coverage_state === "partial" ? ["all_mapped_rules_disabled"] : [],
  direct_rule_ids: mapped_rule_ids, rollup_rule_ids: [], suppressed_rule_ids: [], suppressed_rule_count: 0, subtechnique_summary: null,
  enabled_rule_ids: coverage_state === "covered" ? mapped_rule_ids : [], enabled_rule_count: coverage_state === "covered" ? mapped_rule_ids.length : 0,
  disabled_rule_ids: coverage_state === "partial" ? mapped_rule_ids : [], disabled_rule_count: coverage_state === "partial" ? mapped_rule_ids.length : 0
});

// The server runs in "test" here, so a page that assumes "dev" shows up.
const coverageMatrix = environment => ({
  attack_version: "14", attack_release: "14.1", mode: "live", cache_ttl_seconds: 60,
  filters: { sources: ["sigma", "correlation", "threat-intel"], environment, include_subtechniques: true },
  summary: { total_techniques: 40, total_rules: 7, covered: 3, partial: 2, none: 35, mapped_rule_count: 5, unmapped_rule_count: 0, unknown_mapping_count: 0, subtechnique_total: 20, subtechniques_with_rules: 4, subtechnique_percentage: 20 },
  source_rule_counts: { sigma: 5, correlation: 1, "threat-intel": 1 }, unmapped_rules: [], unknown_mappings: [], source_snapshot: {},
  tactics: [{ id: "execution", name: "Execution", order: 1, techniques: [
    technique("T1059.001", "PowerShell", "covered", [4104]),
    technique("T1110", "Brute Force", "covered", [1001, 1100]),
    technique("T1021.004", "SSH", "covered", [1001]),
    technique("T1543.003", "Windows Service", "partial", [6024]),
    technique("T1547.001", "Registry Run Keys / Startup Folder", "partial", [7001]),
    technique("T1486", "Data Encrypted for Impact", "none", [])
  ] }]
});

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
  ["GET", /^\/detection\/coverage$/, () => ({ summary: { covered: 9, claimed_covered: 21, test_referenced_covered: 9, attack_validated: 1, independently_validated_covered: 1 }, techniques: [] })],
  ["GET", /^\/detection\/mitre\/matrix$/, (id, body, query) => coverageMatrix(query.get("environment") || "test")],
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
  const url = new URL(request.url, "http://mock");
  const path = url.pathname.replace(/^\/api\/v1/, "");
  if (path === "/stream") return openStream(response);
  let raw = "";
  for await (const chunk of request) raw += chunk;
  const match = routes.find(([method, pattern]) => method === request.method && pattern.test(path));
  // Panels that these tests don't look at get an empty list.
  const payload = match ? match[2](match[1].exec(path)[1], raw ? JSON.parse(raw) : {}, url.searchParams) : [];
  response.writeHead(200, { "Content-Type": "application/json" });
  response.end(JSON.stringify(payload));
}).listen(Number(process.argv[2]) || 8765, "127.0.0.1");
