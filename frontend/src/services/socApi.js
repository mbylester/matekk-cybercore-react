import { api } from "../api/client.js";
import { apiErrorMessage, demoFallbackEnabled, shouldUseDemoFallback } from "../api/errors.js";
import { deduplicateHostRows } from "../components/hostGraphsUtils.js";
import demoData from "../../../backend/app/data/mock_data.json";
import attackSnapshot from "../../../backend/app/data/attack_v14_techniques.json";
import { MITRE_EFFECTIVENESS_DISCLAIMER } from "../pages/mitreHeatmapHelpers.js";

const {
  alerts: demoAlerts,
  analysts: demoAnalysts,
  cases: demoCases,
  feedLines: demoFeed,
  stats: demoStats,
  weeklyVolume: demoVolume,
  mitre: demoMitre,
  assets: demoAssets,
  iocs: demoIocs,
  playbooks: demoPlaybooks,
  integrations: demoIntegrations,
  csfFunctions: demoCsf,
  geo: demoGeo,
  geoTarget: demoGeoTarget,
  networkNodes: demoNetworkNodes,
  networkLinks: demoNetworkLinks
} = demoData;

let liveFeed = [];
const ENABLE_DEMO_FALLBACK = demoFallbackEnabled(import.meta.env || {});
const demoRules = [{
  rule_id: 900001,
  title: "Demonstration endpoint activity",
  source: "demo",
  enabled: true,
  environment: "dev",
  mode: "demo"
}];
const demoSuppressions = [];

function demoPdf(title = "CyberCore report") {
  const escape = value => String(value)
    .replace(/[^\x20-\x7E]/g, "?")
    .replace(/[()\\]/g, character => `\\${character}`);
  const lines = [
    "DEMO DATA: Backend unavailable; this report contains sample content.",
    `Generated: ${new Date().toISOString()}`,
    ...(title?.lines || [])
  ];
  const pages = [];
  for (let index = 0; index < lines.length; index += 40) pages.push(lines.slice(index, index + 40));
  if (!pages.length) pages.push([]);
  const objects = ["", ""];
  const pageRefs = [];
  pages.forEach((pageLines, index) => {
    const pageId = 3 + index * 2;
    const contentId = pageId + 1;
    pageRefs.push(`${pageId} 0 R`);
    const content = [
      `BT /F1 16 Tf 48 780 Td (${escape(`DEMO - ${title?.title || "CyberCore report"}`)}) Tj /F1 10 Tf`,
      "0 -28 Td",
      ...pageLines.flatMap((line, lineIndex) => [lineIndex ? "0 -15 Td" : "", `(${escape(line)}) Tj`]).filter(Boolean),
      "ET"
    ].join("\n");
    objects.push(
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 ${3 + 2 * pages.length} 0 R >> >> /Contents ${contentId} 0 R >>`,
      `<< /Length ${content.length} >>\nstream\n${content}\nendstream`
    );
  });
  objects[0] = "<< /Type /Catalog /Pages 2 0 R >>";
  objects[1] = `<< /Type /Pages /Kids [${pageRefs.join(" ")}] /Count ${pages.length} >>`;
  objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
  let document = "%PDF-1.4\n";
  const offsets = [0];
  objects.forEach((object, index) => {
    offsets.push(document.length);
    document += `${index + 1} 0 obj\n${object}\nendobj\n`;
  });
  const xrefOffset = document.length;
  document += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  offsets.slice(1).forEach(offset => {
    document += `${String(offset).padStart(10, "0")} 00000 n \n`;
  });
  document += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`;
  return new Blob([document], { type: "application/pdf" });
}

function demoHostGraphs(hostname, range) {
  const durations = { "1h": 3600000, "6h": 21600000, "24h": 86400000, "7d": 604800000, "30d": 2592000000 };
  const selectedRange = durations[range] ? range : "24h";
  const buckets = { "1h": 12, "6h": 24, "24h": 24, "7d": 28, "30d": 30 }[selectedRange];
  const interval = durations[selectedRange] / buckets;
  const now = Date.now();
  const seed = String(hostname).length;
  const series = Array.from({ length: buckets }, (_, index) => {
    const count = (index * 7 + seed * 3) % 18;
    const critical = count > 14 ? 1 : 0;
    const high = count > 10 ? 1 : 0;
    const medium = count > 6 ? 2 : 0;
    const low = count > 3 ? 1 : 0;
    return {
      time: new Date(now - (buckets - index) * interval).toISOString(),
      count,
      alerts: critical + high + medium + low,
      critical,
      high,
      medium,
      low,
      eventSeverities: {
        critical: critical ? count : 0,
        high: high ? Math.floor(count / 2) : 0,
        medium: medium ? Math.floor(count / 3) : 0,
        low: low ? Math.floor(count / 4) : 0
      }
    };
  });
  const alertTimeline = series
    .filter(bucket => bucket.alerts)
    .slice(-12)
    .map((bucket, index) => ({
      id: `demo-alert-${index + 1}`,
      time: bucket.time,
      severity: bucket.critical ? "critical" : bucket.high ? "high" : bucket.medium ? "medium" : "low",
      level: bucket.critical ? 13 : bucket.high ? 10 : bucket.medium ? 6 : 3,
      ruleId: "DEMO",
      title: "Synthetic demonstration alert",
      caseId: null
    }));
  return {
    hostname,
    range: selectedRange,
    mode: "demo",
    totalEvents: series.reduce((total, bucket) => total + bucket.count, 0),
    totalAlerts: series.reduce((total, bucket) => total + bucket.alerts, 0),
    series,
    bySource: [{ source: "process", count: 28 }, { source: "network", count: 19 }, { source: "log", count: 12 }],
    bySeverity: [
      { severity: "critical", count: 2 },
      { severity: "high", count: 4 },
      { severity: "medium", count: 8 },
      { severity: "low", count: 3 }
    ],
    topProcesses: [{ value: "powershell.exe", count: 8 }, { value: "svchost.exe", count: 5 }],
    topSourceIps: [{ value: "192.0.2.24", count: 7 }, { value: "198.51.100.18", count: 4 }],
    topDestinationPorts: [{ value: "443", count: 11 }, { value: "445", count: 5 }],
    portScanThreshold: 20,
    portScanHints: [{ sourceIp: "192.0.2.24", distinctPorts: 24 }],
    alertTimeline,
    alertsTruncated: false,
    hasTelemetry: true,
    hostKnown: true,
    detailSampled: false,
    detailSampleSize: 59
  };
}

function demoHostList(params = {}) {
  const items = demoAssets.map((asset, index) => {
    const hostname = asset.hostname || `demo-host-${index + 1}`;
    const count = ((index + 3) * 11) % 48;
    return {
      hostname,
      hostType: "host",
      aliases: [hostname],
      ipAddresses: asset.ip ? [asset.ip] : [],
      agentIds: [`demo-agent-${index + 1}`],
      agentStatus: index % 4 === 0 ? "disconnected" : "active",
      lastSeen: new Date(Date.now() - index * 3_600_000).toISOString(),
      eventCount24h: count,
      sparkline: Array.from({ length: 12 }, (_, bucket) => (bucket * 5 + index * 3) % 12),
      highestAlertSeverity: index % 5 === 0 ? "critical" : index % 3 === 0 ? "medium" : null,
      hasAlerts: index % 3 === 0,
      synthetic: true
    };
  });
  const query = String(params.q || "").trim().toLowerCase();
  const filtered = items.filter(item =>
    (!query || `${item.hostname} ${item.ipAddresses.join(" ")}`.toLowerCase().includes(query))
    && (!params.agent_status || item.agentStatus === params.agent_status)
    && (params.has_alerts === undefined || item.hasAlerts === (params.has_alerts === true || params.has_alerts === "true"))
  );
  const sort = params.sort || "hostname";
  const direction = params.order === "desc" ? -1 : 1;
  filtered.sort((left, right) => {
    const severity = { critical: 4, high: 3, medium: 2, low: 1 };
    const a = sort === "last_seen"
      ? Date.parse(left.lastSeen)
      : sort === "alert_severity"
        ? severity[left.highestAlertSeverity] || 0
        : left.hostname.toLowerCase();
    const b = sort === "last_seen"
      ? Date.parse(right.lastSeen)
      : sort === "alert_severity"
        ? severity[right.highestAlertSeverity] || 0
        : right.hostname.toLowerCase();
    return (a < b ? -1 : a > b ? 1 : 0) * direction;
  });
  const offset = Math.max(0, Number(params.offset || 0));
  const limit = Math.min(100, Math.max(1, Number(params.limit || 50)));
  return {
    mode: "demo",
    items: filtered.slice(offset, offset + limit),
    total: filtered.length,
    limit,
    offset,
    availableFilters: { agentStatus: ["active", "disconnected", "not-installed"] },
    window: { start: new Date(Date.now() - 86_400_000).toISOString(), end: new Date().toISOString() }
  };
}

function demoHostEvents(hostname, params = {}) {
  const asset = demoAssets.find(item => item.hostname?.toLowerCase() === String(hostname).toLowerCase());
  const identifiers = [hostname, asset?.ip].filter(Boolean).map(value => String(value).toLowerCase());
  const events = demoAlerts
    .filter(alert => [alert.target, alert.attacker].some(value =>
      identifiers.some(identifier => String(value || "").toLowerCase().includes(identifier))
    ))
    .map(alert => ({
      id: `demo-${alert.id}`,
      record_type: "alert",
      event_time: alert.time,
      source_type: "demo-alert",
      event_id: alert.id,
      summary: alert.title,
      synthetic: true
    }))
    .filter(event => !params.source_type || event.source_type === params.source_type);
  return {
    hostname,
    events,
    results: events,
    total: events.length,
    limit: Number(params.limit || 50),
    offset: Number(params.offset || 0),
    next_offset: null,
    mode: "demo"
  };
}

function demoEntityEvents(type, value, params = {}) {
  const end = params.end ? new Date(params.end) : new Date();
  const start = params.start ? new Date(params.start) : new Date(end.getTime() - 24 * 60 * 60 * 1000);
  const kind = String(type).toLowerCase();
  const event = {
    id: "demo-entity-event-1",
    event_time: new Date(Math.min(end.getTime(), Date.now() - 60_000)).toISOString(),
    hostname: kind === "host" ? value : null,
    source_type: "demo",
    source_ip: kind === "ip" ? value : "192.0.2.10",
    dest_ip: kind === "ip" ? value : "198.51.100.20",
    user: kind === "user" ? value : null,
    action: "sample activity",
    severity: "low",
    summary: "Synthetic demonstration event; not collected evidence.",
    alert_id: null,
    case_id: null,
    mode: "demo"
  };
  const eventTime = new Date(event.event_time);
  const items = eventTime >= start && eventTime <= end ? [event] : [];
  return {
    items,
    total: items.length,
    pagination: { limit: 50, offset: Number(params.offset || 0), next_offset: null },
    source_types: ["demo"],
    start: start.toISOString(),
    end: end.toISOString(),
    mode: "demo"
  };
}

const demoMitreRuleSpecs = {
  "T1059.001": {
    rule_id: "DEMO-SIGMA-01",
    title: "Demonstration PowerShell execution",
    source: "sigma",
    enabled: true
  },
  "T1059.003": {
    rule_id: "DEMO-CORRELATION-01",
    title: "Demonstration command-shell sequence",
    source: "correlation",
    enabled: false
  }
};

function demoMitreMatrix(params = {}) {
  const selectedSources = new Set(
    params.sources?.length ? params.sources : ["sigma", "correlation", "threat-intel"]
  );
  const techniqueById = new Map(attackSnapshot.techniques.map(item => [item.id, item]));
  const sampleIds = ["T1059", "T1059.001", "T1059.003", "T1074"];
  const allRows = sampleIds
    .filter(id => params.includeSubtechniques !== false || !id.includes("."))
    .map(id => {
      const reference = techniqueById.get(id);
      const ruleSpec = demoMitreRuleSpecs[id];
      const directRule = ruleSpec && selectedSources.has(ruleSpec.source) ? ruleSpec : null;
      return {
        id,
        name: reference.name,
        tactic: reference.tactic,
        tactics: reference.tactics || [reference.tactic],
        is_subtechnique: Boolean(reference.subtechnique),
        parent_id: reference.parent || null,
        platforms: reference.platforms || [],
        direct_rule_ids: directRule ? [directRule.rule_id] : [],
        rollup_rule_ids: [],
        mapped_rule_ids: directRule ? [directRule.rule_id] : [],
        enabled_rule_ids: directRule?.enabled ? [directRule.rule_id] : [],
        disabled_rule_ids: directRule && !directRule.enabled ? [directRule.rule_id] : [],
        suppressed_rule_ids: [],
        enabled_rule_count: directRule?.enabled ? 1 : 0,
        disabled_rule_count: directRule && !directRule.enabled ? 1 : 0,
        suppressed_rule_count: 0,
        partial_reasons: [],
        subtechnique_summary: null,
        coverage_state: directRule
          ? directRule.enabled ? "covered" : "partial"
          : "none"
      };
    });

  for (const row of allRows.filter(item => !item.is_subtechnique)) {
    const childIds = attackSnapshot.techniques
      .filter(item => item.parent === row.id)
      .map(item => item.id);
    const visibleChildren = allRows.filter(item => childIds.includes(item.id));
    const childRuleIds = visibleChildren.flatMap(item => item.mapped_rule_ids);
    const childEnabled = visibleChildren
      .filter(item => item.enabled_rule_count > 0)
      .map(item => item.id);
    row.rollup_rule_ids = childRuleIds.filter(ruleId => !row.direct_rule_ids.includes(ruleId));
    row.mapped_rule_ids = [...new Set([...row.direct_rule_ids, ...childRuleIds])].sort();
    row.enabled_rule_ids = [
      ...row.direct_rule_ids.filter(ruleId =>
        Object.values(demoMitreRuleSpecs).some(rule => rule.rule_id === ruleId && rule.enabled)
      ),
      ...visibleChildren.flatMap(item => item.enabled_rule_ids)
    ];
    row.disabled_rule_ids = [
      ...row.direct_rule_ids.filter(ruleId =>
        Object.values(demoMitreRuleSpecs).some(rule => rule.rule_id === ruleId && !rule.enabled)
      ),
      ...visibleChildren.flatMap(item => item.disabled_rule_ids)
    ];
    row.suppressed_rule_ids = [];
    row.enabled_rule_count += visibleChildren.reduce((sum, item) => sum + item.enabled_rule_count, 0);
    row.disabled_rule_count += visibleChildren.reduce((sum, item) => sum + item.disabled_rule_count, 0);
    row.subtechnique_summary = childIds.length ? {
      total: childIds.length,
      with_enabled_rules: childEnabled.length,
      missing_or_disabled_ids: childIds.filter(id => !childEnabled.includes(id))
    } : null;
    if (row.mapped_rule_ids.length) {
      row.coverage_state = row.subtechnique_summary?.missing_or_disabled_ids.length
        ? "partial"
        : row.enabled_rule_count
          ? "covered"
          : "partial";
      if (row.coverage_state === "partial") {
        row.partial_reasons = ["subtechnique_mapping_incomplete"];
      }
    }
  }

  const byTactic = new Map();
  for (const row of allRows) {
    for (const tacticId of row.tactics) {
      if (!byTactic.has(tacticId)) {
        byTactic.set(tacticId, {
          id: tacticId,
          name: tacticId.replace(/-/g, " ").replace(/\b\w/g, character => character.toUpperCase()),
          order: byTactic.size + 1,
          techniques: []
        });
      }
      byTactic.get(tacticId).techniques.push(row);
    }
  }
  const rows = [...new Map(allRows.map(row => [row.id, row])).values()];
  const subtechniques = rows.filter(row => row.is_subtechnique);
  const mappedRuleIds = new Set(rows.flatMap(row => row.mapped_rule_ids));
  const sourceRuleCounts = Object.fromEntries(
    ["sigma", "correlation", "threat-intel"]
      .filter(source => selectedSources.has(source))
      .map(source => [
        source,
        Object.values(demoMitreRuleSpecs).filter(rule => rule.source === source).length
          + (source === "sigma" ? 1 : 0)
      ])
  );
  const totalRules = Object.values(sourceRuleCounts).reduce((total, count) => total + count, 0);
  return {
    mode: "demo",
    attack_version: attackSnapshot.version,
    attack_release: attackSnapshot.release,
    source_snapshot: {
      source: attackSnapshot.source,
      revision: attackSnapshot.source_revision,
      collection_modified: attackSnapshot.collection_modified,
      domain: attackSnapshot.domain
    },
    filters: {
      sources: ["sigma", "correlation", "threat-intel"].filter(source => selectedSources.has(source)),
      environment: params.environment || "dev",
      include_subtechniques: params.includeSubtechniques !== false
    },
    definitions: {
      effectiveness: `${MITRE_EFFECTIVENESS_DISCLAIMER} DEMO DATA only; mapping examples do not describe the live deployment.`
    },
    summary: {
      total_techniques: rows.length,
      total_rules: totalRules,
      covered: rows.filter(row => row.coverage_state === "covered").length,
      partial: rows.filter(row => row.coverage_state === "partial").length,
      none: rows.filter(row => row.coverage_state === "none").length,
      mapped_rule_count: mappedRuleIds.size,
      unmapped_rule_count: selectedSources.has("sigma") ? 1 : 0,
      unknown_mapping_count: 0,
      subtechnique_total: subtechniques.length,
      subtechniques_with_rules: subtechniques.filter(row => row.direct_rule_ids.length).length,
      subtechnique_percentage: subtechniques.length
        ? Math.round(1000 * subtechniques.filter(row => row.direct_rule_ids.length).length / subtechniques.length) / 10
        : 0
    },
    source_rule_counts: sourceRuleCounts,
    unmapped_rules: selectedSources.has("sigma") ? [{
      rule_id: "DEMO-SIGMA-UNMAPPED",
      title: "Demonstration rule without ATT&CK mapping",
      source: "sigma",
      unknown_technique_ids: []
    }] : [],
    unknown_mappings: [],
    tactics: [...byTactic.values()]
  };
}

function demoMitreTechnique(techniqueId, params = {}) {
  const matrix = demoMitreMatrix(params);
  const technique = matrix.tactics
    .flatMap(tactic => tactic.techniques)
    .find(item => item.id === techniqueId);
  if (!technique) return { mode: "demo", technique: null, rules: [] };
  const allRules = Object.values(demoMitreRuleSpecs);
  const rules = technique.mapped_rule_ids
    .map(ruleId => allRules.find(rule => rule.rule_id === ruleId))
    .filter(Boolean)
    .map(rule => ({
      ...rule,
      engine_source: rule.source,
      platform: null,
      tuning: {
        threshold: null,
        window_seconds: null,
        min_confidence: null,
        allowlist_fields: [],
        allowlist_value_count: 0
      },
      active_suppression_count: 0,
      last_fired_at: null,
      hit_count: null,
      activity_available: false
    }));
  return {
    mode: "demo",
    attack_release: matrix.attack_release,
    filters: matrix.filters,
    technique,
    rules,
    mapping: {
      direct_rule_ids: technique.direct_rule_ids,
      rollup_rule_ids: technique.rollup_rule_ids,
      parent_rollup: Boolean(technique.subtechnique_summary)
    }
  };
}

function demoMitreNavigator(params = {}) {
  const matrix = demoMitreMatrix(params);
  const allTechniques = [...new Map(
    matrix.tactics.flatMap(tactic => tactic.techniques).map(item => [item.id, item])
  ).values()];
  const stateFilter = params.state || "all";
  const query = String(params.query || "").trim().toLowerCase();
  const techniques = allTechniques.filter(technique => {
    if (stateFilter !== "all" && technique.coverage_state !== stateFilter) return false;
    if (!query) return true;
    const searchable = [
      technique.id,
      technique.name,
      technique.tactic,
      technique.parent_id,
      technique.coverage_state,
      ...(technique.mapped_rule_ids || [])
    ].join(" ").toLowerCase();
    return searchable.includes(query);
  });
  return {
    name: "MATEKK CyberCore - ATT&CK Rule Mapping",
    versions: { attack: "14", navigator: "5.1.0", layer: "4.5" },
    domain: "enterprise-attack",
    description: `DEMO DATA - synthetic examples, not live coverage. ${MITRE_EFFECTIVENESS_DISCLAIMER} State filter: ${stateFilter}; search: ${query || "none"}.`,
    filters: {},
    sorting: 0,
    layout: {
      layout: "side",
      aggregateFunction: "average",
      showID: true,
      showName: true
    },
    hideDisabled: false,
    techniques: techniques.map(technique => ({
      techniqueID: technique.id,
      score: { covered: 100, partial: 50, none: 0 }[technique.coverage_state],
      color: { covered: "#34D399", partial: "#FBBF24", none: "#64748B" }[technique.coverage_state],
      comment: `DEMO DATA - state: ${technique.coverage_state}; mapped rule IDs: ${technique.mapped_rule_ids.join(", ") || "none"}; enabled rule IDs: ${technique.enabled_rule_ids.join(", ") || "none"}; disabled rule IDs: ${technique.disabled_rule_ids.join(", ") || "none"}.`,
      enabled: technique.enabled_rule_count > 0
    }))
  };
}

function demoCollectorInputs() {
  return {
    inputs: [
      {
        id: "demo-windows-security",
        name: "winlog",
        type: "winlog",
        tag: "windows.security",
        channel: "Security",
        enabled: true,
        status: "running",
        records: 1842,
        errors: 0,
        lastRecordTime: new Date().toISOString()
      },
      {
        id: "demo-sysmon",
        name: "winevtlog",
        type: "winevtlog",
        tag: "windows.sysmon",
        channel: "Microsoft-Windows-Sysmon/Operational",
        enabled: true,
        status: "running",
        records: 926,
        errors: 1,
        lastRecordTime: new Date().toISOString()
      },
      {
        id: "demo-fim",
        name: "tail",
        type: "tail",
        tag: "events.fim",
        path: "collector/data/fim-*.jsonl",
        parser: "json",
        enabled: true,
        status: "running",
        records: 117,
        errors: 0,
        lastRecordTime: new Date().toISOString()
      }
    ],
    parsers: ["json", "windows_firewall_w3c"],
    types: ["tail", "winlog", "winevtlog"],
    profile: "demo"
  };
}

function demoCollectorMetrics() {
  const sequence = Math.floor(Date.now() / 12000);
  return {
    mode: "demo",
    collectedAt: new Date().toISOString(),
    inputRecords: 12480 + sequence % 400,
    outputRecords: 12310 + sequence % 390,
    inputBytes: 4920180,
    outputBytes: 4819200,
    retries: 2,
    droppedRecords: 4,
    errors: 1,
    uptimeSeconds: 86400
  };
}

function markDemoData(data) {
  if (Array.isArray(data)) {
    return data.map(item => item && typeof item === "object" ? { ...item, mode: "demo" } : item);
  }
  if (data && typeof data === "object") return { ...data, mode: "demo" };
  return data;
}

function isDemoResult(result) {
  return result?.mode === "demo" || result?.mode === "stub";
}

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

function failedResult(error) {
  return {
    ok: false,
    applied: false,
    data: null,
    source: "error",
    error: apiErrorMessage(error),
    status: error?.status ?? null,
    errorCode: error?.code ?? null
  };
}

function writeResult(data) {
  if (data?.applied === false) {
    return {
      ok: false,
      applied: false,
      data,
      source: "error",
      error: data.error || "The server did not apply this change.",
      status: null,
      errorCode: data.code || null
    };
  }
  return {
    ok: true,
    applied: true,
    data,
    source: isDemoResult(data) ? "demo" : "live",
    error: null,
    status: null,
    errorCode: null
  };
}

async function read(getter, fallback, transform = value => value) {
  try {
    const result = await getter();
    return { ...apiResult(result), data: transform(result) };
  } catch (error) {
    if (!shouldUseDemoFallback(error, ENABLE_DEMO_FALLBACK)) return failedResult(error);
    return {
      data: markDemoData(typeof fallback === "function" ? fallback() : fallback),
      source: "demo",
      error: null,
      warning: apiErrorMessage(error),
      status: error?.status ?? null,
      errorCode: error?.code ?? null
    };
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
  getAlerts: () => read(api.alerts, () => demoAlerts),
  getCollectorStatus: () => read(
    api.collectorStatus,
    () => ({
      state: "unknown",
      lastUpdate: null,
      collector: {
        state: "unknown",
        connected: false,
        lastHeartbeat: null,
        stale: true
      },
      mode: "demo"
    }),
    data => ({
      ...data,
      state: data.state || data.status || "offline",
      lastUpdate: data.lastUpdate || data.lastChecked || data.updatedAt || null
    })
  ),
  getCollectorInputs: () => read(
    api.collectorInputs,
    demoCollectorInputs
  ),
  toggleCollectorInput: (id, enabled) => write(
    () => api.toggleCollectorInput(id, enabled)
  ),
  addCollectorInput: body => write(() => api.addCollectorInput(body)),
  restartCollector: () => write(() => api.restartCollector()),
  getCollectorMetrics: () => read(
    api.collectorMetrics,
    demoCollectorMetrics
  ),
  getAuditLog: (limit = 100, params = {}) => read(() => api.auditLog(limit, params), () => []),
  getReports: () => read(() => api.reports(), () => ({ items: [], total: 0 })),
  deleteReport: id => write(() => api.deleteReport(id)),
  downloadReport: id => read(() => api.downloadReport(id), () => null),
  getReportSchedules: () => read(() => api.reportSchedules(), () => ({ items: [], total: 0 })),
  createReportSchedule: body => write(() => api.createReportSchedule(body)),
  updateReportSchedule: (id, body) => write(() => api.updateReportSchedule(id, body)),
  deleteReportSchedule: id => write(() => api.deleteReportSchedule(id)),
  getDetectionRules: (environment = "dev") =>
    read(() => api.detectionRules(environment), () => demoRules),
  updateDetectionRule: (ruleId, body) => write(() => api.updateDetectionRule(ruleId, body)),
  getRuleHistory: (ruleId, environment = "dev") =>
    read(() => api.ruleHistory(ruleId, environment), () => []),
  getDetectionRuleActivity: () =>
    read(api.detectionRuleAlerts, () => demoAlerts),
  getDetectionCoverage: () =>
    read(api.detectionCoverage, () => ({ techniques: [] })),
  getMitreMatrix: (params = {}) =>
    read(() => api.mitreMatrix(params), () => demoMitreMatrix(params)),
  getMitreTechnique: (techniqueId, params = {}) =>
    read(
      () => api.mitreTechnique(techniqueId, params),
      () => demoMitreTechnique(techniqueId, params)
    ),
  getMitreNavigator: (params = {}) =>
    read(() => api.mitreNavigator(params), () => demoMitreNavigator(params)),
  testRule: techniqueId => read(
    () => api.testRule(techniqueId),
    () => ({
      technique_id: techniqueId,
      alert_created: false,
      scope: "DEMO preview only; the backend test was not run.",
      summary: { tested_rules: 0 },
      rules: []
    })
  ),
  getSuppressions: () => read(() => api.listSuppressions(), () => demoSuppressions),
  createSuppression: body => write(() => api.createSuppression(body)),
  revokeSuppression: id => write(() => api.revokeSuppression(id)),
  getHosts: (params = {}) => read(
    () => api.hostsList(params),
    () => demoHostList(params),
    data => ({ ...data, items: deduplicateHostRows(data.items || []) })
  ),
  getHostGraphs: (hostname, range = "24h", topN = 10) => read(
    () => api.hostGraphs(hostname, range, topN),
    () => demoHostGraphs(hostname, range)
  ),
  getHostEvents: (hostname, limitOrParams = 50) => {
    const params = typeof limitOrParams === "number" ? { limit: limitOrParams } : limitOrParams;
    return read(
      () => api.hostEvents(hostname, limitOrParams),
      () => demoHostEvents(hostname, params)
    );
  },
  getEntityEvents: (type, value, params = {}) =>
    read(
      () => api.entityEvents(type, value, params),
      () => demoEntityEvents(type, value, params)
    ),
  getEntityEventRaw: (type, value, eventId) => {
    if (String(eventId).startsWith("demo-")) {
      const data = {
        event_id: eventId,
        raw_evidence: JSON.stringify({
          demo: true,
          entity_type: type,
          entity_value: value,
          message: "Synthetic demonstration evidence; not collected from a host."
        }, null, 2),
        truncated: false,
        mode: "demo"
      };
      return Promise.resolve(apiResult(data));
    }
    return read(
      () => api.entityEventRaw(type, value, eventId),
      () => ({
        event_id: eventId,
        raw_evidence: "{\"demo\":true,\"message\":\"Synthetic demonstration evidence.\"}",
        truncated: false,
        mode: "demo"
      })
    );
  },
  exportPDF: async (reportType, options = {}) => {
    const request = typeof reportType === "object"
      ? { ...reportType, report_type: reportType.report_type || "custom" }
      : { ...options, report_type: reportType };
    try {
      return apiResult(await api.exportPDF(reportType, options));
    } catch (error) {
      if (!shouldUseDemoFallback(error, ENABLE_DEMO_FALLBACK)) return failedResult(error);
      return {
        data: demoPdf(request),
        source: "demo",
        error: null,
        warning: apiErrorMessage(error),
        status: error?.status ?? null,
        errorCode: error?.code ?? null
      };
    }
  },
  saveSearch: (name, filters) => write(() => api.saveSearch(name, filters)),
  getSavedSearches: () => read(
    () => api.listSavedSearches(),
    () => [],
    result => Array.isArray(result) ? result : result.items || []
  ),
  updateSavedSearch: (id, body) => write(() => api.updateSavedSearch(id, body)),
  deleteSavedSearch: id => write(() => api.deleteSavedSearch(id)),
  runSavedSearch: id => write(() => api.runSavedSearch(id)),
  getSavedSearchNotifications: () => read(
    () => api.savedSearchNotifications(),
    () => [],
    result => Array.isArray(result) ? result : result.items || []
  ),
  markSavedSearchNotificationRead: id =>
    write(() => api.markSavedSearchNotificationRead(id)),
  markAllSavedSearchNotificationsRead: () =>
    write(() => api.markAllSavedSearchNotificationsRead()),
  getSearchFields: () => read(
    () => api.searchFields(),
    () => [],
    result => result.fields || []
  ),
  getSearchFieldValues: (field, prefix = "", limit = 20) => read(
    () => api.searchFieldValues(field, prefix, limit),
    () => ({
      hostname: ["WIN-SOC-01", "WEB-01", "DC-01"],
      agent_id: ["001", "002"],
      source_type: ["sysmon", "windows", "suricata"]
    })[field] || [],
    result => result.values || []
  ),
  getUsers: (params = {}) => read(
    () => api.users(params),
    () => ({
      users: [],
      roles: ["analyst", "admin"],
      total: 0,
      limit: params.limit || 25,
      offset: params.offset || 0,
      mode: "demo"
    })
  ),
  updateUser: (id, body) => write(() => api.updateUser(id, body)),
  getAdminApiKeys: () => read(api.adminApiKeys, () => ({ items: [], total: 0 })),
  revokeAdminApiKey: id => write(() => api.revokeAdminApiKey(id)),
  getAdminSessions: (params = {}) => read(
    () => api.adminSessions(params),
    () => ({ items: [], total: 0, limit: params.limit || 50, offset: params.offset || 0 })
  ),
  revokeAdminSession: id => write(() => api.revokeAdminSession(id)),
  revokeUserSessions: userId => write(() => api.revokeUserSessions(userId)),
  getCases: () => read(api.cases, () => demoCases),
  getAudit: () => read(api.audit, () => []),
  getFeed: () => Promise.resolve(liveFeed.length
    ? { ...apiResult(liveFeed), source: "live" }
    : ENABLE_DEMO_FALLBACK
      ? {
          data: demoFeed.map((line, index) => ({ ...line, id: `demo-${index}`, source: "demo", mode: "demo" })),
          source: "demo",
          error: null,
          warning: "No live feed is connected."
        }
      : { data: [], source: "unavailable", error: "No live feed is connected." }
  ),
  getStats: () => read(api.stats, () => demoStats),
  getVolume: () => read(api.volume, () => demoVolume),
  getAnalysts: () => read(api.analysts, () => demoAnalysts),
  getMitre: () => read(api.mitre, () => demoMitre),
  getAssets: () => read(api.assets, () => demoAssets),
  getIocs: () => read(api.iocs, () => demoIocs),
  getPlaybooks: () => read(api.playbooks, () => demoPlaybooks),
  getPlaybookRuns: () => read(api.playbookRuns, () => []),
  getIntegrations: () => read(api.integrations, () => demoIntegrations),
  getCsf: () => read(api.csf, () => demoCsf),
  getGeo: () => read(api.geo, () => ({ target: demoGeoTarget, origins: demoGeo })),
  getNetwork: () => read(api.network, () => ({ nodes: demoNetworkNodes, links: demoNetworkLinks })),
  getOverview: () => read(api.overview, () => ({
    record_limit: 100,
    topAttackers: [],
    topTargets: [],
    bySource: []
  })),
  getSearch: async query => {
    try {
      const data = await api.search(query);
      const result = apiResult(data);
      return { ...result, source: result.source === "recorded" ? "postgresql" : result.source };
    } catch (error) {
      if (!shouldUseDemoFallback(error, ENABLE_DEMO_FALLBACK)) return failedResult(error);
      const end = new Date();
      const rangeMinutes = {
        "1h": 60,
        "6h": 360,
        "24h": 1440,
        "7d": 7 * 1440,
        "30d": 30 * 1440
      }[query?.time_range] || 1440;
      return {
        data: markDemoData({
          query: typeof query === "string" ? query : query?.text ?? query?.query ?? "",
          tookMs: 0,
          total: 0,
          limit: query?.limit || 50,
          offset: query?.offset || 0,
          next_offset: null,
          start_time: query?.start_time || new Date(end.getTime() - rangeMinutes * 60000).toISOString(),
          end_time: query?.end_time || end.toISOString(),
          results: []
        }),
        source: "demo",
        error: null,
        warning: apiErrorMessage(error),
        status: error?.status ?? null,
        errorCode: error?.code ?? null
      };
    }
  },
  getEntity: value => read(() => api.entity(value), () => {
    const normalized = String(value).toLowerCase();
    const ioc = demoIocs.find(item => item.value.toLowerCase() === normalized) || null;
    const asset = demoAssets.find(item => item.hostname.toLowerCase() === normalized || item.ip === normalized) || null;
    const related = demoAlerts.filter(alert => [alert.attacker, alert.target].some(item => String(item).toLowerCase() === normalized));
    return {
      value, ioc, asset, alerts: related,
      risk: Math.min(100, Math.max(ioc?.score || 0, asset?.risk || 0, related.length * 18)),
      blocked: false
    };
  }),
  testIntegration: id => api.testIntegration(id),
  toggleIntegration: id => api.toggleIntegration(id),
  runPlaybook: (id, runId, steps) => api.runPlaybook(id, runId, steps),
  createCase: body => api.createCase(body),
  updateCase: (id, changes) => api.updateCase(id, changes),
  getAnalystNames: async () => {
    const result = await read(api.analysts, () => demoAnalysts);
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
