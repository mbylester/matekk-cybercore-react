export const MITRE_SOURCES = ["sigma", "correlation", "threat-intel"];
export const MITRE_STATES = ["covered", "partial", "none"];
export const MITRE_EFFECTIVENESS_DISCLAIMER =
  "Coverage reflects detection rules mapped to ATT&CK techniques; it does not verify detection effectiveness.";

const DEFAULT_SOURCES = [...MITRE_SOURCES];
const FILTER_KEYS = ["source", "environment", "state", "q", "subtech", "technique"];

export function parseMitreFilters(searchParams) {
  const requestedSources = [...new Set(searchParams.getAll("source"))]
    .filter(source => MITRE_SOURCES.includes(source));
  const state = searchParams.get("state");
  return {
    sources: requestedSources.length ? requestedSources : DEFAULT_SOURCES,
    environment: ["dev", "test", "prod"].includes(searchParams.get("environment"))
      ? searchParams.get("environment")
      : "", // the server answers for the environment it runs in
    state: MITRE_STATES.includes(state) ? state : "all",
    query: searchParams.get("q") || "",
    includeSubtechniques: searchParams.get("subtech") !== "0",
    techniqueId: searchParams.get("technique") || ""
  };
}

export function updateMitreSearchParams(current, filters, patch) {
  const next = new URLSearchParams(current);
  const updated = { ...filters, ...patch };
  for (const key of FILTER_KEYS) next.delete(key);

  const sources = [...new Set(updated.sources || DEFAULT_SOURCES)]
    .filter(source => MITRE_SOURCES.includes(source));
  if (sources.length !== DEFAULT_SOURCES.length
    || DEFAULT_SOURCES.some(source => !sources.includes(source))) {
    sources.forEach(source => next.append("source", source));
  }
  if (updated.environment) {
    next.set("environment", updated.environment);
  }
  if (updated.state && updated.state !== "all") next.set("state", updated.state);
  if (updated.query?.trim()) next.set("q", updated.query.trim());
  if (updated.includeSubtechniques === false) next.set("subtech", "0");
  if (updated.techniqueId) next.set("technique", updated.techniqueId);
  return next;
}

export function filterMitreTactics(tactics, filters) {
  const query = filters.query.trim().toLocaleLowerCase();
  return tactics.map(tactic => ({
    ...tactic,
    techniques: tactic.techniques.filter(technique => {
      if (filters.state !== "all" && technique.coverage_state !== filters.state) return false;
      if (!query) return true;
      const searchable = [
        technique.id,
        technique.name,
        technique.tactic,
        technique.parent_id,
        technique.coverage_state,
        ...(technique.mapped_rule_ids || [])
      ].join(" ").toLocaleLowerCase();
      return searchable.includes(query);
    })
  })).filter(tactic => tactic.techniques.length > 0);
}

function csvCell(value) {
  const text = String(value ?? "");
  const safe = /^[\s\u0000-\u001f]*[=+\-@]/.test(text) ? `'${text}` : text;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function getUnknownTechniqueRows(matrix) {
  return (matrix.unknown_mappings || []).map(mapping => ({
    techniqueId: mapping.technique_id,
    ruleIds: [...(mapping.rule_ids || [])]
  }));
}

export function buildMitreCoverageCsv(matrix, filters, mode = "live") {
  const query = filters.query.trim().toLocaleLowerCase();
  const byId = new Map();
  for (const tactic of filterMitreTactics(matrix.tactics || [], filters)) {
    for (const technique of tactic.techniques) {
      const current = byId.get(technique.id);
      if (current) {
        current.tactics.add(tactic.name);
      } else {
        byId.set(technique.id, {
          ...technique,
          tactics: new Set([tactic.name])
        });
      }
    }
  }

  const exportMode = mode === "demo" ? "DEMO DATA - not live or saved" : "Live data";
  const rows = [
    ["disclaimer", MITRE_EFFECTIVENESS_DISCLAIMER, "", "", "", "", "", "", "", "", "", "", "", exportMode],
    ["metadata", "", "", "", "", "", "", "", "", "", "", "", "", exportMode],
    [
      "Record type",
      "Technique ID",
      "Technique name",
      "Tactics",
      "Coverage state",
      "Mapped rule IDs",
      "Enabled rule IDs",
      "Disabled rule IDs",
      "Sub-techniques mapped",
      "Rule ID",
      "Rule title",
      "Rule source",
      "Unknown technique IDs",
      "Export mode"
    ]
  ];
  for (const technique of [...byId.values()].sort((a, b) => a.id.localeCompare(b.id))) {
    rows.push([
      "technique",
      technique.id,
      technique.name,
      [...technique.tactics].sort().join("; "),
      technique.coverage_state,
      technique.mapped_rule_ids.join("; "),
      (technique.enabled_rule_ids || []).join("; "),
      (technique.disabled_rule_ids || []).join("; "),
      technique.subtechnique_summary
        ? `${technique.subtechnique_summary.with_enabled_rules}/${technique.subtechnique_summary.total}`
        : "",
      "",
      "",
      "",
      "",
      exportMode
    ]);
  }
  for (const rule of matrix.unmapped_rules || []) {
    const searchable = [
      rule.rule_id,
      rule.title,
      rule.source,
      ...(rule.unknown_technique_ids || [])
    ].join(" ").toLocaleLowerCase();
    if (filters.state !== "all" || (query && !searchable.includes(query))) continue;
    rows.push([
      "unmapped_rule",
      "",
      "",
      "",
      "",
      "",
      "",
      "",
      "",
      rule.rule_id,
      rule.title,
      rule.source,
      (rule.unknown_technique_ids || []).join("; "),
      exportMode
    ]);
  }
  for (const mapping of matrix.unknown_mappings || []) {
    const searchable = [
      mapping.technique_id,
      ...(mapping.rule_ids || [])
    ].join(" ").toLocaleLowerCase();
    if (filters.state !== "all" || (query && !searchable.includes(query))) continue;
    rows.push([
      "unknown_mapping",
      mapping.technique_id,
      "",
      "",
      "",
      "",
      "",
      "",
      "",
      (mapping.rule_ids || []).join("; "),
      "",
      "",
      mapping.technique_id,
      exportMode
    ]);
  }
  return `\uFEFF${rows.map(row => row.map(csvCell).join(",")).join("\r\n")}\r\n`;
}
