export function localDateTimeInput(date) {
  const localDate = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
  return localDate.toISOString().slice(0, 16);
}

export function createDefaultFilters(now = new Date()) {
  return {
    query: "",
    start_time: localDateTimeInput(new Date(now.getTime() - 24 * 60 * 60 * 1000)),
    end_time: localDateTimeInput(now),
    hostname: "",
    agent_id: "",
    source_type: "",
    event_id: "",
    record_type: "all",
    attack_types: ""
  };
}

export function simpleStructuredFilters(filters) {
  const result = [];
  if (filters.hostname.trim()) {
    result.push({ field: "hostname", operator: "contains", value: filters.hostname.trim() });
  }
  if (filters.agent_id.trim()) {
    result.push({ field: "agent_id", operator: "equals", value: filters.agent_id.trim() });
  }
  if (filters.source_type.trim()) {
    result.push({ field: "source_type", operator: "equals", value: filters.source_type.trim() });
  }
  if (filters.event_id.trim()) {
    result.push({ field: "event_id", operator: "equals", value: Number(filters.event_id) });
  }
  return result;
}

export function serializeFilter({ field, operator, value }) {
  const normalizeValue = item => {
    if (["event_id", "alert_level"].includes(field)) return Number(item);
    if (field === "timestamp") return new Date(item).toISOString();
    return String(item).trim();
  };
  return {
    field,
    operator,
    value: operator === "in"
      ? String(value).split(",").map(item => item.trim()).filter(Boolean).map(normalizeValue)
      : normalizeValue(value)
  };
}

export function toSearchRequest(
  filters,
  offset,
  advancedFilters = [],
  logic = "and",
  groups = [],
  pageSize = 50,
  timeRange = null
) {
  return {
    text: filters.query.trim() || null,
    ...(timeRange && timeRange !== "custom"
      ? { time_range: timeRange }
      : {
          start_time: new Date(filters.start_time).toISOString(),
          end_time: new Date(filters.end_time).toISOString()
        }),
    filters: [
      ...simpleStructuredFilters(filters),
      ...advancedFilters.map(serializeFilter)
    ],
    logic,
    groups: groups.map(group => ({
      logic: group.logic,
      filters: group.filters.map(serializeFilter)
    })),
    record_type: filters.record_type,
    attack_types: filters.attack_types || null,
    limit: pageSize,
    offset
  };
}

export function serializeSearchState(state) {
  return JSON.stringify(state);
}

export function parseSearchState(serialized) {
  const state = JSON.parse(serialized);
  if (!state || typeof state !== "object" || Array.isArray(state)) {
    throw new TypeError("Search state must be an object.");
  }
  return {
    filters: state.filters && typeof state.filters === "object" ? state.filters : {},
    advancedFilters: Array.isArray(state.advancedFilters) ? state.advancedFilters : [],
    filterLogic: state.filterLogic === "or" ? "or" : "and",
    filterGroups: Array.isArray(state.filterGroups) ? state.filterGroups : [],
    timeRange: typeof state.timeRange === "string" ? state.timeRange : "custom"
  };
}
