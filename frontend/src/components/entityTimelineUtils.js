import { createDefaultFilters, serializeSearchState } from "../pages/searchState.js";

export function entitySearchState(type, value, now = new Date()) {
  const entityType = String(type).toLowerCase();
  const filters = createDefaultFilters(now);
  const row = (field, operator, filterValue, id) => ({
    id,
    field,
    operator,
    value: filterValue
  });
  let advancedFilters = [];
  let filterGroups = [];

  if (entityType === "ip") {
    filterGroups = [{
      id: "entity-ip",
      logic: "or",
      filters: [
        row("source_ip", "equals", value, "entity-source-ip"),
        row("dest_ip", "equals", value, "entity-dest-ip")
      ]
    }];
  } else {
    advancedFilters = [
      row(
        entityType === "user" ? "user" : "hostname",
        entityType === "user" ? "equals" : "contains",
        value,
        "entity-value"
      )
    ];
  }

  return {
    filters,
    advancedFilters,
    filterLogic: "and",
    filterGroups,
    timeRange: "24h"
  };
}

export function entitySearchUrl(type, value, now = new Date()) {
  const state = entitySearchState(type, value, now);
  return `/search?state=${encodeURIComponent(serializeSearchState(state))}`;
}

export function isDomainScopedUser(value) {
  const normalized = String(value || "");
  return normalized.includes("\\") || normalized.includes("@");
}

export function distinctUserAccountForms(values = []) {
  return [...new Set(
    values
      .filter(value => typeof value === "string")
      .map(value => value.trim())
      .filter(value => value && isDomainScopedUser(value))
  )].sort((left, right) => left.localeCompare(right, undefined, { sensitivity: "base" }));
}

export function groupEventsByDay(events = [], {
  locale = undefined,
  timeZone = undefined
} = {}) {
  const groups = [];
  const byDay = new Map();
  events.forEach(event => {
    const date = new Date(event.event_time || event.ts || event.timestamp);
    if (Number.isNaN(date.getTime())) return;
    const parts = new Intl.DateTimeFormat("en-US", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      timeZone
    }).formatToParts(date);
    const dayParts = Object.fromEntries(parts.map(part => [part.type, part.value]));
    const key = [
      dayParts.year,
      dayParts.month,
      dayParts.day
    ].join("-");
    let group = byDay.get(key);
    if (!group) {
      group = {
        key,
        label: new Intl.DateTimeFormat(locale, {
          weekday: "long",
          year: "numeric",
          month: "long",
          day: "numeric",
          timeZone
        }).format(date),
        events: []
      };
      byDay.set(key, group);
      groups.push(group);
    }
    group.events.push(event);
  });
  return groups;
}

export function formatTimelineTime(value, {
  locale = undefined,
  timeZone = undefined,
  now = new Date()
} = {}) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return { absolute: String(value || "—"), relative: "" };
  const absolute = new Intl.DateTimeFormat(locale, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
    timeZone,
    timeZoneName: "short"
  }).format(date);
  const seconds = Math.round((date.getTime() - now.getTime()) / 1000);
  const magnitude = Math.abs(seconds);
  const [amount, unit] = magnitude < 60
    ? [seconds, "second"]
    : magnitude < 3600
      ? [Math.round(seconds / 60), "minute"]
      : magnitude < 86400
        ? [Math.round(seconds / 3600), "hour"]
        : [Math.round(seconds / 86400), "day"];
  const relative = new Intl.RelativeTimeFormat(locale, { numeric: "auto" }).format(amount, unit);
  return { absolute, relative };
}
