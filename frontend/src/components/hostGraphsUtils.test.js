import test from "node:test";
import assert from "node:assert/strict";
import {
  buildChartCsv,
  csvCell,
  deduplicateHostRows,
  hostGraphUrl,
  normalizeHostGraphRange,
  safeFilename,
  toAlertScatterPoints,
  toVolumeChartRows
} from "./hostGraphsUtils.js";

test("host graph URLs encode host values and normalize invalid ranges", () => {
  assert.equal(hostGraphUrl("web 01.example.test", "7d"), "/host-graphs/web%2001.example.test?range=7d");
  assert.equal(normalizeHostGraphRange("unknown"), "24h");
});

test("CSV cells neutralize spreadsheet formulas and quote embedded delimiters", () => {
  assert.equal(csvCell("=HYPERLINK(\"https://example.test\")"), "\"'=HYPERLINK(\"\"https://example.test\"\")\"");
  assert.equal(csvCell("normal,value"), "\"normal,value\"");
  assert.equal(csvCell("line one\nline two"), "\"line one line two\"");
});

test("demo CSV exports carry a visible demo marker", () => {
  const csv = buildChartCsv([{ name: "powershell.exe", count: 2 }], [
    { key: "name", label: "Process" },
    { key: "count", label: "Events" }
  ], { demo: true });
  assert.match(csv, /DEMO DATA/);
  assert.match(csv, /"Process","Events"/);
});

test("export filenames do not preserve path separators or control characters", () => {
  assert.equal(safeFilename("WEB-01/host\n"), "WEB-01-host");
});

test("host inventory deduplicates case and a unique short-name/FQDN pair", () => {
  const rows = deduplicateHostRows([
    { hostname: "web-01", agentIds: ["a1"], ipAddresses: [] },
    { hostname: "WEB-01.example.test", agentIds: ["a2"], ipAddresses: ["192.0.2.10"] },
    { hostname: "db-01.example.test", agentIds: ["a3"], ipAddresses: [] }
  ]);
  assert.equal(rows.length, 2);
  const web = rows.find(row => row.agentIds.includes("a1"));
  assert.equal(web.hostname, "WEB-01.example.test");
  assert.deepEqual(new Set(web.agentIds), new Set(["a1", "a2"]));
  assert.deepEqual(web.ipAddresses, ["192.0.2.10"]);
});

test("ambiguous short names remain separate from multiple FQDNs", () => {
  const rows = deduplicateHostRows([
    { hostname: "web-01" },
    { hostname: "web-01.corp.test" },
    { hostname: "web-01.lab.test" }
  ]);
  assert.equal(rows.length, 3);
});

test("chart transforms flatten event severity and omit alerts with invalid times", () => {
  assert.deepEqual(toVolumeChartRows([{
    time: "2026-01-01T00:00:00Z",
    count: 4,
    eventSeverities: { critical: 1, high: 1, medium: 1, low: 0 }
  }]), [{
    time: "2026-01-01T00:00:00Z",
    events: 4,
    critical: 1,
    high: 1,
    medium: 1,
    low: 0
  }]);
  const points = toAlertScatterPoints([
    { id: 1, time: "2026-01-01T00:00:00Z", severity: "critical" },
    { id: 2, time: "not-a-time", severity: "low" }
  ]);
  assert.equal(points.length, 1);
  assert.equal(points[0].severityValue, 4);
});
