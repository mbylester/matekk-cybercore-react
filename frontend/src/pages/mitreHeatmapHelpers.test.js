import assert from "node:assert/strict";
import test from "node:test";

import {
  buildMitreCoverageCsv,
  filterMitreTactics,
  getUnknownTechniqueRows,
  MITRE_EFFECTIVENESS_DISCLAIMER,
  parseMitreFilters,
  updateMitreSearchParams
} from "./mitreHeatmapHelpers.js";

const sample = {
  unmapped_rules: [{
    rule_id: 99,
    title: "Unknown source mapping",
    source: "sigma",
    unknown_technique_ids: ["T9999"]
  }],
  unknown_mappings: [{ technique_id: "T9999", rule_ids: [99] }],
  tactics: [{
    id: "execution",
    name: "Execution",
    techniques: [
      {
        id: "T1059",
        name: "Command and Scripting Interpreter",
        coverage_state: "partial",
        mapped_rule_ids: [1201],
        enabled_rule_count: 0,
        disabled_rule_count: 1,
        subtechnique_summary: { total: 2, with_enabled_rules: 0 }
      },
      {
        id: "T1059.001",
        name: "=HYPERLINK(\"bad\")",
        coverage_state: "covered",
        mapped_rule_ids: [4001],
        enabled_rule_count: 1,
        disabled_rule_count: 0,
        subtechnique_summary: null
      }
    ]
  }]
};

test("MITRE URL filters parse and serialize without dropping unrelated state", () => {
  const parsed = parseMitreFilters(new URLSearchParams(
    "source=sigma&source=correlation&environment=prod&state=partial&q=PowerShell&subtech=0&technique=T1059.001&view=table"
  ));
  assert.deepEqual(parsed, {
    sources: ["sigma", "correlation"],
    environment: "prod",
    state: "partial",
    query: "PowerShell",
    includeSubtechniques: false,
    techniqueId: "T1059.001"
  });

  const serialized = updateMitreSearchParams(
    new URLSearchParams("view=table"),
    parsed,
    { query: "  credential access  ", techniqueId: "" }
  );
  assert.equal(serialized.get("view"), "table");
  assert.equal(serialized.getAll("source").join(","), "sigma,correlation");
  assert.equal(serialized.get("q"), "credential access");
  assert.equal(serialized.get("subtech"), "0");
  assert.equal(serialized.has("technique"), false);
});

test("the environment stays unset until someone chooses one, and any choice is kept in the link", () => {
  const filters = parseMitreFilters(new URLSearchParams());
  assert.equal(filters.environment, "");
  assert.equal(updateMitreSearchParams(new URLSearchParams(), filters, { query: "x" }).has("environment"), false);
  const chosen = updateMitreSearchParams(new URLSearchParams(), filters, { environment: "dev" });
  assert.equal(chosen.get("environment"), "dev");
  assert.equal(parseMitreFilters(chosen).environment, "dev");
});

test("MITRE matrix filters state and searchable technique content", () => {
  const filtered = filterMitreTactics(sample.tactics, {
    state: "partial",
    query: "1201"
  });
  assert.equal(filtered.length, 1);
  assert.deepEqual(filtered[0].techniques.map(item => item.id), ["T1059"]);
  assert.deepEqual(filterMitreTactics(sample.tactics, {
    state: "covered",
    query: "not-present"
  }), []);
});

test("CSV export quotes values and neutralizes formula-like technique names", () => {
  const csv = buildMitreCoverageCsv(sample, {
    sources: ["sigma"],
    environment: "dev",
    state: "covered",
    query: "T1059.001",
    includeSubtechniques: true
  });
  assert.ok(csv.startsWith("\uFEFF"));
  assert.ok(csv.includes("\"'=HYPERLINK(\"\"bad\"\")\""));
  assert.ok(csv.includes("\"DEMO DATA - not live or saved\"") === false);
  assert.ok(csv.includes("\"T1059.001\""));
  assert.ok(csv.includes("\"T1059\"") === false);
  assert.ok(csv.includes(`"${MITRE_EFFECTIVENESS_DISCLAIMER}"`));
  const demo = buildMitreCoverageCsv(sample, {
    sources: ["sigma"],
    environment: "dev",
    state: "all",
    query: "",
    includeSubtechniques: true
  }, "demo");
  assert.ok(demo.includes("\"DEMO DATA - not live or saved\""));
  assert.ok(demo.includes("\"unmapped_rule\""));
  assert.ok(demo.includes("\"unknown_mapping\""));
});

test("unknown technique IDs remain visible with their referencing rule IDs", () => {
  assert.deepEqual(getUnknownTechniqueRows(sample), [
    { techniqueId: "T9999", ruleIds: [99] }
  ]);
  assert.deepEqual(getUnknownTechniqueRows({}), []);
});
