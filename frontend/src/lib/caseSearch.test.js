import test from "node:test";
import assert from "node:assert/strict";
import { matchesCaseSearch } from "./caseSearch.js";

test("searches case summaries and linked SIEM alert fields", () => {
  const item = {
    id: "CASE-42",
    title: "Suspicious sign-in",
    summary: "Investigate the affected workstation",
    alerts: [{
      id: 731,
      hostname: "WS-042",
      source_ip: "192.0.2.42",
      rule_id: 5141,
      mitre_technique: "T1110.001"
    }]
  };

  for (const query of ["workstation", "ws-042", "192.0.2.42", "5141", "t1110.001", "case-42"]) {
    assert.equal(matchesCaseSearch(item, query), true, query);
  }
});

test("searches evidence references and safely handles missing records", () => {
  assert.equal(matchesCaseSearch({
    evidence: [{ title: "Firewall export", uri: "https://example.test/events", description: "Inbound scan" }]
  }, "inbound scan"), true);
  assert.equal(matchesCaseSearch({ id: "CASE-7" }, ""), true);
  assert.equal(matchesCaseSearch({ id: "CASE-7" }, "unknown"), false);
});
