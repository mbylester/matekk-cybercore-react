import test from "node:test";
import assert from "node:assert/strict";
import { analyzeAlerts } from "./detection.js";

test("extracts a valid source IP and preserves the source alert severity", () => {
  const result = analyzeAlerts([{
    id: "1",
    title: "BRUTE FORCE: 198.51.100.24 -> SRVDC-01",
    classification: "Credential Access",
    attacker: "198.51.100.24",
    severity: "critical",
    target: "SRVDC-01"
  }], "2026-10-29T00:00:00.000Z");

  assert.equal(result.findings[0].sourceIp, "198.51.100.24");
  assert.equal(result.findings[0].attackType, "Brute Force");
  assert.equal(result.findings[0].severity, "critical");
  assert.equal(result.findings[0].severitySource, "Source alert");
});

test("uses a rule baseline when the source alert has no valid severity", () => {
  const result = analyzeAlerts([{
    id: "2",
    title: "C2 beacon interval detected",
    attacker: "10.0.0.8"
  }]);

  assert.equal(result.findings[0].attackType, "Command and Control");
  assert.equal(result.findings[0].severity, "critical");
  assert.equal(result.findings[0].severitySource, "Detection rule baseline");
});

test("does not mistake a username or invalid IP for an attacker IP", () => {
  const result = analyzeAlerts([
    { id: "3", title: "SMB FAN-OUT: jsmith -> 8 hosts", attacker: "jsmith" },
    { id: "4", title: "Unknown: 999.999.999.999 -> N/A", attacker: "999.999.999.999" }
  ]);

  assert.equal(result.findings[0].sourceIp, null);
  assert.equal(result.findings[0].source, "jsmith");
  assert.equal(result.findings[0].attackType, "Lateral Movement");
  assert.equal(result.findings[1].sourceIp, null);
  assert.equal(result.sourceIpCount, 0);
});

test("extracts a source IP from the alert title when the attacker field is not an IP", () => {
  const result = analyzeAlerts([{
    id: "5",
    title: "WEB APPLICATION ATTACK: 203.0.113.12 -> 10.0.0.4",
    attacker: "unknown",
    classification: "Unknown"
  }]);

  assert.equal(result.findings[0].sourceIp, "203.0.113.12");
  assert.equal(result.findings[0].attackType, "Web Application Attack");
  assert.equal(result.findings[0].severity, "high");
});

test("returns scan totals and severity counts for an empty alert set", () => {
  const result = analyzeAlerts([], "2026-10-29T00:00:00.000Z");

  assert.equal(result.scannedAlerts, 0);
  assert.equal(result.detections, 0);
  assert.equal(result.sourceIpCount, 0);
  assert.deepEqual(result.severityCounts, { low: 0, medium: 0, high: 0, critical: 0 });
});
