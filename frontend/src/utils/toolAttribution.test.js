import test from "node:test";
import assert from "node:assert/strict";

import { getToolAttribution, getToolingStatus } from "./toolAttribution.js";

test("shows the matched HTTP User-Agent for a recognized tool", () => {
  const attribution = getToolAttribution({
    attackType: "Vulnerability scanning",
    attackTool: "SpiderFoot",
    title: "Scanner user agent or sensitive web path",
    matchedFields: { user_agent: "Mozilla/5.0 (compatible; SpiderFoot/4.0)" }
  });

  assert.equal(attribution.tools[0].name, "SpiderFoot");
  assert.equal(attribution.tools[0].source, "HTTP User-Agent");
  assert.equal(attribution.tools[0].basis, "event");
  assert.match(attribution.note, /can be spoofed/);
});

test("retains distinct tool indicators across grouped alerts", () => {
  const attribution = getToolAttribution({
    attackType: "Credential access",
    groupedDetections: [
      { alertId: "1", ruleId: 5213, attackTool: "Hydra" },
      { alertId: "2", ruleId: 5213, attackTool: "John the Ripper" }
    ],
    groupedAlerts: [
      { id: "1", matchedFields: { user_agent: "Hydra/9.5" } },
      { id: "2", matchedFields: { command_line: "john.exe --wordlist=lab.txt" } }
    ]
  });

  assert.deepEqual(attribution.tools.map(tool => [tool.name, tool.source]), [
    ["Hydra", "HTTP User-Agent"],
    ["John the Ripper", "Process command line"]
  ]);
});

test("does not infer a named tool from credential-guessing behavior alone", () => {
  const attribution = getToolAttribution({
    attackType: "Brute force",
    attackCategory: "credential_access"
  });

  assert.deepEqual(attribution.tools, []);
  assert.equal(attribution.behavior, "Brute force");
  assert.match(attribution.note, /cannot distinguish Hydra, John the Ripper/);
});

test("shows the recorded browser client when there is no attack-tool fingerprint", () => {
  const attribution = getToolAttribution({
    attackType: "SQL injection",
    evidence: "SourceIp=192.0.2.10; UserAgent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0; URL=/login"
  });

  assert.deepEqual(attribution.tools, []);
  assert.equal(attribution.client.name, "Microsoft Edge");
  assert.equal(attribution.client.source, "HTTP User-Agent");
  assert.equal(getToolingStatus({
    attackType: "SQL injection",
    evidence: "UserAgent=Mozilla/5.0 Chrome/158.0.0.0 Edg/158.0.0.0"
  }), "client");
});

test("labels DirB's default MSIE User-Agent as a low-confidence tool signature", () => {
  const userAgent = "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)";
  const attribution = getToolAttribution({
    attackType: "Vulnerability scanning",
    attackTool: "DirB",
    title: "Active scanning detection",
    matchedFields: { UserAgent: userAgent }
  });

  assert.equal(attribution.tools[0].name, "DirB");
  assert.equal(attribution.tools[0].source, "HTTP User-Agent");
  assert.equal(attribution.tools[0].basis, "event");
  assert.equal(attribution.tools[0].confidence.level, "low");
  assert.equal(attribution.client.name, "DirB default User-Agent signature");
  assert.match(attribution.client.confidence.explanation, /not proof/);
});

test("keeps other MSIE User-Agents classified as Internet Explorer clients", () => {
  const attribution = getToolAttribution({
    attackType: "Web scanning",
    matchedFields: {
      UserAgent: "Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1; Trident/6.0)"
    }
  });

  assert.equal(attribution.status, "client");
  assert.equal(attribution.client.name, "Internet Explorer");
  assert.deepEqual(attribution.tools, []);
});

test("keeps a user-reported tool separate from the captured HTTP client", () => {
  const attribution = getToolAttribution({
    attackType: "Vulnerability scanning",
    matchedFields: {
      UserAgent: "Mozilla/5.0 (Linux; Android 14) Chrome/157.0 Mobile [FB_IAB/FB4A]"
    },
    reportedToolAttribution: {
      reported_tool: "Burp Suite",
      source: "user_reported",
      confidence: "unverified",
      reported_by: "demo-user"
    }
  });

  assert.equal(attribution.reportedToolAttribution.reported_tool, "Burp Suite");
  assert.equal(attribution.status, "client");
  assert.equal(attribution.client.name, "Facebook in-app browser");
  assert.match(attribution.note, /unverified/);
});

test("keeps a grouped event's reported tool separate from its HTTP client", () => {
  const attribution = getToolAttribution({
    groupedAlerts: [
      { id: "1", matchedFields: { user_agent: "Mozilla/5.0 Edg/158.0.0.0" } },
      {
        id: "2",
        reportedToolAttribution: {
          reported_tool: "Burp Suite",
          source: "user_reported",
          confidence: "unverified"
        }
      }
    ]
  });

  assert.equal(attribution.reportedToolAttribution.reported_tool, "Burp Suite");
  assert.equal(attribution.client.name, "Microsoft Edge");
});

test("classifies fingerprinted tools separately from behavior-only alerts", () => {
  assert.equal(getToolingStatus({ attackTool: "SpiderFoot" }), "named");
  assert.equal(getToolingStatus({ attackType: "SQL injection" }), "behavior");
});

test("rates endpoint process indicators higher than spoofable HTTP User-Agent matches", () => {
  const processAttribution = getToolAttribution({
    attackTool: "John the Ripper",
    matchedFields: { command_line: "john.exe --wordlist=lab.txt" }
  });
  const userAgentAttribution = getToolAttribution({
    attackTool: "Hydra",
    matchedFields: { user_agent: "Hydra/9.5" }
  });

  assert.equal(processAttribution.tools[0].source, "Process command line");
  assert.equal(processAttribution.tools[0].confidence.level, "high");
  assert.equal(userAgentAttribution.tools[0].confidence.level, "low");
  assert.match(userAgentAttribution.tools[0].confidence.explanation, /can be spoofed/);
});

test("reports rule-only labels as low-confidence and behavior-only alerts as unattributed", () => {
  const ruleOnly = getToolAttribution({
    attackTool: "SpiderFoot",
    title: "SpiderFoot scanner detection"
  });
  const behaviorOnly = getToolAttribution({
    id: "42",
    ruleId: 5214,
    title: "SQL injection attempt",
    attackType: "SQL injection"
  });

  assert.equal(ruleOnly.tools[0].basis, "rule");
  assert.equal(ruleOnly.tools[0].confidence.level, "low");
  assert.equal(behaviorOnly.status, "behavior");
  assert.equal(behaviorOnly.confidence.level, "none");
  assert.deepEqual(behaviorOnly.behaviorEvidence, {
    source: "Detection rule #5214",
    value: "SQL injection attempt"
  });
});

test("retains distinct client fingerprints across grouped events", () => {
  const attribution = getToolAttribution({
    attackType: "Web scanning",
    groupedAlerts: [
      { id: "1", matchedFields: { user_agent: "curl/8.0" } },
      { id: "2", matchedFields: { user_agent: "Mozilla/5.0 Chrome/120.0.0.0" } }
    ]
  });

  assert.deepEqual(attribution.clients.map(client => client.name), ["curl", "Chrome"]);
  assert.equal(attribution.confidence.level, "low");
});
