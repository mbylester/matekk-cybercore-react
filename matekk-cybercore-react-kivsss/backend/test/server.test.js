import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const backendDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");

test("demo API links alerts to cases and records validated, idempotent workflow changes", async t => {
  const server = spawn(process.execPath, ["server.js"], {
    cwd: backendDir,
    env: { ...process.env, PORT: "0" },
    stdio: ["ignore", "pipe", "pipe"]
  });
  let output = "";
  let errorOutput = "";
  server.stdout.setEncoding("utf8");
  server.stderr.setEncoding("utf8");
  server.stdout.on("data", chunk => { output += chunk; });
  server.stderr.on("data", chunk => { errorOutput += chunk; });

  t.after(async () => {
    if (server.exitCode !== null) return;
    server.kill();
    await new Promise(resolveExit => {
      const timeout = setTimeout(resolveExit, 2000);
      server.once("exit", () => { clearTimeout(timeout); resolveExit(); });
    });
  });

  const baseUrl = await new Promise((resolveUrl, reject) => {
    const timeout = setTimeout(() => reject(new Error(`Server startup timed out: ${errorOutput}`)), 5000);
    const onOutput = () => {
      const match = output.match(/listening on http:\/\/localhost:(\d+)/);
      if (!match) return;
      clearTimeout(timeout);
      server.stdout.off("data", onOutput);
      resolveUrl(`http://127.0.0.1:${match[1]}/api`);
    };
    server.stdout.on("data", onOutput);
    server.once("error", error => { clearTimeout(timeout); reject(error); });
    server.once("exit", code => {
      clearTimeout(timeout);
      reject(new Error(`Server exited with code ${code}: ${errorOutput}`));
    });
  });

  async function request(path, options) {
    return fetch(`${baseUrl}${path}`, options);
  }

  const alertResponse = await request("/alerts");
  assert.equal(alertResponse.headers.get("x-data-source"), "demo");
  const alerts = await alertResponse.json();
  assert.ok(alerts.some(alert => alert.id === "1158"));

  const invalidCaseResponse = await request("/cases", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ title: "Invalid link", alertIds: ["missing"] })
  });
  assert.equal(invalidCaseResponse.status, 400);

  const createResponse = await request("/cases", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      title: "Linked web investigation",
      severity: "critical",
      alertIds: ["1158"],
      evidence: { attacker: "172.16.22.8" }
    })
  });
  assert.equal(createResponse.status, 201);
  const createdCase = await createResponse.json();
  assert.deepEqual(createdCase.alertIds, ["1158"]);
  assert.equal(createdCase.evidence.attacker, "172.16.22.8");
  assert.match(createdCase.timeline[0].text, /1158/);

  const duplicateResponse = await request("/cases", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ title: "Duplicate case", alertIds: ["1158"] })
  });
  assert.equal(duplicateResponse.status, 200);
  assert.equal((await duplicateResponse.json()).id, createdCase.id);

  const invalidUpdate = await request(`/cases/${createdCase.id}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status: "pending" })
  });
  assert.equal(invalidUpdate.status, 400);
  const savedCaseResponse = await request(`/cases/${createdCase.id}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ owner: "K. Tan", notes: "Reviewing the source IP." })
  });
  const savedCase = await savedCaseResponse.json();
  assert.equal(savedCase.owner, "K. Tan");
  assert.equal(savedCase.notes, "Reviewing the source IP.");
  assert.equal(savedCase.timeline.length, 2);
  const normalizedCaseStatus = await request(`/cases/${createdCase.id}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status: "CLOSED" })
  }).then(response => response.json());
  assert.equal(normalizedCaseStatus.status, "closed");

  const alertUpdate = await request("/alerts/1158", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status: "investigating", assignee: "K. Tan" })
  });
  assert.equal(alertUpdate.status, 200);
  assert.equal((await alertUpdate.json()).status, "investigating");
  const closeWithoutReason = await request("/alerts/1158", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status: "closed" })
  });
  assert.equal(closeWithoutReason.status, 400);
  const closeWithReason = await request("/alerts/1158", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status: "CLOSED", closeReason: "Contained and verified" })
  });
  assert.equal((await closeWithReason.json()).status, "closed");
  const currentAlerts = await request("/alerts").then(response => response.json());
  assert.equal(currentAlerts.find(alert => alert.id === "1158").assignee, "K. Tan");

  const playbook = await request("/playbooks").then(response => response.json()).then(items => items.find(item => item.id === "PB-01"));
  const timestamp = new Date().toISOString();
  const steps = playbook.steps.map(name => ({ name, status: "simulated", startedAt: timestamp, endedAt: timestamp }));
  const runRequest = () => request("/playbooks/PB-01/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ runId: "test-run-1", steps })
  });
  const firstRunResponse = await runRequest();
  assert.equal(firstRunResponse.status, 200);
  const firstRun = await firstRunResponse.json();
  assert.equal(firstRun.run.status, "simulated");
  assert.equal(firstRun.run.source, "demo");
  const secondRun = await runRequest().then(response => response.json());
  assert.equal(secondRun.run.runId, firstRun.run.runId);
  assert.equal(secondRun.playbook.runs, firstRun.playbook.runs);
  assert.equal((await request("/playbook-runs").then(response => response.json())).length, 1);

  const audit = await request("/audit").then(response => response.json());
  assert.ok(audit.some(event => event.action === "case.created" && event.details.caseId === createdCase.id));
  assert.ok(audit.some(event => event.action === "case.updated" && event.details.caseId === createdCase.id));
  assert.ok(audit.some(event => event.action === "alert.updated" && event.details.alertId === "1158"));
  assert.ok(audit.some(event => event.action === "playbook.run" && event.details.playbookId === "PB-01"));
});
