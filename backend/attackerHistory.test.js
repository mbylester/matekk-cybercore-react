import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createAttackerHistory } from "./attackerHistory.js";

function withHistory(run) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "cybercore-attacker-history-"));
  try {
    run(path.join(directory, "attacker-history.json"));
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

test("records attacks on disk and reloads them in a new history instance", () => {
  withHistory(filePath => {
    const history = createAttackerHistory(filePath);
    const finding = {
      id: "alert-1",
      alertId: "alert-1",
      sourceIp: "198.51.100.24",
      attackType: "Brute Force",
      severity: "critical",
      detectedAt: "2026-10-29T01:00:00.000Z"
    };

    const first = history.record([finding], "2026-10-29T01:01:00.000Z");
    const reloaded = createAttackerHistory(filePath).report();

    assert.equal(first.totalAttacks, 1);
    assert.equal(first.attackers, 1);
    assert.deepEqual(reloaded.attacks[0], {
      ...finding,
      recordedAt: "2026-10-29T01:01:00.000Z"
    });
    assert.equal(reloaded.events.length, 1);
    assert.equal(reloaded.events[0].kind, "finding_detected");
    assert.equal(reloaded.events[0].sourceIp, "198.51.100.24");
    assert.equal(reloaded.events[0].details.alertId, "alert-1");
  });
});

test("records changed alert details without duplicating the attack record", () => {
  withHistory(filePath => {
    const history = createAttackerHistory(filePath);
    const finding = {
      id: "alert-2",
      alertId: "alert-2",
      sourceIp: "203.0.113.8",
      source: "203.0.113.8",
      severity: "medium"
    };

    history.record([finding], "2026-10-29T01:00:00.000Z");
    const updated = history.record([{ ...finding, severity: "high" }], "2026-10-29T02:00:00.000Z");

    assert.equal(updated.totalAttacks, 1);
    assert.equal(updated.attacks[0].severity, "high");
    assert.equal(updated.attacks[0].recordedAt, "2026-10-29T01:00:00.000Z");
    assert.equal(updated.updatedAt, "2026-10-29T02:00:00.000Z");
    assert.equal(updated.events.length, 2);
    assert.equal(updated.events[1].kind, "finding_updated");
    assert.equal(updated.events[1].details.previousSeverity, "medium");
  });
});

test("does not add duplicate events when an alert is unchanged on a repeated scan", () => {
  withHistory(filePath => {
    const history = createAttackerHistory(filePath);
    const finding = {
      id: "alert-unchanged",
      alertId: "alert-unchanged",
      sourceIp: "203.0.113.8",
      attackType: "Reconnaissance",
      severity: "low",
      target: "host-1",
      evidence: "Network service scan"
    };

    history.record([finding], "2026-10-29T01:00:00.000Z");
    const repeated = history.record([finding], "2026-10-29T02:00:00.000Z");

    assert.equal(repeated.attacks.length, 1);
    assert.equal(repeated.events.length, 1);
  });
});

test("updates an alert when its source IP changes without duplicating the record", () => {
  withHistory(filePath => {
    const history = createAttackerHistory(filePath);
    history.record([{
      id: "alert-2",
      alertId: "alert-2",
      sourceIp: "198.51.100.24",
      recordedAt: "2026-10-29T01:00:00.000Z"
    }]);

    const updated = history.record([{
      id: "alert-2",
      alertId: "alert-2",
      sourceIp: "203.0.113.8"
    }]);

    assert.equal(updated.totalAttacks, 1);
    assert.equal(updated.attackers, 1);
    assert.equal(updated.attacks[0].sourceIp, "203.0.113.8");
    assert.equal(updated.events.length, 2);
    assert.equal(updated.events[1].kind, "finding_updated");
    assert.equal(updated.events[1].details.previousSourceIp, "198.51.100.24");
  });
});

test("keeps separate alerts from the same attacker", () => {
  withHistory(filePath => {
    const history = createAttackerHistory(filePath);
    const report = history.record([
      { id: "alert-1", alertId: "alert-1", sourceIp: "198.51.100.24" },
      { id: "alert-2", alertId: "alert-2", sourceIp: "198.51.100.24" },
      { id: "alert-3", alertId: "alert-3", sourceIp: "203.0.113.8" }
    ]);

    assert.equal(report.totalAttacks, 3);
    assert.equal(report.attackers, 2);
  });
});

test("surfaces corrupted history instead of silently treating it as empty", () => {
  withHistory(filePath => {
    fs.writeFileSync(filePath, "{invalid json");

    assert.throws(() => createAttackerHistory(filePath).report(), SyntaxError);
  });
});

test("persists mitigation status by attacker IP and includes it in the report", () => {
  withHistory(filePath => {
    const history = createAttackerHistory(filePath);
    history.record([{
      id: "alert-1",
      alertId: "alert-1",
      sourceIp: "198.51.100.24"
    }]);

    const updated = history.setMitigation(
      "198.51.100.24",
      "preserve-evidence",
      "done",
      "2026-10-29T04:00:00.000Z"
    );
    const reloaded = createAttackerHistory(filePath).report();

    assert.deepEqual(reloaded.mitigations["198.51.100.24"]["preserve-evidence"], {
      status: "done",
      updatedAt: "2026-10-29T04:00:00.000Z"
    });
    assert.equal(updated.attacks.length, 1);
    assert.equal(reloaded.events.length, 2);
    assert.equal(reloaded.events[1].kind, "mitigation_updated");
    assert.equal(reloaded.events[1].details.stepId, "preserve-evidence");
  });
});

test("rejects invalid mitigation status without changing saved history", () => {
  withHistory(filePath => {
    const history = createAttackerHistory(filePath);
    assert.throws(
      () => history.setMitigation("198.51.100.24", "preserve-evidence", "blocked"),
      /invalid mitigation status/
    );
    assert.deepEqual(history.report().mitigations, {});
  });
});

test("records an IP block approval request and prevents duplicate pending requests", () => {
  withHistory(filePath => {
    const history = createAttackerHistory(filePath);
    history.record([{ id: "alert-1", alertId: "alert-1", sourceIp: "198.51.100.24" }]);
    const report = history.requestApproval("198.51.100.24", {
      action: "block_ip",
      reason: "Multiple confirmed malicious requests against the web service.",
      requestedBy: "Analyst One"
    }, "2026-10-29T05:00:00.000Z");
    const request = report.approvals["198.51.100.24"][0];

    assert.equal(request.status, "pending");
    assert.equal(request.requestedBy, "Analyst One");
    assert.equal(report.events.at(-1).kind, "approval_requested");
    assert.throws(() => history.requestApproval("198.51.100.24", {
      action: "block_ip",
      reason: "Duplicate request",
      requestedBy: "Analyst One"
    }), /pending approval request/);
  });
});

test("requires a different reviewer and records an approval decision without executing an action", () => {
  withHistory(filePath => {
    const history = createAttackerHistory(filePath);
    history.record([{ id: "alert-1", alertId: "alert-1", sourceIp: "198.51.100.24" }]);
    const requested = history.requestApproval("198.51.100.24", {
      action: "block_ip",
      reason: "Confirmed hostile traffic; request review to block this source.",
      requestedBy: "Analyst One"
    });
    const request = requested.approvals["198.51.100.24"][0];

    assert.throws(
      () => history.reviewApproval("198.51.100.24", request.id, {
        decision: "approved",
        reviewedBy: "Analyst One"
      }),
      /cannot review their own/
    );

    const reviewed = history.reviewApproval("198.51.100.24", request.id, {
      decision: "approved",
      reviewedBy: "Analyst Two",
      reviewNote: "Approved for the network team to apply manually."
    }, "2026-10-29T06:00:00.000Z");
    const approval = reviewed.approvals["198.51.100.24"][0];

    assert.equal(approval.status, "approved");
    assert.equal(approval.reviewedBy, "Analyst Two");
    assert.equal(approval.reviewNote, "Approved for the network team to apply manually.");
    assert.equal(reviewed.attacks.length, 1);
    assert.equal(history.report().approvals["198.51.100.24"][0].status, "approved");
    assert.deepEqual(reviewed.events.slice(-2).map(event => event.kind), ["approval_requested", "approval_reviewed"]);
    assert.throws(
      () => history.reviewApproval("198.51.100.24", request.id, {
        decision: "declined",
        reviewedBy: "Analyst Three"
      }),
      /already been reviewed/
    );
  });
});

test("migrates existing attack history to a stable detection timeline", () => {
  withHistory(filePath => {
    fs.writeFileSync(filePath, JSON.stringify({
      formatVersion: 1,
      updatedAt: "2026-10-29T07:00:00.000Z",
      attacks: [{
        id: "legacy-alert",
        alertId: "legacy-alert",
        sourceIp: "203.0.113.10",
        attackType: "Reconnaissance",
        severity: "low",
        detectedAt: "2026-10-29T06:00:00.000Z"
      }]
    }));

    const history = createAttackerHistory(filePath);
    const first = history.report().events;
    const second = history.report().events;

    assert.equal(first.length, 1);
    assert.equal(first[0].kind, "finding_detected");
    assert.equal(first[0].occurredAt, "2026-10-29T06:00:00.000Z");
    assert.equal(first[0].id, second[0].id);
  });
});
