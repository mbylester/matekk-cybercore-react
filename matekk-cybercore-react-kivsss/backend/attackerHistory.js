import fs from "node:fs";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";

const dataDirectory = path.join(path.dirname(fileURLToPath(import.meta.url)), "data");
const defaultFilePath = path.join(dataDirectory, "attacker-history.json");

export function createAttackerHistory(filePath = defaultFilePath) {
  function findingEvent(finding, recordedAt, kind = "finding_detected", previous = null) {
    return {
      id: randomUUID(),
      sourceIp: finding.sourceIp ?? null,
      source: finding.source ?? "Unknown source",
      kind,
      occurredAt: finding.detectedAt ?? recordedAt,
      recordedAt,
      details: {
        alertId: finding.alertId ?? finding.id,
        attackType: finding.attackType,
        severity: finding.severity,
        target: finding.target,
        evidence: finding.evidence,
        ...(previous ? {
          previousAttackType: previous.attackType,
          previousSeverity: previous.severity,
          previousSourceIp: previous.sourceIp
        } : {})
      }
    };
  }

  function read() {
    try {
      const saved = JSON.parse(fs.readFileSync(filePath, "utf8"));
      if (saved?.formatVersion !== 1 || !Array.isArray(saved.attacks)) {
        throw new Error("attacker history file has an unsupported format");
      }
      return {
        ...saved,
        mitigations: saved.mitigations ?? {},
        approvals: saved.approvals ?? {},
        events: saved.events ?? saved.attacks.map(attack => ({
          ...findingEvent(attack, attack.recordedAt ?? attack.detectedAt ?? saved.updatedAt),
          id: `legacy-finding-${attack.alertId ?? attack.id}`
        }))
      };
    } catch (error) {
      if (error.code === "ENOENT") {
        return { formatVersion: 1, updatedAt: null, attacks: [], mitigations: {}, approvals: {}, events: [] };
      }
      throw error;
    }
  }

  function report() {
    const saved = read();
    return {
      updatedAt: saved.updatedAt,
      totalAttacks: saved.attacks.length,
      attackers: new Set(saved.attacks.map(attack => attack.sourceIp).filter(Boolean)).size,
      mitigations: saved.mitigations,
      approvals: saved.approvals,
      events: saved.events,
      attacks: saved.attacks
    };
  }

  function record(findings, recordedAt = new Date().toISOString()) {
    if (!Array.isArray(findings)) throw new TypeError("findings must be an array");

    const saved = read();
    const byId = new Map(saved.attacks.map((attack, index) => [
      String(attack.alertId ?? attack.id),
      index
    ]));
    const attacks = [...saved.attacks];
    const events = [...saved.events];

    for (const finding of findings) {
      const key = String(finding.alertId ?? finding.id);
      const previousIndex = byId.get(key);
      const previous = previousIndex === undefined ? null : attacks[previousIndex];
      const entry = {
        ...finding,
        recordedAt: previous?.recordedAt ?? recordedAt
      };

      if (previousIndex === undefined) {
        byId.set(key, attacks.length);
        attacks.push(entry);
        events.push(findingEvent(finding, recordedAt));
      } else {
        const changed = ["sourceIp", "attackType", "severity", "target", "evidence", "detectedAt"]
          .some(field => previous[field] !== entry[field]);
        attacks[previousIndex] = entry;
        if (changed) events.push(findingEvent(finding, recordedAt, "finding_updated", previous));
      }
    }

    const updated = { ...saved, formatVersion: 1, updatedAt: recordedAt, attacks, events };
    write(updated);
    return report();
  }

  function setMitigation(sourceIp, stepId, status, updatedAt = new Date().toISOString()) {
    if (typeof sourceIp !== "string" || !sourceIp) throw new TypeError("sourceIp is required");
    if (typeof stepId !== "string" || !stepId) throw new TypeError("stepId is required");
    if (!["not_started", "in_progress", "done"].includes(status)) {
      throw new TypeError("invalid mitigation status");
    }

    const saved = read();
    const previousStatus = saved.mitigations[sourceIp]?.[stepId]?.status ?? "not_started";
    const mitigations = {
      ...saved.mitigations,
      [sourceIp]: {
        ...(saved.mitigations[sourceIp] ?? {}),
        [stepId]: { status, updatedAt }
      }
    };
    const events = previousStatus === status ? saved.events : [...saved.events, {
      id: randomUUID(),
      sourceIp,
      source: sourceIp,
      kind: "mitigation_updated",
      occurredAt: updatedAt,
      recordedAt: updatedAt,
      details: { stepId, previousStatus, status }
    }];
    write({ ...saved, updatedAt, mitigations, events });
    return report();
  }

  function requestApproval(sourceIp, { action, reason, requestedBy }, requestedAt = new Date().toISOString()) {
    if (typeof sourceIp !== "string" || !sourceIp) throw new TypeError("sourceIp is required");
    if (action !== "block_ip") throw new TypeError("invalid approval action");
    if (typeof reason !== "string" || !reason.trim()) throw new TypeError("approval reason is required");
    if (typeof requestedBy !== "string" || !requestedBy.trim()) throw new TypeError("requester name is required");

    const saved = read();
    const existing = saved.approvals[sourceIp] ?? [];
    if (existing.some(approval => approval.action === action && approval.status === "pending")) {
      throw new Error("a pending approval request already exists for this action");
    }

    const approval = {
      id: randomUUID(),
      action,
      reason: reason.trim(),
      requestedBy: requestedBy.trim(),
      requestedAt,
      status: "pending",
      reviewedBy: null,
      reviewedAt: null,
      reviewNote: ""
    };
    const approvals = {
      ...saved.approvals,
      [sourceIp]: [...existing, approval]
    };
    const events = [...saved.events, {
      id: randomUUID(),
      sourceIp,
      source: sourceIp,
      kind: "approval_requested",
      occurredAt: requestedAt,
      recordedAt: requestedAt,
      details: { approvalId: approval.id, action, requestedBy: approval.requestedBy, reason: approval.reason }
    }];
    write({ ...saved, updatedAt: requestedAt, approvals, events });
    return report();
  }

  function reviewApproval(sourceIp, approvalId, { decision, reviewedBy, reviewNote = "" }, reviewedAt = new Date().toISOString()) {
    if (!["approved", "declined"].includes(decision)) throw new TypeError("invalid approval decision");
    if (typeof reviewedBy !== "string" || !reviewedBy.trim()) throw new TypeError("reviewer name is required");
    if (typeof reviewNote !== "string") throw new TypeError("review note must be a string");

    const saved = read();
    const existing = saved.approvals[sourceIp] ?? [];
    const approvalIndex = existing.findIndex(approval => approval.id === approvalId);
    if (approvalIndex === -1) throw new Error("approval request not found");
    const current = existing[approvalIndex];
    if (current.status !== "pending") throw new Error("approval request has already been reviewed");
    if (current.requestedBy.toLowerCase() === reviewedBy.trim().toLowerCase()) {
      throw new Error("the requester cannot review their own request");
    }

    const approvals = {
      ...saved.approvals,
      [sourceIp]: existing.map((approval, index) => index === approvalIndex
        ? {
          ...approval,
          status: decision,
          reviewedBy: reviewedBy.trim(),
          reviewedAt,
          reviewNote: reviewNote.trim()
        }
        : approval)
    };
    const events = [...saved.events, {
      id: randomUUID(),
      sourceIp,
      source: sourceIp,
      kind: "approval_reviewed",
      occurredAt: reviewedAt,
      recordedAt: reviewedAt,
      details: {
        approvalId,
        action: current.action,
        decision,
        requestedBy: current.requestedBy,
        reviewedBy: reviewedBy.trim(),
        reviewNote: reviewNote.trim()
      }
    }];
    write({ ...saved, updatedAt: reviewedAt, approvals, events });
    return report();
  }

  function write(updated) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const temporaryPath = `${filePath}.${process.pid}.${randomUUID()}.tmp`;
    fs.writeFileSync(temporaryPath, `${JSON.stringify(updated, null, 2)}\n`, { flag: "wx" });
    fs.renameSync(temporaryPath, filePath);
  }

  return { report, record, setMitigation, requestApproval, reviewApproval };
}

export const attackerHistory = createAttackerHistory();
