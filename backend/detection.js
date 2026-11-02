import { isIP } from "node:net";

const severities = new Set(["low", "medium", "high", "critical"]);

function sourceIpFrom(alert) {
  const attacker = typeof alert.attacker === "string" ? alert.attacker.trim() : "";
  if (isIP(attacker)) return attacker;

  const portlessIpv4 = attacker.match(/^((?:\d{1,3}\.){3}\d{1,3}):\d+$/)?.[1];
  if (portlessIpv4 && isIP(portlessIpv4)) return portlessIpv4;

  const sourceText = String(alert.title ?? "").split(/\s*(?:->|→)\s*/)[0];
  const candidates = [
    ...(sourceText.match(/\[[\da-f:.]+\]/gi) || []).map(value => value.slice(1, -1)),
    ...(sourceText.match(/(?:\d{1,3}\.){3}\d{1,3}/g) || [])
  ];
  return candidates.find(isIP) ?? null;
}

function attackTypeFrom(alert) {
  const text = `${alert.classification ?? ""} ${alert.title ?? ""}`.toLowerCase();
  if (/brute.?force|failed\s+(?:logon|login)|event\s*id\s*4625|\b4625\b/.test(text)) return "Brute Force";
  if (/web\s+application|web\s+vuln|sql\s+injection|\bsqli\b|\bxss\b/.test(text)) return "Web Application Attack";
  if (/\bc2\b|command\s*(?:&|and)\s*control|beacon/.test(text)) return "Command and Control";
  if (/smb|lateral\s+movement|fan.?out/.test(text)) return "Lateral Movement";
  if (/snmp|enumerat|reconnaissance|network\s+service\s+scan|\bscan(?:ner|ning)?\b/.test(text)) return "Reconnaissance";

  const classification = typeof alert.classification === "string" ? alert.classification.trim() : "";
  return classification && !/^unknown$/i.test(classification)
    ? classification
    : "Unclassified Suspicious Activity";
}

function baselineSeverity(attackType) {
  if (attackType === "Command and Control") return "critical";
  if (["Brute Force", "Web Application Attack", "Lateral Movement"].includes(attackType)) return "high";
  if (attackType === "Reconnaissance") return "low";
  return "medium";
}

export function analyzeAlerts(alerts, runAt = new Date().toISOString()) {
  if (!Array.isArray(alerts)) throw new TypeError("alerts must be an array");

  const detections = alerts.map(alert => {
    const attackType = attackTypeFrom(alert);
    const sourceIp = sourceIpFrom(alert);
    const source = typeof alert.attacker === "string" && alert.attacker.trim()
      ? alert.attacker.trim()
      : "Unknown source";
    const sourceSeverity = typeof alert.severity === "string" ? alert.severity.toLowerCase() : "";
    const severity = severities.has(sourceSeverity) ? sourceSeverity : baselineSeverity(attackType);

    return {
      id: String(alert.id ?? `${source}-${alert.time ?? "unknown"}`),
      alertId: alert.id == null ? null : String(alert.id),
      sourceIp,
      source,
      attackType,
      severity,
      severitySource: severities.has(sourceSeverity) ? "Source alert" : "Detection rule baseline",
      target: typeof alert.target === "string" && alert.target ? alert.target : "Unknown target",
      evidence: typeof alert.title === "string" && alert.title ? alert.title : attackType,
      detectedAt: alert.time ?? null
    };
  });

  const severityCounts = Object.fromEntries([...severities].map(severity => [
    severity,
    detections.filter(detection => detection.severity === severity).length
  ]));

  return {
    agent: "Attacker Detection Agent",
    mode: "Rule-based alert analysis",
    runAt,
    scannedAlerts: alerts.length,
    detections: detections.length,
    sourceIpCount: new Set(detections.map(detection => detection.sourceIp).filter(Boolean)).size,
    severityCounts,
    findings: detections
  };
}
