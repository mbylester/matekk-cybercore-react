const DIRB_DEFAULT_USER_AGENT =
  /^Mozilla\/4\.0\s*\(compatible;\s*MSIE 6\.0;\s*Windows NT 5\.1\)$/i;

function sourceLabel(field) {
  const key = String(field).toLowerCase().replace(/[^a-z]/g, "");
  if (key === "useragent") return "HTTP User-Agent";
  if (key === "commandline" || key === "processcommandline") return "Process command line";
  if (key === "image" || key === "processname" || key === "processimage") return "Process image";
  if (key === "alertsignature" || key === "signature") return "Network signature";
  return null;
}

function fieldValue(value) {
  if (value == null) return "";
  return typeof value === "string" ? value : JSON.stringify(value);
}

function getUserAgent(alert) {
  for (const [field, value] of Object.entries(alert?.matchedFields || {})) {
    if (String(field).toLowerCase().replace(/[^a-z]/g, "") === "useragent") {
      const userAgent = fieldValue(value).trim();
      if (userAgent) return userAgent;
    }
  }

  const evidence = String(alert?.evidence || "");
  const jsonMatch = evidence.match(/["'](?:user_agent|userAgent|UserAgent)["']\s*:\s*["']((?:\\.|[^"'])*)/i);
  if (jsonMatch) return jsonMatch[1].replace(/\\(["'\\])/g, "$1").trim();

  const fieldMatch = evidence.match(
    /(?:^|[;,\r\n]\s*)(?:UserAgent|User-Agent|user_agent)\s*=\s*(.*?)(?=;\s*[A-Za-z][A-Za-z0-9_]*=|$)/i
  );
  return fieldMatch?.[1]?.replace(/\s+/g, " ").trim() || "";
}

function identifyHttpClient(userAgent) {
  if (/\bFB_IAB\b|\bFBAN\b|\bFBAV\b/i.test(userAgent)) return "Facebook in-app browser";
  if (/\bInstagram\b/i.test(userAgent)) return "Instagram in-app browser";
  if (DIRB_DEFAULT_USER_AGENT.test(userAgent)) return "DirB default User-Agent signature";
  if (/\bEdg(?:e|A|iOS)?\//i.test(userAgent)) return "Microsoft Edge";
  if (/\bOPR\//i.test(userAgent)) return "Opera";
  if (/\bFirefox\//i.test(userAgent)) return "Firefox";
  if (/\bChrome\//i.test(userAgent)) return "Chrome";
  if (/\bMSIE\b|\bTrident\//i.test(userAgent)) return "Internet Explorer";
  if (/\bVersion\/[\d.]+.*\bSafari\//i.test(userAgent)) return "Safari";
  if (/\bcurl\//i.test(userAgent)) return "curl";
  if (/\bPython-(?:urllib|requests)\b/i.test(userAgent)) return "Python HTTP client";
  if (/\bPowerShell\b/i.test(userAgent)) return "PowerShell HTTP client";
  if (/\bGo-http-client\b/i.test(userAgent)) return "Go HTTP client";
  return "Unclassified HTTP client";
}

function matchesToolEvidence(value, tool, field) {
  const text = value.toLowerCase();
  if (text.includes(tool.toLowerCase())) return true;
  const key = String(field).toLowerCase().replace(/[^a-z]/g, "");
  if (tool === "DirB" && key === "useragent" && DIRB_DEFAULT_USER_AGENT.test(value.trim())) {
    return true;
  }
  return tool === "John the Ripper"
    && (key === "commandline" || key === "processcommandline")
    && /\bjohn(?:\.exe)?\s+--?(?:wordlist|incremental|show|test|format)\b/i.test(value);
}

function findToolEvidence(alert, tool) {
  for (const [field, rawValue] of Object.entries(alert?.matchedFields || {})) {
    const label = sourceLabel(field);
    const value = fieldValue(rawValue);
    if (label && matchesToolEvidence(value, tool, field)) {
      return { source: label, value, basis: "event" };
    }
  }

  const evidence = String(alert?.evidence || "");
  const structuredField = /(?:^|[;,\r\n]\s*)(UserAgent|User-Agent|CommandLine|Command Line|ProcessName|Process Name|Image|AlertSignature|Alert Signature|Signature)\s*=\s*([^;,\r\n]*)/gi;
  for (const match of evidence.matchAll(structuredField)) {
    const label = sourceLabel(match[1]);
    const value = match[2].trim();
    if (label && matchesToolEvidence(value, tool, match[1])) {
      return { source: label, value, basis: "event" };
    }
  }

  const index = evidence.toLowerCase().indexOf(String(tool).toLowerCase());
  if (index >= 0) {
    const start = Math.max(0, index - 60);
    const end = Math.min(evidence.length, index + tool.length + 60);
    return {
      source: "Event evidence",
      value: evidence.slice(start, end),
      basis: "event"
    };
  }

  const title = String(alert?.title || "");
  if (title.toLowerCase().includes(String(tool).toLowerCase())) {
    return { source: "Detection rule title", value: title, basis: "rule" };
  }

  return { source: "Detection metadata", value: "", basis: "rule" };
}

function getEvidenceConfidence(source, basis) {
  if (basis !== "event") {
    return {
      level: "low",
      label: "Low",
      explanation: "The tool name comes from rule metadata; no matching event indicator was found."
    };
  }

  if (source === "Process command line" || source === "Process image") {
    return {
      level: "high",
      label: "High",
      explanation: "The tool indicator appears in endpoint process telemetry. This is a strong indicator, not proof of who operated the process."
    };
  }
  if (source === "Network signature") {
    return {
      level: "medium",
      label: "Medium",
      explanation: "A network signature matched. It can support tool identification but is not conclusive on its own."
    };
  }
  if (source === "HTTP User-Agent") {
    return {
      level: "low",
      label: "Low",
      explanation: "The tool name appears in a client-supplied User-Agent, which can be spoofed."
    };
  }
  return {
    level: "low",
    label: "Low",
    explanation: "The tool name was found in event text, but not in a specific process or network indicator field."
  };
}

export function getToolAttribution(alert) {
  const detections = Array.isArray(alert?.groupedDetections) && alert.groupedDetections.length
    ? alert.groupedDetections
    : alert?.attackTool
      ? [alert]
      : [];
  const events = Array.isArray(alert?.groupedAlerts) ? alert.groupedAlerts : [alert];
  const seen = new Set();
  const tools = detections
    .filter(detection => String(detection.attackTool || "").trim())
    .map(detection => {
      const name = String(detection.attackTool).trim();
      const key = `${name.toLowerCase()}|${detection.ruleId ?? ""}|${detection.mitreTechnique ?? ""}`;
      if (seen.has(key)) return null;
      seen.add(key);
      const event = detection.alertId == null
        ? null
        : events.find(item => String(item?.id) === String(detection.alertId));
      const evidence = findToolEvidence(event || detection, name);
      return {
        name,
        ruleId: detection.ruleId ?? event?.ruleId ?? event?.rule_id ?? null,
        mitreTechnique: detection.mitreTechnique || event?.mitreTechnique || event?.mitre_technique || null,
        alertId: detection.alertId ?? event?.id ?? alert?.id,
        ...evidence,
        confidence: getEvidenceConfidence(evidence.source, evidence.basis)
      };
    })
    .filter(Boolean);

  const behavior = alert?.attackType || alert?.title || "Suspicious activity";
  const credentialActivity = /credential|brute.?force|password.?guess/i.test(
    `${alert?.attackCategory || ""} ${behavior}`
  );
  const clients = [...new Set(events.map(getUserAgent).filter(Boolean))]
    .map(userAgent => ({
      name: identifyHttpClient(userAgent),
      source: "HTTP User-Agent",
      value: userAgent,
      confidence: {
        level: "low",
        label: "Low",
        explanation: DIRB_DEFAULT_USER_AGENT.test(userAgent)
          ? "This legacy MSIE 6.0 User-Agent matches DirB's default signature. User-Agent strings can be spoofed, so this is not proof that the DirB executable generated the request."
          : "This identifies the client-reported User-Agent only; it can be spoofed and does not identify the attack tool."
      }
    }));
  const client = clients[0] || null;
  const confidenceRank = { low: 1, medium: 2, high: 3 };
  const strongestToolConfidence = tools
    .map(tool => tool.confidence)
    .sort((left, right) => confidenceRank[right.level] - confidenceRank[left.level])[0];
  const status = tools.length ? "named" : client ? "client" : "behavior";
  const confidence = strongestToolConfidence || client?.confidence || {
    level: "none",
    label: "Not available",
    explanation: "Only the behavior classification is available; there is no tool or client fingerprint to rate."
  };
  const behaviorEvidence = {
    source: alert?.ruleId ? `Detection rule #${alert.ruleId}` : "Detection classification",
    value: alert?.title || behavior
  };
  const note = tools.length
    ? "A tool-name match is an indicator, not proof of attribution. Client-supplied User-Agent strings can be spoofed."
    : credentialActivity
      ? "The login pattern cannot distinguish Hydra, John the Ripper, or another tool without a specific client or process indicator. John the Ripper is generally used offline, so web requests alone cannot identify it."
      : client
        ? "No named security-tool indicator was found. The HTTP client identifies the request client, not the attack tool, and its User-Agent can be spoofed."
      : "The behavior is classified, but available evidence does not identify a specific tool.";
  const reportedToolAttribution = alert?.reportedToolAttribution
    || events.map(event => event?.reportedToolAttribution).find(Boolean)
    || null;
  const reportNote = reportedToolAttribution
    ? `A user reported ${reportedToolAttribution.reported_tool} as the tool; this is unverified and does not replace captured HTTP or endpoint evidence.`
    : "";

  return {
    tools,
    clients,
    client,
    behavior,
    behaviorEvidence,
    status,
    confidence,
    note: [note, reportNote].filter(Boolean).join(" "),
    reportedToolAttribution
  };
}

export function getToolingStatus(alert) {
  return getToolAttribution(alert).status;
}
